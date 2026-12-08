use std::{
    collections::{HashMap, VecDeque},
    fs::{File, OpenOptions},
    future::Future,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use octoii_browser_core::{BrowserError, BrowserLocation, Sanitizer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, watch};

use crate::{
    MAX_RESPONSE_BYTES,
    private_fs::{private_file, receipt_parent, temporary_file},
    response::format_error,
};

const CAPACITY: usize = 1024;
const TTL_MS: u64 = 900_000;
const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;

type Outcome = Result<Value, BrowserError>;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MutationTool {
    Open,
    Act,
}

pub(crate) fn valid_key(key: &str) -> bool {
    (1..=128).contains(&key.len()) && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) struct IdempotencyStore {
    state: Mutex<State>,
    disk: Option<Arc<ReceiptFile>>,
}

#[derive(Default)]
struct State {
    receipts: VecDeque<Entry>,
    flights: HashMap<String, Flight>,
    storage_failed: bool,
}

struct Flight {
    fingerprint: String,
    result: watch::Receiver<Option<Outcome>>,
}

struct Entry {
    receipt: Receipt,
    live_outcome: Option<Outcome>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    scope: String,
    fingerprint: String,
    expires_at_ms: u64,
    outcome: Option<StoredOutcome>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredOutcome {
    Success(Value),
    PolicyDenied,
    InvalidUrl,
    EvalApprovalMismatch,
    SuccessTooLarge,
}

impl StoredOutcome {
    fn from_result(tool: MutationTool, outcome: &Outcome) -> Option<Self> {
        match outcome {
            Ok(output) => {
                let mut summary = output.clone();
                if matches!(tool, MutationTool::Act) {
                    // Arbitrary page or script output must never cross the receipt-file boundary.
                    summary["value"] = Value::Null;
                }
                Some(Self::Success(summary))
            }
            Err(BrowserError::PolicyDenied(message)) if stable_policy_denial(message) => Some(Self::PolicyDenied),
            Err(BrowserError::InvalidUrl) => Some(Self::InvalidUrl),
            Err(BrowserError::EvalApprovalMismatch) => Some(Self::EvalApprovalMismatch),
            Err(_) => None,
        }
    }

    fn replay(&self) -> Outcome {
        match self {
            Self::Success(value) => Ok(value.clone()),
            Self::PolicyDenied => Err(BrowserError::PolicyDenied("request denied by browser policy".into())),
            Self::InvalidUrl => Err(BrowserError::InvalidUrl),
            Self::EvalApprovalMismatch => Err(BrowserError::EvalApprovalMismatch),
            Self::SuccessTooLarge => Err(BrowserError::PayloadTooLarge),
        }
    }
}

impl IdempotencyStore {
    pub(crate) fn new(path: Option<&Path>) -> Result<Self, BrowserError> {
        let mut state = State::default();
        let disk = if let Some(path) = path {
            let disk = ReceiptFile::open(path).map_err(|error| store_io(error.kind()))?;
            let mut receipts = disk.read().map_err(|error| store_io(error.kind()))?;
            let original = receipts.len();
            let now = now_ms();
            receipts.retain(|receipt| receipt.outcome.is_some() && receipt.expires_at_ms > now);
            receipts.drain(..receipts.len().saturating_sub(CAPACITY));
            if original != receipts.len() {
                encode_receipts(receipts.iter())
                    .and_then(|bytes| disk.write(&bytes))
                    .map_err(|error| store_io(error.kind()))?;
            }
            state.receipts = receipts
                .into_iter()
                .map(|receipt| Entry {
                    receipt,
                    live_outcome: None,
                })
                .collect();
            Some(Arc::new(disk))
        } else {
            None
        };
        Ok(Self {
            state: Mutex::new(state),
            disk,
        })
    }

    pub(crate) async fn execute(
        self: &Arc<Self>,
        tool: MutationTool,
        location: BrowserLocation,
        owner: Option<&str>,
        key: &str,
        request: impl Serialize,
        operation: impl Future<Output = Outcome> + Send + 'static,
    ) -> Outcome {
        let scope = digest((tool, location, owner, key))?;
        let fingerprint = digest(request)?;
        let mut result = {
            let mut state = self.state.lock().await;
            if state.storage_failed {
                return Err(storage_failed());
            }
            let now = now_ms();
            state.receipts.retain(|entry| entry.receipt.expires_at_ms > now);
            if let Some(index) = state.receipts.iter().position(|entry| entry.receipt.scope == scope) {
                verify_fingerprint(&state.receipts[index].receipt.fingerprint, &fingerprint)?;
                let entry = state.receipts.remove(index).expect("receipt index exists");
                let outcome = entry
                    .live_outcome
                    .clone()
                    .or_else(|| entry.receipt.outcome.as_ref().map(StoredOutcome::replay));
                state.receipts.push_back(entry);
                if let Some(outcome) = outcome {
                    return outcome;
                }
            }
            if let Some(flight) = state.flights.get(&scope) {
                verify_fingerprint(&flight.fingerprint, &fingerprint)?;
                flight.result.clone()
            } else {
                if state.flights.len() >= CAPACITY {
                    return Err(BrowserError::BackendUnavailable("too many pending browser mutations".into()));
                }
                let (sender, receiver) = watch::channel(None);
                state.flights.insert(
                    scope.clone(),
                    Flight {
                        fingerprint: fingerprint.clone(),
                        result: receiver.clone(),
                    },
                );
                let store = self.clone();
                tokio::spawn(async move {
                    let outcome = operation.await;
                    let result = store.complete(tool, scope, fingerprint, outcome).await;
                    sender.send_replace(Some(result));
                });
                receiver
            }
        };
        result
            .wait_for(Option::is_some)
            .await
            .map_err(|_| BrowserError::BackendUnavailable("browser mutation was interrupted".into()))?
            .clone()
            .expect("mutation result is available")
    }

    async fn complete(&self, tool: MutationTool, scope: String, fingerprint: String, outcome: Outcome) -> Outcome {
        let (outcome, stored) = prepare_receipt(tool, outcome);
        let cacheable = stored.is_some();
        let mut state = self.state.lock().await;
        state.flights.remove(&scope);
        if state.storage_failed {
            return Err(storage_failed());
        }
        if let Some(index) = state.receipts.iter().position(|entry| entry.receipt.scope == scope) {
            state.receipts.remove(index);
        }

        state.receipts.push_back(Entry {
            receipt: Receipt {
                scope,
                fingerprint,
                expires_at_ms: now_ms().saturating_add(TTL_MS),
                outcome: stored,
            },
            live_outcome: cacheable.then(|| outcome.clone()),
        });
        if state.receipts.len() > CAPACITY {
            state.receipts.pop_front();
        }
        if let Some(disk) = self.disk.clone().filter(|_| cacheable) {
            let bytes = encode_receipts(
                state
                    .receipts
                    .iter()
                    .filter_map(|entry| entry.receipt.outcome.as_ref().map(|_| &entry.receipt)),
            );
            let persisted = match bytes {
                Ok(bytes) => tokio::task::spawn_blocking(move || disk.write(&bytes))
                    .await
                    .map_err(io::Error::other)
                    .and_then(|result| result),
                Err(error) => Err(error),
            };
            if let Err(error) = persisted {
                state.storage_failed = true;
                return Err(store_io(error.kind()));
            }
        }
        outcome
    }
}

fn prepare_receipt(tool: MutationTool, outcome: Outcome) -> (Outcome, Option<StoredOutcome>) {
    let outcome = match outcome {
        Ok(value) if value.to_string().len() > MAX_RESPONSE_BYTES => {
            return (Err(BrowserError::PayloadTooLarge), Some(StoredOutcome::SuccessTooLarge));
        }
        // Bound retained refusal text even for custom backends.
        Err(BrowserError::PolicyDenied(message)) => Err(BrowserError::PolicyDenied(Sanitizer::sanitize_text(&message, 2_048).0)),
        other => other,
    };
    let stored = StoredOutcome::from_result(tool, &outcome);
    (outcome, stored)
}

fn stable_policy_denial(message: &str) -> bool {
    // These backend refusals describe mutable tab, grant, or navigation state.
    !matches!(
        message,
        "session tab quota exceeded"
            | "there is no eligible history entry"
            | "tab belongs to another session"
            | "origin needs explicit approval"
            | "leased tab left its granted origin"
            | "leased tab left its origin"
            | "could not resolve tab origin"
            | "new tab failed to acquire a lease"
            | "Chromium navigation was blocked or failed"
            | "Chromium popup navigation was blocked or failed"
    )
}

fn digest(value: impl Serialize) -> Result<String, BrowserError> {
    serde_json::to_vec(&value)
        .map(|bytes| blake3::hash(&bytes).to_hex().to_string())
        .map_err(|_| format_error())
}

fn verify_fingerprint(stored: &str, request: &str) -> Result<(), BrowserError> {
    if stored == request {
        Ok(())
    } else {
        Err(BrowserError::PolicyDenied(
            "idempotency_key reused with different parameters".into(),
        ))
    }
}

struct ReceiptFile {
    path: PathBuf,
    parent: File,
    _lock: File,
}

impl ReceiptFile {
    fn open(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "receipt file requires a filename"))?;
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = directory.canonicalize()?;
        let path = directory.join(name);
        let parent = receipt_parent(&directory)?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock = private_file(&directory.join(lock_name), OpenOptions::new().read(true).write(true).create(true))?;
        lock.try_lock().map_err(io::Error::from)?;
        Ok(Self { path, parent, _lock: lock })
    }

    fn read(&self) -> io::Result<VecDeque<Receipt>> {
        let file = match private_file(&self.path, OpenOptions::new().read(true)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(VecDeque::new()),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(MAX_STORE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "receipt file is oversized"));
        }
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let directory = self.path.parent().expect("absolute receipt path has a parent");
        let mut temporary = temporary_file(directory)?;
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        temporary.persist(&self.path)?;
        self.parent.sync_all()
    }
}

fn encode_receipts<'a>(receipts: impl Iterator<Item = &'a Receipt>) -> io::Result<Vec<u8>> {
    let mut records = VecDeque::new();
    let mut size = 2;
    for receipt in receipts {
        let record = serde_json::to_vec(receipt).map_err(io::Error::other)?;
        size += record.len() + 1;
        records.push_back(record);
        while size > MAX_STORE_BYTES {
            let oldest = records.pop_front().expect("oversized receipts can be removed");
            size -= oldest.len() + 1;
        }
    }
    let mut bytes = Vec::with_capacity(size);
    bytes.push(b'[');
    for (index, record) in records.into_iter().enumerate() {
        if index != 0 {
            bytes.push(b',');
        }
        bytes.extend(record);
    }
    bytes.push(b']');
    Ok(bytes)
}

fn store_io(kind: io::ErrorKind) -> BrowserError {
    BrowserError::Io(format!("idempotency receipt storage: {kind}"))
}

fn storage_failed() -> BrowserError {
    BrowserError::Io("idempotency receipt storage is unavailable".into())
}
