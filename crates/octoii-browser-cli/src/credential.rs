use std::{
    io::Cursor,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand, ValueEnum};
use octoii_browser_bridge::{CONTROL_MAX_FRAME, ControlClient, socket_path};
use octoii_browser_cdp::ApprovalLedger;
use octoii_browser_core::{
    AuditErrorCode, AuditOrigin, BrowserError, BrowserHandle, CredentialQuery, FormInspection, FormKind, ResolvedCredential, SecretField,
    SecretFillOperation, SubmitPolicy, plan_secret_fill,
};
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{CliResult, parse_json};

mod providers;

#[derive(Subcommand)]
pub(crate) enum CredentialCommand {
    /// Inspect the visible forms in an active handoff.
    Inspect(Target),
    /// List credential metadata matching an exact origin.
    List(ListArgs),
    /// Resolve and fill a selected credential with a single-use approval.
    Fill(FillArgs),
    /// Submit a form that Chromium has already autofilled.
    SubmitAutofilled(SubmitAutofilledArgs),
}

#[derive(Args, Serialize)]
pub(crate) struct Target {
    #[arg(long, value_parser = parse_json::<BrowserHandle>)]
    #[serde(rename = "handle")]
    handle_json: BrowserHandle,
    #[arg(long)]
    handoff_id: String,
}

#[derive(Args)]
pub(crate) struct ListArgs {
    #[command(flatten)]
    provider: ProviderArgs,
    #[arg(long, conflicts_with_all = ["handle_json", "handoff_id"])]
    origin: Option<String>,
    #[arg(long, value_parser = parse_json::<BrowserHandle>, required_unless_present = "origin")]
    handle_json: Option<BrowserHandle>,
    #[arg(long, required_unless_present = "origin")]
    handoff_id: Option<String>,
}

#[derive(Args)]
pub(crate) struct FillArgs {
    #[command(flatten)]
    provider: ProviderArgs,
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    approval: Approval,
    #[arg(long)]
    item_id: String,
    /// Submit the matched form after filling it.
    #[arg(long)]
    submit: bool,
}

#[derive(Args)]
pub(crate) struct SubmitAutofilledArgs {
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    approval: Approval,
}

#[derive(Args, Serialize)]
struct Approval {
    #[arg(long)]
    approval_id: String,
    #[arg(long)]
    expires_at_ms: Option<u64>,
}

impl Approval {
    fn validate(&self) -> Result<(), BrowserError> {
        let age = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let now = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
        ApprovalLedger::validate(&self.approval_id, self.expires_at_ms, now)
    }
}

#[derive(Args)]
struct ProviderArgs {
    #[arg(long, value_enum)]
    provider: ProviderKind,
    #[arg(long)]
    provider_bin: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProviderKind {
    #[value(name = "1password")]
    OnePassword,
    Command,
}

pub(crate) async fn run(command: CredentialCommand, socket: Option<PathBuf>) -> CliResult<Value> {
    match command {
        CredentialCommand::Inspect(target) => Ok(serde_json::to_value(inspect(&control_client(socket)?, &target).await?)?),
        CredentialCommand::List(args) => list(args, socket).await,
        CredentialCommand::Fill(args) => fill(args, &control_client(socket)?).await,
        CredentialCommand::SubmitAutofilled(args) => submit_autofilled(args, &control_client(socket)?).await,
    }
}

async fn list(args: ListArgs, socket: Option<PathBuf>) -> CliResult<Value> {
    let provider = providers::build(args.provider.provider, args.provider.provider_bin.as_deref())?;
    let query = if let Some(origin) = args.origin {
        CredentialQuery {
            origin: parse_origin(&origin)?,
            form_kind: FormKind::Other,
            autocomplete_tokens: Vec::new(),
        }
    } else {
        let target = Target {
            handle_json: args.handle_json.ok_or_else(target_required)?,
            handoff_id: args.handoff_id.ok_or_else(target_required)?,
        };
        let inspection = inspect(&control_client(socket)?, &target).await?;
        let origin = inspected_origin(&inspection)?;
        let form = inspection
            .forms
            .iter()
            .find(|form| form.kind != FormKind::Other)
            .or_else(|| inspection.forms.first());
        let autocomplete_tokens = form
            .into_iter()
            .flat_map(|form| form.fields.iter().flat_map(|field| field.autocomplete.iter().cloned()))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        CredentialQuery {
            origin,
            form_kind: form.map_or(FormKind::Other, |form| form.kind),
            autocomplete_tokens,
        }
    };
    Ok(serde_json::to_value(provider.list_matches(&query).await?)?)
}

async fn fill(args: FillArgs, client: &ControlClient) -> CliResult<Value> {
    args.approval.validate()?;
    let provider = providers::build(args.provider.provider, args.provider.provider_bin.as_deref())?;
    let inspection = inspect(client, &args.target).await?;
    let origin = inspected_origin(&inspection)?;
    let resolved = provider.resolve(&origin, &args.item_id, &args.approval.approval_id).await?;
    let ResolvedCredential::FormFields { fields } = resolved else {
        return Err(BrowserError::PolicyDenied("passkeys use the trusted passkey assertion operation".into()).into());
    };
    let policy = if args.submit {
        SubmitPolicy::FillAndSubmit
    } else {
        SubmitPolicy::FillOnly
    };
    let operation = plan_secret_fill(&inspection, &origin, &fields, policy)?;
    drop(fields);
    let SecretFillOperation::InjectAndSubmit { fields, .. } = &operation else {
        return Err(BrowserError::Protocol("credential planner did not produce a fill".into()).into());
    };
    let filled_fields = fields.len();
    apply_fill(client, &args.target, &args.approval, &operation).await?;
    drop(operation);
    Ok(json!({"ok":true,"filled_fields":filled_fields}))
}

async fn submit_autofilled(args: SubmitAutofilledArgs, client: &ControlClient) -> CliResult<Value> {
    args.approval.validate()?;
    let inspection = inspect(client, &args.target).await?;
    let origin = inspected_origin(&inspection)?;
    let mut candidates = inspection.forms.into_iter().filter_map(|form| {
        if form.action_origin.as_deref() == Some(origin.as_str()) && form.fields.iter().any(|field| field.autofilled && field.has_value) {
            form.submit_ref_id
        } else {
            None
        }
    });
    let submit_ref_id = candidates
        .next()
        .ok_or_else(|| BrowserError::PolicyDenied("no autofilled form has a same-origin submit control".into()))?;
    if candidates.next().is_some() {
        return Err(BrowserError::PolicyDenied("more than one autofilled form can be submitted".into()).into());
    }
    let operation = SecretFillOperation::SubmitAutofilled { submit_ref_id };
    apply_fill(client, &args.target, &args.approval, &operation).await?;
    Ok(json!({"ok":true}))
}

fn control_client(socket: Option<PathBuf>) -> Result<ControlClient, BrowserError> {
    let path = socket.ok_or_else(|| BrowserError::PolicyDenied("trusted credential control requires --socket".into()))?;
    Ok(ControlClient::new(socket_path(Some(path))?))
}

fn parse_origin(url: &str) -> Result<AuditOrigin, BrowserError> {
    AuditOrigin::from_url(url).ok_or(BrowserError::InvalidUrl)
}

fn inspected_origin(inspection: &FormInspection) -> Result<AuditOrigin, BrowserError> {
    let origin = parse_origin(&inspection.origin)?;
    if origin.as_str() != inspection.origin {
        return Err(BrowserError::OriginOrRpMismatch);
    }
    Ok(origin)
}

fn target_required() -> BrowserError {
    BrowserError::PolicyDenied("set --origin or supply a handoff handle".into())
}

async fn inspect(client: &ControlClient, target: &Target) -> Result<FormInspection, BrowserError> {
    let reply = control_request(client, "inspect_forms", target).await?;
    serde_json::from_value(reply).map_err(|_| BrowserError::Protocol("invalid trusted form inspection".into()))
}

async fn apply_fill(
    client: &ControlClient,
    target: &Target,
    approval: &Approval,
    operation: &SecretFillOperation,
) -> Result<(), BrowserError> {
    #[derive(Serialize)]
    struct Fill<'a> {
        #[serde(flatten)]
        target: &'a Target,
        #[serde(flatten)]
        approval: &'a Approval,
        operation: WireOperation<'a>,
    }
    let request = Fill {
        target,
        approval,
        operation: WireOperation::from(operation),
    };
    control_request(client, "secret_fill", &request).await.map(|_| ())
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireOperation<'a> {
    InjectAndSubmit {
        fields: Vec<WireField<'a>>,
        submit_ref_id: Option<&'a str>,
    },
    SubmitAutofilled {
        submit_ref_id: &'a str,
    },
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireField<'a> {
    Text {
        ref_id: &'a str,
        value: &'a str,
        clear_first: bool,
    },
    Select {
        ref_id: &'a str,
        values: Vec<&'a str>,
    },
}

impl<'a> From<&'a SecretFillOperation> for WireOperation<'a> {
    fn from(operation: &'a SecretFillOperation) -> Self {
        match operation {
            SecretFillOperation::InjectAndSubmit { fields, submit_ref_id } => Self::InjectAndSubmit {
                fields: fields
                    .iter()
                    .map(|field| match field {
                        SecretField::Text {
                            ref_id,
                            value,
                            clear_first,
                        } => WireField::Text {
                            ref_id,
                            value: value.expose_secret(),
                            clear_first: *clear_first,
                        },
                        SecretField::Select { ref_id, values } => WireField::Select {
                            ref_id,
                            values: values.iter().map(octoii_browser_core::SecretText::expose_secret).collect(),
                        },
                    })
                    .collect(),
                submit_ref_id: submit_ref_id.as_deref(),
            },
            SecretFillOperation::SubmitAutofilled { submit_ref_id } => Self::SubmitAutofilled { submit_ref_id },
        }
    }
}

async fn control_request(client: &ControlClient, method: &'static str, params: &impl Serialize) -> Result<Value, BrowserError> {
    #[derive(Serialize)]
    struct Request<'a, T> {
        method: &'static str,
        params: &'a T,
    }
    // A fixed buffer avoids leaving message fragments behind after reallocating.
    let mut bytes = Zeroizing::new(vec![0; CONTROL_MAX_FRAME]);
    let mut cursor = Cursor::new(bytes.as_mut_slice());
    serde_json::to_writer(&mut cursor, &Request { method, params }).map_err(|error| {
        if error.is_io() {
            BrowserError::PayloadTooLarge
        } else {
            BrowserError::Protocol("could not encode trusted credential request".into())
        }
    })?;
    let length = usize::try_from(cursor.position()).map_err(|_| BrowserError::PayloadTooLarge)?;
    let mut reply = tokio::time::timeout(Duration::from_secs(30), client.request(&bytes[..length]))
        .await
        .map_err(|_| BrowserError::Timeout)??;
    if reply["ok"] == true {
        return reply
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| BrowserError::Protocol("missing trusted credential reply".into()));
    }
    let code: Option<AuditErrorCode> = serde_json::from_value(reply["error"]["code"].take()).ok();
    Err(match code {
        Some(AuditErrorCode::OriginOrRpMismatch) => BrowserError::OriginOrRpMismatch,
        Some(AuditErrorCode::HandoffNotActive) => BrowserError::HandoffNotActive,
        Some(AuditErrorCode::StaleElementRef) => BrowserError::StaleElementRef,
        Some(AuditErrorCode::ApprovalExpiredOrReplayed) => BrowserError::ApprovalExpiredOrReplayed,
        Some(AuditErrorCode::PolicyDenied) => BrowserError::PolicyDenied("trusted browser rejected the credential operation".into()),
        _ => BrowserError::Protocol("trusted credential operation failed".into()),
    })
}
