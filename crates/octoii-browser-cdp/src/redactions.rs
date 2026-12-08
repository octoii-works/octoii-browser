use std::fmt;

use octoii_browser_core::BrowserError;
use serde_json::Value;

const MAX_SECRET_BYTES: usize = 4_096;
const MAX_FINGERPRINTS: usize = 128;

pub(crate) struct Redactions {
    key: [u8; 32],
    values: Vec<(u8, usize, blake3::Hash)>,
}

impl fmt::Debug for Redactions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Redactions").finish_non_exhaustive()
    }
}

impl Redactions {
    pub(crate) fn new() -> Result<Self, BrowserError> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| BrowserError::BackendUnavailable("could not initialize secret redaction".into()))?;
        Ok(Self { key, values: Vec::new() })
    }

    pub(crate) fn remember(&mut self, secret: &str) -> Result<(), BrowserError> {
        if secret.is_empty() {
            return Ok(());
        }
        if secret.len() > MAX_SECRET_BYTES {
            return Err(BrowserError::PayloadTooLarge);
        }
        let fingerprint = (secret.as_bytes()[0], secret.len(), blake3::keyed_hash(&self.key, secret.as_bytes()));
        if !self.values.contains(&fingerprint) {
            if self.values.len() >= MAX_FINGERPRINTS {
                return Err(BrowserError::PolicyDenied("secret redaction capacity reached".into()));
            }
            self.values.push(fingerprint);
            self.values.sort_unstable_by_key(|&(_, length, _)| std::cmp::Reverse(length));
        }
        Ok(())
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        if self.values.is_empty() {
            return text.to_owned();
        }
        let mut result = String::new();
        let mut start = 0;
        for (offset, _) in text.char_indices() {
            if offset < start {
                continue;
            }
            if let Some((_, len, _)) = self.values.iter().find(|(first, len, digest)| {
                *first == text.as_bytes()[offset]
                    && text
                        .get(offset..offset + len)
                        .is_some_and(|part| blake3::keyed_hash(&self.key, part.as_bytes()) == *digest)
            }) {
                result.push_str(&text[start..offset]);
                result.push_str("[REDACTED]");
                start = offset + len;
            }
        }
        result.push_str(&text[start..]);
        result
    }
    pub(crate) fn redact_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.redact(text),
            Value::Array(values) => values.iter_mut().for_each(|value| self.redact_value(value)),
            Value::Object(values) => {
                for (key, mut value) in std::mem::take(values) {
                    self.redact_value(&mut value);
                    values.insert(self.redact(&key), value);
                }
            }
            Value::Number(number) => {
                let text = number.to_string();
                let redacted = self.redact(&text);
                if redacted != text {
                    *value = Value::String(redacted);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_utf8_secrets_without_retaining_plaintext() {
        let mut redactions = Redactions::new().unwrap();
        redactions.remember("短语").unwrap();
        assert_eq!(redactions.redact("before 短语 after 短语"), "before [REDACTED] after [REDACTED]");
        assert!(!format!("{redactions:?}").contains("短语"));
    }
}
