use std::fmt;

use octoii_browser_core::BrowserError;
use serde_json::Value;
use zeroize::Zeroizing;

const MAX_SECRET_BYTES: usize = 4_096;
const MAX_SECRETS: usize = 128;

type Fingerprint = (u8, usize, blake3::Hash);

pub(crate) struct Redactions {
    key: [u8; 32],
    secrets: Vec<Fingerprint>,
    values: Vec<Fingerprint>,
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
        Ok(Self {
            key,
            secrets: Vec::new(),
            values: Vec::new(),
        })
    }

    pub(crate) fn remember(&mut self, secret: &str) -> Result<(), BrowserError> {
        if secret.is_empty() {
            return Ok(());
        }
        if secret.len() > MAX_SECRET_BYTES {
            return Err(BrowserError::PayloadTooLarge);
        }
        let fingerprint = self.fingerprint(secret);
        if self.secrets.contains(&fingerprint) {
            return Ok(());
        }
        if self.secrets.len() >= MAX_SECRETS {
            return Err(BrowserError::PolicyDenied("secret redaction capacity reached".into()));
        }
        self.secrets.push(fingerprint);
        let (html, markdown) = escaped_forms(secret);
        for fingerprint in [fingerprint, self.fingerprint(&html), self.fingerprint(&markdown)] {
            if !self.values.contains(&fingerprint) {
                self.values.push(fingerprint);
            }
        }
        self.values.sort_unstable_by_key(|&(_, length, _)| std::cmp::Reverse(length));
        Ok(())
    }

    fn fingerprint(&self, text: &str) -> Fingerprint {
        (text.as_bytes()[0], text.len(), blake3::keyed_hash(&self.key, text.as_bytes()))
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

fn escaped_forms(secret: &str) -> (Zeroizing<String>, Zeroizing<String>) {
    let mut html = Zeroizing::new(String::with_capacity(6 * secret.len()));
    let mut markdown = Zeroizing::new(String::with_capacity(2 * secret.len()));
    // Match the serializers in content.js so their escaping cannot defeat redaction.
    for character in secret.chars() {
        match character {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\'' => html.push_str("&#39;"),
            character => html.push(character),
        }
        if matches!(character, '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|') {
            markdown.push('\\');
        }
        markdown.push(character);
    }
    (html, markdown)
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

    #[test]
    fn redacts_secrets_escaped_by_content_renderers() {
        let mut redactions = Redactions::new().unwrap();
        redactions.remember("abc&<def>\"").unwrap();
        assert_eq!(
            redactions.redact(r#"<option value="abc&amp;&lt;def&gt;&quot;">"#),
            r#"<option value="[REDACTED]">"#
        );
        assert_eq!(redactions.redact(r#"abc&\<def\>""#), "[REDACTED]");
    }
}
