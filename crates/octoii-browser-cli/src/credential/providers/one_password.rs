use std::path::PathBuf;

use octoii_browser_core::{
    AuditOrigin, BoxFuture, BrowserError, CredentialFieldValue, CredentialKind, CredentialProvider, CredentialQuery, CredentialSummary,
    ResolvedCredential, SecretText,
};
use serde::Deserialize;
use tokio::process::Command;

use super::{PROCESS_TIMEOUT, account_hint, parse, run, sanitize_summary_text};

pub(super) const OP_ENVIRONMENT: &[&str] = &[
    "OP_ACCOUNT",
    "OP_BIOMETRIC_UNLOCK_ENABLED",
    "OP_CONFIG_DIR",
    "OP_CONNECT_HOST",
    "OP_CONNECT_TOKEN",
    "OP_DEVICE",
    "OP_SERVICE_ACCOUNT_TOKEN",
];

pub(super) struct OnePassword(pub(super) PathBuf);

impl OnePassword {
    pub(super) fn new() -> Self {
        Self("op".into())
    }

    async fn list_items(&self) -> Result<Vec<ItemOverview>, BrowserError> {
        let mut command = Command::new(&self.0);
        command.args(["item", "list", "--format=json"]);
        let output = run(command, Some(OP_ENVIRONMENT), None, PROCESS_TIMEOUT).await?;
        parse(&output)
    }
}

impl CredentialProvider for OnePassword {
    fn provider_id(&self) -> &'static str {
        "1password"
    }

    fn list_matches<'a>(&'a self, query: &'a CredentialQuery) -> BoxFuture<'a, Result<Vec<CredentialSummary>, BrowserError>> {
        Box::pin(async move {
            Ok(self
                .list_items()
                .await?
                .into_iter()
                .filter(|item| valid_item_id(&item.id) && matches_origin(&item.urls, &query.origin))
                .filter_map(|item| item.into_summary(self.provider_id()))
                .collect())
        })
    }

    fn resolve<'a>(
        &'a self,
        origin: &'a AuditOrigin,
        item_id: &'a str,
        _approval_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedCredential, BrowserError>> {
        Box::pin(async move {
            if !valid_item_id(item_id) {
                return Err(BrowserError::OriginOrRpMismatch);
            }

            // The list is metadata-only. Item get can include plaintext in JSON without --reveal.
            let items = self.list_items().await?;
            let mut matching = items.iter().filter(|item| item.id == item_id);
            let selected = matching.next().ok_or(BrowserError::OriginOrRpMismatch)?;
            if matching.next().is_some() || !matches_origin(&selected.urls, origin) {
                return Err(BrowserError::OriginOrRpMismatch);
            }
            drop(items);

            let mut command = Command::new(&self.0);
            command.args(["item", "get", item_id, "--format=json", "--reveal"]);
            let output = run(command, Some(OP_ENVIRONMENT), None, PROCESS_TIMEOUT).await?;
            let item: ItemOverview = parse(&output)?;
            if item.id != item_id || !matches_origin(&item.urls, origin) {
                return Err(BrowserError::OriginOrRpMismatch);
            }

            let item_fields: ItemFields = parse(&output)?;
            let mut fields = Vec::new();
            for field in item_fields.fields {
                field.append_values(&item.category, &mut fields);
            }
            if fields.is_empty() {
                return Err(BrowserError::SelectorNotFound("credential provider returned no form fields".into()));
            }
            Ok(ResolvedCredential::FormFields { fields })
        })
    }
}

#[derive(Deserialize)]
struct ItemOverview {
    id: String,
    #[serde(default)]
    urls: Vec<ItemUrl>,
    #[serde(default)]
    category: String,
    title: Option<SecretText>,
    additional_information: Option<SecretText>,
}

impl ItemOverview {
    fn into_summary(self, provider_id: &str) -> Option<CredentialSummary> {
        let kind = match self.category.as_str() {
            "LOGIN" | "PASSWORD" => CredentialKind::Password,
            "IDENTITY" => CredentialKind::Identity,
            "CREDIT_CARD" => CredentialKind::Payment,
            _ => return None,
        };
        // Only Login's subtitle represents a username. Keep the hint partial.
        let username_hint = self
            .additional_information
            .filter(|_| self.category == "LOGIN")
            .and_then(|hint| account_hint(hint.expose_secret()));
        Some(CredentialSummary {
            provider_id: provider_id.into(),
            item_id: self.id,
            title: self
                .title
                .map_or_else(String::new, |title| sanitize_summary_text(title.expose_secret())),
            username_hint,
            kinds: vec![kind],
        })
    }
}

#[derive(Deserialize)]
struct ItemUrl {
    href: SecretText,
}

fn matches_origin(urls: &[ItemUrl], origin: &AuditOrigin) -> bool {
    urls.iter()
        .any(|url| AuditOrigin::from_url(url.href.expose_secret()).as_ref() == Some(origin))
}

fn valid_item_id(id: &str) -> bool {
    id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id.len() <= 128
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Deserialize)]
struct ItemFields {
    #[serde(default)]
    fields: Vec<ItemField>,
}

#[derive(Deserialize)]
struct ItemField {
    #[serde(default)]
    id: String,
    #[serde(rename = "type")]
    field_type: String,
    purpose: Option<String>,
    value: Option<SecretText>,
    totp: Option<SecretText>,
}

impl ItemField {
    fn append_values(mut self, category: &str, fields: &mut Vec<CredentialFieldValue>) {
        if self.field_type == "OTP" {
            if let Some(code) = self.totp.filter(|code| {
                let text = code.expose_secret();
                (6..=8).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
            }) {
                push_field(fields, "one-time-code", code);
            }
            return;
        }

        let Some(value) = self.value.take().filter(|value| !value.expose_secret().is_empty()) else {
            return;
        };
        if category == "CREDIT_CARD" && self.id == "expiry" && self.field_type == "MONTH_YEAR" {
            if let Some((year, month)) = card_expiry(value.expose_secret()) {
                push_field(fields, "cc-exp-year", SecretText::new(year.into()));
                push_field(fields, "cc-exp-month", SecretText::new(month.into()));
            }
        } else if let Some(token) = self.autocomplete_token(category) {
            push_field(fields, token, value);
        }
    }

    fn autocomplete_token(&self, category: &str) -> Option<&'static str> {
        match (self.purpose.as_deref(), self.field_type.as_str()) {
            (Some("USERNAME"), _) => Some("username"),
            (Some("PASSWORD"), "CONCEALED") => Some("current-password"),
            (None, "EMAIL") => Some("email"),
            (None, "PHONE") => Some("tel"),
            (None, "ADDRESS") => Some("street-address"),
            (None, "CREDIT_CARD_NUMBER") => Some("cc-number"),
            (None, "CREDIT_CARD_TYPE") => Some("cc-type"),
            (None, "CONCEALED") if category == "CREDIT_CARD" && self.id == "cvv" => Some("cc-csc"),
            (None, "STRING" | "MENU") => builtin_token(category, &self.id),
            _ => None,
        }
    }
}

fn builtin_token(category: &str, id: &str) -> Option<&'static str> {
    match (category, id) {
        ("IDENTITY", "firstname") => Some("given-name"),
        ("IDENTITY", "initial") => Some("additional-name"),
        ("IDENTITY", "lastname") => Some("family-name"),
        ("IDENTITY", "company") => Some("organization"),
        ("IDENTITY", "occupation" | "jobtitle") => Some("organization-title"),
        ("IDENTITY", "email") => Some("email"),
        ("IDENTITY", "username") => Some("username"),
        ("IDENTITY", "defphone") => Some("tel"),
        ("IDENTITY", "address" | "street") => Some("street-address"),
        ("IDENTITY", "city") => Some("address-level2"),
        ("IDENTITY", "state") => Some("address-level1"),
        ("IDENTITY", "zip" | "postal-code") => Some("postal-code"),
        ("IDENTITY", "country") => Some("country"),
        ("CREDIT_CARD", "cardholder") => Some("cc-name"),
        _ => None,
    }
}

fn card_expiry(text: &str) -> Option<(&str, &str)> {
    let (year, month) = text.split_at_checked(4)?;
    let month = month.strip_prefix('/').unwrap_or(month);
    if year.bytes().chain(month.bytes()).all(|byte| byte.is_ascii_digit()) && ("01"..="12").contains(&month) && month.len() == 2 {
        Some((year, month))
    } else {
        None
    }
}

fn push_field(fields: &mut Vec<CredentialFieldValue>, token: &str, value: SecretText) {
    fields.push(CredentialFieldValue {
        token: token.into(),
        value,
    });
}
