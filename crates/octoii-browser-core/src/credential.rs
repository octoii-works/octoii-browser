//! Provider-neutral credential contracts and trusted form planning.

use std::{cmp::Reverse, collections::BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    AuditOrigin, BoxFuture, BrowserError, ExternalPasskeyMaterial, FormControlKind, FormFieldSlot, FormInspection, FormKind, FormSlot,
    SecretField, SecretFillOperation, SecretText,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Password,
    OneTimeCode,
    Passkey,
    Identity,
    Payment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitPolicy {
    FillOnly,
    FillAndSubmit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialQuery {
    pub origin: AuditOrigin,
    pub form_kind: FormKind,
    pub autocomplete_tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSummary {
    pub provider_id: String,
    pub item_id: String,
    pub title: String,
    pub username_hint: Option<String>,
    pub kinds: Vec<CredentialKind>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFieldValue {
    pub token: String,
    pub value: SecretText,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolvedCredential {
    FormFields { fields: Vec<CredentialFieldValue> },
    Passkey(ExternalPasskeyMaterial),
}

pub trait CredentialProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn list_matches<'a>(&'a self, query: &'a CredentialQuery) -> BoxFuture<'a, Result<Vec<CredentialSummary>, BrowserError>>;
    fn resolve<'a>(
        &'a self,
        origin: &'a AuditOrigin,
        item_id: &'a str,
        approval_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedCredential, BrowserError>>;
}

/// Plan one fill against the inspected origin. Prefer forms with more exact
/// matches, then forms that can fill more of the supplied fields.
///
/// # Errors
/// Returns an error for an origin mismatch, no matching form, ambiguous
/// matches, unusable selections, or a missing requested submit control.
pub fn plan_secret_fill(
    inspection: &FormInspection,
    expected_origin: &AuditOrigin,
    values: &[CredentialFieldValue],
    submit_policy: SubmitPolicy,
) -> Result<SecretFillOperation, BrowserError> {
    if inspection.origin != expected_origin.as_str() {
        return Err(BrowserError::OriginOrRpMismatch);
    }

    let mut cross_origin_match = false;
    let mut candidates = Vec::new();
    for form in &inspection.forms {
        let matches = FormMatches::new(form, values);
        if matches.fields.is_empty() {
            continue;
        }
        if form
            .action_origin
            .as_deref()
            .is_some_and(|origin| origin != expected_origin.as_str())
        {
            cross_origin_match = true;
            continue;
        }
        candidates.push(matches);
    }

    candidates.sort_unstable_by_key(|candidate| Reverse(candidate.score()));
    let Some(best) = candidates.first() else {
        return Err(if cross_origin_match {
            BrowserError::OriginOrRpMismatch
        } else {
            BrowserError::SelectorNotFound("credential fields".into())
        });
    };
    if best.ambiguous || candidates.get(1).is_some_and(|other| best.score() == other.score()) {
        return Err(BrowserError::PolicyDenied("credential fields are ambiguous".into()));
    }

    let submit_ref_id = match submit_policy {
        SubmitPolicy::FillOnly => None,
        SubmitPolicy::FillAndSubmit => {
            let submit = best.form.submit_ref_id.as_ref().filter(|id| !id.is_empty());
            Some(
                submit
                    .ok_or_else(|| BrowserError::SelectorNotFound("credential form submit control".into()))?
                    .clone(),
            )
        }
    };
    let fields = best
        .fields
        .iter()
        .map(|(field, value)| plan_field(field, value))
        .collect::<Result<_, _>>()?;
    Ok(SecretFillOperation::InjectAndSubmit { fields, submit_ref_id })
}

struct FormMatches<'a> {
    form: &'a FormSlot,
    fields: Vec<(&'a FormFieldSlot, &'a SecretText)>,
    exact: usize,
    ambiguous: bool,
}

impl<'a> FormMatches<'a> {
    fn new(form: &'a FormSlot, values: &'a [CredentialFieldValue]) -> Self {
        let mut candidate = Self {
            form,
            fields: Vec::new(),
            exact: 0,
            ambiguous: false,
        };
        let mut refs = BTreeSet::new();
        for value in values {
            if !credential_token(&value.token) || value.value.expose_secret().is_empty() {
                continue;
            }
            let mut exact = form.fields.iter().filter(|field| exact_match(field, &value.token));
            let mut fallback = form.fields.iter().filter(|field| fallback_match(field, &value.token));
            let field = if let Some(field) = exact.next() {
                candidate.exact += 1;
                candidate.ambiguous |= exact.next().is_some();
                field
            } else if let Some(field) = fallback.next() {
                candidate.ambiguous |= fallback.next().is_some();
                field
            } else {
                continue;
            };
            candidate.ambiguous |= !refs.insert(&field.ref_id);
            candidate.fields.push((field, &value.value));
        }
        candidate
    }

    fn score(&self) -> (usize, usize) {
        (self.exact, self.fields.len())
    }
}

fn credential_token(token: &str) -> bool {
    matches!(
        token,
        "username"
            | "current-password"
            | "new-password"
            | "one-time-code"
            | "email"
            | "tel"
            | "tel-country-code"
            | "tel-national"
            | "tel-area-code"
            | "tel-local"
            | "tel-extension"
            | "name"
            | "honorific-prefix"
            | "given-name"
            | "additional-name"
            | "family-name"
            | "honorific-suffix"
            | "nickname"
            | "organization"
            | "organization-title"
            | "bday"
            | "bday-day"
            | "bday-month"
            | "bday-year"
            | "street-address"
            | "address-line1"
            | "address-line2"
            | "address-line3"
            | "address-level1"
            | "address-level2"
            | "address-level3"
            | "address-level4"
            | "postal-code"
            | "country"
            | "country-name"
            | "cc-name"
            | "cc-given-name"
            | "cc-additional-name"
            | "cc-family-name"
            | "cc-number"
            | "cc-exp"
            | "cc-exp-month"
            | "cc-exp-year"
            | "cc-csc"
            | "cc-type"
    )
}

fn autocomplete_qualifier(token: &str) -> bool {
    token.starts_with("section-")
        || matches!(
            token,
            "" | "on" | "off" | "shipping" | "billing" | "home" | "work" | "mobile" | "fax" | "pager"
        )
}

fn exact_match(field: &FormFieldSlot, token: &str) -> bool {
    let mut purposes = field
        .autocomplete
        .iter()
        .map(String::as_str)
        .filter(|purpose| !autocomplete_qualifier(purpose) && *purpose != "webauthn");
    purposes.next() == Some(token) && purposes.next().is_none()
}

fn fallback_match(field: &FormFieldSlot, token: &str) -> bool {
    field.control == FormControlKind::Text
        && matches!(
            (field.input_type.as_str(), token),
            ("password", "current-password") | ("email", "username" | "email")
        )
        && field.autocomplete.iter().all(|purpose| autocomplete_qualifier(purpose))
}

fn plan_field(field: &FormFieldSlot, value: &SecretText) -> Result<SecretField, BrowserError> {
    let value = value.expose_secret();
    let ref_id = field.ref_id.clone();
    match field.control {
        FormControlKind::Text => Ok(SecretField::Text {
            ref_id,
            value: SecretText::new(value.to_owned()),
            clear_first: true,
        }),
        FormControlKind::Select => {
            // Inspection reports a count and preview labels. The trusted browser
            // checks the actual option value at execution.
            if value.is_empty() || field.options.as_ref().is_none_or(|options| !(1..=10_000).contains(&options.count)) {
                return Err(BrowserError::SelectorNotFound("credential select option".into()));
            }
            Ok(SecretField::Select {
                ref_id,
                values: vec![SecretText::new(value.to_owned())],
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use serde_json::{from_value, json};

    use super::*;
    use crate::SelectOptions;

    const ORIGIN: &str = "https://example.test";
    const SECRET: &str = "synthetic-canary";

    fn field(ref_id: &str, input_type: &str, autocomplete: &[&str]) -> FormFieldSlot {
        FormFieldSlot {
            ref_id: ref_id.into(),
            control: FormControlKind::Text,
            input_type: input_type.into(),
            autocomplete: autocomplete.iter().map(|token| (*token).into()).collect(),
            name_hint: String::new(),
            label: String::new(),
            autofilled: false,
            has_value: false,
            sensitive: false,
            options: None,
        }
    }

    fn select(ref_id: &str, token: &str, count: usize) -> FormFieldSlot {
        let mut slot = field(ref_id, "select-one", &[token]);
        slot.control = FormControlKind::Select;
        slot.options = Some(SelectOptions {
            labels: vec!["Display label".into()],
            count,
        });
        slot
    }

    fn form(kind: FormKind, fields: Vec<FormFieldSlot>) -> FormSlot {
        FormSlot {
            kind,
            action_origin: Some(ORIGIN.into()),
            fields,
            submit_ref_id: Some("submit".into()),
            webauthn_trigger_ref_id: None,
        }
    }

    fn plan(forms: Vec<FormSlot>, values: &[(&str, &str)], policy: SubmitPolicy) -> Result<SecretFillOperation, BrowserError> {
        let values = values
            .iter()
            .map(|(token, value)| CredentialFieldValue {
                token: (*token).into(),
                value: SecretText::new((*value).into()),
            })
            .collect::<Vec<_>>();
        plan_secret_fill(
            &FormInspection {
                origin: ORIGIN.into(),
                forms,
            },
            &AuditOrigin::from_url(ORIGIN).unwrap(),
            &values,
            policy,
        )
    }

    #[test]
    fn login_prefers_exact_username_and_can_submit_password_fallback() {
        let login = form(
            FormKind::Login,
            vec![
                field("email", "email", &[]),
                field("user", "text", &["section-login", "username", "webauthn"]),
                field("pass", "password", &["off"]),
            ],
        );
        let result = plan(
            vec![login],
            &[("username", "someone"), ("current-password", SECRET)],
            SubmitPolicy::FillAndSubmit,
        )
        .unwrap();
        assert!(!format!("{result:?}").contains(SECRET));
        let SecretFillOperation::InjectAndSubmit { fields, submit_ref_id } = result else {
            panic!("expected credential injection");
        };
        assert_eq!(submit_ref_id.as_deref(), Some("submit"));
        assert!(matches!(&fields[..], [
            SecretField::Text { ref_id: user, value: username, clear_first: true },
            SecretField::Text { ref_id: pass, value: password, clear_first: true },
        ] if user == "user" && username.expose_secret() == "someone" && pass == "pass" && password.expose_secret() == SECRET));
    }

    #[test]
    fn email_fallback_accepts_username_or_email_without_a_declared_purpose() {
        let email = form(FormKind::Identity, vec![field("email", "email", &[])]);
        for token in ["username", "email"] {
            assert!(plan(vec![email.clone()], &[(token, SECRET)], SubmitPolicy::FillOnly).is_ok());
        }
    }

    #[test]
    fn fallback_respects_declared_purposes() {
        let recovery = form(
            FormKind::Login,
            vec![
                field("email", "email", &["email"]),
                field("new", "password", &["new-password"]),
                field("conflict", "password", &["current-password", "new-password"]),
                field("otp", "password", &["one-time-code"]),
            ],
        );
        assert!(matches!(
            plan(
                vec![recovery],
                &[("username", SECRET), ("current-password", SECRET)],
                SubmitPolicy::FillOnly
            ),
            Err(BrowserError::SelectorNotFound(_))
        ));
    }

    #[test]
    fn fills_otp_without_submitting_and_rejects_missing_submit_control() {
        let mut otp = form(FormKind::TwoFactor, vec![field("otp", "text", &["one-time-code"])]);
        otp.submit_ref_id = None;
        let values = [("one-time-code", "123456"), ("current-password", SECRET)];
        let result = plan(vec![otp.clone()], &values, SubmitPolicy::FillOnly).unwrap();
        assert!(
            matches!(result, SecretFillOperation::InjectAndSubmit { fields, submit_ref_id: None }
            if matches!(&fields[..], [SecretField::Text { ref_id, value, clear_first: true }]
                if ref_id == "otp" && value.expose_secret() == "123456"))
        );
        assert!(matches!(
            plan(vec![otp], &values, SubmitPolicy::FillAndSubmit),
            Err(BrowserError::SelectorNotFound(_))
        ));
    }

    #[test]
    fn plans_identity_and_payment_text_and_select_fields() {
        for (kind, text_token, select_token, option_value) in [
            (FormKind::Identity, "given-name", "country", "GB"),
            (FormKind::Payment, "cc-number", "cc-exp-month", "09"),
        ] {
            let form = form(
                kind,
                vec![field("text", "text", &[text_token]), select("select", select_token, 10_000)],
            );
            let result = plan(
                vec![form],
                &[(text_token, SECRET), (select_token, option_value)],
                SubmitPolicy::FillOnly,
            )
            .unwrap();
            assert!(
                matches!(result, SecretFillOperation::InjectAndSubmit { fields, submit_ref_id: None }
                if matches!(&fields[..], [SecretField::Text { ref_id: text, .. }, SecretField::Select { ref_id: select, values }]
                    if text == "text" && select == "select" && values.len() == 1 && values[0].expose_secret() == option_value))
            );
        }
    }

    #[test]
    fn refuses_empty_or_unavailable_select_options() {
        let mut missing = select("country", "country", 1);
        missing.options = None;
        for (field, value) in [
            (missing, SECRET),
            (select("country", "country", 0), SECRET),
            (select("country", "country", 10_001), SECRET),
            (select("country", "country", 1), ""),
        ] {
            let result = plan(
                vec![form(FormKind::Identity, vec![field])],
                &[("country", value)],
                SubmitPolicy::FillOnly,
            );
            let error = result.unwrap_err();
            assert!(matches!(error, BrowserError::SelectorNotFound(_)));
            assert!(!error.to_string().contains(SECRET));
        }
    }

    #[test]
    fn ranks_forms_by_exact_matches_then_coverage_without_combining_forms() {
        let fallback = form(
            FormKind::Login,
            vec![field("email", "email", &[]), field("password", "password", &[])],
        );
        let exact = form(FormKind::Login, vec![field("exact-user", "text", &["username"])]);
        let values = [("username", "someone"), ("current-password", SECRET)];
        let result = plan(vec![fallback, exact.clone()], &values, SubmitPolicy::FillOnly).unwrap();
        assert!(matches!(result, SecretFillOperation::InjectAndSubmit { fields, .. }
            if matches!(&fields[..], [SecretField::Text { ref_id, .. }] if ref_id == "exact-user")));

        let broader = form(
            FormKind::Login,
            vec![field("user", "text", &["username"]), field("password", "password", &[])],
        );
        let result = plan(vec![exact, broader], &values, SubmitPolicy::FillOnly).unwrap();
        assert!(matches!(result, SecretFillOperation::InjectAndSubmit { fields, .. } if fields.len() == 2));
    }

    #[test]
    fn refuses_ambiguous_forms_fields_and_credential_values() {
        let one = form(FormKind::Login, vec![field("user1", "text", &["username"])]);
        let two = form(FormKind::Login, vec![field("user2", "text", &["username"])]);
        let duplicate_fields = form(FormKind::Login, [one.fields.clone(), two.fields.clone()].concat());
        let values = [("username", SECRET)];
        for (forms, values) in [
            (vec![one.clone(), two], values.as_slice()),
            (vec![duplicate_fields], values.as_slice()),
            (vec![one], &[("username", SECRET), ("username", "duplicate")]),
        ] {
            let error = plan(forms, values, SubmitPolicy::FillOnly).unwrap_err();
            assert!(matches!(error, BrowserError::PolicyDenied(_)));
            assert!(!error.to_string().contains(SECRET));
        }
    }

    #[test]
    fn checks_exact_page_and_explicit_action_origins() {
        let mut login = form(FormKind::Login, vec![field("password", "password", &[])]);
        let values = [("current-password", SECRET)];
        let wrong_origin = AuditOrigin::from_url("https://example.test:444").unwrap();
        let inspection = FormInspection {
            origin: ORIGIN.into(),
            forms: vec![login.clone()],
        };
        assert!(matches!(
            plan_secret_fill(&inspection, &wrong_origin, &[], SubmitPolicy::FillOnly),
            Err(BrowserError::OriginOrRpMismatch)
        ));

        login.action_origin = Some("https://example.test:444".into());
        assert!(matches!(
            plan(vec![login.clone()], &values, SubmitPolicy::FillOnly),
            Err(BrowserError::OriginOrRpMismatch)
        ));
        assert!(
            plan(
                vec![login, form(FormKind::Login, inspection.forms[0].fields.clone())],
                &values,
                SubmitPolicy::FillOnly
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_empty_matches() {
        assert!(matches!(
            plan(vec![], &[("username", SECRET)], SubmitPolicy::FillOnly),
            Err(BrowserError::SelectorNotFound(_))
        ));
        let login = form(FormKind::Login, vec![field("user", "text", &["username"])]);
        assert!(matches!(
            plan(vec![login], &[], SubmitPolicy::FillOnly),
            Err(BrowserError::SelectorNotFound(_))
        ));
    }

    #[test]
    fn ignores_blank_or_nonstandard_provider_values() {
        let target = form(
            FormKind::Login,
            vec![field("name", "text", &["username"]), field("other", "text", &["bespoke"])],
        );
        let result = plan(vec![target], &[("username", ""), ("bespoke", SECRET)], SubmitPolicy::FillOnly);
        assert!(matches!(result, Err(BrowserError::SelectorNotFound(_))));
    }

    #[test]
    fn provider_contract_uses_rfc_wire_shapes() {
        let query = json!({"origin": ORIGIN, "form_kind": "two_factor", "autocomplete_tokens": ["one-time-code"]});
        let parsed: CredentialQuery = from_value(query.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), query);

        let summary = json!({
            "provider_id": "example", "item_id": "item", "title": "Example", "username_hint": null,
            "kinds": ["password", "one_time_code", "passkey", "identity", "payment"]
        });
        let parsed: CredentialSummary = from_value(summary.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), summary);

        let fields = json!({"kind": "form_fields", "fields": [{"token": "username", "value": SECRET}]});
        let parsed: ResolvedCredential = from_value(fields).unwrap();
        assert!(matches!(&parsed, ResolvedCredential::FormFields { fields } if fields.len() == 1 && fields[0].token == "username"));
        assert!(!format!("{parsed:?}").contains(SECRET));

        let mut passkey = json!({
            "kind": "passkey",
            "meta": {
                "credential_id_b64url": "id", "rp_id": "example.test", "user_handle_b64url": "id", "label": "Example",
                "created_at_ms": 0, "sign_count": 0
            },
            "private_key_pkcs8_b64": SECRET
        });
        let parsed: ResolvedCredential = from_value(passkey.clone()).unwrap();
        assert!(matches!(&parsed, ResolvedCredential::Passkey(material) if material.meta.rp_id == "example.test"));
        assert!(!format!("{parsed:?}").contains(SECRET));
        passkey["extra"] = json!(true);
        assert!(from_value::<ResolvedCredential>(passkey).is_err());
    }

    #[test]
    fn provider_is_object_safe_with_futures_that_borrow_the_inputs() {
        struct Provider(String);
        impl CredentialProvider for Provider {
            fn provider_id(&self) -> &str {
                &self.0
            }

            fn list_matches<'a>(&'a self, query: &'a CredentialQuery) -> BoxFuture<'a, Result<Vec<CredentialSummary>, BrowserError>> {
                Box::pin(async move {
                    assert_eq!(query.origin.as_str(), ORIGIN);
                    Ok(vec![])
                })
            }

            fn resolve<'a>(
                &'a self,
                origin: &'a AuditOrigin,
                item_id: &'a str,
                approval_id: &'a str,
            ) -> BoxFuture<'a, Result<ResolvedCredential, BrowserError>> {
                Box::pin(async move {
                    assert_eq!((origin.as_str(), item_id, approval_id), (ORIGIN, "item", "approval"));
                    Ok(ResolvedCredential::FormFields { fields: vec![] })
                })
            }
        }

        let provider: &dyn CredentialProvider = &Provider("example".into());
        let query = CredentialQuery {
            origin: AuditOrigin::from_url(ORIGIN).unwrap(),
            form_kind: FormKind::Login,
            autocomplete_tokens: vec![],
        };
        assert_eq!(provider.provider_id(), "example");
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            provider.list_matches(&query).as_mut().poll(&mut context),
            Poll::Ready(Ok(_))
        ));
        assert!(matches!(
            provider.resolve(&query.origin, "item", "approval").as_mut().poll(&mut context),
            Poll::Ready(Ok(_))
        ));
    }
}
