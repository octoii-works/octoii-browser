use std::sync::LazyLock;

use regex::Regex;
use url::Url;

const REDACTED: &str = "[REDACTED]";
const HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];
const QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "code",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "sig",
    "signature",
    "auth",
    "session",
    "jwt",
    "x-amz-signature",
    "x-amz-security-token",
    "x-goog-signature",
];

static INLINE_CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]+").expect("valid credential pattern"));
static HEADER_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r#"(?im)\b(?:{})["']?[ \t]*:[^\n]*"#, HEADERS.join("|"))).expect("valid header pattern"));
static INLINE_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s<>"']+"#).expect("valid URL pattern"));

#[derive(Debug, Clone, Copy)]
pub struct Sanitizer;

impl Sanitizer {
    #[must_use]
    pub fn sanitize_url(raw: &str) -> String {
        let Ok(mut url) = Url::parse(raw) else {
            return String::new();
        };
        if !matches!(url.scheme(), "http" | "https") {
            return String::new();
        }
        let _ = url.set_username("");
        let _ = url.set_password(None);
        // OAuth and similar clients can put credentials in the fragment as well.
        url.set_fragment(None);
        if url.query_pairs().any(|(name, _)| sensitive_query(&name)) {
            let pairs: Vec<_> = url
                .query_pairs()
                .map(|(name, value)| {
                    let value = if sensitive_query(&name) {
                        REDACTED.into()
                    } else {
                        value.into_owned()
                    };
                    (name.into_owned(), value)
                })
                .collect();
            url.query_pairs_mut().clear().extend_pairs(pairs);
        }
        url.into()
    }

    #[must_use]
    pub fn sanitize_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .filter(|(name, _)| !Self::is_sensitive_header(name))
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn is_sensitive_header(name: &str) -> bool {
        HEADERS.iter().any(|header| header.eq_ignore_ascii_case(name.trim()))
    }

    #[must_use]
    pub fn sanitize_text(input: &str, max_bytes: usize) -> (String, bool) {
        let clean: String = input.chars().filter(|ch| !ch.is_control() || matches!(ch, '\t' | '\n')).collect();
        let headers = HEADER_LINE.replace_all(&clean, REDACTED);
        let credentials = INLINE_CREDENTIAL.replace_all(&headers, REDACTED);
        let mut text = INLINE_URL
            .replace_all(&credentials, |captures: &regex::Captures<'_>| Self::sanitize_url(&captures[0]))
            .into_owned();
        let truncated = text.len() > max_bytes;
        text.truncate(text.floor_char_boundary(max_bytes.min(text.len())));
        (text, truncated)
    }
}

fn sensitive_query(name: &str) -> bool {
    QUERY_KEYS.iter().any(|key| key.eq_ignore_ascii_case(name))
}

#[must_use]
pub fn eval_digest(script: &str) -> String {
    blake3::hash(script.as_bytes()).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_credentials_before_truncating() {
        let url = Sanitizer::sanitize_url("https://u:p@example.com/?ToKEn=s3cret&x=ok#private");
        assert_eq!(url, "https://example.com/?ToKEn=%5BREDACTED%5D&x=ok");
        assert_eq!(Sanitizer::sanitize_url("invalid"), "");
        assert_eq!(
            Sanitizer::sanitize_headers(&[
                ("cOoKiE".into(), "private".into()),
                ("Proxy-Authorization".into(), "private".into()),
                ("Content-Type".into(), "text/plain".into()),
            ]),
            vec![("Content-Type".into(), "text/plain".into())],
        );
        let (text, _) = Sanitizer::sanitize_text(
            "授权\0\nAuthorization: secret\nBasic token\nhttps://u:p@example.com/?code=private",
            300,
        );
        assert_eq!(text, "授权\n[REDACTED]\n[REDACTED]\nhttps://example.com/?code=%5BREDACTED%5D");
        let (logged_json, _) = Sanitizer::sanitize_text(r#"{"Cookie": "hidden", "x":1}"#, 100);
        assert!(!logged_json.contains("hidden"));
        assert_eq!(Sanitizer::sanitize_text("中间", 4), ("中".into(), true));
    }
}
