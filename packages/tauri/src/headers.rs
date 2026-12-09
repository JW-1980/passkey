//! The extra request headers an application passes with a call (a bearer token, a CSRF token).
//!
//! They come from the webview, so they are checked before they go anywhere: a name must be an HTTP
//! token, a value printable ASCII, and the headers that decide where a request goes and how its
//! body is read cannot be set at all.

use std::collections::HashMap;

use passkey_client::{ErrorCode, PasskeyError};

/// Headers by name. From JavaScript: a plain object of strings.
pub type Headers = HashMap<String, String>;

/// Headers the client sets itself or that change how the connection is used. Compared without
/// regard to case.
const FORBIDDEN: [&str; 13] = [
    "host",
    "content-length",
    "content-type",
    "accept",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "proxy-authorization",
    "proxy-connection",
];

const MAX_HEADERS: usize = 32;
const MAX_NAME_BYTES: usize = 128;
const MAX_VALUE_BYTES: usize = 8 * 1024;

/// Detail code of a refused header (`serverCode` on the JavaScript side).
pub const INVALID_HEADERS: &str = "invalid_headers";

fn refuse(reason: &str) -> PasskeyError {
    // The reason names the rule, never the value: a header can hold a token.
    PasskeyError::new(
        ErrorCode::Unknown,
        format!("Invalid request header: {reason}."),
    )
    .with_detail(INVALID_HEADERS)
}

/// RFC 9110 §5.6.2: the characters of a token.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Checks the headers and returns them in a stable order (by lower-case name).
pub(crate) fn validate(headers: &Headers) -> Result<Vec<(String, String)>, PasskeyError> {
    if headers.len() > MAX_HEADERS {
        return Err(refuse("too many headers"));
    }
    let mut checked = Vec::with_capacity(headers.len());
    let mut seen: Vec<String> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || !name.bytes().all(is_token_byte) {
            return Err(refuse("a name is not an HTTP token"));
        }
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN.contains(&lower.as_str()) {
            return Err(refuse(&format!("`{lower}` cannot be set")));
        }
        if seen.contains(&lower) {
            return Err(refuse(&format!("`{lower}` is given twice")));
        }
        if value.len() > MAX_VALUE_BYTES || !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(refuse(&format!(
                "the value of `{lower}` holds a control or non-ASCII character, or is too long"
            )));
        }
        seen.push(lower);
        checked.push((name.clone(), value.clone()));
    }
    checked.sort_by_key(|a| a.0.to_ascii_lowercase());
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn refused(pairs: &[(&str, &str)]) -> PasskeyError {
        let error = validate(&headers(pairs)).expect_err("the headers must be refused");
        assert_eq!(error.code, ErrorCode::Unknown);
        assert_eq!(error.server_code.as_deref(), Some(INVALID_HEADERS));
        error
    }

    #[test]
    fn accepts_ordinary_headers_and_orders_them() {
        let checked = validate(&headers(&[
            ("X-XSRF-TOKEN", "abc=="),
            ("Authorization", "Bearer abc.def-ghi_jkl"),
        ]))
        .unwrap();
        assert_eq!(
            checked,
            vec![
                (
                    "Authorization".to_owned(),
                    "Bearer abc.def-ghi_jkl".to_owned()
                ),
                ("X-XSRF-TOKEN".to_owned(), "abc==".to_owned()),
            ]
        );
        assert_eq!(validate(&Headers::new()).unwrap(), vec![]);
    }

    #[test]
    fn refuses_the_headers_the_client_owns_in_any_case() {
        for name in [
            "Host",
            "host",
            "HOST",
            "Content-Length",
            "content-type",
            "Accept",
            "Transfer-Encoding",
            "Connection",
            "Proxy-Authorization",
        ] {
            let error = refused(&[(name, "x")]);
            assert!(error.message.contains("cannot be set"), "{name}");
        }
    }

    #[test]
    fn refuses_control_characters_in_a_value() {
        for value in [
            "a\r\nX-Injected: 1",
            "a\nb",
            "a\rb",
            "a\0b",
            "a\tb",
            "a\u{7f}b",
            "caf\u{e9}",
        ] {
            refused(&[("X-Token", value)]);
        }
    }

    #[test]
    fn refuses_a_name_that_is_not_a_token() {
        for name in [
            "",
            "X Token",
            "X-Token:",
            "X-Token\r\n",
            "X\u{e9}",
            "X/Token",
            "(x)",
        ] {
            refused(&[(name, "x")]);
        }
    }

    #[test]
    fn refuses_the_same_header_twice_in_different_case() {
        refused(&[("Authorization", "a"), ("authorization", "b")]);
    }

    #[test]
    fn refuses_too_many_and_too_long() {
        let many: Vec<(String, String)> = (0..=MAX_HEADERS)
            .map(|i| (format!("X-H{i}"), "v".to_owned()))
            .collect();
        assert!(validate(&many.into_iter().collect()).is_err());
        refused(&[("X-Token", &"a".repeat(MAX_VALUE_BYTES + 1))]);
        refused(&[(&"a".repeat(MAX_NAME_BYTES + 1), "x")]);
    }

    #[test]
    fn the_refusal_does_not_repeat_the_value() {
        let error = refused(&[("Authorization", "Bearer s3cret\n")]);
        assert!(!error.message.contains("s3cret"));
        assert!(!format!("{error:?}").contains("s3cret"));
    }
}
