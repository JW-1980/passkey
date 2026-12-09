//! Reading what the Kotlin part of the plugin answers. Kept apart from the platform code so that
//! it is compiled and tested on every target.

use passkey_client::{ErrorCode, PasskeyError};
use serde_json::Value;

/// A rejection of the Kotlin plugin: `code` is one of the nine codes (the Kotlin part maps
/// Credential Manager's failures as `packages/android` does); anything else is `unknown`.
pub(crate) fn rejection(code: Option<&str>, message: Option<&str>) -> PasskeyError {
    let code = code
        .and_then(ErrorCode::parse)
        .unwrap_or(ErrorCode::Unknown);
    let message = match message {
        Some(text) if !text.trim().is_empty() => text,
        _ => "The passkey prompt failed.",
    };
    PasskeyError::new(code, message)
}

/// A failure of the bridge itself (JNI, serialization): not something the person did.
pub(crate) fn bridge_failure(cause: &str) -> PasskeyError {
    PasskeyError::new(
        ErrorCode::Unknown,
        format!("The Android part of the passkey plugin could not be reached: {cause}"),
    )
}

/// Credential Manager answers with JSON text. It must be a JSON object before it goes anywhere.
pub(crate) fn credential(json: &str) -> Result<Value, PasskeyError> {
    match serde_json::from_str::<Value>(json) {
        Ok(value) if value.is_object() => Ok(value),
        _ => Err(PasskeyError::new(
            ErrorCode::InvalidResponse,
            "The device returned a passkey answer this client cannot read.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rejection_keeps_each_of_the_nine_codes() {
        for code in ErrorCode::ALL {
            let error = rejection(Some(code.as_str()), Some("text"));
            assert_eq!(error.code, code);
            assert_eq!(error.message, "text");
            assert_eq!(error.status, None);
            assert_eq!(error.server_code, None);
        }
    }

    #[test]
    fn a_rejection_with_another_code_or_none_is_unknown() {
        for code in [
            None,
            Some(""),
            Some("ORIGIN_UNAVAILABLE"),
            Some("Cancelled"),
            Some("cancelled "),
        ] {
            assert_eq!(rejection(code, None).code, ErrorCode::Unknown, "{code:?}");
        }
        assert_eq!(
            rejection(None, Some("  ")).message,
            "The passkey prompt failed."
        );
    }

    #[test]
    fn a_credential_must_be_a_json_object() {
        assert_eq!(
            credential(r#"{"id":"a","rawId":"a","response":{}}"#).unwrap()["id"],
            "a"
        );
        for bad in ["", "null", "[]", "\"text\"", "{", "12"] {
            assert_eq!(
                credential(bad).unwrap_err().code,
                ErrorCode::InvalidResponse,
                "{bad:?}"
            );
        }
    }
}
