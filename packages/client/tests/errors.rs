//! The nine codes and the shape an error has when it crosses a bridge.

use std::collections::HashSet;

use passkey_client::{ConfigError, ErrorCode, PasskeyError};
use serde_json::json;

const SPELLING: [(ErrorCode, &str); 9] = [
    (ErrorCode::Cancelled, "cancelled"),
    (ErrorCode::Unsupported, "unsupported"),
    (ErrorCode::AlreadyRegistered, "already_registered"),
    (ErrorCode::NoCredentials, "no_credentials"),
    (ErrorCode::Security, "security"),
    (ErrorCode::Network, "network"),
    (ErrorCode::Server, "server"),
    (ErrorCode::InvalidResponse, "invalid_response"),
    (ErrorCode::Unknown, "unknown"),
];

#[test]
fn there_are_nine_distinct_codes_in_the_documented_order() {
    assert_eq!(ErrorCode::ALL.len(), 9);
    assert_eq!(ErrorCode::ALL.iter().collect::<HashSet<_>>().len(), 9);
    assert_eq!(
        ErrorCode::ALL.to_vec(),
        SPELLING.iter().map(|(c, _)| *c).collect::<Vec<_>>()
    );
}

#[test]
fn every_code_round_trips_through_text_and_json() {
    for (code, text) in SPELLING {
        assert_eq!(code.as_str(), text);
        assert_eq!(code.to_string(), text);
        assert_eq!(ErrorCode::parse(text), Some(code));
        assert_eq!(serde_json::to_value(code).unwrap(), json!(text));
        assert_eq!(
            serde_json::from_value::<ErrorCode>(json!(text)).unwrap(),
            code
        );
    }
}

#[test]
fn text_that_is_not_a_code_is_not_parsed() {
    for text in [
        "",
        "Cancelled",
        "CANCELLED",
        "cancelled ",
        "alreadyRegistered",
        "invalid-response",
        "busy",
        "denied",
    ] {
        assert_eq!(ErrorCode::parse(text), None, "{text:?}");
        assert!(
            serde_json::from_value::<ErrorCode>(json!(text)).is_err(),
            "{text:?}"
        );
    }
}

#[test]
fn a_plain_error_serializes_as_code_and_message_only() {
    let error = PasskeyError::new(ErrorCode::Cancelled, "The passkey prompt was closed.");
    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        json!({ "code": "cancelled", "message": "The passkey prompt was closed." })
    );
}

#[test]
fn a_server_error_serializes_with_status_and_server_code_in_camel_case() {
    let error = PasskeyError {
        code: ErrorCode::Server,
        message: "This passkey is not valid.".into(),
        status: Some(401),
        server_code: Some("invalid_passkey".into()),
        credential_id: None,
        unknown_credential: false,
    };
    let value = serde_json::to_value(&error).unwrap();
    assert_eq!(
        value,
        json!({ "code": "server", "message": "This passkey is not valid.", "status": 401, "serverCode": "invalid_passkey" })
    );
    assert_eq!(
        serde_json::from_value::<PasskeyError>(value).unwrap(),
        error
    );
}

#[test]
fn the_bridge_shape_is_read_back_with_and_without_the_optional_fields() {
    let read = |value| serde_json::from_value::<PasskeyError>(value);
    let plain = read(json!({ "code": "no_credentials", "message": "none" })).unwrap();
    assert_eq!(
        (plain.code, plain.status, plain.server_code),
        (ErrorCode::NoCredentials, None, None)
    );
    let detailed =
        read(json!({ "code": "cancelled", "message": "declined", "serverCode": "denied" }))
            .unwrap();
    assert_eq!(detailed.server_code.as_deref(), Some("denied"));
    assert!(read(json!({ "code": "nonsense", "message": "x" })).is_err());
    assert!(read(json!({ "message": "x" })).is_err());
    assert!(read(json!({ "code": "server", "message": "x", "status": 70000 })).is_err());
}

#[test]
fn a_detail_code_is_added_without_a_status() {
    let error =
        PasskeyError::new(ErrorCode::Cancelled, "No answer in time.").with_detail("timeout");
    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        json!({ "code": "cancelled", "message": "No answer in time.", "serverCode": "timeout" })
    );
}

#[test]
fn errors_display_their_code_and_message() {
    let error = PasskeyError::new(ErrorCode::Network, "The server could not be reached.");
    assert_eq!(
        error.to_string(),
        "network: The server could not be reached."
    );
    let _: &dyn std::error::Error = &error;
    assert_eq!(
        ConfigError("bad".into()).to_string(),
        "passkey configuration: bad"
    );
}
