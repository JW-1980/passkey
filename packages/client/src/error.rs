use std::fmt;

use serde::{Deserialize, Serialize};

/// Why a passkey action failed, in terms an application can act on. The same nine codes as the
/// JavaScript client and the Android helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The person closed the prompt, or it timed out. Not an error to report.
    Cancelled,
    /// This device, browser or platform has no passkey support.
    Unsupported,
    /// This authenticator already holds a passkey for the account.
    AlreadyRegistered,
    /// No passkey for this site is available on the device.
    NoCredentials,
    /// The origin or app does not match the relying party (a configuration error), or a handoff
    /// callback failed its check.
    Security,
    /// The server could not be reached.
    Network,
    /// The server answered with an error; see `status` and `server_code`.
    Server,
    /// The server or the authenticator returned something unusable.
    InvalidResponse,
    /// Anything else.
    Unknown,
}

impl ErrorCode {
    /// All codes, in the order of the documentation.
    pub const ALL: [ErrorCode; 9] = [
        Self::Cancelled,
        Self::Unsupported,
        Self::AlreadyRegistered,
        Self::NoCredentials,
        Self::Security,
        Self::Network,
        Self::Server,
        Self::InvalidResponse,
        Self::Unknown,
    ];

    /// The code as the other clients spell it (`already_registered`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Unsupported => "unsupported",
            Self::AlreadyRegistered => "already_registered",
            Self::NoCredentials => "no_credentials",
            Self::Security => "security",
            Self::Network => "network",
            Self::Server => "server",
            Self::InvalidResponse => "invalid_response",
            Self::Unknown => "unknown",
        }
    }

    /// Reads a code another part reported (a bridge, the Android helper). Unknown text is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed passkey action. `message` is English and written for developers and logs;
/// applications show their own text per [`ErrorCode`].
///
/// Serializes as `{ "code", "message", "status"?, "serverCode"?, "credentialId"?,
/// "unknownCredential"? }`, the shape the JavaScript client reads from a bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyError {
    /// What kind of failure this is.
    pub code: ErrorCode,
    /// English text for developers.
    pub message: String,
    /// HTTP status of a [`ErrorCode::Server`] error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The server's own code of a [`ErrorCode::Server`] error (`ceremony_expired`, …), or a detail
    /// of a local failure (`denied`, `timeout`, `busy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_code: Option<String>,
    /// The ID of the passkey the person chose, when a sign-in failed after the authenticator
    /// answered (for example `unknown_credential`: the application can tell which passkey to
    /// remove from the device). Base64url, 1 to 1400 characters; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// The server answered `invalid_passkey` with `unknownCredential: true`: it does not hold the
    /// passkey that was used (deleted, or never registered). The application may tell the
    /// platform's passkey provider (WebAuthn `signalUnknownCredential`), with
    /// [`credential_id`](Self::credential_id). False for every other failure.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unknown_credential: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl PasskeyError {
    /// An error with a code and a message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            status: None,
            server_code: None,
            credential_id: None,
            unknown_credential: false,
        }
    }

    /// The same error, knowing which passkey the person chose. Anything that is not an ID
    /// (base64url, 1 to 1400 characters) is left out, as in the JavaScript client.
    pub fn with_credential_id(mut self, credential_id: Option<&str>) -> Self {
        self.credential_id = credential_id
            .filter(|id| {
                (1..=1400).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .map(str::to_owned);
        self
    }

    /// Adds a detail code (see [`PasskeyError::server_code`]).
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.server_code = Some(detail.into());
        self
    }

    pub(crate) fn server(
        status: u16,
        server_code: Option<String>,
        message: Option<String>,
    ) -> Self {
        Self {
            code: ErrorCode::Server,
            message: message
                .unwrap_or_else(|| format!("The server answered with status {status}.")),
            status: Some(status),
            server_code,
            credential_id: None,
            unknown_credential: false,
        }
    }

    pub(crate) fn invalid_response(message: &str) -> Self {
        Self::new(ErrorCode::InvalidResponse, message)
    }
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for PasskeyError {}

/// The client could not be built: the base URL is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "passkey configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}
