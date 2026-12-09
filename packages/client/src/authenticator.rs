use serde_json::Value;

use crate::{ErrorCode, PasskeyError};

/// The platform part that creates and uses passkeys. Options and responses are WebAuthn's JSON
/// forms (binary fields as base64url text), exactly as the server sends and expects them.
#[allow(async_fn_in_trait)]
pub trait Authenticator {
    /// Whether passkeys can work here at all.
    async fn is_supported(&self) -> bool;
    /// Creates a passkey from the server's `publicKey` creation options; returns the
    /// `RegistrationResponseJSON`.
    async fn create(&self, options: Value) -> Result<Value, PasskeyError>;
    /// Signs in from the server's `publicKey` request options; returns the
    /// `AuthenticationResponseJSON`.
    async fn get(&self, options: Value) -> Result<Value, PasskeyError>;
}

impl<A: Authenticator + ?Sized> Authenticator for &A {
    async fn is_supported(&self) -> bool {
        (**self).is_supported().await
    }
    async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        (**self).create(options).await
    }
    async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        (**self).get(options).await
    }
}

/// For places without a passkey API (a desktop program): everything is `unsupported`. Managing
/// passkeys and the handoff calls still work.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAuthenticator;

impl Authenticator for NoAuthenticator {
    async fn is_supported(&self) -> bool {
        false
    }
    async fn create(&self, _options: Value) -> Result<Value, PasskeyError> {
        Err(unsupported())
    }
    async fn get(&self, _options: Value) -> Result<Value, PasskeyError> {
        Err(unsupported())
    }
}

fn unsupported() -> PasskeyError {
    PasskeyError::new(
        ErrorCode::Unsupported,
        "Passkeys are not supported on this device.",
    )
}
