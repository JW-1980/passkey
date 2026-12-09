//! Passkey client for Rust.
//!
//! The Rust counterpart of the JavaScript client: it speaks the HTTP contract of the
//! `jw-1980/passkey` server (`docs/protocol.md`) and reports failures with the same nine codes.
//! Two things are pluggable:
//!
//! - a [`Transport`] sends the JSON requests: [`native::ReqwestTransport`] (feature `reqwest`),
//!   [`web::FetchTransport`] (feature `web`, on `wasm32-unknown-unknown`), or the application's own;
//! - an [`Authenticator`] talks to the platform's passkey API: [`web::WebAuthenticator`] in a
//!   browser, [`NoAuthenticator`] where there is none, or the application's own bridge (the Tauri
//!   plugin of this repository bridges to Android's Credential Manager).
//!
//! The client carries no WebAuthn policy: the server decides and verifies everything.
//!
//! ```ignore
//! // In a browser (WASM):
//! let passkeys = passkey_client::PasskeyClient::for_browser("/passkey")?;
//! let session: serde_json::Value = passkeys.sign_in().await?;
//! ```
//!
//! **Secrets.** The answer to a sign-in is the application's session. Besides the
//! [`serde_json::Value`] forms, [`PasskeyClient::sign_in_secret`] and
//! [`PasskeyClient::exchange_handoff_secret`] return a [`SecretAnswer`]: wiped from memory on
//! drop, not `Clone`, and silent in `Debug`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod authenticator;
mod base_url;
mod client;
#[cfg_attr(not(all(feature = "web", target_arch = "wasm32")), allow(dead_code))]
mod csrf;
mod error;
mod handoff;
mod secret;
mod transport;

#[cfg(all(feature = "reqwest", not(target_arch = "wasm32")))]
pub mod native;
#[cfg(all(feature = "web", target_arch = "wasm32"))]
pub mod web;

pub use authenticator::{Authenticator, NoAuthenticator};
pub use base_url::BaseUrl;
pub use client::{
    reauthentication_proof, AccountName, Ceremony, HandoffRequest, HeaderProvider, PasskeyClient,
    PasskeySummary,
};
pub use error::{ConfigError, ErrorCode, PasskeyError};
pub use secret::{SecretAnswer, SecretString};
pub use transport::{Method, Request, Response, Transport, TransportError};
