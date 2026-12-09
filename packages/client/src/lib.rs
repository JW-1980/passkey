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
//! let passkeys = passkey_client::web::browser_client("/passkey")?;
//! let session: serde_json::Value = passkeys.sign_in().await?;
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod authenticator;
mod base_url;
mod client;
mod error;
mod transport;

#[cfg(all(feature = "reqwest", not(target_arch = "wasm32")))]
pub mod native;
#[cfg(all(feature = "web", target_arch = "wasm32"))]
pub mod web;

pub use authenticator::{Authenticator, NoAuthenticator};
pub use base_url::BaseUrl;
pub use client::{Ceremony, HandoffRequest, HeaderProvider, PasskeyClient, PasskeySummary};
pub use error::{ConfigError, ErrorCode, PasskeyError};
pub use transport::{Method, Request, Response, Transport, TransportError};
