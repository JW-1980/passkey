//! Passkey sign-in for Tauri 2 applications.
//!
//! One registration gives an application passkey sign-in on desktop and Android, callable from
//! Rust and from the webview:
//!
//! ```ignore
//! tauri::Builder::default()
//!     .plugin(tauri_plugin_passkey::init())
//!     // …
//! ```
//!
//! with, in `tauri.conf.json`:
//!
//! ```json
//! { "plugins": { "passkey": {
//!     "baseUrl": "https://app.example/passkey",
//!     "handoffPage": "https://app.example/desktop-sign-in"
//! } } }
//! ```
//!
//! and the permission `passkey:default` in a capability. Then, in the webview
//! (`@jw-1980/passkey/tauri`): `await tauriPasskeys().signInWithBrowser()`, or in Rust:
//! `app.passkey().browser_sign_in().await`.
//!
//! **How a passkey is used.** A passkey belongs to a web domain, and a webview does not run on
//! that domain. So on Android the plugin goes through Credential Manager (the app is associated
//! with the domain), and on Windows, macOS and Linux it sends the person to the system browser
//! and receives a single-use code on `127.0.0.1` (RFC 8252 with PKCE; crate `passkey-desktop`).
//!
//! **What the plugin guarantees.**
//! - Every call to the server is made from Rust (crate `passkey-client`), so the webview needs no
//!   CORS access and no `connect-src` for the server.
//! - It holds no session and stores nothing: the server's answer is returned once to the caller.
//! - The address the system browser opens is configuration. No command accepts an address.
//! - Headers from the webview are checked and go to the configured base URL only.
//! - At most one browser sign-in waits at a time.
//! - A configuration that cannot work stops the application at start-up, not at the first sign-in.
//!
//! Failures are [`PasskeyError`]s with the nine codes of the other clients; over the bridge they
//! are `{ code, message, status?, serverCode? }`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod bridge;
mod commands;
mod config;
mod core;
mod headers;
mod platform;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use passkey_client::native::ReqwestTransport;
use serde_json::Value;
use tauri::plugin::TauriPlugin;
use tauri::{Manager, Runtime};

pub use crate::config::{Config, ConfigError, Settings, DEFAULT_TIMEOUT_SECONDS, TIMEOUT_RANGE};
pub use crate::core::{
    Core, FnOpener, Opener, Support, DETAIL_BUSY, DETAIL_DENIED, DETAIL_INVALID_CALLBACK,
    DETAIL_OPEN_FAILED, DETAIL_TIMEOUT,
};
pub use crate::headers::{Headers, INVALID_HEADERS};
pub use passkey_client::{ErrorCode, PasskeyError, PasskeySummary};

use crate::platform::{OpenFn, PlatformAuthenticator, PlatformOpener};

/// The plugin with the configuration of `tauri.conf.json` (`plugins.passkey`).
pub fn init<R: Runtime>() -> TauriPlugin<R, Option<Config>> {
    Builder::new().build()
}

/// Configures the plugin in Rust. What is set here wins over `tauri.conf.json`.
///
/// ```ignore
/// tauri_plugin_passkey::Builder::new()
///     .base_url("https://app.example/passkey")
///     .handoff_page("https://app.example/desktop-sign-in")
///     .http_client(pinned_client)
///     .build()
/// ```
#[derive(Default)]
pub struct Builder {
    overrides: Config,
    http: Option<reqwest::Client>,
    opener: Option<OpenFn>,
}

impl Builder {
    /// A builder without overrides: everything comes from `tauri.conf.json`.
    pub fn new() -> Self {
        Self::default()
    }

    /// The server's passkey base URL (`https://`, or `http://` on a loopback host).
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.overrides.base_url = Some(base_url.into());
        self
    }

    /// The page the system browser opens for a browser sign-in.
    pub fn handoff_page(mut self, page: impl Into<String>) -> Self {
        self.overrides.handoff_page = Some(page.into());
        self
    }

    /// Loopback path; must match the server (`passkey.handoff.callback_path`).
    pub fn callback_path(mut self, path: impl Into<String>) -> Self {
        self.overrides.callback_path = Some(path.into());
        self
    }

    /// How long a browser sign-in waits (10 to 900 seconds; fractions of a second are dropped).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.overrides.timeout_seconds = Some(timeout.as_secs());
        self
    }

    /// What the browser tab shows after a successful redirect, in the application's language.
    pub fn success_text(mut self, text: impl Into<String>) -> Self {
        self.overrides.success_text = Some(text.into());
        self
    }

    /// What the browser tab shows after a declined or invalid redirect.
    pub fn failure_text(mut self, text: impl Into<String>) -> Self {
        self.overrides.failure_text = Some(text.into());
        self
    }

    /// The application's own HTTP client (pinned TLS, a proxy). The default is a `reqwest` client
    /// with rustls that follows no redirects and gives up after 30 seconds.
    ///
    /// The client given here **must not follow redirects** (`redirect::Policy::none()`): the
    /// headers of a call are meant for the configured base URL only.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(client);
        self
    }

    /// The application's own way to open an address in the system browser, instead of the
    /// platform's default handler. It receives the configured handoff page with the handoff
    /// parameters, and must return quickly; an `Err` (the cause, for the developer) ends the
    /// sign-in with `unknown`.
    pub fn opener<F>(mut self, opener: F) -> Self
    where
        F: Fn(&str) -> Result<(), String> + Send + Sync + 'static,
    {
        self.opener = Some(Arc::new(opener));
        self
    }

    /// The plugin. Its set-up fails, and with it the start of the application, when the resulting
    /// configuration is invalid.
    pub fn build<R: Runtime>(self) -> TauriPlugin<R, Option<Config>> {
        let Self {
            overrides,
            http,
            opener,
        } = self;
        tauri::plugin::Builder::<R, Option<Config>>::new("passkey")
            .invoke_handler(tauri::generate_handler![
                commands::support,
                commands::sign_in,
                commands::register,
                commands::list,
                commands::rename,
                commands::remove,
                commands::browser_sign_in,
                commands::cancel_browser_sign_in,
                commands::create,
                commands::get,
            ])
            .setup(move |app, api| {
                let settings = Settings::resolve(api.config().clone(), overrides)?;
                let transport = match http {
                    Some(client) => ReqwestTransport::with_client(client),
                    None => ReqwestTransport::new().map_err(|e| {
                        ConfigError(format!("the HTTP client could not be built: {e}"))
                    })?,
                };
                let (authenticator, opener) = platform::parts(&api, opener)?;
                app.manage(Passkey {
                    core: Core::new(settings, transport, authenticator, opener),
                });
                Ok(())
            })
            .build()
    }
}

/// The plugin's Rust API: every webview command as a method. Get it with
/// [`PasskeyExt::passkey`].
pub struct Passkey<R: Runtime> {
    core: Core<ReqwestTransport, PlatformAuthenticator<R>, PlatformOpener<R>>,
}

impl<R: Runtime> Passkey<R> {
    /// The settings the plugin runs with.
    pub fn settings(&self) -> &Settings {
        self.core.settings()
    }

    /// What works on this device: `native` (the platform's passkeys; Android 9 and later) and
    /// `browser` (a handoff page is configured).
    pub async fn support(&self) -> Support {
        self.core.support().await
    }

    /// Signs in with a passkey of the device and returns the server's answer (the session).
    /// `unsupported` on desktop: use [`browser_sign_in`](Self::browser_sign_in) there.
    pub async fn sign_in(&self, headers: &Headers) -> Result<Value, PasskeyError> {
        self.core.sign_in(headers).await
    }

    /// Creates a passkey for the signed-in account (identified by `headers`) and stores it at
    /// the server. `unsupported` on desktop.
    pub async fn register(
        &self,
        name: Option<&str>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.core.register(name, headers).await
    }

    /// The passkeys of the signed-in account, oldest first.
    pub async fn list(&self, headers: &Headers) -> Result<Vec<PasskeySummary>, PasskeyError> {
        self.core.list(headers).await
    }

    /// Renames a passkey of the signed-in account.
    pub async fn rename(
        &self,
        id: &str,
        name: &str,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.core.rename(id, name, headers).await
    }

    /// Deletes a passkey of the signed-in account.
    pub async fn remove(&self, id: &str, headers: &Headers) -> Result<(), PasskeyError> {
        self.core.remove(id, headers).await
    }

    /// Signs in through the system browser and returns the server's answer (the session). Waits
    /// until the person finishes or declines in the browser, a cancel, or the timeout.
    pub async fn browser_sign_in(&self) -> Result<Value, PasskeyError> {
        self.core.browser_sign_in().await
    }

    /// Ends a waiting browser sign-in (it fails with `cancelled`). Returns whether one was waiting.
    pub fn cancel_browser_sign_in(&self) -> bool {
        self.core.cancel_browser_sign_in()
    }

    /// Authenticator only: WebAuthn creation options (JSON form) in, registration response out.
    /// For applications that speak to the server themselves. `unsupported` on desktop.
    pub async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        self.core.create(options).await
    }

    /// Authenticator only: WebAuthn request options (JSON form) in, authentication response out.
    /// `unsupported` on desktop.
    pub async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        self.core.get(options).await
    }
}

/// Gives the plugin's Rust API on an `App`, `AppHandle`, `Window` or `Webview`.
pub trait PasskeyExt<R: Runtime> {
    /// The plugin's Rust API.
    ///
    /// # Panics
    ///
    /// When the plugin was not registered (`.plugin(tauri_plugin_passkey::init())`).
    fn passkey(&self) -> &Passkey<R>;
}

impl<R: Runtime, T: Manager<R>> PasskeyExt<R> for T {
    fn passkey(&self) -> &Passkey<R> {
        self.state::<Passkey<R>>().inner()
    }
}
