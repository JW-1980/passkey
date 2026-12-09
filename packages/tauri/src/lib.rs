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
//! `app.passkey().browser_sign_in().await`. The Rust API needs no capability: permissions are
//! about what a webview may call.
//!
//! **Confirmation code.** A browser sign-in has a short code derived from its `state`
//! (`passkey_desktop::confirmation_code`). `begin_browser_sign_in` returns it before anything is
//! waited for, so the application can show it; the browser page shows the same code;
//! `finish_browser_sign_in` then waits for the answer.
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
//! - At most one browser sign-in waits at a time. One that a webview started ends when its window
//!   is destroyed or the webview loads a new page, and only that webview can finish or cancel it
//!   through the commands (the Rust API can cancel any).
//! - A configuration that cannot work stops the application at start-up, not at the first
//!   sign-in. An application that must start regardless registers the plugin with
//!   [`Builder::build_lenient`]: every call then answers a configuration error.
//! - The session is available as a value that is wiped from memory when dropped
//!   ([`SecretAnswer`], the `…_secret` methods). The webview commands return plain JSON: what
//!   crosses the bridge is a copy the plugin cannot wipe.
//!
//! Failures are [`PasskeyError`]s with the nine codes of the other clients; over the bridge they
//! are `{ code, message, status?, serverCode?, credentialId? }`.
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
use serde::de::DeserializeOwned;
use serde_json::Value;
use tauri::plugin::TauriPlugin;
use tauri::webview::PageLoadEvent;
use tauri::{Manager, RunEvent, Runtime, WindowEvent};

pub use crate::config::{Config, ConfigError, Settings, DEFAULT_TIMEOUT_SECONDS, TIMEOUT_RANGE};
pub use crate::core::{
    BrowserSignIn, Core, FnOpener, Opener, Owner, Support, DETAIL_BUSY, DETAIL_DENIED,
    DETAIL_INVALID_CALLBACK, DETAIL_NOT_STARTED, DETAIL_OPEN_FAILED, DETAIL_TIMEOUT,
    EXCHANGE_TIMEOUT,
};
pub use crate::headers::{Headers, INVALID_HEADERS};
pub use passkey_client::{
    AccountName, ErrorCode, PasskeyError, PasskeySummary, SecretAnswer, SecretString,
};

/// Detail code (`serverCode` in JavaScript) of every call to a plugin that was registered with
/// [`Builder::build_lenient`] and has no valid configuration.
pub const DETAIL_INVALID_CONFIGURATION: &str = "invalid_configuration";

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
    http: Option<Http>,
    opener: Option<OpenFn>,
}

/// The application's HTTP client: built, or still a builder the plugin finishes itself.
enum Http {
    Client(reqwest::Client),
    Builder(Box<reqwest::ClientBuilder>),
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

    /// What the browser tab shows after a declined or invalid redirect, when
    /// [`denied_text`](Self::denied_text) or [`invalid_text`](Self::invalid_text) is not set.
    pub fn failure_text(mut self, text: impl Into<String>) -> Self {
        self.overrides.failure_text = Some(text.into());
        self
    }

    /// Title of the page the browser tab shows after the redirect. Default `Sign-in`.
    pub fn page_title(mut self, title: impl Into<String>) -> Self {
        self.overrides.page_title = Some(title.into());
        self
    }

    /// Language of that page, a BCP 47 tag such as `nl`. Default `en`. An invalid tag stops the
    /// plugin at setup.
    pub fn page_lang(mut self, lang: impl Into<String>) -> Self {
        self.overrides.page_lang = Some(lang.into());
        self
    }

    /// What the browser tab shows after the person declined. Default: the failure text.
    pub fn denied_text(mut self, text: impl Into<String>) -> Self {
        self.overrides.denied_text = Some(text.into());
        self
    }

    /// What the browser tab shows for a request that is not a valid answer of this sign-in (a
    /// wrong or missing `state`, for example a link of an earlier, expired sign-in). Default: the
    /// failure text.
    pub fn invalid_text(mut self, text: impl Into<String>) -> Self {
        self.overrides.invalid_text = Some(text.into());
        self
    }

    /// An extra sentence below the success text, for example "You have been signed out in this
    /// browser again." Default: none.
    ///
    /// All of these texts are plain text: they are HTML-escaped before they go into the page.
    pub fn success_note(mut self, text: impl Into<String>) -> Self {
        self.overrides.success_note = Some(text.into());
        self
    }

    /// The application's own HTTP client settings (pinned TLS, a proxy), as a builder: the plugin
    /// switches redirects off (`redirect::Policy::none()`) and builds the client itself. Prefer
    /// this over [`http_client`](Self::http_client). The default is a `reqwest` client with
    /// rustls that follows no redirects and gives up after 30 seconds.
    pub fn http_client_builder(mut self, builder: reqwest::ClientBuilder) -> Self {
        self.http = Some(Http::Builder(Box::new(builder)));
        self
    }

    /// The application's own, already built HTTP client.
    ///
    /// The client given here **must not follow redirects** (`redirect::Policy::none()`): the
    /// headers of a call are meant for the configured base URL only. A built `reqwest::Client`
    /// does not show its redirect policy, so the plugin **cannot refuse** such a client here.
    /// What it does instead: an answer that arrived from another address than the one requested
    /// is refused (`network`) and never read as a session. By then the request has already gone
    /// to the other address. Use [`http_client_builder`](Self::http_client_builder) to have the
    /// policy enforced.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(Http::Client(client));
        self
    }

    /// The application's own way to open an address in the system browser, instead of the
    /// platform's default handler. It receives the configured handoff page with the handoff
    /// parameters, and must return quickly; an `Err` (the cause, for the developer) ends the
    /// sign-in with `unknown`.
    ///
    /// **The text of that `Err` reaches the webview**: it is part of the error message of the
    /// sign-in command. Do not put an address, a path of the machine or a secret in it.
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
        self.plugin(Ok, false)
    }

    /// The plugin for an application that must start whatever its configuration is (for example
    /// because the address comes from a file the person can edit).
    ///
    /// With a missing or invalid configuration (`plugins.passkey` and this builder together) the
    /// application starts, and every call of the plugin, from Rust and from the webview, fails
    /// with `unknown` and the detail [`DETAIL_INVALID_CONFIGURATION`]; `support` answers that
    /// nothing works. [`Passkey::configuration`] gives the reason. Nothing is retried: the
    /// configuration is read once, at start-up.
    ///
    /// [`build`](Self::build) stays the default: a wrong address is then found at the first
    /// start, not at the first sign-in.
    pub fn build_lenient<R: Runtime>(self) -> TauriPlugin<R, Option<Value>> {
        self.plugin(
            |file: Option<Value>| {
                file.map(|value| {
                    serde_json::from_value::<Config>(value)
                        .map_err(|e| ConfigError(format!("plugins.passkey: {e}")))
                })
                .transpose()
            },
            true,
        )
    }

    fn plugin<R: Runtime, C: DeserializeOwned + Clone + Send + Sync + 'static>(
        self,
        read: impl Fn(C) -> Result<Option<Config>, ConfigError> + Send + 'static,
        lenient: bool,
    ) -> TauriPlugin<R, C> {
        let Self {
            overrides,
            http,
            opener,
        } = self;
        tauri::plugin::Builder::<R, C>::new("passkey")
            .invoke_handler(tauri::generate_handler![
                commands::support,
                commands::sign_in,
                commands::register,
                commands::list,
                commands::reconfirm,
                commands::rename,
                commands::remove,
                commands::browser_sign_in,
                commands::begin_browser_sign_in,
                commands::finish_browser_sign_in,
                commands::cancel_browser_sign_in,
                commands::create,
                commands::get,
            ])
            .setup(move |app, api| {
                let (authenticator, opener) = platform::parts(&api, opener)?;
                let configured = read(api.config().clone())
                    .and_then(|file| Settings::resolve(file, overrides))
                    .and_then(|settings| {
                        let transport = match http {
                            Some(Http::Client(client)) => Ok(ReqwestTransport::with_client(client)),
                            Some(Http::Builder(builder)) => {
                                ReqwestTransport::with_client_builder(*builder)
                            }
                            None => ReqwestTransport::new(),
                        }
                        .map_err(|e| {
                            ConfigError(format!("the HTTP client could not be built: {e}"))
                        })?;
                        Ok(Core::new(settings, transport, authenticator, opener))
                    });
                let core = match configured {
                    Ok(core) => Ok(core),
                    Err(error) if lenient => Err(error),
                    Err(error) => return Err(error.into()),
                };
                app.manage(Passkey { core });
                Ok(())
            })
            // A browser sign-in a page started has nobody to answer to once that page is gone:
            // a command of a webview is a detached task, it does not end with its window.
            .on_event(|app, event| {
                if let RunEvent::WindowEvent {
                    label,
                    event: WindowEvent::Destroyed,
                    ..
                } = event
                {
                    if let Some(passkey) = app.try_state::<Passkey<R>>() {
                        passkey.cancel_browser_sign_in_of_window(label);
                    }
                }
            })
            .on_page_load(|webview, payload| {
                if payload.event() == PageLoadEvent::Started {
                    if let Some(passkey) = webview.try_state::<Passkey<R>>() {
                        passkey.cancel_browser_sign_in_of_webview(webview.label());
                    }
                }
            })
            .build()
    }
}

type PlatformCore<R> = Core<ReqwestTransport, PlatformAuthenticator<R>, PlatformOpener<R>>;

/// The plugin's Rust API: every webview command as a method. Get it with
/// [`PasskeyExt::passkey`]. It needs no capability or permission: those are about webviews.
pub struct Passkey<R: Runtime> {
    /// The reason instead of the core when the plugin was built leniently with a configuration
    /// that cannot work.
    core: Result<PlatformCore<R>, ConfigError>,
}

impl<R: Runtime> Passkey<R> {
    fn core(&self) -> Result<&PlatformCore<R>, PasskeyError> {
        self.core.as_ref().map_err(|error| {
            PasskeyError::new(ErrorCode::Unknown, error.to_string())
                .with_detail(DETAIL_INVALID_CONFIGURATION)
        })
    }

    /// The settings the plugin runs with, or why it has none (only possible after
    /// [`Builder::build_lenient`]).
    pub fn configuration(&self) -> Result<&Settings, &ConfigError> {
        self.core.as_ref().map(Core::settings)
    }

    /// The settings the plugin runs with.
    ///
    /// # Panics
    ///
    /// When the plugin was built with [`Builder::build_lenient`] and its configuration is
    /// invalid; use [`configuration`](Self::configuration) there.
    pub fn settings(&self) -> &Settings {
        match self.configuration() {
            Ok(settings) => settings,
            Err(error) => panic!("{error}"),
        }
    }

    /// What works on this device: `native` (the platform's passkeys; Android 9 and later) and
    /// `browser` (a handoff page is configured and the browser can be opened). Nothing works
    /// without a valid configuration.
    pub async fn support(&self) -> Support {
        match &self.core {
            Ok(core) => core.support().await,
            Err(_) => Support {
                native: false,
                browser: false,
            },
        }
    }

    /// Signs in with a passkey of the device and returns the server's answer (the session).
    /// `unsupported` on desktop: use [`browser_sign_in`](Self::browser_sign_in) there.
    pub async fn sign_in(&self, headers: &Headers) -> Result<Value, PasskeyError> {
        self.core()?.sign_in(headers).await
    }

    /// [`sign_in`](Self::sign_in) with the answer as a [`SecretAnswer`]: wiped from memory when
    /// dropped, nothing of it in `Debug` output, not `Clone`.
    pub async fn sign_in_secret(&self, headers: &Headers) -> Result<SecretAnswer, PasskeyError> {
        self.core()?.sign_in_secret(headers).await
    }

    /// Creates a passkey for the signed-in account (identified by `headers`) and stores it at
    /// the server. `unsupported` on desktop.
    pub async fn register(
        &self,
        name: Option<&str>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.core()?.register(name, headers).await
    }

    /// [`register`](Self::register) with the account name for the passkey, for servers that
    /// accept it from the client (`docs/protocol.md`, *register/options*).
    pub async fn register_as(
        &self,
        name: Option<&str>,
        user: Option<&AccountName>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.core()?.register_as(name, user, headers).await
    }

    /// [`register_as`](Self::register_as) for a purpose (L19): each purpose has its own
    /// `user.id` at the authenticator, so passkeys for different uses under one relying party
    /// never replace each other. `unsupported` on desktop.
    pub async fn register_for(
        &self,
        name: Option<&str>,
        user: Option<&AccountName>,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.core()?
            .register_for(name, user, purpose, headers)
            .await
    }

    /// The passkeys of the signed-in account, oldest first.
    pub async fn list(&self, headers: &Headers) -> Result<Vec<PasskeySummary>, PasskeyError> {
        self.core()?.list(headers).await
    }

    /// [`list`](Self::list) limited to the passkeys of one purpose (L19).
    pub async fn list_for(
        &self,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<Vec<PasskeySummary>, PasskeyError> {
        self.core()?.list_for(purpose, headers).await
    }

    /// Re-confirms the signed-in account with one of its own passkeys (L18): `headers` holds the
    /// account's `Authorization` bearer token, the server offers only that account's passkeys
    /// (optionally of one `purpose`, L19) and refuses anyone else's. Returns the server's answer.
    /// `unsupported` on desktop.
    pub async fn reconfirm(
        &self,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<Value, PasskeyError> {
        self.core()?.reconfirm(purpose, headers).await
    }

    /// [`reconfirm`](Self::reconfirm) with the answer as a [`SecretAnswer`].
    pub async fn reconfirm_secret(
        &self,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<SecretAnswer, PasskeyError> {
        self.core()?.reconfirm_secret(purpose, headers).await
    }

    /// Renames a passkey of the signed-in account.
    pub async fn rename(
        &self,
        id: &str,
        name: &str,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.core()?.rename(id, name, headers).await
    }

    /// Deletes a passkey of the signed-in account.
    pub async fn remove(&self, id: &str, headers: &Headers) -> Result<(), PasskeyError> {
        self.core()?.remove(id, headers).await
    }

    /// Signs in through the system browser and returns the server's answer (the session). Waits
    /// until the person finishes or declines in the browser, a cancel, or the timeout.
    pub async fn browser_sign_in(&self) -> Result<Value, PasskeyError> {
        self.core()?.browser_sign_in().await
    }

    /// [`browser_sign_in`](Self::browser_sign_in) with the answer as a [`SecretAnswer`].
    pub async fn browser_sign_in_secret(&self) -> Result<SecretAnswer, PasskeyError> {
        self.core()?.browser_sign_in_secret().await
    }

    /// First half of a browser sign-in: opens the browser and returns at once with the
    /// confirmation code to show while waiting. Follow it with
    /// [`finish_browser_sign_in`](Self::finish_browser_sign_in).
    pub async fn begin_browser_sign_in(&self) -> Result<BrowserSignIn, PasskeyError> {
        self.core()?.begin_browser_sign_in().await
    }

    /// Second half of a browser sign-in: waits for the answer and returns the session.
    pub async fn finish_browser_sign_in(&self) -> Result<Value, PasskeyError> {
        self.core()?.finish_browser_sign_in().await
    }

    /// [`finish_browser_sign_in`](Self::finish_browser_sign_in) with the answer as a
    /// [`SecretAnswer`].
    pub async fn finish_browser_sign_in_secret(&self) -> Result<SecretAnswer, PasskeyError> {
        self.core()?.finish_browser_sign_in_secret().await
    }

    /// Ends a waiting browser sign-in (it fails with `cancelled`), whoever started it. Returns
    /// whether one was waiting. The webview command of the same name is narrower: it ends only a
    /// sign-in that the calling webview started.
    pub fn cancel_browser_sign_in(&self) -> bool {
        self.core
            .as_ref()
            .is_ok_and(|core| core.cancel_browser_sign_in())
    }

    /// Ends the waiting browser sign-in if exactly this webview started it. This is what the
    /// webview command `cancel_browser_sign_in` does.
    pub(crate) fn cancel_browser_sign_in_of(&self, owner: &Owner) -> bool {
        self.core
            .as_ref()
            .is_ok_and(|core| core.cancel_browser_sign_in_of(|of| of == owner))
    }

    /// Ends the waiting browser sign-in that a webview of the window `label` started. The plugin
    /// calls this itself when the window is destroyed.
    pub fn cancel_browser_sign_in_of_window(&self, label: &str) -> bool {
        self.core
            .as_ref()
            .is_ok_and(|core| core.cancel_browser_sign_in_of(|owner| owner.window == label))
    }

    /// Ends the waiting browser sign-in that the webview `label` started. The plugin calls this
    /// itself when the webview starts to load a page.
    pub fn cancel_browser_sign_in_of_webview(&self, label: &str) -> bool {
        self.core
            .as_ref()
            .is_ok_and(|core| core.cancel_browser_sign_in_of(|owner| owner.webview == label))
    }

    /// Authenticator only: WebAuthn creation options (JSON form) in, registration response out.
    /// For applications that speak to the server themselves. `unsupported` on desktop.
    pub async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        self.core()?.create(options).await
    }

    /// Authenticator only: WebAuthn request options (JSON form) in, authentication response out.
    /// `unsupported` on desktop.
    pub async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        self.core()?.get(options).await
    }

    pub(crate) fn platform_core(&self) -> Result<&PlatformCore<R>, PasskeyError> {
        self.core()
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
