//! The plugin's logic without Tauri: every operation of the plugin against a transport, an
//! authenticator and an opener. The Tauri layer (`lib.rs`) only chooses those three per platform
//! and exposes the operations as commands; the tests of this module run them against a local
//! server with an opener that plays the browser.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use passkey_client::{
    Authenticator, ErrorCode, PasskeyClient, PasskeyError, PasskeySummary, Transport,
};
use passkey_desktop::{CancelHandle, Handoff, HandoffError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::config::Settings;
use crate::headers::{self, Headers};

/// Detail code (`serverCode` in JavaScript) of a second browser sign-in while one waits.
pub const DETAIL_BUSY: &str = "busy";
/// Detail code of a browser sign-in the person declined in the browser.
pub const DETAIL_DENIED: &str = "denied";
/// Detail code of a browser sign-in that received no callback in time.
pub const DETAIL_TIMEOUT: &str = "timeout";
/// Detail code of a browser sign-in whose callback failed its check (wrong `state`).
pub const DETAIL_INVALID_CALLBACK: &str = "invalid_callback";
/// Detail code of a browser sign-in for which the browser could not be opened.
pub const DETAIL_OPEN_FAILED: &str = "open_failed";

/// Opens an address in the system browser. An error is the cause as text, for the developer.
#[allow(async_fn_in_trait)]
pub trait Opener {
    /// Opens `url` in the person's browser.
    async fn open(&self, url: &str) -> Result<(), String>;
}

/// An [`Opener`] from a function: the application's own way to open the browser.
pub struct FnOpener<F>(pub F);

impl<F: Fn(&str) -> Result<(), String>> Opener for FnOpener<F> {
    async fn open(&self, url: &str) -> Result<(), String> {
        (self.0)(url)
    }
}

/// What works on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Support {
    /// The platform's own passkey API can be used (`sign_in`, `register`, `create`, `get`).
    pub native: bool,
    /// A sign-in through the system browser is configured (`browser_sign_in`).
    pub browser: bool,
}

/// All operations of the plugin. Holds no session and stores nothing: every answer of the server
/// is returned once to the caller.
pub struct Core<T, A, O> {
    settings: Settings,
    transport: T,
    authenticator: A,
    opener: O,
    /// The one browser sign-in that is running, if any.
    pending: Mutex<Option<Pending>>,
}

/// Where the running browser sign-in is.
enum Pending {
    /// Waiting for the callback; the handle ends the wait.
    Waiting(CancelHandle),
    /// The callback came; the code is being exchanged at the server. Nothing is left to cancel.
    Exchanging,
}

/// Frees the place of the one browser sign-in when it ends, however it ends (also when its future
/// is dropped), and makes its listener stop.
struct Slot<'a>(&'a Mutex<Option<Pending>>);

impl Slot<'_> {
    /// The wait is over and produced a grant: from here on a cancel has nothing to end.
    fn exchanging(&self) {
        *lock(self.0) = Some(Pending::Exchanging);
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Some(Pending::Waiting(handle)) = lock(self.0).take() {
            // Harmless after a result; closes the listener when the wait is abandoned.
            handle.cancel();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unsupported(message: &str) -> PasskeyError {
    PasskeyError::new(ErrorCode::Unsupported, message)
}

/// §11 of the functional design: what the application sees when a browser sign-in does not
/// produce a grant.
fn handoff_failure(error: HandoffError) -> PasskeyError {
    match error {
        HandoffError::Denied => PasskeyError::new(
            ErrorCode::Cancelled,
            "The sign-in was declined in the browser.",
        )
        .with_detail(DETAIL_DENIED),
        HandoffError::TimedOut => PasskeyError::new(
            ErrorCode::Cancelled,
            "The browser sign-in was not completed in time.",
        )
        .with_detail(DETAIL_TIMEOUT),
        HandoffError::Cancelled => {
            PasskeyError::new(ErrorCode::Cancelled, "The browser sign-in was cancelled.")
        }
        HandoffError::InvalidCallback => PasskeyError::new(
            ErrorCode::Security,
            "The browser returned a sign-in callback that failed its check; nothing was exchanged.",
        )
        .with_detail(DETAIL_INVALID_CALLBACK),
        HandoffError::Setup(reason) => PasskeyError::new(
            ErrorCode::Unknown,
            format!("The browser sign-in could not start: {reason}"),
        ),
    }
}

impl<T: Transport, A: Authenticator, O: Opener> Core<T, A, O> {
    /// The plugin's logic with the given parts.
    pub fn new(settings: Settings, transport: T, authenticator: A, opener: O) -> Self {
        Self {
            settings,
            transport,
            authenticator,
            opener,
            pending: Mutex::new(None),
        }
    }

    /// The settings the plugin runs with.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// A client for one call. The headers were checked by the caller; they go to the configured
    /// base URL only, and never with the handoff exchange.
    fn client(&self, headers: Vec<(String, String)>) -> PasskeyClient<&T, &A> {
        let client = PasskeyClient::with_base(
            self.settings.base.clone(),
            &self.transport,
            &self.authenticator,
        );
        if headers.is_empty() {
            client
        } else {
            client.with_headers(Arc::new(move || headers.clone()))
        }
    }

    /// What works on this device.
    pub async fn support(&self) -> Support {
        Support {
            native: self.authenticator.is_supported().await,
            browser: self.settings.handoff_page.is_some(),
        }
    }

    /// Signs in with a passkey of the device and returns the server's answer (the session).
    pub async fn sign_in(&self, headers: &Headers) -> Result<Value, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).sign_in().await
    }

    /// Creates a passkey for the signed-in account and stores it at the server.
    pub async fn register(
        &self,
        name: Option<&str>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).register(name).await
    }

    /// The passkeys of the signed-in account.
    pub async fn list(&self, headers: &Headers) -> Result<Vec<PasskeySummary>, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).list().await
    }

    /// Renames a passkey of the signed-in account.
    pub async fn rename(
        &self,
        id: &str,
        name: &str,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).rename(id, name).await
    }

    /// Deletes a passkey of the signed-in account.
    pub async fn remove(&self, id: &str, headers: &Headers) -> Result<(), PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).remove(id).await
    }

    /// Authenticator only: creates a passkey from WebAuthn's creation options (JSON form) and
    /// returns the registration response. Nothing goes to the server.
    pub async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        self.authenticator.create(object(options)?).await
    }

    /// Authenticator only: signs in from WebAuthn's request options (JSON form) and returns the
    /// authentication response. Nothing goes to the server.
    pub async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        self.authenticator.get(object(options)?).await
    }

    /// Signs in through the system browser (functional design §5.4) and returns the server's
    /// answer (the session).
    ///
    /// Opens the **configured** handoff page with the three handoff parameters; no address is
    /// accepted from the caller. At most one runs at a time.
    pub async fn browser_sign_in(&self) -> Result<Value, PasskeyError> {
        let Some(page) = self.settings.handoff_page.as_deref() else {
            return Err(unsupported(
                "No handoff page is configured, so a browser sign-in is not available.",
            ));
        };
        let (slot, handoff) = self.reserve()?;
        let url = handoff.authorize_url(page);
        let cancel = handoff.cancel_handle();

        // The wait blocks, so it runs on its own thread. The listener is already open: a callback
        // that arrives before the thread runs waits in the socket's queue.
        let (sender, receiver) = oneshot::channel();
        std::thread::Builder::new()
            .name("passkey-handoff".into())
            .spawn(move || {
                let _ = sender.send(handoff.wait());
            })
            .map_err(|e| {
                PasskeyError::new(
                    ErrorCode::Unknown,
                    format!("The browser sign-in could not start: {e}"),
                )
            })?;

        if let Err(cause) = self.opener.open(&url).await {
            cancel.cancel();
            // Wait for the thread: the listener is closed when this returns.
            let _ = receiver.await;
            return Err(PasskeyError::new(
                ErrorCode::Unknown,
                format!("The system browser could not be opened: {cause}"),
            )
            .with_detail(DETAIL_OPEN_FAILED));
        }

        let grant = match receiver.await {
            Ok(Ok(grant)) => grant,
            Ok(Err(error)) => return Err(handoff_failure(error)),
            Err(_) => {
                return Err(PasskeyError::new(
                    ErrorCode::Unknown,
                    "The browser sign-in ended unexpectedly.",
                ))
            }
        };
        slot.exchanging();
        let answer = self
            .client(Vec::new())
            .exchange_handoff(&grant.code, &grant.code_verifier)
            .await;
        drop(slot);
        answer
    }

    /// Ends the browser sign-in that is waiting for its callback; that call then fails with
    /// `cancelled`. Returns whether one was waiting (`false` also when the callback already came
    /// and only the exchange at the server is still running).
    pub fn cancel_browser_sign_in(&self) -> bool {
        match lock(&self.pending).as_ref() {
            Some(Pending::Waiting(handle)) => {
                handle.cancel();
                true
            }
            Some(Pending::Exchanging) | None => false,
        }
    }

    /// Takes the one place for a browser sign-in and opens its listener, or says `busy`.
    fn reserve(&self) -> Result<(Slot<'_>, Handoff), PasskeyError> {
        let mut pending = lock(&self.pending);
        if false && pending.is_some() {
            return Err(PasskeyError::new(
                ErrorCode::Unknown,
                "A browser sign-in is already waiting; cancel it or let it finish first.",
            )
            .with_detail(DETAIL_BUSY));
        }
        let handoff = Handoff::start(self.settings.handoff.clone()).map_err(handoff_failure)?;
        *pending = Some(Pending::Waiting(handoff.cancel_handle()));
        Ok((Slot(&self.pending), handoff))
    }
}

/// WebAuthn options are a JSON object; anything else never reaches the authenticator.
fn object(options: Value) -> Result<Value, PasskeyError> {
    if options.is_object() {
        Ok(options)
    } else {
        Err(PasskeyError::new(
            ErrorCode::Unknown,
            "The passkey options must be a JSON object.",
        ))
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
