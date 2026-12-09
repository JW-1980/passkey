//! The plugin's logic without Tauri: every operation of the plugin against a transport, an
//! authenticator and an opener. The Tauri layer (`lib.rs`) only chooses those three per platform
//! and exposes the operations as commands; the tests of this module run them against a local
//! server with an opener that plays the browser.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use passkey_client::{
    AccountName, Authenticator, ErrorCode, PasskeyClient, PasskeyError, PasskeySummary,
    SecretAnswer, Transport,
};
use passkey_desktop::{CancelHandle, Handoff, HandoffError, HandoffGrant};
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
/// Detail code of a browser sign-in that ended on its loopback requests: an answer with the right
/// `state` and malformed parameters, more callbacks with a wrong `state` than
/// `passkey_desktop::MAX_IGNORED_REQUESTS`, or more connections than
/// `passkey_desktop::MAX_CONNECTIONS`. A single request with a wrong `state` is ignored. Whoever
/// caused it could abort the sign-in, not take it over: the application offers to start again.
pub const DETAIL_INVALID_CALLBACK: &str = "invalid_callback";
/// Detail code of a browser sign-in for which the browser could not be opened.
pub const DETAIL_OPEN_FAILED: &str = "open_failed";
/// Detail code of `finish_browser_sign_in` without a `begin_browser_sign_in` of the same caller.
pub const DETAIL_NOT_STARTED: &str = "not_started";

/// How long the exchange of the code at the server may take, whatever the HTTP client's own
/// time limit is. After it the sign-in fails with `network` and its place is free again.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long after its listener's time limit a begun sign-in that nobody finished keeps its place.
const BEGUN_GRACE: Duration = Duration::from_secs(5);

/// Opens an address in the system browser. An error is the cause as text, for the developer.
#[allow(async_fn_in_trait)]
pub trait Opener {
    /// Opens `url` in the person's browser.
    async fn open(&self, url: &str) -> Result<(), String>;

    /// Whether this opener can open a browser at all on this platform. `false` makes
    /// [`Support::browser`] false.
    fn is_available(&self) -> bool {
        true
    }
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
    /// A sign-in through the system browser is configured and the browser can be opened
    /// (`browser_sign_in`).
    pub browser: bool,
}

/// A browser sign-in that has started: the browser is open and the listener waits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSignIn {
    /// The confirmation code of this sign-in (`passkey_desktop::confirmation_code`), for example
    /// `6W58-LQ43`. Show it while waiting: the browser page shows the same code.
    pub confirmation_code: String,
}

/// Who started a browser sign-in from a webview. A sign-in with an owner ends when its window is
/// destroyed or its webview loads a new page, and only its owner can finish it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Label of the window.
    pub window: String,
    /// Label of the webview.
    pub webview: String,
}

type Outcome = Result<HandoffGrant, HandoffError>;

/// All operations of the plugin. Holds no session and stores nothing: every answer of the server
/// is returned once to the caller.
pub struct Core<T, A, O> {
    settings: Settings,
    transport: T,
    authenticator: A,
    opener: O,
    /// The one browser sign-in that is running, if any.
    pending: Mutex<Option<Pending>>,
    next_id: AtomicU64,
    exchange_timeout: Duration,
    begun_grace: Duration,
}

/// The running browser sign-in.
struct Pending {
    id: u64,
    owner: Option<Owner>,
    /// Ends the wait of the listener.
    cancel: CancelHandle,
    /// A cancel was asked for while waiting: the sign-in must not go on to the exchange, even
    /// when the listener had already accepted an answer.
    cancelled: bool,
    stage: Stage,
    /// When a begun sign-in that nobody finished gives up its place.
    stale_after: Instant,
}

/// Where the running browser sign-in is.
enum Stage {
    /// Started with `begin_browser_sign_in`; `finish_browser_sign_in` takes the receiver.
    Begun(oneshot::Receiver<Outcome>),
    /// A caller waits for the callback.
    Waiting,
    /// The callback came; the code is being exchanged at the server. Nothing is left to cancel.
    Exchanging,
}

/// Frees the place of the one browser sign-in when it ends, however it ends (also when its future
/// is dropped), and makes its listener stop.
struct Slot<'a> {
    pending: &'a Mutex<Option<Pending>>,
    id: u64,
}

fn cancelled() -> PasskeyError {
    PasskeyError::new(ErrorCode::Cancelled, "The browser sign-in was cancelled.")
}

impl Slot<'_> {
    /// The wait is over and produced a grant: from here on a cancel has nothing to end. A cancel
    /// that was asked for before this moment wins: nothing is exchanged.
    fn exchanging(&self) -> Result<(), PasskeyError> {
        match lock(self.pending).as_mut() {
            Some(pending) if pending.id == self.id && !pending.cancelled => {
                pending.stage = Stage::Exchanging;
                Ok(())
            }
            _ => Err(cancelled()),
        }
    }

    /// Leaves the sign-in in its place for `finish_browser_sign_in`.
    fn park(self, receiver: oneshot::Receiver<Outcome>) -> Result<(), PasskeyError> {
        let parked = match lock(self.pending).as_mut() {
            Some(pending) if pending.id == self.id && !pending.cancelled => {
                pending.stage = Stage::Begun(receiver);
                true
            }
            _ => false,
        };
        if parked {
            std::mem::forget(self);
            Ok(())
        } else {
            Err(cancelled())
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut pending = lock(self.pending);
        if pending.as_ref().is_some_and(|p| p.id == self.id) {
            if let Some(ended) = pending.take() {
                // Harmless after a result; closes the listener when the wait is abandoned.
                ended.cancel.cancel();
            }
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
            "The browser sign-in was stopped by requests that failed their check; nothing was exchanged. Start the sign-in again.",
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
            next_id: AtomicU64::new(1),
            exchange_timeout: EXCHANGE_TIMEOUT,
            begun_grace: BEGUN_GRACE,
        }
    }

    /// Another limit for the exchange of the code than [`EXCHANGE_TIMEOUT`].
    pub fn with_exchange_timeout(mut self, limit: Duration) -> Self {
        self.exchange_timeout = limit;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_begun_grace(mut self, grace: Duration) -> Self {
        self.begun_grace = grace;
        self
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
            browser: self.settings.handoff_page.is_some() && self.opener.is_available(),
        }
    }

    /// Signs in with a passkey of the device and returns the server's answer (the session).
    pub async fn sign_in(&self, headers: &Headers) -> Result<Value, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).sign_in().await
    }

    /// [`sign_in`](Self::sign_in) with the answer as a value that is wiped from memory when it
    /// is dropped and shows nothing in `Debug` output.
    pub async fn sign_in_secret(&self, headers: &Headers) -> Result<SecretAnswer, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).sign_in_secret().await
    }

    /// Creates a passkey for the signed-in account and stores it at the server.
    pub async fn register(
        &self,
        name: Option<&str>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.register_as(name, None, headers).await
    }

    /// [`register`](Self::register) with the account name for the passkey, for servers that
    /// accept it from the client. `None` sends nothing.
    pub async fn register_as(
        &self,
        name: Option<&str>,
        user: Option<&AccountName>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.register_for(name, user, None, headers).await
    }

    /// [`register_as`](Self::register_as) for a purpose (L19): each purpose has its own
    /// `user.id` at the authenticator, so the passkeys of one app for different uses under one
    /// relying party never replace each other.
    pub async fn register_for(
        &self,
        name: Option<&str>,
        user: Option<&AccountName>,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<PasskeySummary, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).register_for(name, user, purpose).await
    }

    /// The passkeys of the signed-in account.
    pub async fn list(&self, headers: &Headers) -> Result<Vec<PasskeySummary>, PasskeyError> {
        self.list_for(None, headers).await
    }

    /// [`list`](Self::list) limited to the passkeys of one purpose (L19).
    pub async fn list_for(
        &self,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<Vec<PasskeySummary>, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).list_for(purpose).await
    }

    /// Re-confirms the signed-in account with one of its own passkeys (L18). `headers` must hold
    /// the account's `Authorization` bearer token: the server then offers only that account's
    /// passkeys (never an empty list) and refuses anyone else's. `purpose` limits them to one
    /// purpose (L19). Returns the server's answer.
    pub async fn reconfirm(
        &self,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<Value, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).reconfirm(purpose).await
    }

    /// [`reconfirm`](Self::reconfirm) with the answer as a [`SecretAnswer`].
    pub async fn reconfirm_secret(
        &self,
        purpose: Option<&str>,
        headers: &Headers,
    ) -> Result<SecretAnswer, PasskeyError> {
        let headers = headers::validate(headers)?;
        self.client(headers).reconfirm_secret(purpose).await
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
    /// accepted from the caller. At most one runs at a time. To show the confirmation code while
    /// waiting, use [`begin_browser_sign_in`](Self::begin_browser_sign_in) and
    /// [`finish_browser_sign_in`](Self::finish_browser_sign_in) instead.
    pub async fn browser_sign_in(&self) -> Result<Value, PasskeyError> {
        self.browser_sign_in_secret().await?.to_value()
    }

    /// [`browser_sign_in`](Self::browser_sign_in) with the answer as a [`SecretAnswer`].
    pub async fn browser_sign_in_secret(&self) -> Result<SecretAnswer, PasskeyError> {
        self.browser_sign_in_for(None).await
    }

    /// [`browser_sign_in_secret`](Self::browser_sign_in_secret) on behalf of a webview.
    pub async fn browser_sign_in_for(
        &self,
        owner: Option<Owner>,
    ) -> Result<SecretAnswer, PasskeyError> {
        let (slot, receiver, _) = self.start(owner).await?;
        self.complete(slot, receiver).await
    }

    /// First half of a browser sign-in: opens the listener and the browser and returns at once
    /// with the confirmation code, so the application can show it while the person is in the
    /// browser. [`finish_browser_sign_in`](Self::finish_browser_sign_in) then waits for the
    /// answer. A begun sign-in that is never finished gives up its place a few seconds after its
    /// time limit, or at a cancel.
    pub async fn begin_browser_sign_in(&self) -> Result<BrowserSignIn, PasskeyError> {
        self.begin_browser_sign_in_for(None).await
    }

    /// [`begin_browser_sign_in`](Self::begin_browser_sign_in) on behalf of a webview.
    pub async fn begin_browser_sign_in_for(
        &self,
        owner: Option<Owner>,
    ) -> Result<BrowserSignIn, PasskeyError> {
        let (slot, receiver, confirmation_code) = self.start(owner).await?;
        slot.park(receiver)?;
        Ok(BrowserSignIn { confirmation_code })
    }

    /// Second half of a browser sign-in: waits for the person in the browser (or a cancel, or the
    /// time limit), exchanges the code and returns the server's answer (the session).
    pub async fn finish_browser_sign_in(&self) -> Result<Value, PasskeyError> {
        self.finish_browser_sign_in_secret().await?.to_value()
    }

    /// [`finish_browser_sign_in`](Self::finish_browser_sign_in) with the answer as a
    /// [`SecretAnswer`].
    pub async fn finish_browser_sign_in_secret(&self) -> Result<SecretAnswer, PasskeyError> {
        self.finish_browser_sign_in_for(None).await
    }

    /// [`finish_browser_sign_in_secret`](Self::finish_browser_sign_in_secret) on behalf of a
    /// webview: it finishes only the sign-in that webview began. Without an owner (the Rust API)
    /// it finishes whichever sign-in was begun.
    pub async fn finish_browser_sign_in_for(
        &self,
        owner: Option<&Owner>,
    ) -> Result<SecretAnswer, PasskeyError> {
        let (slot, receiver) = {
            let mut guard = lock(&self.pending);
            let not_started = || {
                PasskeyError::new(
                    ErrorCode::Unknown,
                    "No browser sign-in was begun; call begin_browser_sign_in first.",
                )
                .with_detail(DETAIL_NOT_STARTED)
            };
            let Some(pending) = guard.as_mut() else {
                return Err(not_started());
            };
            if owner.is_some_and(|owner| pending.owner.as_ref() != Some(owner)) {
                return Err(not_started());
            }
            match std::mem::replace(&mut pending.stage, Stage::Waiting) {
                Stage::Begun(receiver) => (
                    Slot {
                        pending: &self.pending,
                        id: pending.id,
                    },
                    receiver,
                ),
                other => {
                    pending.stage = other;
                    return Err(busy());
                }
            }
        };
        self.complete(slot, receiver).await
    }

    /// Takes the place, opens the listener, starts its thread and opens the browser.
    async fn start(
        &self,
        owner: Option<Owner>,
    ) -> Result<(Slot<'_>, oneshot::Receiver<Outcome>, String), PasskeyError> {
        let Some(page) = self.settings.handoff_page.as_deref() else {
            return Err(unsupported(
                "No handoff page is configured, so a browser sign-in is not available.",
            ));
        };
        let (slot, handoff) = self.reserve(owner)?;
        let url = handoff.authorize_url(page);
        let code = handoff.confirmation_code();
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
        Ok((slot, receiver, code))
    }

    /// Waits for the listener's outcome and exchanges the code.
    async fn complete(
        &self,
        slot: Slot<'_>,
        receiver: oneshot::Receiver<Outcome>,
    ) -> Result<SecretAnswer, PasskeyError> {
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
        // A cancel that was accepted (it answered `true`) wins over an answer that arrived at
        // the same moment: checked under the same lock the cancel takes.
        slot.exchanging()?;
        let client = self.client(Vec::new());
        let exchange = client.exchange_handoff_secret(&grant.code, &grant.code_verifier);
        let answer = match tokio::time::timeout(self.exchange_timeout, exchange).await {
            Ok(answer) => answer,
            Err(_) => Err(PasskeyError::new(
                ErrorCode::Network,
                "The server did not answer the sign-in exchange in time.",
            )),
        };
        drop(slot);
        answer
    }

    /// Ends the browser sign-in that is waiting for its callback; that call then fails with
    /// `cancelled`, also when the browser's answer arrives at the same moment. Returns whether
    /// one was waiting (`false` also when the callback already came and only the exchange at the
    /// server is still running).
    pub fn cancel_browser_sign_in(&self) -> bool {
        self.cancel_where(|_| true)
    }

    /// Ends the waiting browser sign-in if `of` says it is the owner's (a sign-in started from
    /// Rust has no owner). The plugin calls this when a window is destroyed or a webview loads a
    /// new page: the page that waited for the answer is gone.
    pub fn cancel_browser_sign_in_of(&self, of: impl Fn(&Owner) -> bool) -> bool {
        self.cancel_where(|owner| owner.is_some_and(&of))
    }

    fn cancel_where(&self, applies: impl Fn(Option<&Owner>) -> bool) -> bool {
        let mut guard = lock(&self.pending);
        let Some(pending) = guard.as_mut() else {
            return false;
        };
        if !applies(pending.owner.as_ref()) {
            return false;
        }
        match pending.stage {
            Stage::Exchanging => false,
            Stage::Waiting => {
                pending.cancelled = true;
                pending.cancel.cancel();
                true
            }
            Stage::Begun(_) => {
                // Nobody waits for it: the place is free at once.
                pending.cancel.cancel();
                *guard = None;
                true
            }
        }
    }

    /// Takes the one place for a browser sign-in and opens its listener, or says `busy`.
    fn reserve(&self, owner: Option<Owner>) -> Result<(Slot<'_>, Handoff), PasskeyError> {
        let mut pending = lock(&self.pending);
        if let Some(current) = pending.as_ref() {
            let abandoned =
                matches!(current.stage, Stage::Begun(_)) && Instant::now() >= current.stale_after;
            if !abandoned {
                return Err(busy());
            }
            current.cancel.cancel();
        }
        let handoff = Handoff::start(self.settings.handoff.clone()).map_err(handoff_failure)?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        *pending = Some(Pending {
            id,
            owner,
            cancel: handoff.cancel_handle(),
            cancelled: false,
            stage: Stage::Waiting,
            stale_after: Instant::now() + self.settings.handoff.timeout + self.begun_grace,
        });
        Ok((
            Slot {
                pending: &self.pending,
                id,
            },
            handoff,
        ))
    }
}

fn busy() -> PasskeyError {
    PasskeyError::new(
        ErrorCode::Unknown,
        "A browser sign-in is already waiting; cancel it or let it finish first.",
    )
    .with_detail(DETAIL_BUSY)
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
