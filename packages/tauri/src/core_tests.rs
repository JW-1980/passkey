//! The plugin's logic against a local server, with an opener that plays the browser.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use passkey_client::native::ReqwestTransport;
use passkey_client::{Authenticator, ErrorCode, NoAuthenticator, PasskeyError};
use serde_json::{json, Value};

use super::*;
use crate::config::{Config, Settings};
use crate::headers::{Headers, INVALID_HEADERS};
use crate::test_support::{
    eventually, listening, loopback_get, visit, Book, FakeServer, Opened, Visit,
};

const PAGE: &str = "https://app.example/desktop-sign-in";

type Hook = Box<dyn FnOnce() + Send>;

/// Records what the plugin opens and, when told to, visits the callback like a browser would.
#[derive(Clone)]
struct Browser {
    book: Arc<Book>,
    opened: Arc<Mutex<Vec<Opened>>>,
    answers: Arc<Mutex<Vec<String>>>,
    act: Arc<Mutex<Option<Visit>>>,
    fail: Arc<AtomicBool>,
    available: bool,
    /// Visit the callback inside `open` (not on a thread), then run this once.
    after_visit: Arc<Mutex<Option<Hook>>>,
}

impl Browser {
    fn new(server: &FakeServer, act: Option<Visit>) -> Self {
        Self {
            book: server.book.clone(),
            opened: Arc::default(),
            answers: Arc::default(),
            act: Arc::new(Mutex::new(act)),
            fail: Arc::default(),
            available: true,
            after_visit: Arc::default(),
        }
    }

    /// What the browser does from now on, also for a core that already holds this browser.
    fn set(&self, act: Option<Visit>, fail: bool) {
        *self.act.lock().unwrap() = act;
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    fn opened(&self) -> Vec<Opened> {
        self.opened.lock().unwrap().clone()
    }

    fn answers(&self) -> Vec<String> {
        self.answers.lock().unwrap().clone()
    }
}

impl Opener for Browser {
    async fn open(&self, url: &str) -> Result<(), String> {
        let opened = Opened::parse(url);
        self.opened.lock().unwrap().push(opened.clone());
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("no browser is installed".to_owned());
        }
        let act = *self.act.lock().unwrap();
        if let Some(then) = self.after_visit.lock().unwrap().take() {
            // The answer is at the listener before `open` returns.
            let status = visit(&opened, &self.book, act.unwrap_or(Visit::Approve)).unwrap();
            self.answers.lock().unwrap().push(status);
            // The listener's thread has accepted it by the time the connection closed.
            std::thread::sleep(Duration::from_millis(100));
            then();
            return Ok(());
        }
        if let Some(what) = act {
            let (book, answers) = (self.book.clone(), self.answers.clone());
            std::thread::spawn(move || {
                if let Ok(status) = visit(&opened, &book, what) {
                    answers.lock().unwrap().push(status);
                }
            });
        }
        Ok(())
    }

    fn is_available(&self) -> bool {
        self.available
    }
}

/// An authenticator that answers with a fixed credential and records the options it was given.
#[derive(Default)]
struct Device {
    calls: Mutex<Vec<(&'static str, Value)>>,
}

impl Authenticator for Device {
    async fn is_supported(&self) -> bool {
        true
    }
    async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        self.calls.lock().unwrap().push(("create", options));
        Ok(
            json!({ "id": "cred-1", "rawId": "cred-1", "type": "public-key",
                   "response": { "clientDataJSON": "e30", "attestationObject": "o2M" } }),
        )
    }
    async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        self.calls.lock().unwrap().push(("get", options));
        Ok(
            json!({ "id": "cred-1", "rawId": "cred-1", "type": "public-key",
                   "response": { "clientDataJSON": "e30", "authenticatorData": "SZY", "signature": "MEU" } }),
        )
    }
}

fn settings(server: &FakeServer, page: Option<&str>) -> Settings {
    Settings::resolve(
        None,
        Config {
            base_url: Some(server.base.clone()),
            handoff_page: page.map(str::to_owned),
            ..Config::default()
        },
    )
    .unwrap()
}

type Desktop = Core<ReqwestTransport, NoAuthenticator, Browser>;

fn desktop(server: &FakeServer, browser: &Browser) -> Arc<Desktop> {
    Arc::new(Core::new(
        settings(server, Some(PAGE)),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    ))
}

fn bearer() -> Headers {
    Headers::from([("Authorization".to_owned(), "Bearer app-token".to_owned())])
}

fn is_token(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ── Browser sign-in (functional design §5.4, TR-5, TR-6, TR-9, TR-10) ──────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_sign_in_returns_the_servers_answer() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = desktop(&server, &browser);

    let session = core.browser_sign_in().await.unwrap();

    // The server's own answer, unchanged.
    assert_eq!(session, json!({ "token": "session-token-1", "user": 7 }));

    // The configured page was opened, with the three handoff parameters and nothing else.
    let opened = browser.opened();
    assert_eq!(opened.len(), 1);
    let (address, query) = opened[0].url.split_once('?').unwrap();
    assert_eq!(address, PAGE);
    let names: Vec<&str> = query
        .split('&')
        .map(|pair| pair.split('=').next().unwrap())
        .collect();
    assert_eq!(names, ["challenge", "port", "state"]);
    assert!(is_token(&opened[0].challenge) && is_token(&opened[0].state));

    // The code was exchanged once, with a verifier that fits the challenge (the fake server
    // checks S256), anonymously, and the verifier never appeared in the opened address.
    let exchanges = server.requests_to("/handoff/exchange");
    assert_eq!(exchanges.len(), 1);
    let body = exchanges[0].json();
    let verifier = body["code_verifier"].as_str().unwrap();
    assert_eq!(
        passkey_desktop::challenge_for(verifier),
        opened[0].challenge
    );
    assert!(!opened[0].url.contains(verifier));
    assert!(exchanges[0].header("authorization").is_empty());
    assert!(exchanges[0].header("cookie").is_empty());
    assert_eq!(server.requests().len(), 1);

    // The browser tab got the success page, and the listener is gone.
    eventually(|| browser.answers().len() == 1).await;
    assert_eq!(browser.answers(), ["HTTP/1.1 200 OK"]);
    assert!(!listening(opened[0].port));
    assert!(!core.cancel_browser_sign_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_handoff_parameters_follow_an_existing_query_of_the_page() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = Core::new(
        settings(&server, Some("https://app.example/sign-in?from=app")),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    );
    core.browser_sign_in().await.unwrap();
    assert!(browser.opened()[0]
        .url
        .starts_with("https://app.example/sign-in?from=app&challenge="));
}

#[tokio::test(flavor = "multi_thread")]
async fn declining_in_the_browser_is_cancelled_with_denied() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Deny));
    let core = desktop(&server, &browser);

    let error = core.browser_sign_in().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Cancelled);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_DENIED));
    assert!(
        server.requests().is_empty(),
        "nothing is exchanged after a decline"
    );
    assert!(!listening(browser.opened()[0].port));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_callback_with_a_wrong_state_is_ignored_and_the_sign_in_still_completes() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::WrongState));
    let core = desktop(&server, &browser);

    let waiting = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    // Something on the machine that does not know this sign-in sends a code with another state.
    eventually(|| browser.answers().len() == 1).await;
    assert_eq!(browser.answers(), ["HTTP/1.1 400 Bad Request"]);
    assert!(
        server.requests().is_empty(),
        "the code must not be exchanged"
    );
    let opened = browser.opened().remove(0);
    assert!(listening(opened.port), "the sign-in still waits");

    // The person then finishes in the browser.
    let status = tokio::task::spawn_blocking({
        let book = server.book.clone();
        move || visit(&opened, &book, Visit::Approve)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(waiting.await.unwrap().unwrap()["token"], "session-token-1");
    assert_eq!(server.requests_to("/handoff/exchange").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn more_wrong_requests_than_the_bound_end_the_sign_in_with_a_security_error() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    let waiting = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    eventually(|| browser.opened().len() == 1).await;
    let opened = browser.opened().remove(0);
    let port = opened.port;
    let statuses = tokio::task::spawn_blocking({
        let book = server.book.clone();
        move || {
            (0..=passkey_desktop::MAX_IGNORED_REQUESTS)
                .map(|_| visit(&opened, &book, Visit::WrongState).unwrap())
                .collect::<Vec<_>>()
        }
    })
    .await
    .unwrap();
    assert!(statuses.iter().all(|s| s == "HTTP/1.1 400 Bad Request"));

    let error = waiting.await.unwrap().unwrap_err();
    assert_eq!(error.code, ErrorCode::Security);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_INVALID_CALLBACK));
    assert!(
        error.message.ends_with("Start the sign-in again."),
        "the person is told that trying again is the way out: {}",
        error.message
    );
    assert!(server.requests().is_empty(), "nothing was exchanged");
    eventually(|| !listening(port)).await;
    assert!(!core.cancel_browser_sign_in(), "the place is free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_bound_to_another_challenge_is_refused_by_the_server() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::ForeignCode));
    let core = desktop(&server, &browser);

    let error = core.browser_sign_in().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Server);
    assert_eq!(error.status, Some(400));
    assert_eq!(error.server_code.as_deref(), Some("invalid_handoff"));
    // The failure crosses the bridge in the documented shape.
    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        json!({ "code": "server", "message": "refused: invalid_handoff", "status": 400,
                "serverCode": "invalid_handoff" })
    );
    // The place is free again.
    assert!(!core.cancel_browser_sign_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_callback_in_time_is_cancelled_with_timeout() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let mut settings = settings(&server, Some(PAGE));
    settings.handoff.timeout = Duration::from_millis(300);
    let core = Core::new(
        settings,
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    );

    let started = Instant::now();
    let error = core.browser_sign_in().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Cancelled);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_TIMEOUT));
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(server.requests().is_empty());
    assert!(!listening(browser.opened()[0].port));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_ends_the_wait_and_closes_the_listener() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);
    assert!(
        !core.cancel_browser_sign_in(),
        "nothing is waiting before the call"
    );

    let waiting = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    eventually(|| browser.opened().len() == 1).await;
    let port = browser.opened()[0].port;
    assert!(listening(port));

    assert!(core.cancel_browser_sign_in());
    let error = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("a cancel ends the wait promptly")
        .unwrap()
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::Cancelled);
    assert_eq!(error.server_code, None);
    assert!(!listening(port));
    assert!(server.requests().is_empty());
    assert!(!core.cancel_browser_sign_in(), "the place is free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_browser_sign_in_is_busy_and_does_not_disturb_the_first() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    let first = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    eventually(|| browser.opened().len() == 1).await;

    let error = core.browser_sign_in().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Unknown);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_BUSY));
    assert_eq!(
        browser.opened().len(),
        1,
        "the second call opens no browser"
    );

    // The first is still waiting on its own listener and completes normally.
    let opened = browser.opened().remove(0);
    assert!(listening(opened.port));
    let status = tokio::task::spawn_blocking({
        let book = server.book.clone();
        move || visit(&opened, &book, Visit::Approve)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, "HTTP/1.1 200 OK");
    let session = first.await.unwrap().unwrap();
    assert_eq!(session["token"], "session-token-1");
    assert_eq!(server.requests_to("/handoff/exchange").len(), 1);

    // Afterwards a new one may start.
    let browser_two = Browser::new(&server, Some(Visit::Approve));
    let again = Core::new(
        settings(&server, Some(PAGE)),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser_two,
    );
    again.browser_sign_in().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn during_the_exchange_the_place_stays_taken_and_a_cancel_has_nothing_to_end() {
    // A server that takes its time for the exchange.
    let server = FakeServer::start_with(|request| {
        if request.path == "/passkey/handoff/exchange" {
            std::thread::sleep(Duration::from_millis(400));
        }
        None
    });
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = desktop(&server, &browser);

    let first = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    eventually(|| !server.requests_to("/handoff/exchange").is_empty()).await;

    assert!(
        !core.cancel_browser_sign_in(),
        "the wait is over; nothing to cancel"
    );
    let error = core.browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_BUSY));

    assert_eq!(first.await.unwrap().unwrap()["token"], "session-token-1");
    assert_eq!(server.requests_to("/handoff/exchange").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_that_cannot_be_opened_is_an_error_and_closes_the_listener() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    browser.set(None, true);
    let mut settings = settings(&server, Some(PAGE));
    settings.handoff.timeout = Duration::from_secs(3);
    let core = Core::new(
        settings,
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    );

    let started = Instant::now();
    let error = core.browser_sign_in().await.unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the failure is reported at once, not after the timeout"
    );

    assert_eq!(error.code, ErrorCode::Unknown);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_OPEN_FAILED));
    assert!(
        error.message.contains("no browser is installed"),
        "the cause is reported"
    );
    assert!(!listening(browser.opened()[0].port));
    assert!(server.requests().is_empty());
    assert!(!core.cancel_browser_sign_in(), "the place is free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_handoff_page_a_browser_sign_in_is_unsupported() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    );

    let error = core.browser_sign_in().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Unsupported);
    assert!(browser.opened().is_empty());
    assert_eq!(
        core.support().await,
        Support {
            native: false,
            browser: false
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_browser_sign_in_frees_its_place_and_closes_its_listener() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    let waiting = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    eventually(|| browser.opened().len() == 1).await;
    let port = browser.opened()[0].port;

    // The caller goes away: a Rust caller dropped the future. (A webview command is a detached
    // task: a closed window does not drop it. The plugin cancels that case itself, see
    // `a_sign_in_of_a_webview_ends_with_its_window_or_page`.)
    waiting.abort();
    let _ = waiting.await;

    eventually(|| !listening(port)).await;
    assert!(!core.cancel_browser_sign_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_that_are_not_the_callback_do_not_end_the_wait() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    let waiting = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in().await }
    });
    eventually(|| browser.opened().len() == 1).await;
    let opened = browser.opened().remove(0);

    let status = tokio::task::spawn_blocking({
        let book = server.book.clone();
        move || {
            // A browser's favicon request: answered, ignored, and the wait goes on.
            assert_eq!(
                loopback_get(opened.port, "/favicon.ico").unwrap(),
                "HTTP/1.1 404 Not Found"
            );
            visit(&opened, &book, Visit::Approve)
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(waiting.await.unwrap().unwrap()["token"], "session-token-1");
}

// ── Server calls and headers (TR-2, TR-4, TR-7) ───────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn managing_passkeys_sends_the_callers_headers_to_the_server() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);
    let mut headers = bearer();
    headers.insert("X-XSRF-TOKEN".into(), "csrf-1".into());

    let list = core.list(&headers).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "cred-1");
    assert_eq!(list[0].name, "Laptop");

    let renamed = core.rename("cred-1", "Phone", &headers).await.unwrap();
    assert_eq!(renamed.name, "Phone");

    core.remove("cred-1", &headers).await.unwrap();

    let requests = server.requests();
    let seen: Vec<(&str, &str)> = requests
        .iter()
        .map(|r| (r.method.as_str(), r.path.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("GET", "/passkey/passkeys"),
            ("PATCH", "/passkey/passkeys/cred-1"),
            ("DELETE", "/passkey/passkeys/cred-1")
        ]
    );
    for request in &requests {
        assert_eq!(request.header("authorization"), ["Bearer app-token"]);
        assert_eq!(request.header("x-xsrf-token"), ["csrf-1"]);
        assert_eq!(request.header("accept"), ["application/json"]);
    }
    assert_eq!(requests[1].json(), json!({ "name": "Phone" }));
    assert_eq!(requests[1].header("content-type"), ["application/json"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_of_the_server_keeps_status_and_server_code() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    let error = core.list(&Headers::new()).await.unwrap_err();

    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        json!({ "code": "server", "message": "refused: unauthenticated", "status": 401,
                "serverCode": "unauthenticated" })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_headers_are_refused_before_anything_is_sent() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let device = Device::default();
    let core = Core::new(
        settings(&server, Some(PAGE)),
        ReqwestTransport::new().unwrap(),
        &device,
        browser,
    );
    let cases: [(&str, &str); 6] = [
        ("Host", "evil.example"),
        ("content-type", "text/plain"),
        ("Accept", "text/html"),
        ("Content-Length", "0"),
        ("X-Token", "a\r\nX-Injected: 1"),
        ("X Token", "a"),
    ];
    for (name, value) in cases {
        let mut headers = bearer();
        headers.insert(name.to_owned(), value.to_owned());
        let errors = [
            core.sign_in(&headers).await.unwrap_err(),
            core.register(None, &headers).await.unwrap_err(),
            core.list(&headers).await.unwrap_err(),
            core.rename("cred-1", "x", &headers).await.unwrap_err(),
            core.remove("cred-1", &headers).await.unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error.code, ErrorCode::Unknown, "{name}");
            assert_eq!(
                error.server_code.as_deref(),
                Some(INVALID_HEADERS),
                "{name}"
            );
        }
    }
    assert!(
        server.requests().is_empty(),
        "no request may leave with refused headers"
    );
    assert!(
        device.calls.lock().unwrap().is_empty(),
        "no prompt may be shown"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_server_is_a_network_error() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    // A port nothing listens on: bind one, read its number, close it.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let settings = Settings::resolve(
        None,
        Config {
            base_url: Some(format!("http://127.0.0.1:{port}/passkey")),
            ..Config::default()
        },
    )
    .unwrap();
    let core = Core::new(
        settings,
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser,
    );

    let error = core.list(&bearer()).await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Network);
    assert!(
        !error.message.contains(&port.to_string()),
        "no address in the message"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_answer_of_the_server_is_an_invalid_response() {
    let server = FakeServer::start_with(|request| {
        (request.path == "/passkey/passkeys").then(|| (200, "{\"passkeys\": 3}".to_owned()))
    });
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    let error = core.list(&bearer()).await.unwrap_err();

    assert_eq!(error.code, ErrorCode::InvalidResponse);
}

// ── The authenticator (§5.1, §5.2, `create`/`get`) ─────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn without_an_authenticator_native_passkeys_are_unsupported_and_nothing_is_sent() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    assert_eq!(
        core.support().await,
        Support {
            native: false,
            browser: true
        }
    );
    let errors = [
        core.sign_in(&Headers::new()).await.unwrap_err(),
        core.register(Some("Laptop"), &bearer())
            .await
            .map(|_| Value::Null)
            .unwrap_err(),
        core.create(json!({ "challenge": "x" })).await.unwrap_err(),
        core.get(json!({ "challenge": "x" })).await.unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.code, ErrorCode::Unsupported);
    }
    assert!(server.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn with_an_authenticator_a_sign_in_and_a_registration_run_end_to_end() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let device = Device::default();
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        browser,
    );
    assert_eq!(
        core.support().await,
        Support {
            native: true,
            browser: false
        }
    );

    let session = core.sign_in(&Headers::new()).await.unwrap();
    assert_eq!(session, json!({ "token": "passkey-session", "user": 7 }));

    let passkey = core.register(Some("Laptop"), &bearer()).await.unwrap();
    assert_eq!(passkey.id, "cred-1");
    assert_eq!(passkey.name, "Laptop");

    // The device got the server's options, and the server got the device's answer.
    let calls = device.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "get");
    assert_eq!(calls[0].1["rpId"], "app.example");
    assert_eq!(calls[1].0, "create");
    assert_eq!(calls[1].1["rp"]["name"], "App");
    let verify = &server.requests_to("/login/verify")[0];
    assert_eq!(verify.json()["ceremony"], "ceremony-login");
    assert_eq!(verify.json()["credential"]["response"]["signature"], "MEU");
    let stored = &server.requests_to("/register/verify")[0];
    assert_eq!(stored.json()["name"], "Laptop");
    assert_eq!(stored.header("authorization"), ["Bearer app-token"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn create_and_get_pass_json_through_the_authenticator_only() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let device = Device::default();
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        browser,
    );

    let created = core.create(json!({ "challenge": "abc" })).await.unwrap();
    assert_eq!(created["response"]["attestationObject"], "o2M");
    let signed = core.get(json!({ "challenge": "def" })).await.unwrap();
    assert_eq!(signed["response"]["signature"], "MEU");
    assert_eq!(
        device.calls.lock().unwrap()[1].1,
        json!({ "challenge": "def" })
    );

    // Options that are not an object never reach the device.
    for bad in [json!(null), json!("text"), json!([1]), json!(3)] {
        assert_eq!(
            core.create(bad.clone()).await.unwrap_err().code,
            ErrorCode::Unknown
        );
        assert_eq!(core.get(bad).await.unwrap_err().code, ErrorCode::Unknown);
    }
    assert_eq!(device.calls.lock().unwrap().len(), 2);
    assert!(
        server.requests().is_empty(),
        "create and get do not talk to the server"
    );
}

// ── Confirmation code, owners, cancel and limits ──────────────────────────────────────────────

fn owner(label: &str) -> Owner {
    Owner {
        window: label.to_owned(),
        webview: label.to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn begin_gives_the_confirmation_code_before_anything_is_waited_for() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    // Without a begin there is nothing to finish.
    let error = core.finish_browser_sign_in().await.unwrap_err();
    assert_eq!(
        (error.code, error.server_code.as_deref()),
        (ErrorCode::Unknown, Some(DETAIL_NOT_STARTED))
    );

    let begun = tokio::time::timeout(Duration::from_secs(5), core.begin_browser_sign_in())
        .await
        .expect("begin does not wait for the browser")
        .unwrap();
    let opened = browser.opened().remove(0);
    // The code of this sign-in's state, in its fixed form; the state itself is not in it.
    assert_eq!(
        begun.confirmation_code,
        passkey_desktop::confirmation_code(&opened.state)
    );
    let code = begun.confirmation_code.as_bytes();
    assert_eq!(code.len(), 9);
    assert_eq!(code[4], b'-');
    assert!(code
        .iter()
        .enumerate()
        .all(|(i, c)| i == 4 || b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(c)));
    assert_eq!(
        serde_json::to_value(&begun).unwrap(),
        json!({ "confirmationCode": begun.confirmation_code })
    );
    assert!(listening(opened.port));

    // While it is begun the place is taken.
    for error in [
        core.begin_browser_sign_in().await.unwrap_err(),
        core.browser_sign_in().await.unwrap_err(),
    ] {
        assert_eq!(error.server_code.as_deref(), Some(DETAIL_BUSY));
    }
    assert_eq!(browser.opened().len(), 1);

    // The person approves; finish returns the session; the place is free.
    let finishing = tokio::spawn({
        let core = core.clone();
        async move { core.finish_browser_sign_in().await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let error = core.finish_browser_sign_in().await.unwrap_err();
    assert_eq!(
        error.server_code.as_deref(),
        Some(DETAIL_BUSY),
        "one finish at a time"
    );
    tokio::task::spawn_blocking({
        let book = server.book.clone();
        move || visit(&opened, &book, Visit::Approve)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        finishing.await.unwrap().unwrap()["token"],
        "session-token-1"
    );
    let error = core.finish_browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_NOT_STARTED));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_begun_sign_in_can_be_cancelled_and_one_nobody_finishes_gives_up_its_place() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let mut short = settings(&server, Some(PAGE));
    short.handoff.timeout = Duration::from_millis(300);
    let core = Core::new(
        short,
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    )
    .with_begun_grace(Duration::from_millis(200));

    // Cancel: the listener closes and the place is free at once.
    core.begin_browser_sign_in().await.unwrap();
    let port = browser.opened()[0].port;
    assert!(core.cancel_browser_sign_in());
    eventually(|| !listening(port)).await;
    assert!(!core.cancel_browser_sign_in());
    let error = core.finish_browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_NOT_STARTED));

    // Never finished: busy until its time limit and the grace have passed, then replaced.
    core.begin_browser_sign_in().await.unwrap();
    let error = core.begin_browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_BUSY));
    tokio::time::sleep(Duration::from_millis(700)).await;
    core.begin_browser_sign_in().await.unwrap();
    assert_eq!(browser.opened().len(), 3);

    // A finish that comes after the time limit reports it.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let error = core.finish_browser_sign_in().await.unwrap_err();
    assert_eq!(
        (error.code, error.server_code.as_deref()),
        (ErrorCode::Cancelled, Some(DETAIL_TIMEOUT))
    );
    assert!(!core.cancel_browser_sign_in(), "the place is free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_webview_that_began_a_sign_in_finishes_it() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = desktop(&server, &browser);

    core.begin_browser_sign_in_for(Some(owner("main")))
        .await
        .unwrap();
    let error = core
        .finish_browser_sign_in_for(Some(&owner("other")))
        .await
        .unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_NOT_STARTED));
    assert!(server.requests().is_empty());

    let session = core
        .finish_browser_sign_in_for(Some(&owner("main")))
        .await
        .unwrap();
    assert_eq!(session.text("/token").unwrap().expose(), "session-token-1");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_of_a_webview_ends_with_its_window_or_page() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);

    // Waiting in one call.
    let waiting = tokio::spawn({
        let core = core.clone();
        async move { core.browser_sign_in_for(Some(owner("main"))).await }
    });
    eventually(|| browser.opened().len() == 1).await;
    let port = browser.opened()[0].port;
    assert!(
        !core.cancel_browser_sign_in_of(|owner| owner.window == "other"),
        "another window's end changes nothing"
    );
    assert!(listening(port));
    assert!(core.cancel_browser_sign_in_of(|owner| owner.window == "main"));
    let error = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the sign-in ends promptly")
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Cancelled);
    eventually(|| !listening(port)).await;

    // Begun and not yet finished.
    core.begin_browser_sign_in_for(Some(owner("main")))
        .await
        .unwrap();
    let port = browser.opened()[1].port;
    assert!(core.cancel_browser_sign_in_of(|owner| owner.webview == "main"));
    eventually(|| !listening(port)).await;

    // A sign-in started from Rust belongs to no window.
    core.begin_browser_sign_in().await.unwrap();
    assert!(!core.cancel_browser_sign_in_of(|_| true));
    assert!(core.cancel_browser_sign_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_that_was_accepted_wins_over_an_answer_that_arrived_at_the_same_moment() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = desktop(&server, &browser);
    // The answer reaches the listener, and only then, before the sign-in looks at it, the
    // application cancels.
    let accepted = Arc::new(Mutex::new(None));
    *browser.after_visit.lock().unwrap() = Some(Box::new({
        let (core, accepted) = (core.clone(), accepted.clone());
        move || *accepted.lock().unwrap() = Some(core.cancel_browser_sign_in())
    }));

    let result = core.browser_sign_in().await;

    assert_eq!(browser.answers(), ["HTTP/1.1 200 OK"]);
    assert_eq!(
        *accepted.lock().unwrap(),
        Some(true),
        "the cancel was accepted"
    );
    let error = result.expect_err("a cancel that answered true must not be followed by a session");
    assert_eq!(error.code, ErrorCode::Cancelled);
    assert!(server.requests().is_empty(), "nothing was exchanged");
    assert!(!core.cancel_browser_sign_in(), "the place is free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_the_server_does_not_answer_ends_with_network_and_frees_the_place() {
    let slow = Arc::new(AtomicBool::new(true));
    let server = FakeServer::start_with({
        let slow = slow.clone();
        move |request| {
            if request.path == "/passkey/handoff/exchange"
                && slow.load(std::sync::atomic::Ordering::SeqCst)
            {
                std::thread::sleep(Duration::from_millis(1500));
            }
            None
        }
    });
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = Core::new(
        settings(&server, Some(PAGE)),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
        browser.clone(),
    )
    .with_exchange_timeout(Duration::from_millis(200));

    let started = Instant::now();
    let error = core.browser_sign_in().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Network);
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "the exchange has its own limit: {:?}",
        started.elapsed()
    );

    // The same core is free for the next sign-in.
    slow.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        core.browser_sign_in().await.unwrap()["token"],
        "session-token-1"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_core_is_free_again_after_success_denial_and_a_browser_that_did_not_open() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = desktop(&server, &browser);

    assert_eq!(
        core.browser_sign_in().await.unwrap()["token"],
        "session-token-1"
    );
    browser.set(Some(Visit::Deny), false);
    let error = core.browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_DENIED));
    browser.set(None, true);
    let error = core.browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_OPEN_FAILED));
    let error = core.begin_browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_OPEN_FAILED));
    browser.set(Some(Visit::ForeignCode), false);
    let error = core.browser_sign_in().await.unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some("invalid_handoff"));
    browser.set(Some(Visit::Approve), false);
    assert_eq!(
        core.browser_sign_in().await.unwrap()["token"],
        "session-token-1"
    );
    assert_eq!(browser.opened().len(), 6, "every call opened its own page");
    assert!(!core.cancel_browser_sign_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_is_available_as_a_value_that_shows_nothing() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::Approve));
    let core = desktop(&server, &browser);

    let session: SecretAnswer = core.browser_sign_in_secret().await.unwrap();

    assert_eq!(format!("{session:?}"), "SecretAnswer(<redacted>)");
    let token = session.text("/token").unwrap();
    assert_eq!(token.expose(), "session-token-1");
    assert_eq!(format!("{token:?}"), "SecretString(<redacted>)");

    // The native sign-in has the same form.
    let device = Device::default();
    let native = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        browser,
    );
    let session = native.sign_in_secret(&Headers::new()).await.unwrap();
    assert_eq!(session.text("/token").unwrap().expose(), "passkey-session");
    assert!(!format!("{session:?}").contains("passkey-session"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_that_cannot_be_opened_on_this_platform_is_not_supported() {
    let server = FakeServer::start();
    let mut browser = Browser::new(&server, None);
    browser.available = false;
    let core = desktop(&server, &browser);
    assert_eq!(
        core.support().await,
        Support {
            native: false,
            browser: false
        }
    );
    browser.available = true;
    assert!(desktop(&server, &browser).support().await.browser);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_account_name_goes_to_the_server_only_when_given() {
    let server = FakeServer::start();
    let device = Device::default();
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        Browser::new(&server, None),
    );
    let user = AccountName {
        name: "ada@example.com".into(),
        display_name: Some("Ada".into()),
    };

    core.register_as(Some("Laptop"), Some(&user), &bearer())
        .await
        .unwrap();
    core.register(Some("Laptop"), &bearer()).await.unwrap();

    let options = server.requests_to("/register/options");
    assert_eq!(
        options[0].json(),
        json!({ "user": { "name": "ada@example.com", "displayName": "Ada" } })
    );
    assert_eq!(options[1].body, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_sign_in_tells_which_passkey_was_chosen() {
    let server = FakeServer::start_with(|request| {
        (request.path == "/passkey/login/verify").then(|| {
            (
                401,
                json!({ "error": { "code": "unknown_credential", "message": "Unknown." } })
                    .to_string(),
            )
        })
    });
    let device = Device::default();
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        Browser::new(&server, None),
    );

    let error = core.sign_in(&Headers::new()).await.unwrap_err();

    assert_eq!(error.server_code.as_deref(), Some("unknown_credential"));
    assert_eq!(error.credential_id.as_deref(), Some("cred-1"));
    assert_eq!(
        serde_json::to_value(&error).unwrap()["credentialId"],
        "cred-1"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_of_the_server_is_a_network_error_and_is_not_followed() {
    let target = FakeServer::start();
    let location = format!("{}/passkeys", target.base);
    let server = FakeServer::start_with(move |_| Some((307, location.clone())));
    let core = Core::new(
        settings(&server, None),
        // What the plugin builds from Builder::http_client_builder: redirects are off whatever
        // the application's builder said.
        ReqwestTransport::with_client_builder(
            reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(5)),
        )
        .unwrap(),
        NoAuthenticator,
        Browser::new(&server, None),
    );

    let error = core.list(&bearer()).await.unwrap_err();

    assert_eq!((error.code, error.status), (ErrorCode::Network, None));
    assert!(
        target.requests().is_empty(),
        "the headers must not travel on"
    );

    // An application's own client that does follow: the answer of the other address is refused.
    let following = Core::new(
        settings(&server, None),
        ReqwestTransport::with_client(reqwest::Client::new()),
        NoAuthenticator,
        Browser::new(&server, None),
    );
    let error = following.list(&bearer()).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Network);
}

#[test]
fn the_platform_opener_has_no_way_on_ios_without_the_applications_own() {
    use crate::platform::PlatformOpener;
    type Opener = PlatformOpener<tauri::test::MockRuntime>;
    assert!(Opener::has_a_way(false, false));
    assert!(Opener::has_a_way(true, false));
    assert!(Opener::has_a_way(true, true));
    assert!(!Opener::has_a_way(false, true));
}

#[tokio::test(flavor = "current_thread")]
async fn a_blocking_way_to_open_the_browser_does_not_run_on_the_runtimes_thread() {
    let here = std::thread::current().id();
    let ran_on = Arc::new(Mutex::new(None));
    let result = crate::platform::off_the_runtime({
        let ran_on = ran_on.clone();
        move || {
            *ran_on.lock().unwrap() = Some(std::thread::current().id());
            Err("the launcher failed".to_owned())
        }
    })
    .await;
    assert_eq!(result, Err("the launcher failed".to_owned()));
    let ran_on = ran_on.lock().unwrap().expect("the step ran");
    assert_ne!(ran_on, here);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_purpose_reaches_the_server_with_register_and_list() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let device = Device::default();
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        browser,
    );

    core.register_for(Some("Laptop"), None, Some("hub"), &bearer())
        .await
        .unwrap();
    assert_eq!(
        core.list_for(Some("hub"), &bearer()).await.unwrap().len(),
        1
    );

    assert_eq!(
        server.requests_to("/register/options")[0].json(),
        json!({ "purpose": "hub" })
    );
    assert_eq!(server.requests_to("/passkeys?purpose=hub").len(), 1);

    // A purpose that breaks the rule stops before anything is sent or any prompt is shown.
    let before = server.requests().len();
    let calls = device.calls.lock().unwrap().len();
    for bad in ["Hub", "", "a b", "hub&x=1"] {
        let error = core
            .register_for(None, None, Some(bad), &bearer())
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unknown, "{bad:?}");
        assert_eq!(
            core.list_for(Some(bad), &bearer()).await.unwrap_err().code,
            ErrorCode::Unknown
        );
        assert_eq!(
            core.reconfirm(Some(bad), &bearer()).await.unwrap_err().code,
            ErrorCode::Unknown
        );
    }
    assert_eq!(server.requests().len(), before);
    assert_eq!(device.calls.lock().unwrap().len(), calls);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconfirmation_sends_the_bearer_token_with_the_options_and_names_the_purpose() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let device = Device::default();
    let core = Core::new(
        settings(&server, None),
        ReqwestTransport::new().unwrap(),
        &device,
        browser,
    );

    let answer = core.reconfirm(Some("hub"), &bearer()).await.unwrap();
    assert_eq!(answer, json!({ "token": "passkey-session", "user": 7 }));
    let options = &server.requests_to("/login/options")[0];
    assert_eq!(options.header("authorization"), ["Bearer app-token"]);
    assert_eq!(options.json(), json!({ "purpose": "hub" }));
    let verify = &server.requests_to("/login/verify")[0];
    assert!(verify.header("authorization").is_empty());
    assert_eq!(device.calls.lock().unwrap()[0].0, "get");

    // A plain sign-in with the same headers stays discoverable.
    core.sign_in(&bearer()).await.unwrap();
    let plain = &server.requests_to("/login/options")[1];
    assert!(plain.header("authorization").is_empty());
    assert_eq!(plain.body, "");

    // The secret form reads the same answer.
    let secret = core.reconfirm_secret(None, &bearer()).await.unwrap();
    assert_eq!(secret.to_value().unwrap(), answer);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconfirmation_on_a_desktop_without_an_authenticator_is_unsupported() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, None);
    let core = desktop(&server, &browser);
    let error = core.reconfirm(None, &bearer()).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert!(server.requests().is_empty());
}

/// L22: the raw `create` and `get` commands hand a page's own options to the platform's passkey
/// API, so the default permission does not allow them; the high-level commands are all allowed.
#[test]
fn the_default_permission_leaves_out_the_raw_authenticator_commands() {
    let default = include_str!("../permissions/default.toml");
    let allowed: Vec<&str> = default
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
        .filter(|name| name.starts_with("allow-"))
        .collect();
    assert!(!allowed.contains(&"allow-create"), "{allowed:?}");
    assert!(!allowed.contains(&"allow-get"), "{allowed:?}");
    for command in [
        "support",
        "sign-in",
        "register",
        "list",
        "reconfirm",
        "rename",
        "remove",
        "browser-sign-in",
        "begin-browser-sign-in",
        "finish-browser-sign-in",
        "cancel-browser-sign-in",
    ] {
        assert!(
            allowed.contains(&format!("allow-{command}").as_str()),
            "{command}"
        );
    }
    let raw = include_str!("../permissions/raw-authenticator.toml");
    assert!(raw.contains("identifier = \"raw-authenticator\""));
    assert!(raw.contains("permissions = [\"allow-create\", \"allow-get\"]"));
}
