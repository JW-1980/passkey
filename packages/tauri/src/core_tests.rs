//! The plugin's logic against a local server, with an opener that plays the browser.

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

/// Records what the plugin opens and, when told to, visits the callback like a browser would.
#[derive(Clone)]
struct Browser {
    book: Arc<Book>,
    opened: Arc<Mutex<Vec<Opened>>>,
    answers: Arc<Mutex<Vec<String>>>,
    act: Option<Visit>,
    fail: bool,
}

impl Browser {
    fn new(server: &FakeServer, act: Option<Visit>) -> Self {
        Self {
            book: server.book.clone(),
            opened: Arc::default(),
            answers: Arc::default(),
            act,
            fail: false,
        }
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
        if self.fail {
            return Err("no browser is installed".to_owned());
        }
        if let Some(what) = self.act {
            let (book, answers) = (self.book.clone(), self.answers.clone());
            std::thread::spawn(move || {
                if let Ok(status) = visit(&opened, &book, what) {
                    answers.lock().unwrap().push(status);
                }
            });
        }
        Ok(())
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
async fn a_callback_with_a_wrong_state_is_a_security_error_and_nothing_is_exchanged() {
    let server = FakeServer::start();
    let browser = Browser::new(&server, Some(Visit::WrongState));
    let core = desktop(&server, &browser);

    let error = core.browser_sign_in().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Security);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_INVALID_CALLBACK));
    assert!(
        server.requests().is_empty(),
        "the code must not be exchanged"
    );
    // The handoff ended: the same listener gives no second chance.
    let port = browser.opened()[0].port;
    eventually(|| !listening(port)).await;
    eventually(|| browser.answers().len() == 1).await;
    assert_eq!(browser.answers(), ["HTTP/1.1 400 Bad Request"]);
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
    let mut browser = Browser::new(&server, None);
    browser.fail = true;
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

    // The caller goes away (a closed window drops the command's future).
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
