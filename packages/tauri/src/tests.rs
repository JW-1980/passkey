//! The plugin inside a Tauri application (mock runtime): registration, configuration from
//! `tauri.conf.json` and from the builder, refusal of an invalid configuration at start-up, and
//! the Rust API on the application handle.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};

use crate::test_support::{visit, FakeServer, Opened, Visit};
use crate::{
    Builder, ErrorCode, Headers, PasskeyExt, Support, DETAIL_DENIED, DETAIL_INVALID_CONFIGURATION,
};

fn app(file: Option<Value>, builder: Builder) -> tauri::Result<tauri::App<MockRuntime>> {
    let mut context = mock_context(noop_assets());
    if let Some(file) = file {
        context
            .config_mut()
            .plugins
            .0
            .insert("passkey".to_owned(), file);
    }
    mock_builder().plugin(builder.build()).build(context)
}

fn start_up_error(file: Option<Value>, builder: Builder) -> String {
    match app(file, builder) {
        Ok(_) => panic!("the application must not start with this configuration"),
        Err(error) => error.to_string(),
    }
}

/// An opener that plays the browser against the fake server.
fn browser(server: &FakeServer, what: Visit) -> (Builder, Arc<Mutex<Vec<String>>>) {
    let book = server.book.clone();
    let opened = Arc::new(Mutex::new(Vec::new()));
    let builder = Builder::new().opener({
        let opened = opened.clone();
        move |url| {
            opened.lock().unwrap().push(url.to_owned());
            let (book, target) = (book.clone(), Opened::parse(url));
            std::thread::spawn(move || visit(&target, &book, what));
            Ok(())
        }
    });
    (builder, opened)
}

#[tokio::test(flavor = "multi_thread")]
async fn init_reads_the_configuration_of_the_application() {
    let app = app(
        Some(json!({
            "baseUrl": "https://app.example/passkey",
            "handoffPage": "https://app.example/desktop-sign-in",
            "timeoutSeconds": 120
        })),
        Builder::new(),
    )
    .unwrap();

    let passkey = app.passkey();
    assert_eq!(passkey.settings().base_url(), "https://app.example/passkey");
    assert_eq!(
        passkey.settings().handoff_page(),
        Some("https://app.example/desktop-sign-in")
    );
    // On a desktop there is no native authenticator; the browser sign-in is configured.
    assert_eq!(
        passkey.support().await,
        Support {
            native: false,
            browser: true
        }
    );
    // The same API is reachable from a handle.
    assert_eq!(
        app.handle().passkey().settings().base_url(),
        "https://app.example/passkey"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_builder_wins_over_the_configuration_file() {
    let app = app(
        Some(json!({ "baseUrl": "https://file.example/passkey" })),
        Builder::new().base_url("https://builder.example/passkey"),
    )
    .unwrap();
    assert_eq!(
        app.passkey().settings().base_url(),
        "https://builder.example/passkey"
    );
    assert!(!app.passkey().support().await.browser);
}

#[test]
fn an_invalid_configuration_stops_the_application_at_start_up() {
    // No base URL at all.
    assert!(start_up_error(None, Builder::new()).contains("`baseUrl` is missing"));
    // Plain http to another machine.
    assert!(start_up_error(
        Some(json!({ "baseUrl": "http://app.example/passkey" })),
        Builder::new()
    )
    .contains("`baseUrl`"));
    // A handoff page that is not a web address.
    assert!(start_up_error(
        Some(json!({ "baseUrl": "https://app.example/passkey", "handoffPage": "javascript:alert(1)" })),
        Builder::new()
    )
    .contains("`handoffPage`"));
    // A timeout outside the range, set in Rust.
    assert!(start_up_error(
        Some(json!({ "baseUrl": "https://app.example/passkey" })),
        Builder::new().timeout(std::time::Duration::from_secs(5))
    )
    .contains("`timeoutSeconds`"));
    // A misspelt key and a value of the wrong type.
    assert!(start_up_error(
        Some(json!({ "baseUrl": "https://app.example/passkey", "handofPage": "https://app.example/x" })),
        Builder::new()
    )
    .contains("plugins.passkey"));
    assert!(
        start_up_error(Some(json!({ "baseUrl": 5 })), Builder::new()).contains("plugins.passkey")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rust_api_signs_in_through_the_browser() {
    let server = FakeServer::start();
    let (builder, opened) = browser(&server, Visit::Approve);
    let app = app(
        Some(
            json!({ "baseUrl": server.base, "handoffPage": "https://app.example/desktop-sign-in" }),
        ),
        builder,
    )
    .unwrap();

    let session = app.passkey().browser_sign_in().await.unwrap();

    assert_eq!(session, json!({ "token": "session-token-1", "user": 7 }));
    let opened = opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1);
    assert!(opened[0].starts_with("https://app.example/desktop-sign-in?challenge="));
    assert_eq!(server.requests_to("/handoff/exchange").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rust_api_reports_a_declined_browser_sign_in() {
    let server = FakeServer::start();
    let (builder, _) = browser(&server, Visit::Deny);
    let app = app(
        Some(
            json!({ "baseUrl": server.base, "handoffPage": "https://app.example/desktop-sign-in" }),
        ),
        builder,
    )
    .unwrap();

    let error = app.passkey().browser_sign_in().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Cancelled);
    assert_eq!(error.server_code.as_deref(), Some(DETAIL_DENIED));
    assert!(!app.passkey().cancel_browser_sign_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rust_api_manages_passkeys_with_the_applications_http_client() {
    let server = FakeServer::start();
    let mut defaults = reqwest::header::HeaderMap::new();
    defaults.insert("x-app", reqwest::header::HeaderValue::from_static("pinned"));
    let client = reqwest::Client::builder()
        .default_headers(defaults)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let app = app(
        None,
        Builder::new().base_url(&server.base).http_client(client),
    )
    .unwrap();
    let headers = Headers::from([("Authorization".to_owned(), "Bearer app-token".to_owned())]);

    let list = app.passkey().list(&headers).await.unwrap();
    assert_eq!(list[0].name, "Laptop");
    let renamed = app
        .passkey()
        .rename("cred-1", "Phone", &headers)
        .await
        .unwrap();
    assert_eq!(renamed.name, "Phone");
    app.passkey().remove("cred-1", &headers).await.unwrap();

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(
            request.header("x-app"),
            ["pinned"],
            "the application's client was used"
        );
    }

    // Native passkeys do not exist on a desktop: nothing more is sent.
    let error = app.passkey().sign_in(&Headers::new()).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    let error = app
        .passkey()
        .create(json!({ "challenge": "x" }))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(server.requests().len(), 3);
}

fn lenient_app(file: Option<Value>, builder: Builder) -> tauri::Result<tauri::App<MockRuntime>> {
    let mut context = mock_context(noop_assets());
    if let Some(file) = file {
        context
            .config_mut()
            .plugins
            .0
            .insert("passkey".to_owned(), file);
    }
    mock_builder()
        .plugin(builder.build_lenient())
        .build(context)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lenient_plugin_starts_with_any_configuration_and_answers_a_configuration_error() {
    let opened = Arc::new(Mutex::new(0));
    let builder = || {
        let opened = opened.clone();
        Builder::new().opener(move |_| {
            *opened.lock().unwrap() += 1;
            Ok(())
        })
    };
    for (file, reason) in [
        (None, "`baseUrl` is missing"),
        (
            Some(json!({ "baseUrl": "http://app.example/passkey" })),
            "`baseUrl`",
        ),
        (
            Some(
                json!({ "baseUrl": "https://app.example/passkey", "handoffPage": "javascript:alert(1)" }),
            ),
            "`handoffPage`",
        ),
        (
            Some(
                json!({ "baseUrl": "https://app.example/passkey", "handofPage": "https://app.example/x" }),
            ),
            "plugins.passkey",
        ),
        (Some(json!({ "baseUrl": 5 })), "plugins.passkey"),
        (Some(json!("not an object")), "plugins.passkey"),
    ] {
        let app = lenient_app(file.clone(), builder())
            .unwrap_or_else(|e| panic!("the application must start with {file:?}: {e}"));
        let passkey = app.passkey();

        let why = passkey.configuration().unwrap_err().to_string();
        assert!(why.contains(reason), "{why}");
        assert_eq!(
            passkey.support().await,
            Support {
                native: false,
                browser: false
            }
        );
        assert!(!passkey.cancel_browser_sign_in());
        assert!(!passkey.cancel_browser_sign_in_of_window("main"));
        let headers = Headers::new();
        let errors = [
            passkey.browser_sign_in().await.unwrap_err(),
            passkey.browser_sign_in_secret().await.unwrap_err(),
            passkey.begin_browser_sign_in().await.unwrap_err(),
            passkey.finish_browser_sign_in().await.unwrap_err(),
            passkey.sign_in(&headers).await.unwrap_err(),
            passkey.sign_in_secret(&headers).await.unwrap_err(),
            passkey.register(None, &headers).await.unwrap_err(),
            passkey.list(&headers).await.unwrap_err(),
            passkey.rename("a", "b", &headers).await.unwrap_err(),
            passkey.remove("a", &headers).await.unwrap_err(),
            passkey.create(json!({})).await.unwrap_err(),
            passkey.get(json!({})).await.unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error.code, ErrorCode::Unknown);
            assert_eq!(
                error.server_code.as_deref(),
                Some(DETAIL_INVALID_CONFIGURATION)
            );
            assert!(error.message.contains(reason), "{}", error.message);
        }
    }
    assert_eq!(*opened.lock().unwrap(), 0, "no browser was opened");

    // The same registration with the same configurations stops a strict application.
    assert!(app(None, Builder::new()).is_err());
    assert!(app(Some(json!({ "baseUrl": 5 })), Builder::new()).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lenient_plugin_with_a_valid_configuration_works_as_the_strict_one() {
    let server = FakeServer::start();
    let (builder, _) = browser(&server, Visit::Approve);
    let app = lenient_app(
        Some(
            json!({ "baseUrl": server.base, "handoffPage": "https://app.example/desktop-sign-in" }),
        ),
        builder,
    )
    .unwrap();
    assert_eq!(
        app.passkey().configuration().unwrap().base_url(),
        server.base
    );
    assert_eq!(app.passkey().settings().base_url(), server.base);
    assert!(app.passkey().support().await.browser);
    let session = app.passkey().browser_sign_in().await.unwrap();
    assert_eq!(session["token"], "session-token-1");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rust_api_gives_the_confirmation_code_before_it_waits_and_the_session_as_a_secret() {
    let server = FakeServer::start();
    let (builder, opened) = browser(&server, Visit::Approve);
    let app = app(
        Some(
            json!({ "baseUrl": server.base, "handoffPage": "https://app.example/desktop-sign-in" }),
        ),
        builder,
    )
    .unwrap();

    let begun = app.passkey().begin_browser_sign_in().await.unwrap();
    let state = Opened::parse(&opened.lock().unwrap()[0]).state;
    assert_eq!(
        begun.confirmation_code,
        passkey_desktop::confirmation_code(&state)
    );
    let session = app.passkey().finish_browser_sign_in_secret().await.unwrap();
    assert_eq!(session.text("/token").unwrap().expose(), "session-token-1");
    assert_eq!(format!("{session:?}"), "SecretAnswer(<redacted>)");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_client_given_as_a_builder_follows_no_redirect() {
    let target = FakeServer::start();
    let location = format!("{}/passkeys", target.base);
    let server = FakeServer::start_with(move |_| Some((302, location.clone())));
    let mut defaults = reqwest::header::HeaderMap::new();
    defaults.insert("x-app", reqwest::header::HeaderValue::from_static("pinned"));
    let app = app(
        None,
        Builder::new().base_url(&server.base).http_client_builder(
            reqwest::Client::builder()
                .default_headers(defaults)
                .redirect(reqwest::redirect::Policy::limited(5)),
        ),
    )
    .unwrap();
    let headers = Headers::from([("Authorization".to_owned(), "Bearer app-token".to_owned())]);

    let error = app.passkey().list(&headers).await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Network);
    assert_eq!(server.requests()[0].header("x-app"), ["pinned"]);
    assert!(
        target.requests().is_empty(),
        "the request must not travel on"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_texts_of_the_answer_page_come_from_the_file_and_the_builder() {
    let app = app(
        Some(json!({
            "baseUrl": "https://app.example/passkey",
            "pageTitle": "Aanmelden",
            "deniedText": "Geweigerd.",
            "invalidText": "from the file",
            "successNote": "U bent in deze browser weer afgemeld."
        })),
        Builder::new()
            .invalid_text("Ongeldig of verlopen.")
            .page_title("Titel")
            .page_lang("nl-NL")
            .denied_text("Nee.")
            .success_note("Afgemeld."),
    )
    .unwrap();
    let handoff = &app.passkey().settings().handoff;
    assert_eq!(handoff.page_title, "Titel");
    assert_eq!(handoff.page_lang, "nl-NL");
    assert_eq!(handoff.denied_text.as_deref(), Some("Nee."));
    assert_eq!(
        handoff.invalid_text.as_deref(),
        Some("Ongeldig of verlopen.")
    );
    assert_eq!(handoff.success_note.as_deref(), Some("Afgemeld."));
}
