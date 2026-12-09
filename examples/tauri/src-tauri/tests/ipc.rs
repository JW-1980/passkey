//! The plugin through Tauri's real IPC and access control, with the mock runtime: the commands a
//! webview may call, what it gets back, and what it cannot reach.
//!
//! The capability of this application (`capabilities/default.json`) gives the window `main` the
//! permission `passkey:default`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody, InvokeResponse};
use tauri::test::{get_ipc_response, mock_builder, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{Manager, WebviewWindow, WebviewWindowBuilder};
use tauri_plugin_passkey::PasskeyExt;

const PAGE: &str = "https://app.example/desktop-sign-in";

/// Issued handoff codes with the PKCE challenge they are bound to.
type Codes = Arc<Mutex<HashMap<String, String>>>;

/// A server that knows two routes: the handoff exchange (single-use code, S256 check) and the
/// passkey list (always "not signed in").
fn server(codes: Codes) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!(
        "http://127.0.0.1:{}/passkey",
        listener.local_addr().unwrap().port()
    );
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let codes = codes.clone();
            std::thread::spawn(move || answer(stream, &codes));
        }
    });
    base
}

fn answer(mut stream: TcpStream, codes: &Codes) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    let (head_end, length) = loop {
        if let Some(position) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&bytes[..position]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (position + 4, length);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    };
    while bytes.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let body: Value =
        serde_json::from_slice(&bytes[head_end..head_end + length]).unwrap_or(Value::Null);
    let (status, body) = if head.starts_with("POST /passkey/handoff/exchange ") {
        let code = body["code"].as_str().unwrap_or("");
        let verifier = body["code_verifier"].as_str().unwrap_or("");
        match codes.lock().unwrap().remove(code) {
            Some(challenge) if passkey_desktop::challenge_for(verifier) == challenge => {
                (200, json!({ "token": "desktop-session" }))
            }
            _ => (
                400,
                json!({ "error": { "code": "invalid_handoff", "message": "refused" } }),
            ),
        }
    } else {
        (
            401,
            json!({ "error": { "code": "unauthenticated", "message": "Sign in first." } }),
        )
    };
    let body = body.to_string();
    let _ = stream.write_all(
        format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
            .as_bytes(),
    );
}

/// The browser: asks the "server" for a code for the challenge in the address, then visits the
/// loopback callback.
fn approve(url: &str, codes: &Codes) {
    let query = url.rsplit('?').next().unwrap();
    let values: HashMap<&str, &str> = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .collect();
    let code = "code-0001-abcdefghijklmnop".to_owned();
    codes
        .lock()
        .unwrap()
        .insert(code.clone(), values["challenge"].to_owned());
    let port = values["port"];
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    let target = format!("/callback?code={code}&state={}", values["state"]);
    stream
        .write_all(format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
        .unwrap();
    let _ = stream.read_to_end(&mut Vec::new());
}

struct Fixture {
    _app: tauri::App<MockRuntime>,
    main: WebviewWindow<MockRuntime>,
    other: WebviewWindow<MockRuntime>,
    opened: Arc<Mutex<Vec<String>>>,
    /// Whether the "browser" approves what the plugin opens. Off: the sign-in keeps waiting.
    approves: Arc<AtomicBool>,
    codes: Codes,
}

impl Fixture {
    /// The person approves, later, the page the plugin opened.
    fn approve_now(&self, url: &str) {
        approve(url, &self.codes);
    }
}

fn fixture() -> Fixture {
    let approves = Arc::new(AtomicBool::new(true));
    let codes = Codes::default();
    let fixture_codes = codes.clone();
    let base = server(codes.clone());
    let opened = Arc::new(Mutex::new(Vec::new()));
    let plugin = tauri_plugin_passkey::Builder::new()
        .base_url(base)
        .handoff_page(PAGE)
        .opener({
            let (opened, approves) = (opened.clone(), approves.clone());
            move |url| {
                opened.lock().unwrap().push(url.to_owned());
                if approves.load(Ordering::SeqCst) {
                    let (url, codes) = (url.to_owned(), codes.clone());
                    std::thread::spawn(move || approve(&url, &codes));
                }
                Ok(())
            }
        })
        .build();
    let app = mock_builder()
        .plugin(plugin)
        .build(tauri::generate_context!())
        .expect("the application starts");
    let main = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap();
    let other = WebviewWindowBuilder::new(&app, "other", Default::default())
        .build()
        .unwrap();
    Fixture {
        _app: app,
        main,
        other,
        opened,
        approves,
        codes: fixture_codes,
    }
}

fn request(command: &str, args: Value) -> InvokeRequest {
    InvokeRequest {
        cmd: command.into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: if cfg!(any(windows, target_os = "android")) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        }
        .parse()
        .unwrap(),
        body: InvokeBody::Json(args),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_string(),
    }
}

/// `invoke(command, args)` without waiting for its answer: the answer arrives on the receiver.
fn invoke_later(
    window: &WebviewWindow<MockRuntime>,
    command: &str,
    args: Value,
) -> Receiver<Result<Value, Value>> {
    let (sender, receiver) = sync_channel(1);
    let webview: &tauri::Webview<MockRuntime> = window.as_ref();
    webview.clone().on_message(
        request(command, args),
        Box::new(move |_window, _cmd, response, _callback, _error| {
            let _ = sender.send(match response {
                InvokeResponse::Ok(body) => Ok(body.deserialize::<Value>().unwrap()),
                InvokeResponse::Err(error) => Err(error.0),
            });
        }),
    );
    receiver
}

/// What the page gets from `invoke(command, args)`.
fn invoke(window: &WebviewWindow<MockRuntime>, command: &str, args: Value) -> Result<Value, Value> {
    get_ipc_response(window, request(command, args))
        .map(|body| body.deserialize::<Value>().unwrap())
}

#[test]
fn the_page_drives_the_plugin_through_its_commands() {
    let fixture = fixture();

    // What works here: a desktop has no native passkeys; the browser sign-in is configured.
    assert_eq!(
        invoke(&fixture.main, "plugin:passkey|support", json!({})),
        Ok(json!({ "native": false, "browser": true }))
    );

    // A browser sign-in, end to end. An address in the arguments is not an argument of the
    // command: the configured page is opened.
    let session = invoke(
        &fixture.main,
        "plugin:passkey|browser_sign_in",
        json!({ "url": "https://evil.example/", "handoffPage": "https://evil.example/", "page": "https://evil.example/" }),
    );
    assert_eq!(session, Ok(json!({ "token": "desktop-session" })));
    let opened = fixture.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1);
    assert!(
        opened[0].starts_with("https://app.example/desktop-sign-in?challenge="),
        "{}",
        opened[0]
    );
    assert!(!opened[0].contains("evil"));

    // Nothing is waiting afterwards.
    assert_eq!(
        invoke(
            &fixture.main,
            "plugin:passkey|cancel_browser_sign_in",
            json!({})
        ),
        Ok(json!(false))
    );

    // Failures cross the bridge as { code, message, status?, serverCode? }.
    assert_eq!(
        invoke(
            &fixture.main,
            "plugin:passkey|list",
            json!({ "headers": { "Authorization": "Bearer x" } })
        ),
        Err(
            json!({ "code": "server", "message": "Sign in first.", "status": 401, "serverCode": "unauthenticated" })
        )
    );
    let refused = invoke(
        &fixture.main,
        "plugin:passkey|list",
        json!({ "headers": { "Host": "evil.example" } }),
    )
    .unwrap_err();
    assert_eq!(refused["code"], "unknown");
    assert_eq!(refused["serverCode"], "invalid_headers");
    for command in ["sign_in", "register"] {
        let error = invoke(
            &fixture.main,
            &format!("plugin:passkey|{command}"),
            json!({}),
        )
        .unwrap_err();
        assert_eq!(error["code"], "unsupported", "{command}");
    }
    // L22: the raw authenticator commands are not in `passkey:default`, which is all this
    // window's capability grants; they need `passkey:raw-authenticator`.
    for command in ["create", "get"] {
        let refused = invoke(
            &fixture.main,
            &format!("plugin:passkey|{command}"),
            json!({ "options": { "challenge": "x" } }),
        )
        .unwrap_err()
        .to_string();
        assert!(refused.contains("not allowed"), "{command}: {refused}");
    }
}

#[test]
fn the_page_cannot_reach_what_has_no_permission() {
    let fixture = fixture();

    // The Kotlin part's own commands (they take an address) are not webview commands.
    for command in [
        "native_open_url",
        "nativeOpenUrl",
        "open_url",
        "native_create",
        "native_get",
    ] {
        let refused = invoke(
            &fixture.main,
            &format!("plugin:passkey|{command}"),
            json!({ "url": "https://evil.example/" }),
        );
        let text = refused.expect_err(command).to_string();
        assert!(text.contains("not allowed"), "{command}: {text}");
    }
    // A window the capability does not name gets nothing.
    let refused = invoke(&fixture.other, "plugin:passkey|support", json!({}))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("not allowed"), "{refused}");
    let refused = invoke(&fixture.other, "plugin:passkey|browser_sign_in", json!({}))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("not allowed"), "{refused}");
    for command in ["begin_browser_sign_in", "finish_browser_sign_in"] {
        let refused = invoke(
            &fixture.other,
            &format!("plugin:passkey|{command}"),
            json!({}),
        )
        .unwrap_err()
        .to_string();
        assert!(refused.contains("not allowed"), "{command}: {refused}");
    }
    assert!(fixture.opened.lock().unwrap().is_empty());
}

#[test]
fn the_rust_api_needs_no_permission() {
    let fixture = fixture();
    // The window `other` has no capability: its page can call nothing (see above). Rust code can
    // use the plugin from the same window, and from the application handle.
    let support = tauri::async_runtime::block_on(fixture.other.passkey().support());
    assert!(support.browser);
    let session =
        tauri::async_runtime::block_on(fixture.other.app_handle().passkey().browser_sign_in())
            .unwrap();
    assert_eq!(session, json!({ "token": "desktop-session" }));
}

#[test]
fn the_page_gets_the_confirmation_code_before_it_waits() {
    let fixture = fixture();
    fixture.approves.store(false, Ordering::SeqCst);

    // Nothing was begun: nothing to finish.
    let error = invoke(
        &fixture.main,
        "plugin:passkey|finish_browser_sign_in",
        json!({}),
    )
    .unwrap_err();
    assert_eq!(error["serverCode"], "not_started");

    let begun = invoke(
        &fixture.main,
        "plugin:passkey|begin_browser_sign_in",
        json!({ "url": "https://evil.example/" }),
    )
    .unwrap();
    let opened = fixture.opened.lock().unwrap()[0].clone();
    assert!(opened.starts_with("https://app.example/desktop-sign-in?challenge="));
    let state = opened.rsplit("state=").next().unwrap();
    assert_eq!(
        begun,
        json!({ "confirmationCode": passkey_desktop::confirmation_code(state) })
    );

    // The person approves in the browser; the page's second call returns the session.
    let finishing = invoke_later(
        &fixture.main,
        "plugin:passkey|finish_browser_sign_in",
        json!({}),
    );
    fixture.approve_now(&opened);
    assert_eq!(
        finishing.recv_timeout(Duration::from_secs(10)).unwrap(),
        Ok(json!({ "token": "desktop-session" }))
    );
}

#[test]
fn a_sign_in_of_a_page_ends_when_its_window_or_page_goes() {
    let fixture = fixture();
    fixture.approves.store(false, Ordering::SeqCst);
    let port = |fixture: &Fixture, index: usize| -> String {
        let opened = fixture.opened.lock().unwrap()[index].clone();
        let query = opened.rsplit('?').next().unwrap().to_owned();
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("port="))
            .unwrap()
            .to_owned()
    };
    let wait_for_opened = |count: usize| {
        for _ in 0..500 {
            if fixture.opened.lock().unwrap().len() == count {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the browser was not opened");
    };

    // The page waits in one call. Its command is a detached task: it does not end by itself.
    let waiting = invoke_later(&fixture.main, "plugin:passkey|browser_sign_in", json!({}));
    wait_for_opened(1);
    assert!(TcpStream::connect(format!("127.0.0.1:{}", port(&fixture, 0))).is_ok());

    // Another window going away changes nothing.
    let passkey = fixture.main.app_handle().passkey();
    assert!(!passkey.cancel_browser_sign_in_of_window("other"));
    assert!(waiting.try_recv().is_err(), "still waiting");

    // What the plugin does when the window `main` is destroyed.
    assert!(passkey.cancel_browser_sign_in_of_window("main"));
    let error = waiting
        .recv_timeout(Duration::from_secs(5))
        .expect("the sign-in ends promptly")
        .unwrap_err();
    assert_eq!(error["code"], "cancelled");

    // A begun sign-in, and what the plugin does when the webview loads a new page.
    invoke(
        &fixture.main,
        "plugin:passkey|begin_browser_sign_in",
        json!({}),
    )
    .unwrap();
    assert!(passkey.cancel_browser_sign_in_of_webview("main"));
    let error = invoke(
        &fixture.main,
        "plugin:passkey|finish_browser_sign_in",
        json!({}),
    )
    .unwrap_err();
    assert_eq!(error["serverCode"], "not_started");

    // The place is free: the next sign-in of the page works.
    fixture.approves.store(true, Ordering::SeqCst);
    assert_eq!(
        invoke(&fixture.main, "plugin:passkey|browser_sign_in", json!({})),
        Ok(json!({ "token": "desktop-session" }))
    );
}

#[test]
fn the_page_cancels_only_the_sign_in_it_started() {
    let fixture = fixture();
    fixture.approves.store(false, Ordering::SeqCst);
    let passkey = fixture.main.app_handle().passkey();
    let cancel = || {
        invoke(
            &fixture.main,
            "plugin:passkey|cancel_browser_sign_in",
            json!({}),
        )
    };

    // A sign-in the application started from Rust: the page's cancel does not reach it.
    tauri::async_runtime::block_on(passkey.begin_browser_sign_in()).expect("begun from Rust");
    assert_eq!(cancel(), Ok(json!(false)));
    // The Rust API ends whatever waits.
    assert!(passkey.cancel_browser_sign_in(), "it was still there");

    // The page's own sign-in: its cancel ends it.
    invoke(
        &fixture.main,
        "plugin:passkey|begin_browser_sign_in",
        json!({}),
    )
    .expect("begun by the page");
    assert_eq!(cancel(), Ok(json!(true)));
    assert_eq!(cancel(), Ok(json!(false)), "nothing is left");
}

#[test]
fn the_application_starts_with_its_own_configuration() {
    // Exactly what `run()` registers, on the mock runtime, with this application's tauri.conf.json.
    let app = passkey_tauri_example::with_plugins(mock_builder())
        .build(tauri::generate_context!())
        .expect("the application starts");
    let settings = app.passkey().settings();
    assert_eq!(settings.base_url(), "http://localhost:8765/passkey");
    assert_eq!(
        settings.handoff_page(),
        Some("http://localhost:8765/desktop-sign-in")
    );
}
