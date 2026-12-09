//! The plugin through Tauri's real IPC and access control, with the mock runtime: the commands a
//! webview may call, what it gets back, and what it cannot reach.
//!
//! The capability of this application (`capabilities/default.json`) gives the window `main` the
//! permission `passkey:default`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};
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
}

fn fixture() -> Fixture {
    let codes = Codes::default();
    let base = server(codes.clone());
    let opened = Arc::new(Mutex::new(Vec::new()));
    let plugin = tauri_plugin_passkey::Builder::new()
        .base_url(base)
        .handoff_page(PAGE)
        .opener({
            let opened = opened.clone();
            move |url| {
                opened.lock().unwrap().push(url.to_owned());
                let (url, codes) = (url.to_owned(), codes.clone());
                std::thread::spawn(move || approve(&url, &codes));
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
    }
}

/// What the page gets from `invoke(command, args)`.
fn invoke(window: &WebviewWindow<MockRuntime>, command: &str, args: Value) -> Result<Value, Value> {
    get_ipc_response(
        window,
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
        },
    )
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
    for command in ["create", "get"] {
        let error = invoke(
            &fixture.main,
            &format!("plugin:passkey|{command}"),
            json!({ "options": { "challenge": "x" } }),
        )
        .unwrap_err();
        assert_eq!(error["code"], "unsupported", "{command}");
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
        assert!(
            text.contains("not allowed") || text.contains("not found"),
            "{command}: {text}"
        );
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
    assert!(fixture.opened.lock().unwrap().is_empty());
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
