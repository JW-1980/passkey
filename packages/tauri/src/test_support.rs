//! Test doubles: a local HTTP server that speaks the parts of the contract the plugin uses, and a
//! "browser" that visits the loopback callback the way the handoff page would.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use passkey_desktop::challenge_for;
use serde_json::{json, Value};

/// One request the server received.
#[derive(Debug, Clone)]
pub(crate) struct Recorded {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Recorded {
    /// All values of a header, by case-insensitive name.
    pub fn header(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

/// What the fake server knows: issued handoff codes with the PKCE challenge they are bound to.
#[derive(Default)]
pub(crate) struct Book {
    codes: Mutex<HashMap<String, String>>,
    counter: Mutex<u32>,
}

impl Book {
    /// What `handoff/authorize` does on the real server: a single-use code bound to the challenge.
    pub fn authorize(&self, challenge: &str) -> String {
        let mut counter = self.counter.lock().unwrap();
        *counter += 1;
        let code = format!("code-{:04}-abcdefghijklmnop", *counter);
        self.codes
            .lock()
            .unwrap()
            .insert(code.clone(), challenge.to_owned());
        code
    }

    /// What `handoff/exchange` does: single-use, and the verifier must match the challenge.
    fn exchange(&self, code: &str, verifier: &str) -> bool {
        match self.codes.lock().unwrap().remove(code) {
            Some(challenge) => challenge_for(verifier) == challenge,
            None => false,
        }
    }
}

type Handler = dyn Fn(&Recorded) -> Option<(u16, String)> + Send + Sync;

/// A local server under `http://127.0.0.1:<port>/passkey`.
pub(crate) struct FakeServer {
    pub base: String,
    pub book: Arc<Book>,
    requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    address: SocketAddr,
}

impl FakeServer {
    /// The standard contract answers.
    pub fn start() -> Self {
        Self::start_with(|_| None)
    }

    /// `overrides` may answer a request itself (status, body); `None` gives the standard answer.
    pub fn start_with(
        overrides: impl Fn(&Recorded) -> Option<(u16, String)> + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let address = listener.local_addr().unwrap();
        let book = Arc::new(Book::default());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let overrides: Arc<Handler> = Arc::new(overrides);
        {
            let (book, requests, stop) = (book.clone(), requests.clone(), stop.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let (book, requests, overrides) =
                        (book.clone(), requests.clone(), overrides.clone());
                    std::thread::spawn(move || serve(stream, &book, &requests, &*overrides));
                }
            });
        }
        Self {
            base: format!("http://127.0.0.1:{}/passkey", address.port()),
            book,
            requests,
            stop,
            address,
        }
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }

    /// The requests on one path (below the base).
    pub fn requests_to(&self, path: &str) -> Vec<Recorded> {
        let full = format!("/passkey{path}");
        self.requests()
            .into_iter()
            .filter(|r| r.path == full)
            .collect()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
    }
}

pub(crate) fn summary(id: &str, name: &str) -> Value {
    json!({ "id": id, "name": name, "createdAt": "2026-12-09T10:00:00Z", "lastUsedAt": null,
            "synced": true, "transports": ["internal", "hybrid"] })
}

fn standard(request: &Recorded, book: &Book) -> (u16, String) {
    let error = |status: u16, code: &str| {
        (
            status,
            json!({ "error": { "code": code, "message": format!("refused: {code}") } }).to_string(),
        )
    };
    let signed_in = request.header("authorization") == ["Bearer app-token"];
    let path = request.path.strip_prefix("/passkey").unwrap_or("");
    match (request.method.as_str(), path) {
        ("POST", "/handoff/exchange") => {
            let body = request.json();
            let code = body["code"].as_str().unwrap_or("");
            let verifier = body["code_verifier"].as_str().unwrap_or("");
            if book.exchange(code, verifier) {
                (200, json!({ "token": "session-token-1", "user": 7 }).to_string())
            } else {
                error(400, "invalid_handoff")
            }
        }
        ("POST", "/login/options") => (
            200,
            json!({ "ceremony": "ceremony-login", "publicKey": { "challenge": "Y2hhbGxlbmdl", "rpId": "app.example" } })
                .to_string(),
        ),
        ("POST", "/login/verify") => {
            let body = request.json();
            if body["ceremony"] == "ceremony-login" && body["credential"]["id"] == "cred-1" {
                (200, json!({ "token": "passkey-session", "user": 7 }).to_string())
            } else {
                error(401, "invalid_passkey")
            }
        }
        (_, _) if !signed_in => error(401, "unauthenticated"),
        ("POST", "/register/options") => (
            200,
            json!({ "ceremony": "ceremony-register", "publicKey": { "challenge": "Y2hhbGxlbmdl", "rp": { "name": "App" } } })
                .to_string(),
        ),
        ("POST", "/register/verify") => {
            let body = request.json();
            let name = body["name"].as_str().unwrap_or("Passkey");
            (201, json!({ "passkey": summary("cred-1", name) }).to_string())
        }
        ("GET", "/passkeys") | ("GET", "/passkeys?purpose=hub") => (
            200,
            json!({ "passkeys": [summary("cred-1", "Laptop")] }).to_string(),
        ),
        ("PATCH", "/passkeys/cred-1") => {
            let name = request.json()["name"].as_str().unwrap_or("").to_owned();
            (200, json!({ "passkey": summary("cred-1", &name) }).to_string())
        }
        ("DELETE", "/passkeys/cred-1") => (204, String::new()),
        _ => error(404, "not_found"),
    }
}

fn serve(mut stream: TcpStream, book: &Book, requests: &Mutex<Vec<Recorded>>, overrides: &Handler) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(position) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break position + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("").to_owned();
    let path = first.next().unwrap_or("").to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0);
    while bytes.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    }
    let recorded = Recorded {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&bytes[head_end..head_end + length]).into_owned(),
    };
    requests.lock().unwrap().push(recorded.clone());
    let (status, body) = overrides(&recorded).unwrap_or_else(|| standard(&recorded, book));
    // For a redirect the "body" of the answer is its Location.
    let response = if (300..400).contains(&status) {
        format!("HTTP/1.1 {status} X\r\nLocation: {body}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// The handoff parameters in an address the plugin opened.
#[derive(Debug, Clone)]
pub(crate) struct Opened {
    pub url: String,
    pub challenge: String,
    pub port: u16,
    pub state: String,
}

impl Opened {
    pub fn parse(url: &str) -> Self {
        let query = url.rsplit(['?']).next().unwrap_or("");
        let mut values: HashMap<&str, &str> = HashMap::new();
        for pair in query.split('&') {
            if let Some((name, value)) = pair.split_once('=') {
                values.insert(name, value);
            }
        }
        Self {
            url: url.to_owned(),
            challenge: values.get("challenge").unwrap_or(&"").to_string(),
            port: values.get("port").and_then(|p| p.parse().ok()).unwrap_or(0),
            state: values.get("state").unwrap_or(&"").to_string(),
        }
    }
}

/// What the person (or something else on the machine) does in the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Visit {
    /// Signs in and approves: the page asks the server for a code and goes to the callback.
    Approve,
    /// Declines on the page.
    Deny,
    /// A callback with a code but another `state`.
    WrongState,
    /// A callback with a code the server never issued for this challenge.
    ForeignCode,
}

/// Requests `http://127.0.0.1:<port><target>` and returns the status line.
pub(crate) fn loopback_get(port: u16, target: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream
        .write_all(format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())?;
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    Ok(answer.lines().next().unwrap_or("").to_owned())
}

/// Plays the browser for one opened address. Returns the status line of the loopback answer.
pub(crate) fn visit(opened: &Opened, book: &Book, what: Visit) -> std::io::Result<String> {
    let target = match what {
        Visit::Approve => format!(
            "/callback?code={}&state={}",
            book.authorize(&opened.challenge),
            opened.state
        ),
        Visit::Deny => format!("/callback?error=denied&state={}", opened.state),
        Visit::WrongState => format!(
            "/callback?code={}&state={}",
            book.authorize(&opened.challenge),
            "A".repeat(43)
        ),
        Visit::ForeignCode => format!(
            "/callback?code={}&state={}",
            book.authorize("another-apps-challenge"),
            opened.state
        ),
    };
    loopback_get(opened.port, &target)
}

/// Whether something still listens on the loopback port.
pub(crate) fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_millis(500),
    )
    .is_ok()
}

/// Waits until `condition` holds, for at most five seconds.
pub(crate) async fn eventually(mut condition: impl FnMut() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the condition did not hold within five seconds");
}
