//! Desktop side of the passkey sign-in handoff.
//!
//! A passkey is bound to a web domain (the relying-party ID). The webview of a desktop app does not
//! run on that domain, so it cannot use the passkey itself. The app therefore signs in through the
//! **system browser** (RFC 8252, "OAuth 2.0 for Native Apps") and receives the result on a loopback
//! address, protected with PKCE (RFC 7636):
//!
//! 1. [`Handoff::start`] creates a `state` and a `code_verifier` (32 random bytes each, base64url),
//!    derives the S256 challenge and listens on `127.0.0.1` on a random port. Never `localhost`,
//!    never `0.0.0.0`, never IPv6.
//! 2. The app opens [`Handoff::authorize_url`] in the system browser. On that page (served from the
//!    real domain) the user signs in with the passkey and approves the handoff. The server stores a
//!    single-use code bound to the challenge and sends the browser to
//!    `http://127.0.0.1:<port>/callback?code=…&state=…` (or `error=denied`).
//! 3. [`Handoff::wait`] accepts exactly one valid callback and returns a [`HandoffGrant`]. A
//!    request without the right `state` is answered with an error page and ignored; after
//!    [`MAX_IGNORED_REQUESTS`] of them the handoff ends.
//! 4. The app posts `code` and `code_verifier` to the server's exchange endpoint with its own HTTP
//!    client and receives its session.
//!
//! **Confirmation code.** [`Handoff::confirmation_code`] gives a short code derived from `state`
//! (see [`confirmation_code`]). The app shows it while it waits and the browser page shows the same
//! code (computed from the `state` in its address), so the person can see that the page belongs to
//! the sign-in this app started.
//!
//! This crate does not open the browser and does not talk to the server: both are the app's choice
//! (for example the Tauri opener plugin and the app's own HTTP client with its TLS settings).

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

/// Largest request head the listener reads. A callback is a single short GET.
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// How long one connection may take to deliver its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest single blocking read on a connection: after each one the cancel flag and the deadline
/// of the handoff are looked at, so a connection that sends nothing cannot hold up either.
const READ_SLICE: Duration = Duration::from_millis(100);
/// Pause between two looks at the listener while waiting.
const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// How many requests **on the callback path** with a wrong or missing `state` one handoff
/// answers with an error page and ignores. The next one ends the handoff with
/// [`HandoffError::InvalidCallback`]. Requests elsewhere (another path, method or `Host`, a
/// silent connection) are answered with `404` and do not count.
pub const MAX_IGNORED_REQUESTS: usize = 32;
/// How many connections one handoff reads at the same time; one more is closed unread. A browser
/// needs one.
pub const MAX_OPEN_CONNECTIONS: usize = 8;
/// How many connections one handoff accepts in all, whatever they send, so that its work stays
/// bounded. The next one ends the handoff with [`HandoffError::InvalidCallback`].
pub const MAX_CONNECTIONS: usize = 1024;

/// Prefix of the text that is hashed for the confirmation code (domain separation).
const CODE_PREFIX: &str = "passkey-handoff-code-v1:";
/// The 32 characters of a confirmation code: no `0`, `1`, `I` or `O`.
const CODE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// Why a handoff did not produce a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffError {
    /// The loopback listener could not be opened, or random bytes were unavailable.
    Setup(String),
    /// No valid callback arrived before the timeout.
    TimedOut,
    /// The app cancelled the handoff through a [`CancelHandle`].
    Cancelled,
    /// The user declined on the browser page.
    Denied,
    /// A callback with the right `state` held malformed parameters, more than
    /// [`MAX_IGNORED_REQUESTS`] callbacks arrived with a wrong or missing `state`, or more than
    /// [`MAX_CONNECTIONS`] connections arrived in all. The handoff ends; nothing is exchanged.
    /// Whoever caused it learned nothing and cannot sign in: the app can simply start again.
    InvalidCallback,
}

impl fmt::Display for HandoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(reason) => write!(f, "the sign-in handoff could not start: {reason}"),
            Self::TimedOut => f.write_str("the sign-in handoff timed out"),
            Self::Cancelled => f.write_str("the sign-in handoff was cancelled"),
            Self::Denied => f.write_str("the sign-in was declined in the browser"),
            Self::InvalidCallback => {
                f.write_str("the sign-in handoff received invalid callbacks and was stopped; start the sign-in again")
            }
        }
    }
}

impl std::error::Error for HandoffError {}

/// Settings of one handoff.
#[derive(Debug, Clone)]
pub struct HandoffConfig {
    /// Path of the loopback callback. Must match the server's setting. Default `/callback`.
    /// It starts with `/` and holds only ASCII letters, digits, `/`, `_` and `-`: the rule of the
    /// server and of the browser clients, which build the decline address from it.
    pub callback_path: String,
    /// How long [`Handoff::wait`] waits for the callback. Default five minutes.
    pub timeout: Duration,
    /// Title of the page the browser shows after the callback. Default `Sign-in`.
    pub page_title: String,
    /// Language of that page, as a BCP 47 tag (`lang` of the `html` element, WCAG 3.1.1).
    /// Default `en`, the language of the default texts. Set it together with the texts. It must
    /// pass [`is_page_lang`]; [`Handoff::start`] refuses anything else.
    pub page_lang: String,
    /// Text of the page the browser shows after a successful callback.
    pub success_text: String,
    /// Text of the page the browser shows when no more specific text is set: after a decline
    /// (without [`denied_text`](Self::denied_text)) and after a request that is not a valid
    /// answer (without [`invalid_text`](Self::invalid_text)).
    pub failure_text: String,
    /// Text after the person declined on the browser page. `None` (the default): `failure_text`.
    pub denied_text: Option<String>,
    /// Text for a request that is not a valid answer of this handoff: a wrong path or host, a
    /// wrong, missing or repeated `state` (for example a link of an earlier, expired sign-in),
    /// malformed parameters. `None` (the default): `failure_text`.
    pub invalid_text: Option<String>,
    /// An extra sentence, shown as a second paragraph after a successful callback only, for
    /// example "You have been signed out in this browser again." `None` (the default): none.
    pub success_note: Option<String>,
}

/// All configured text is plain text: it is HTML-escaped before it goes into the page.
impl HandoffConfig {
    fn denied(&self) -> &str {
        self.denied_text.as_deref().unwrap_or(&self.failure_text)
    }

    fn invalid(&self) -> &str {
        self.invalid_text.as_deref().unwrap_or(&self.failure_text)
    }
}

impl Default for HandoffConfig {
    fn default() -> Self {
        Self {
            callback_path: "/callback".to_owned(),
            timeout: Duration::from_secs(300),
            page_title: "Sign-in".to_owned(),
            page_lang: "en".to_owned(),
            success_text: "Signed in. You can close this tab and return to the app.".to_owned(),
            failure_text: "Sign-in did not complete. Return to the app and try again.".to_owned(),
            denied_text: None,
            invalid_text: None,
            success_note: None,
        }
    }
}

/// What the app exchanges at the server for a session. Both values are secrets until exchanged;
/// both are overwritten with zeros when the grant is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct HandoffGrant {
    /// Single-use code from the server.
    pub code: String,
    /// PKCE verifier that proves this app started the handoff.
    pub code_verifier: String,
}

impl HandoffGrant {
    /// Overwrites both values with zeros; they are empty afterwards.
    fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.code.zeroize();
        self.code_verifier.zeroize();
    }
}

impl Drop for HandoffGrant {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for HandoffGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandoffGrant { code: <redacted>, code_verifier: <redacted> }")
    }
}

/// Cancels a waiting [`Handoff`] from another thread.
#[derive(Debug, Clone)]
pub struct CancelHandle(Arc<AtomicBool>);

impl CancelHandle {
    /// Makes [`Handoff::wait`] return [`HandoffError::Cancelled`].
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// One sign-in handoff: an open loopback listener with its `state` and PKCE pair.
pub struct Handoff {
    listener: TcpListener,
    port: u16,
    state: String,
    code_verifier: String,
    code_challenge: String,
    config: HandoffConfig,
    cancelled: Arc<AtomicBool>,
}

impl fmt::Debug for Handoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handoff")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Handoff {
    /// Opens the loopback listener and creates the `state` and the PKCE pair.
    pub fn start(config: HandoffConfig) -> Result<Self, HandoffError> {
        if !is_callback_path(&config.callback_path) {
            return Err(HandoffError::Setup(
                "the callback path must start with '/' and hold only letters, digits, '/', '_' and '-'"
                    .to_owned(),
            ));
        }
        if !is_page_lang(&config.page_lang) {
            return Err(HandoffError::Setup(
                "the page language must be a language tag such as 'en' or 'nl-NL': subtags of 1 to 8 ASCII letters or digits joined by '-', the first of 2 to 8 letters"
                    .to_owned(),
            ));
        }
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|e| HandoffError::Setup(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| HandoffError::Setup(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| HandoffError::Setup(e.to_string()))?
            .port();
        let state = random_token()?;
        let code_verifier = random_token()?;
        let code_challenge = challenge_for(&code_verifier);
        Ok(Self {
            listener,
            port,
            state,
            code_verifier,
            code_challenge,
            config,
            cancelled: Arc::new(AtomicBool::new(false)),
        })
    }

    /// The loopback port the server must redirect to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The S256 challenge the server binds the code to.
    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    /// The query the browser page needs: `challenge`, `port` and `state` (all URL-safe).
    pub fn query(&self) -> String {
        format!(
            "challenge={}&port={}&state={}",
            self.code_challenge, self.port, self.state
        )
    }

    /// `page_url` with [`Handoff::query`] appended. The parameters go at the end of the string,
    /// behind `?` or `&`, so both `https://app.example/desktop-sign-in` and a hash route such as
    /// `https://app.example/#/desktop-sign-in` work.
    pub fn authorize_url(&self, page_url: &str) -> String {
        let last_part = page_url.rsplit('#').next().unwrap_or(page_url);
        let separator = if last_part.contains('?') { '&' } else { '?' };
        format!("{page_url}{separator}{}", self.query())
    }

    /// The confirmation code of this handoff (see [`confirmation_code`]), for example
    /// `6W58-LQ43`. Available as soon as the handoff exists: show it while [`Handoff::wait`]
    /// runs. It does not reveal `state`.
    pub fn confirmation_code(&self) -> String {
        confirmation_code(&self.state)
    }

    /// A handle that cancels [`Handoff::wait`] from another thread.
    pub fn cancel_handle(&self) -> CancelHandle {
        CancelHandle(Arc::clone(&self.cancelled))
    }

    /// Waits for the callback. Blocks until a valid callback, a decline, an invalid callback, a
    /// cancel or the timeout. The listener closes when this returns, so after the one accepted
    /// answer (a code or a decline) nothing else is accepted.
    ///
    /// A request that is not the valid answer gets an error page and is ignored, and waiting
    /// continues: a connection that is not a `GET` on the callback path with
    /// `Host: 127.0.0.1:<port>` (`404`), and a callback whose `state` is missing, repeated or
    /// different (`400`). Another program on the machine therefore cannot end the handoff with
    /// one request. Only the second kind counts: at most [`MAX_IGNORED_REQUESTS`] of them are
    /// ignored, and the next one ends the handoff with [`HandoffError::InvalidCallback`]. A
    /// callback with the right `state` and malformed parameters ends it at once.
    ///
    /// Each connection is read on a thread of its own, at most [`MAX_OPEN_CONNECTIONS`] at a
    /// time (one more is closed unread), so a connection that sends nothing does not delay the
    /// browser's answer. After [`MAX_CONNECTIONS`] connections in all the handoff ends with
    /// [`HandoffError::InvalidCallback`].
    pub fn wait(self) -> Result<HandoffGrant, HandoffError> {
        let deadline = Instant::now() + self.config.timeout;
        // Each connection delivers its request head on a thread of its own, so one that sends
        // nothing cannot hold up the browser's answer. `stop` ends those threads when this
        // function returns, whatever the outcome.
        let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
        let reading = Arc::new(AtomicUsize::new(0));
        let (heads, arrived) = mpsc::channel::<(TcpStream, Option<String>)>();
        let (mut wrong_states, mut connections) = (0usize, 0usize);
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(HandoffError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(HandoffError::TimedOut);
            }
            let mut idle = true;
            if let Ok((stream, _)) = self.listener.accept() {
                idle = false;
                connections += 1;
                if connections > MAX_CONNECTIONS {
                    return Err(HandoffError::InvalidCallback);
                }
                // More open connections than a browser ever makes: this one is closed unread.
                if reading.load(Ordering::SeqCst) < MAX_OPEN_CONNECTIONS {
                    reading.fetch_add(1, Ordering::SeqCst);
                    let (stop, busy, heads) =
                        (Arc::clone(&stop.0), Arc::clone(&reading), heads.clone());
                    let spawned = std::thread::Builder::new()
                        .name("passkey-handoff".into())
                        .spawn(move || {
                            let mut stream = stream;
                            let head = read_head(&mut stream, &stop, deadline);
                            busy.fetch_sub(1, Ordering::SeqCst);
                            let _ = heads.send((stream, head));
                        });
                    if spawned.is_err() {
                        reading.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }
            // Without a new connection, wait a moment for a request head instead of spinning.
            let mut next = if idle {
                arrived.recv_timeout(POLL_INTERVAL).ok()
            } else {
                arrived.try_recv().ok()
            };
            while let Some((mut stream, head)) = next.take() {
                let verdict = head
                    .map(|head| judge(&head, &self.config.callback_path, &self.state, self.port))
                    .unwrap_or(Verdict::Ignore);
                let config = &self.config;
                match verdict {
                    // Not on the callback: answered, and not counted against this handoff.
                    Verdict::Ignore => {
                        respond(&mut stream, "404 Not Found", config, config.invalid(), None)
                    }
                    Verdict::WrongState => {
                        respond(
                            &mut stream,
                            "400 Bad Request",
                            config,
                            config.invalid(),
                            None,
                        );
                        wrong_states += 1;
                        if wrong_states > MAX_IGNORED_REQUESTS {
                            return Err(HandoffError::InvalidCallback);
                        }
                    }
                    Verdict::Code(code) => {
                        respond(
                            &mut stream,
                            "200 OK",
                            config,
                            &config.success_text,
                            config.success_note.as_deref(),
                        );
                        return Ok(HandoffGrant {
                            code,
                            code_verifier: self.code_verifier,
                        });
                    }
                    Verdict::Denied => {
                        respond(&mut stream, "200 OK", config, config.denied(), None);
                        return Err(HandoffError::Denied);
                    }
                    Verdict::Invalid => {
                        respond(
                            &mut stream,
                            "400 Bad Request",
                            config,
                            config.invalid(),
                            None,
                        );
                        return Err(HandoffError::InvalidCallback);
                    }
                }
                next = arrived.try_recv().ok();
            }
        }
    }
}

/// Sets its flag when dropped: the reading threads of a handoff stop with it.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// 32 random bytes as base64url without padding (43 characters).
fn random_token() -> Result<String, HandoffError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| HandoffError::Setup(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The S256 challenge of RFC 7636 §4.2: `BASE64URL(SHA256(ASCII(code_verifier)))`.
pub fn challenge_for(code_verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()))
}

/// The confirmation code of a handoff, derived from its `state` with a one-way function:
///
/// 1. `digest = SHA-256("passkey-handoff-code-v1:" || state)` (the bytes of the UTF-8 text);
/// 2. the first 40 bits of `digest`, most significant first, in eight groups of five bits;
/// 3. each group is one character of `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (no `0`, `1`, `I`, `O`);
/// 4. written as two groups of four with a hyphen: `6W58-LQ43`.
///
/// The JavaScript function `handoffConfirmationCode` gives the same code for the same `state`
/// (`docs/protocol.md`, *Confirmation code*). The code is for a person to compare, not a secret
/// and not a proof: 40 bits of a hash say nothing usable about the 256 random bits of `state`.
pub fn confirmation_code(state: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CODE_PREFIX.as_bytes());
    hasher.update(state.as_bytes());
    let digest = hasher.finalize();
    let bits = digest[..5]
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let mut code = String::with_capacity(9);
    for group in 0..8 {
        if group == 4 {
            code.push('-');
        }
        let index = (bits >> (35 - 5 * group)) & 0x1f;
        code.push(char::from(CODE_ALPHABET[index as usize]));
    }
    code
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Not our callback: answer with an error page and keep waiting.
    Ignore,
    /// The callback path, but without the one right `state`: whoever sent it does not know this
    /// handoff. Answer with an error page and keep waiting.
    WrongState,
    Code(String),
    Denied,
    /// The right `state` with parameters that are not a code or a decline: the handoff ends.
    Invalid,
}

/// The callback path rule of the server (`HandoffServer`) and of the browser clients.
fn is_callback_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
}

/// Whether `tag` has the shape of a BCP 47 language tag: at most 35 characters, subtags of 1 to 8
/// ASCII letters or digits joined by `-`, the first of 2 to 8 letters. It does not check the
/// registry; it guarantees that the tag cannot break out of the `lang` attribute.
pub fn is_page_lang(tag: &str) -> bool {
    let mut subtags = tag.split('-');
    let first_ok = subtags
        .next()
        .is_some_and(|s| (2..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic()));
    tag.len() <= 35
        && first_ok
        && subtags
            .all(|s| (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Reads one request head. Gives up after [`HEAD_TIMEOUT`], at the deadline of the handoff and
/// as soon as the handoff is cancelled: it never blocks longer than [`READ_SLICE`] at a time.
fn read_head(stream: &mut TcpStream, cancelled: &AtomicBool, deadline: Instant) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(READ_SLICE)).ok()?;
    stream.set_write_timeout(Some(HEAD_TIMEOUT)).ok()?;
    let started = Instant::now();
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if head.len() >= MAX_HEAD_BYTES
            || started.elapsed() >= HEAD_TIMEOUT
            || Instant::now() >= deadline
            || cancelled.load(Ordering::SeqCst)
        {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            // The slice ran out without data: look at the limits again.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    String::from_utf8(head).ok()
}

fn judge(head: &str, callback_path: &str, state: &str, port: u16) -> Verdict {
    let mut lines = head.split("\r\n");
    let mut request = lines.next().unwrap_or("").split(' ');
    let (Some("GET"), Some(target), Some(version), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        return Verdict::Ignore;
    };
    if !version.starts_with("HTTP/1.") {
        return Verdict::Ignore;
    }
    let expected_host = format!("127.0.0.1:{port}");
    let hosts: Vec<&str> = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim())
        .collect();
    if hosts.len() != 1 || hosts[0] != expected_host {
        return Verdict::Ignore;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != callback_path {
        return Verdict::Ignore;
    }

    // First only `state`: a request without exactly one `state` equal to ours is not an answer
    // to this handoff, whatever else it holds.
    let pairs: Vec<(&str, &str)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .collect();
    let mut states = pairs.iter().filter(|(name, _)| *name == "state");
    match (states.next(), states.next()) {
        (Some((_, given)), None) if constant_time_eq(given, state) => {}
        _ => return Verdict::WrongState,
    }

    let (mut code, mut error) = (None, None);
    for (name, value) in pairs {
        let slot = match name {
            "code" => &mut code,
            "error" => &mut error,
            "state" => continue,
            _ => return Verdict::Invalid,
        };
        if slot.replace(value).is_some() {
            return Verdict::Invalid;
        }
    }
    match (code, error) {
        (None, Some("denied")) => Verdict::Denied,
        (Some(code), None) if is_code(code) => Verdict::Code(code.to_owned()),
        _ => Verdict::Invalid,
    }
}

/// A code is base64url text of a sane length; nothing that needs URL decoding.
fn is_code(code: &str) -> bool {
    (16..=512).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The page the browser shows. Every configured text is escaped; the page follows the system
/// theme (`color-scheme: light dark`), names its language and loads nothing. The texts stand in a
/// `main` landmark; there is no visible heading, so no configured text changes its role.
fn page(config: &HandoffConfig, text: &str, note: Option<&str>) -> String {
    let title = escape_html(&config.page_title);
    // Checked by `Handoff::start`; escaped as well, so the page stays sound if that ever changes.
    let lang = escape_html(&config.page_lang);
    let text = escape_html(text);
    let note = note
        .map(|note| format!("<p>{}</p>", escape_html(note)))
        .unwrap_or_default();
    format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <meta name=\"color-scheme\" content=\"light dark\"><title>{title}</title></head>\
         <body style=\"color-scheme:light dark;font-family:system-ui,sans-serif;margin:3rem\"><main><p>{text}</p>{note}</main></body></html>"
    )
}

fn respond(
    stream: &mut TcpStream,
    status: &str,
    config: &HandoffConfig,
    text: &str,
    note: Option<&str>,
) {
    let body = page(config, text, note);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests;
