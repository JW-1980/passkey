//! The browser page's side of the desktop handoff: reading the app's request from the page
//! address, and the address that tells the app the person declined. The counterpart of
//! `readHandoffRequest` and `handoffDeniedUrl` of the JavaScript client, with the same rules as
//! the server (`docs/protocol.md`, *Desktop handoff*).

use crate::HandoffRequest;

/// Lowest port a handoff may name: the app listens on an unprivileged port.
const MIN_PORT: u16 = 1024;

/// 43 base64url characters: 32 random bytes, or an S256 challenge.
fn is_token(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The server's rule for the loopback path: `^/[A-Za-z0-9/_-]*$`.
fn is_callback_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
}

impl HandoffRequest {
    /// Reads the request from the address of the browser page: `challenge`, `port` and `state`,
    /// either in the query (`https://app.example/desktop-sign-in?challenge=…`) or behind a hash
    /// route (`https://app.example/#/desktop-sign-in?challenge=…`). The query wins when it holds
    /// a `challenge`.
    ///
    /// `None` when the address holds no valid request; the page must then show an error instead
    /// of asking the server for a code. Valid means: each of the three exactly once, `challenge`
    /// and `state` 43 base64url characters, `port` four or five digits from 1024 to 65535.
    ///
    /// The address must be absolute (start with a scheme) and hold no whitespace or control
    /// character. In a browser, pass `location.href`.
    pub fn from_address(address: &str) -> Option<Self> {
        if address.chars().any(|c| c.is_control() || c.is_whitespace()) || !has_scheme(address) {
            return None;
        }
        let (before_hash, hash) = match address.split_once('#') {
            Some((before, hash)) => (before, hash),
            None => (address, ""),
        };
        let query = before_hash.split_once('?').map_or("", |(_, query)| query);
        if pairs(query).any(|(name, _)| name == "challenge") {
            return Self::from_query(query);
        }
        Self::from_query(hash.split_once('?').map_or("", |(_, query)| query))
    }

    /// Reads the request from a query string (`challenge=…&port=…&state=…`, with or without a
    /// leading `?`), for example `location.search`. The rules of
    /// [`from_address`](Self::from_address) apply.
    pub fn from_query(query: &str) -> Option<Self> {
        let query = query.strip_prefix('?').unwrap_or(query);
        let (mut challenge, mut port, mut state) = (None, None, None);
        for (name, value) in pairs(query) {
            let slot = match name.as_str() {
                "challenge" => &mut challenge,
                "port" => &mut port,
                "state" => &mut state,
                // Other parameters belong to the page.
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return None;
            }
        }
        let (challenge, port, state) = (challenge?, port?, state?);
        if !(4..=5).contains(&port.len()) || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let request = Self {
            challenge,
            port: port.parse().ok()?,
            state,
        };
        request.is_valid().then_some(request)
    }

    /// Whether the request has the documented shape: `challenge` and `state` are 43 base64url
    /// characters and `port` is 1024 or higher. The server checks the same.
    pub fn is_valid(&self) -> bool {
        is_token(&self.challenge) && is_token(&self.state) && self.port >= MIN_PORT
    }

    /// The loopback address that tells the desktop app the person declined:
    /// `http://127.0.0.1:<port><callback_path>?error=denied&state=<state>`. `callback_path` is
    /// the server's `passkey.handoff.callback_path` (default `/callback`).
    ///
    /// `None` when the request is not [valid](Self::is_valid), or when `callback_path` is not a
    /// plain path (`/`, then only letters, digits, `/`, `_` and `-`, the server's own rule). So
    /// the address always points at `127.0.0.1` on the request's port: a path such as
    /// `@evil.example/` or `.evil.example/` cannot move it to another host.
    pub fn denied_url(&self, callback_path: &str) -> Option<String> {
        (self.is_valid() && is_callback_path(callback_path)).then(|| {
            format!(
                "http://127.0.0.1:{}{callback_path}?error=denied&state={}",
                self.port, self.state
            )
        })
    }

    /// The confirmation code of this handoff, for the page to show next to its question: the
    /// desktop app shows the same code while it waits. Derived from `state` as
    /// `docs/protocol.md` (*Confirmation code*) describes; the same value as
    /// `passkey_desktop::confirmation_code` and the JavaScript `handoffConfirmationCode`.
    #[cfg(feature = "handoff-code")]
    pub fn confirmation_code(&self) -> String {
        use sha2::{Digest, Sha256};
        const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        let mut hasher = Sha256::new();
        hasher.update(b"passkey-handoff-code-v1:");
        hasher.update(self.state.as_bytes());
        let digest = hasher.finalize();
        let bits = digest[..5]
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        let mut code = String::with_capacity(9);
        for group in 0..8 {
            if group == 4 {
                code.push('-');
            }
            code.push(char::from(
                ALPHABET[((bits >> (35 - 5 * group)) & 0x1f) as usize],
            ));
        }
        code
    }
}

/// RFC 3986: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`.
fn has_scheme(address: &str) -> bool {
    let Some((scheme, _)) = address.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// The name/value pairs of a query, decoded the way `URLSearchParams` does.
fn pairs(query: &str) -> impl Iterator<Item = (String, String)> + '_ {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name), decode(value))
        })
}

/// `application/x-www-form-urlencoded` decoding: `+` is a space, `%XX` a byte; a `%` that is not
/// followed by two hexadecimal digits stays as it is.
fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
        match bytes[index] {
            b'+' => out.push(b' '),
            b'%' => match (hex(index + 1), hex(index + 2)) {
                (Some(high), Some(low)) => {
                    out.push((high * 16 + low) as u8);
                    index += 2;
                }
                _ => out.push(b'%'),
            },
            other => out.push(other),
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
