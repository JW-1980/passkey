use crate::ConfigError;

/// A checked base URL of the server's passkey routes, without a trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl(String);

impl BaseUrl {
    /// Accepts `https://host[:port][/path]`, and `http://` only on a loopback host (`localhost`,
    /// `127.0.0.1`, `[::1]`). With `allow_relative` also an absolute path such as `/passkey`
    /// (a browser resolves it against the page). No query, no fragment, no user info.
    pub fn parse(text: &str, allow_relative: bool) -> Result<Self, ConfigError> {
        let trimmed = text.trim_end_matches('/');
        if text.is_empty()
            || text
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return Err(ConfigError(
                "the base URL is empty or holds whitespace".into(),
            ));
        }
        if trimmed.contains(['?', '#']) {
            return Err(ConfigError(
                "the base URL must not hold a query or a fragment".into(),
            ));
        }
        if text.starts_with('/') {
            if allow_relative && !text.starts_with("//") {
                return Ok(Self(trimmed.to_owned()));
            }
            return Err(ConfigError(
                "a relative base URL is only possible in a browser".into(),
            ));
        }
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| ConfigError("the base URL must start with https://".into()))?;
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(ConfigError(
                "the base URL needs a host and no user info".into(),
            ));
        }
        let host = host_of(authority)
            .ok_or_else(|| ConfigError("the base URL has a malformed host or port".into()))?;
        let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        match scheme {
            "https" => Ok(Self(trimmed.to_owned())),
            "http" if loopback => Ok(Self(trimmed.to_owned())),
            "http" => Err(ConfigError(
                "the base URL must use https (http only on a loopback host)".into(),
            )),
            _ => Err(ConfigError("the base URL must start with https://".into())),
        }
    }

    /// The URL as text, without a trailing slash.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn join(&self, path: &str) -> String {
        format!("{}{path}", self.0)
    }
}

/// The host of `host[:port]`, where the host may be a bracketed IPv6 address.
fn host_of(authority: &str) -> Option<&str> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        (host, rest.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    match port {
        None if authority.len() == host.len() => Some(host),
        Some(port) if !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) => {
            Some(host)
        }
        _ => None,
    }
}

/// Percent-encodes one path segment (everything but RFC 3986's unreserved characters).
pub(crate) fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
