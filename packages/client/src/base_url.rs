use crate::ConfigError;

/// A checked base URL of the server's passkey routes, without a trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl(String);

impl BaseUrl {
    /// Accepts `https://host[:port][/path]`, and `http://` only on a loopback host (`localhost`,
    /// `127.0.0.1`, `[::1]`). With `allow_relative` also an absolute path such as `/passkey`
    /// (a browser resolves it against the page). No query, no fragment, no user info, no
    /// backslash; the scheme is lower case; a port is a number up to 65535. A host name holds
    /// ASCII letters, digits, `-`, `.` and `_` only: an internationalized name is written in its
    /// punycode form (`xn--bcher-kva.example`), as it goes on the wire.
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
        let loopback =
            host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]");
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

    /// Whether requests to this base go to `page_origin`, the origin of the page that runs the
    /// client (`location.origin`, for example `https://app.example`). A relative base always
    /// does. Used to decide whether a cookie-bound CSRF token may go with a request.
    ///
    /// Scheme and host are compared without regard to case, and a default port (`443`, `80`)
    /// equals no port. Anything that is not an `http(s)` origin (`null`, a path) is not the same.
    pub fn is_same_origin(&self, page_origin: &str) -> bool {
        if self.0.is_empty() || self.0.starts_with('/') {
            return true;
        }
        match (origin_of(&self.0), origin_of(page_origin)) {
            (Some(base), Some(page)) => base == page,
            _ => false,
        }
    }
}

/// `scheme://host[:port]` of an absolute `http(s)` address in a comparable form: lower case,
/// with the default port filled in. `None` for anything else. A path behind the origin is not
/// looked at.
fn origin_of(address: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = address.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = host_of(authority)?;
    let port = match authority[host.len()..].strip_prefix(':') {
        Some(port) => port.parse().ok()?,
        None => default_port,
    };
    Some((scheme, host.to_ascii_lowercase(), port))
}

/// The host of `host[:port]`, where the host may be a bracketed IPv6 address. `None` when the
/// host holds anything but ASCII name characters, or the port is not a number up to 65535.
fn host_of(authority: &str) -> Option<&str> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        match rest.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if rest.is_empty() => (host, None),
            None => return None,
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(address) => {
            address.contains(':')
                && address
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        }
        None => {
            !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        }
    };
    let port_ok = match port {
        None => true,
        Some(port) => {
            !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        }
    };
    (host_ok && port_ok).then_some(host)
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
