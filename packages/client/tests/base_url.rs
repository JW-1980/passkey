//! CR-4: which base URLs are accepted.

use passkey_client::{BaseUrl, NoAuthenticator, PasskeyClient, Request, Response, TransportError};

/// (input, allow_relative, expected stored form or None for a refusal)
const TABLE: &[(&str, bool, Option<&str>)] = &[
    // https, any host
    (
        "https://app.example/passkey",
        false,
        Some("https://app.example/passkey"),
    ),
    (
        "https://app.example/passkey/",
        false,
        Some("https://app.example/passkey"),
    ),
    (
        "https://app.example/passkey///",
        false,
        Some("https://app.example/passkey"),
    ),
    ("https://app.example", false, Some("https://app.example")),
    ("https://app.example/", false, Some("https://app.example")),
    (
        "https://app.example:8443/auth/passkey",
        false,
        Some("https://app.example:8443/auth/passkey"),
    ),
    (
        "https://app.example:65535",
        false,
        Some("https://app.example:65535"),
    ),
    (
        "https://sub.app-1.example_x.nl/p",
        false,
        Some("https://sub.app-1.example_x.nl/p"),
    ),
    // A host is ASCII: an internationalized name goes in its punycode form.
    (
        "https://xn--bcher-kva.example/passkey",
        false,
        Some("https://xn--bcher-kva.example/passkey"),
    ),
    ("https://bücher.example/passkey", false, None),
    // Cyrillic letters that look like Latin ones, an ideographic full stop, fullwidth digits.
    ("https://\u{430}pp.example/passkey", false, None),
    ("http://l\u{43e}calhost/passkey", false, None),
    ("https://app.example\u{3002}evil.test/passkey", false, None),
    (
        "https://\u{ff11}\u{ff12}\u{ff17}.0.0.1/passkey",
        false,
        None,
    ),
    (
        "https://192.0.2.7/passkey",
        false,
        Some("https://192.0.2.7/passkey"),
    ),
    (
        "https://[2001:db8::1]/passkey",
        false,
        Some("https://[2001:db8::1]/passkey"),
    ),
    (
        "https://[2001:db8::1]:8443/passkey",
        false,
        Some("https://[2001:db8::1]:8443/passkey"),
    ),
    (
        "https://[::ffff:192.0.2.7]/p",
        false,
        Some("https://[::ffff:192.0.2.7]/p"),
    ),
    (
        "https://app.example/a@b",
        false,
        Some("https://app.example/a@b"),
    ),
    // http, loopback only
    (
        "http://localhost/passkey",
        false,
        Some("http://localhost/passkey"),
    ),
    (
        "http://localhost:8080/passkey",
        false,
        Some("http://localhost:8080/passkey"),
    ),
    (
        "http://LocalHost:8080/passkey",
        false,
        Some("http://LocalHost:8080/passkey"),
    ),
    (
        "http://127.0.0.1:8765/passkey/",
        false,
        Some("http://127.0.0.1:8765/passkey"),
    ),
    (
        "http://[::1]:8080/passkey",
        false,
        Some("http://[::1]:8080/passkey"),
    ),
    ("http://[::1]", false, Some("http://[::1]")),
    ("http://app.example/passkey", false, None),
    ("http://localhost.evil.example/passkey", false, None),
    ("http://127.0.0.1.evil.example/passkey", false, None),
    ("http://evil.example/127.0.0.1", false, None),
    ("http://localhost.", false, None),
    ("http://127.0.0.2/passkey", false, None),
    ("http://127.1/passkey", false, None),
    ("http://2130706433/passkey", false, None),
    ("http://0.0.0.0/passkey", false, None),
    ("http://[::2]/passkey", false, None),
    ("http://[::ffff:127.0.0.1]/passkey", false, None),
    ("http://192.168.1.10/passkey", false, None),
    // user info, also where a parser could be fooled about the host
    ("https://user@app.example/passkey", false, None),
    ("https://user:secret@app.example/passkey", false, None),
    ("http://localhost@evil.example/passkey", false, None),
    ("http://localhost:80@evil.example/passkey", false, None),
    ("http://127.0.0.1:8080@evil.example", false, None),
    ("http://[::1]@evil.example/passkey", false, None),
    ("https://@app.example/passkey", false, None),
    ("http://localhost\\@evil.example/passkey", false, None),
    ("https://app.example\\passkey", false, None),
    // ports
    ("https://app.example:/passkey", false, None),
    ("https://app.example:65536/passkey", false, None),
    ("https://app.example:99999/passkey", false, None),
    ("https://app.example:123456/passkey", false, None),
    ("https://app.example:80a/passkey", false, None),
    ("https://app.example:-1/passkey", false, None),
    ("https://app.example:+80/passkey", false, None),
    ("https://app.example:80:80/passkey", false, None),
    ("http://localhost:8080:evil.example/passkey", false, None),
    // IPv6 forms
    ("http://[::1/passkey", false, None),
    ("http://[::1]8080/passkey", false, None),
    ("http://[::1]:/passkey", false, None),
    ("http://[::1]evil.example/passkey", false, None),
    ("https://[]/passkey", false, None),
    ("https://[app.example]/passkey", false, None),
    ("https://[::1%25eth0]/passkey", false, None),
    ("http://::1/passkey", false, None),
    ("https://app]example/passkey", false, None),
    // hosts
    ("https:///passkey", false, None),
    ("https://", false, None),
    ("https://:443/passkey", false, None),
    ("https://app.example%2Fevil/passkey", false, None),
    ("https://app.example,evil.example/passkey", false, None),
    // schemes
    ("app.example/passkey", false, None),
    ("ftp://app.example/passkey", false, None),
    ("ws://localhost/passkey", false, None),
    ("HTTPS://app.example/passkey", false, None),
    ("https:/app.example/passkey", false, None),
    ("https:app.example", false, None),
    ("javascript:alert(1)", false, None),
    ("file:///etc/passwd", false, None),
    ("data:text/html,x", false, None),
    ("://app.example", false, None),
    // query, fragment, whitespace, control characters
    ("https://app.example/passkey?x=1", false, None),
    ("https://app.example/passkey#top", false, None),
    ("https://app.example?x", false, None),
    ("http://localhost#@evil.example", false, None),
    ("https://app.example/pass key", false, None),
    (" https://app.example/passkey", false, None),
    ("https://app.example/passkey\n", false, None),
    ("https://app.exa\tmple/passkey", false, None),
    ("https://app.example/\u{0}", false, None),
    ("https://app.example/\u{a0}x", false, None),
    ("", false, None),
    ("", true, None),
    // relative: only where the caller allows it (a browser)
    ("/passkey", true, Some("/passkey")),
    ("/passkey/", true, Some("/passkey")),
    ("/auth/passkey", true, Some("/auth/passkey")),
    ("/", true, Some("")),
    ("/passkey", false, None),
    ("/", false, None),
    ("//evil.example/passkey", true, None),
    ("//evil.example/passkey", false, None),
    ("/\\evil.example/passkey", true, None),
    ("/passkey?x=1", true, None),
    ("/passkey#x", true, None),
    ("passkey", true, None),
    ("./passkey", true, None),
    ("../passkey", true, None),
    // an absolute URL keeps its rules when relative ones are allowed
    (
        "https://app.example/passkey",
        true,
        Some("https://app.example/passkey"),
    ),
    ("http://app.example/passkey", true, None),
    (
        "http://localhost:8080/passkey",
        true,
        Some("http://localhost:8080/passkey"),
    ),
];

#[test]
fn the_accept_and_reject_table_holds() {
    let mut wrong = Vec::new();
    for (input, allow_relative, expected) in TABLE {
        let got = BaseUrl::parse(input, *allow_relative);
        let got_text = got.as_ref().ok().map(BaseUrl::as_str);
        if got_text != *expected {
            wrong.push(format!(
                "{input:?} (relative allowed: {allow_relative}): expected {expected:?}, got {got:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_refusal_does_not_repeat_the_address() {
    // The address can hold a password; the error is shown in logs.
    let error = BaseUrl::parse("https://user:hunter2@app.example/passkey", false).unwrap_err();
    assert!(!error.to_string().contains("hunter2"), "{error}");
    assert!(!format!("{error:?}").contains("hunter2"));
    assert!(error.to_string().starts_with("passkey configuration: "));
}

struct NeverCalled;
impl passkey_client::Transport for NeverCalled {
    async fn send(&self, _request: Request) -> Result<Response, TransportError> {
        unreachable!("no request is expected")
    }
}

#[test]
fn a_native_client_refuses_a_relative_or_plain_http_base_at_construction() {
    assert!(PasskeyClient::new("/passkey", NeverCalled, NoAuthenticator).is_err());
    assert!(
        PasskeyClient::new("http://app.example/passkey", NeverCalled, NoAuthenticator).is_err()
    );
    let client = PasskeyClient::new("https://app.example/passkey/", NeverCalled, NoAuthenticator)
        .expect("https is accepted");
    assert_eq!(client.base_url().as_str(), "https://app.example/passkey");
}

#[test]
fn a_checked_base_can_be_handed_to_the_client() {
    let base = BaseUrl::parse("/passkey", true).unwrap();
    let client = PasskeyClient::with_base(base.clone(), NeverCalled, NoAuthenticator);
    assert_eq!(client.base_url(), &base);
}

#[test]
fn same_origin_compares_scheme_host_and_port() {
    let same = |base: &str, relative: bool, page: &str| {
        BaseUrl::parse(base, relative)
            .expect("a valid base")
            .is_same_origin(page)
    };
    // A relative base is the page's own server, whatever the page is.
    assert!(same("/passkey", true, "https://app.example"));
    assert!(same("/", true, "https://app.example"));
    assert!(same("/passkey", true, "null"));
    // The same origin, written differently.
    for (base, page) in [
        ("https://app.example/passkey", "https://app.example"),
        ("https://APP.example/passkey", "https://app.example"),
        ("https://app.example:443/passkey", "https://app.example"),
        ("https://app.example/passkey", "https://app.example:443"),
        ("http://localhost:8080/passkey", "http://localhost:8080"),
        ("http://localhost/passkey", "http://localhost:80"),
        ("https://[2001:db8::1]:8443/p", "https://[2001:DB8::1]:8443"),
    ] {
        assert!(same(base, false, page), "{base} is on {page}");
    }
    // Another host, port or scheme, a look-alike, or no origin at all.
    for (base, page) in [
        ("https://api.example/passkey", "https://app.example"),
        (
            "https://app.example.evil.test/passkey",
            "https://app.example",
        ),
        (
            "https://app.example/passkey",
            "https://app.example.evil.test",
        ),
        ("https://app.example:8443/passkey", "https://app.example"),
        ("https://app.example/passkey", "https://app.example:8443"),
        ("https://app.example/passkey", "http://app.example"),
        ("http://localhost:8080/passkey", "http://localhost:8081"),
        ("http://localhost:8080/passkey", "http://127.0.0.1:8080"),
        ("https://app.example/passkey", "null"),
        ("https://app.example/passkey", ""),
        ("https://app.example/passkey", "app.example"),
        ("https://app.example/passkey", "https://user@app.example"),
        ("https://app.example/passkey", "file://"),
        ("https://app.example/passkey", "https://app.example:x"),
    ] {
        assert!(!same(base, false, page), "{base} is not on {page}");
    }
}
