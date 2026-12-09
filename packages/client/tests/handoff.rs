//! The browser page's side of the handoff: the request in the page address and the decline
//! address. The same cases as `packages/js/test/handoff.test.ts`, and the server's rules.

use passkey_client::HandoffRequest;

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const STATE: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn query() -> String {
    format!("challenge={CHALLENGE}&port=51234&state={STATE}")
}

fn expected() -> HandoffRequest {
    HandoffRequest {
        challenge: CHALLENGE.to_owned(),
        port: 51234,
        state: STATE.to_owned(),
    }
}

#[test]
fn reads_the_request_from_the_query() {
    let q = query();
    for address in [
        format!("https://app.example/desktop-sign-in?{q}"),
        format!("https://app.example/in?x=1&{q}"),
        format!("https://app.example/in?{q}&utm=1#top"),
        format!("http://localhost:8765/desktop-sign-in?{q}"),
        // Another order, and percent-encoding as URLSearchParams reads it.
        format!("https://app.example/in?state={STATE}&port=51234&challenge={CHALLENGE}"),
        format!("https://app.example/in?%63hallenge={CHALLENGE}&port=5123%34&state={STATE}"),
    ] {
        assert_eq!(
            HandoffRequest::from_address(&address),
            Some(expected()),
            "{address}"
        );
    }
}

#[test]
fn reads_the_request_from_behind_a_hash_route() {
    let q = query();
    assert_eq!(
        HandoffRequest::from_address(&format!("https://app.example/#/desktop-sign-in?{q}")),
        Some(expected())
    );
    assert_eq!(
        HandoffRequest::from_address(&format!("https://app.example/?lang=nl#/in?{q}")),
        Some(expected())
    );
    // A challenge in the query wins: the hash is then not looked at.
    assert_eq!(
        HandoffRequest::from_address(&format!("https://app.example/?challenge=short#/in?{q}")),
        None
    );
}

#[test]
fn reads_the_request_from_a_query_string() {
    let q = query();
    assert_eq!(HandoffRequest::from_query(&q), Some(expected()));
    assert_eq!(
        HandoffRequest::from_query(&format!("?{q}")),
        Some(expected())
    );
    assert_eq!(HandoffRequest::from_query(""), None);
    assert_eq!(HandoffRequest::from_query("?"), None);
}

#[test]
fn an_address_without_a_valid_request_gives_none() {
    let q = query();
    let long = "A".repeat(44);
    let cases = [
        "not a url".to_owned(),
        String::new(),
        "https://app.example/in".to_owned(),
        // Not absolute: the JavaScript client's `new URL` refuses these too.
        format!("/in?{q}"),
        format!("app.example/in?{q}"),
        format!("?{q}"),
        // Whitespace and control characters.
        format!("https://app.example/in?{q} "),
        format!("https://app.example/in?{q}\n"),
        // One of the three is missing, or given twice.
        format!("https://app.example/in?challenge={CHALLENGE}&port=51234"),
        format!("https://app.example/in?challenge={CHALLENGE}&state={STATE}"),
        format!("https://app.example/in?port=51234&state={STATE}"),
        format!("https://app.example/in?{q}&state={STATE}"),
        format!("https://app.example/in?{q}&port=51234"),
        format!("https://app.example/in?{q}&challenge={CHALLENGE}"),
        // Tokens of another shape.
        format!("https://app.example/in?challenge=short&port=51234&state={STATE}"),
        format!("https://app.example/in?challenge={long}&port=51234&state={STATE}"),
        format!(
            "https://app.example/in?challenge={CHALLENGE}&port=51234&state={STATE}%3Cscript%3E"
        ),
        format!(
            "https://app.example/in?challenge={CHALLENGE}&port=51234&state={}",
            &STATE[..42]
        ),
        format!(
            "https://app.example/in?challenge={CHALLENGE}&port=51234&state={}%2B",
            &STATE[..42]
        ),
        format!(
            "https://app.example/in?challenge={CHALLENGE}&port=51234&state={}+",
            &STATE[..42]
        ),
        format!(
            "https://app.example/in?challenge={CHALLENGE}&port=51234&state={}=",
            &STATE[..42]
        ),
        format!(
            "https://app.example/in?challenge={}\u{e9}&port=51234&state={STATE}",
            &CHALLENGE[..42]
        ),
        // Ports.
        format!("https://app.example/in?challenge={CHALLENGE}&port=80&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=1023&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=65536&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=99999&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=051234&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=51234x&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=5.1e4&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=-5123&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=%2B5123&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=&state={STATE}"),
        format!("https://app.example/in?challenge={CHALLENGE}&port=\u{ff15}1234&state={STATE}"),
    ];
    for address in cases {
        assert_eq!(HandoffRequest::from_address(&address), None, "{address:?}");
    }
}

#[test]
fn accepts_the_edges_of_the_port_range() {
    for port in [1024_u16, 9999, 10000, 65535] {
        let address = format!("https://a.example/?challenge={CHALLENGE}&port={port}&state={STATE}");
        assert_eq!(
            HandoffRequest::from_address(&address).map(|r| r.port),
            Some(port)
        );
    }
    // Four or five digits, as the JavaScript client reads it: a leading zero is still a number.
    let address = format!("https://a.example/?challenge={CHALLENGE}&port=01024&state={STATE}");
    assert_eq!(
        HandoffRequest::from_address(&address).map(|r| r.port),
        Some(1024)
    );
}

#[test]
fn the_decline_address_is_the_loopback_callback_with_the_state() {
    assert_eq!(
        expected().denied_url("/callback").as_deref(),
        Some(format!("http://127.0.0.1:51234/callback?error=denied&state={STATE}").as_str())
    );
    assert_eq!(
        expected().denied_url("/app/done_1-2").as_deref(),
        Some(format!("http://127.0.0.1:51234/app/done_1-2?error=denied&state={STATE}").as_str())
    );
    assert_eq!(
        expected().denied_url("/").as_deref(),
        Some(format!("http://127.0.0.1:51234/?error=denied&state={STATE}").as_str())
    );
}

#[test]
fn a_callback_path_cannot_move_the_decline_address_to_another_host() {
    for path in [
        "",
        "callback",
        // Text that would continue the authority instead of starting the path.
        "@evil.example/",
        ".evil.example/",
        "0@evil.example/callback",
        ":80@evil.example/",
        // Text a browser would not keep as a plain path of 127.0.0.1.
        "/\\evil.example",
        "/callback?x=1",
        "/callback#x",
        "/call back",
        "/callback\r\nX: y",
        "/@evil.example",
        "/a.b",
        "/a%2Fb",
        "/caf\u{e9}",
        "https://evil.example/callback",
    ] {
        assert_eq!(expected().denied_url(path), None, "{path:?}");
    }
    // Whatever is accepted starts with the loopback origin and the path.
    let url = expected().denied_url("//evil/x").unwrap();
    assert!(url.starts_with("http://127.0.0.1:51234//evil/x?"));
}

#[test]
fn a_request_that_was_not_read_from_an_address_is_checked_too() {
    let mut bad_state = expected();
    bad_state.state = "x&code=stolen".to_owned();
    assert!(!bad_state.is_valid());
    assert_eq!(bad_state.denied_url("/callback"), None);

    let mut low_port = expected();
    low_port.port = 443;
    assert!(!low_port.is_valid());
    assert_eq!(low_port.denied_url("/callback"), None);

    let mut bad_challenge = expected();
    bad_challenge.challenge.push('=');
    assert!(!bad_challenge.is_valid());
    assert!(expected().is_valid());
}

/// The vectors of `docs/protocol.md`; `packages/desktop` and `packages/js` test the same ones.
#[cfg(feature = "handoff-code")]
#[test]
fn the_confirmation_code_matches_the_fixed_vectors() {
    for (state, code) in [
        ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "6W58-LQ43"),
        ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ZMHL-BWNW"),
        ("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "QA48-VEKV"),
    ] {
        let request = HandoffRequest {
            challenge: CHALLENGE.to_owned(),
            port: 51234,
            state: state.to_owned(),
        };
        assert_eq!(request.confirmation_code(), code, "{state}");
    }
}
