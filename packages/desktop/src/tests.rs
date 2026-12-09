use super::*;
use std::thread;

fn get(port: u16, target: &str, host: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .expect("write");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("read");
    answer
}

fn start(timeout: Duration) -> Handoff {
    Handoff::start(HandoffConfig {
        timeout,
        ..HandoffConfig::default()
    })
    .expect("start")
}

/// Runs `wait` on a thread and the browser side on this one.
fn run(
    handoff: Handoff,
    browser: impl FnOnce(u16, &str) -> Vec<String>,
) -> (Result<HandoffGrant, HandoffError>, Vec<String>) {
    let (port, state) = (handoff.port, handoff.state.clone());
    let waiter = thread::spawn(move || handoff.wait());
    let answers = browser(port, &state);
    (waiter.join().expect("join"), answers)
}

const CODE: &str = "c29tZS1zaW5nbGUtdXNlLWNvZGU";

#[test]
fn rfc_7636_appendix_b_challenge() {
    assert_eq!(
        challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn state_and_verifier_are_independent_random_tokens() {
    let (a, b) = (start(Duration::from_secs(1)), start(Duration::from_secs(1)));
    assert_eq!(a.state.len(), 43);
    assert_eq!(a.code_verifier.len(), 43);
    assert_ne!(a.state, a.code_verifier);
    assert_ne!(a.state, b.state);
    assert_ne!(a.code_verifier, b.code_verifier);
    assert_eq!(a.code_challenge, challenge_for(&a.code_verifier));
}

#[test]
fn listens_on_ipv4_loopback_only() {
    let handoff = start(Duration::from_secs(1));
    let address = handoff.listener.local_addr().expect("address");
    assert_eq!(address.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
}

#[test]
fn authorize_url_appends_to_plain_query_and_hash_routes() {
    let handoff = start(Duration::from_secs(1));
    let query = handoff.query();
    assert!(
        query.starts_with("challenge=")
            && query.contains(&format!("&port={}&state=", handoff.port))
    );
    assert_eq!(
        handoff.authorize_url("https://app.example/in"),
        format!("https://app.example/in?{query}")
    );
    assert_eq!(
        handoff.authorize_url("https://app.example/in?x=1"),
        format!("https://app.example/in?x=1&{query}")
    );
    assert_eq!(
        handoff.authorize_url("https://app.example/?x=1#/in"),
        format!("https://app.example/?x=1#/in?{query}")
    );
    assert_eq!(
        handoff.authorize_url("https://app.example/#/in?y=2"),
        format!("https://app.example/#/in?y=2&{query}")
    );
}

#[test]
fn valid_callback_yields_the_code_and_the_verifier() {
    let handoff = start(Duration::from_secs(10));
    let verifier = handoff.code_verifier.clone();
    let (result, answers) = run(handoff, |port, state| {
        vec![get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &format!("127.0.0.1:{port}"),
        )]
    });
    let grant = result.expect("grant");
    assert_eq!(grant.code, CODE);
    assert_eq!(grant.code_verifier, verifier);
    assert!(answers[0].starts_with("HTTP/1.1 200 OK"));
    assert!(answers[0].contains("Cache-Control: no-store"));
    assert!(
        !format!("{grant:?}").contains(CODE),
        "Debug must not print the code"
    );
}

#[test]
fn wrong_path_method_and_host_are_ignored_and_waiting_continues() {
    let handoff = start(Duration::from_secs(10));
    let (result, answers) = run(handoff, |port, state| {
        let good_host = format!("127.0.0.1:{port}");
        let target = format!("/callback?code={CODE}&state={state}");
        let mut post = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        write!(post, "POST {target} HTTP/1.1\r\nHost: {good_host}\r\n\r\n").expect("write");
        let mut post_answer = String::new();
        post.read_to_string(&mut post_answer).expect("read");
        vec![
            get(
                port,
                &format!("/other?code={CODE}&state={state}"),
                &good_host,
            ),
            get(port, &target, &format!("localhost:{port}")),
            get(port, &target, "evil.example"),
            post_answer,
            get(port, &target, &good_host),
        ]
    });
    assert_eq!(result.expect("grant").code, CODE);
    for ignored in &answers[..4] {
        assert!(ignored.starts_with("HTTP/1.1 404"), "{ignored}");
    }
    assert!(answers[4].starts_with("HTTP/1.1 200 OK"));
}

/// A callback that carries a code but not this handoff's `state`.
fn wrong_state_queries() -> Vec<String> {
    vec![
        format!("code={CODE}&state=someone-elses-state"),
        format!("code={CODE}&state={}", "A".repeat(43)),
        format!("code={CODE}"),
        format!("code={CODE}&state="),
        "error=denied".to_owned(),
        "error=denied&state=x".to_owned(),
        String::new(),
        // The right state twice is not "exactly one state".
        format!("code={CODE}&state=STATE&state=STATE"),
        format!("code={CODE}&state=STATE&state=other"),
        // A prefix or an extension of the right state is another state.
        format!("code={CODE}&state=STATEx"),
    ]
}

#[test]
fn a_wrong_or_missing_state_is_ignored_and_waiting_continues() {
    let handoff = start(Duration::from_secs(10));
    let queries = wrong_state_queries();
    let count = queries.len();
    assert!(count <= MAX_IGNORED_REQUESTS);
    let (result, answers) = run(handoff, |port, state| {
        let host = format!("127.0.0.1:{port}");
        let mut answers: Vec<String> = queries
            .iter()
            .map(|query| {
                get(
                    port,
                    &format!("/callback?{}", query.replace("STATE", state)),
                    &host,
                )
            })
            .collect();
        // The first 42 characters of the state are not the state.
        answers.push(get(
            port,
            &format!("/callback?code={CODE}&state={}", &state[..42]),
            &host,
        ));
        answers.push(get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &host,
        ));
        answers
    });
    // None of the wrong ones ended the handoff: the real answer still arrived.
    assert_eq!(result.expect("grant").code, CODE);
    for refused in &answers[..=count] {
        assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
    }
    assert!(answers[count + 1].starts_with("HTTP/1.1 200 OK"));
}

#[test]
fn the_number_of_ignored_requests_is_bounded() {
    // Exactly the bound is still ignored …
    let handoff = start(Duration::from_secs(20));
    let (result, answers) = run(handoff, |port, state| {
        let host = format!("127.0.0.1:{port}");
        let mut answers: Vec<String> = (0..MAX_IGNORED_REQUESTS)
            .map(|n| {
                // Half of them are not on the callback: those do not even count.
                if n % 2 == 0 {
                    get(
                        port,
                        &format!("/callback?code={CODE}&state=wrong-{n}"),
                        &host,
                    )
                } else {
                    get(port, "/favicon.ico", &host)
                }
            })
            .collect();
        answers.push(get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &host,
        ));
        answers
    });
    assert_eq!(result.expect("grant").code, CODE);
    assert_eq!(answers.len(), MAX_IGNORED_REQUESTS + 1);

    // … and one more ends the handoff with the security error, without a grant.
    let handoff = start(Duration::from_secs(20));
    let (result, answers) = run(handoff, |port, _| {
        let host = format!("127.0.0.1:{port}");
        (0..=MAX_IGNORED_REQUESTS)
            .map(|n| {
                get(
                    port,
                    &format!("/callback?code={CODE}&state=wrong-{n}"),
                    &host,
                )
            })
            .collect()
    });
    assert_eq!(result, Err(HandoffError::InvalidCallback));
    assert!(answers
        .iter()
        .all(|answer| answer.starts_with("HTTP/1.1 400")));
}

#[test]
fn after_the_accepted_answer_nothing_else_is_accepted() {
    for accepted in ["code=CODE&state=STATE", "error=denied&state=STATE"] {
        let handoff = start(Duration::from_secs(10));
        let port = handoff.port;
        let (result, _) = run(handoff, |port, state| {
            vec![get(
                port,
                &format!(
                    "/callback?{}",
                    accepted.replace("CODE", CODE).replace("STATE", state)
                ),
                &format!("127.0.0.1:{port}"),
            )]
        });
        assert!(matches!(result, Ok(_) | Err(HandoffError::Denied)));
        // `wait` returned, so the listener is closed: a second answer has nowhere to go.
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err(),
            "the listener must be closed after {accepted}"
        );
    }
}

#[test]
fn the_right_state_with_malformed_parameters_ends_the_handoff() {
    for query in [
        format!("code={CODE}&code={CODE}&state=STATE"),
        format!("code={CODE}&state=STATE&extra=1"),
        "state=STATE".to_owned(),
        "code=short&state=STATE".to_owned(),
        "code=has%20escape-0123456789&state=STATE".to_owned(),
        format!("code={CODE}&error=denied&state=STATE"),
        "error=other&state=STATE".to_owned(),
    ] {
        let handoff = start(Duration::from_secs(10));
        let (result, answers) = run(handoff, |port, state| {
            vec![get(
                port,
                &format!("/callback?{}", query.replace("STATE", state)),
                &format!("127.0.0.1:{port}"),
            )]
        });
        assert_eq!(result, Err(HandoffError::InvalidCallback), "{query}");
        assert!(answers[0].starts_with("HTTP/1.1 400"), "{query}");
    }
}

#[test]
fn judge_tells_a_wrong_state_from_a_malformed_answer() {
    let head =
        |query: &str| format!("GET /callback?{query} HTTP/1.1\r\nHost: 127.0.0.1:5000\r\n\r\n");
    let verdict = |query: &str| judge(&head(query), "/callback", "the-state", 5000);
    assert_eq!(
        verdict(&format!("code={CODE}&state=the-state")),
        Verdict::Code(CODE.to_owned())
    );
    assert_eq!(verdict("error=denied&state=the-state"), Verdict::Denied);
    assert_eq!(
        verdict(&format!("code={CODE}&state=other")),
        Verdict::WrongState
    );
    assert_eq!(verdict(&format!("code={CODE}")), Verdict::WrongState);
    // An unknown parameter does not make a stranger's request an "answer".
    assert_eq!(verdict("extra=1&state=other"), Verdict::WrongState);
    assert_eq!(verdict("extra=1&state=the-state"), Verdict::Invalid);
}

// ── Confirmation code ───────────────────────────────────────────────────────────────────────────

/// The vectors of `docs/protocol.md`; `packages/js/test/handoff-code.test.ts` holds the same.
const CODE_VECTORS: &[(&str, &str)] = &[
    ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "6W58-LQ43"),
    ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ZMHL-BWNW"),
    ("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "QA48-VEKV"),
    ("", "P7M6-R6DG"),
    ("\u{e9}tat", "MX4L-V8ZA"),
];

#[test]
fn the_confirmation_code_matches_the_fixed_vectors() {
    for (state, code) in CODE_VECTORS {
        assert_eq!(confirmation_code(state), *code, "{state:?}");
    }
}

#[test]
fn the_confirmation_code_of_a_handoff_is_derived_from_its_state_and_does_not_show_it() {
    let (a, b) = (start(Duration::from_secs(1)), start(Duration::from_secs(1)));
    let code = a.confirmation_code();
    assert_eq!(code, confirmation_code(&a.state));
    assert_eq!(code, a.confirmation_code(), "stable for one handoff");
    assert_ne!(code, b.confirmation_code());
    // Two groups of four from the alphabet without 0, 1, I and O.
    let bytes = code.as_bytes();
    assert_eq!(bytes.len(), 9);
    assert_eq!(bytes[4], b'-');
    assert!(code
        .chars()
        .filter(|c| *c != '-')
        .all(|c| "23456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(c)));
    // Not a piece of the state or of the other secrets, and not in the address.
    let plain: String = code.chars().filter(|c| *c != '-').collect();
    assert!(!a.state.to_uppercase().contains(&plain));
    assert!(!a.query().contains(&code));
    assert!(!format!("{a:?}").contains(&a.state));
}

#[test]
fn a_decline_is_reported_as_denied() {
    let handoff = start(Duration::from_secs(10));
    let (result, _) = run(handoff, |port, state| {
        vec![get(
            port,
            &format!("/callback?error=denied&state={state}"),
            &format!("127.0.0.1:{port}"),
        )]
    });
    assert_eq!(result, Err(HandoffError::Denied));
}

#[test]
fn times_out_without_a_callback() {
    let started = Instant::now();
    assert_eq!(
        start(Duration::from_millis(200)).wait(),
        Err(HandoffError::TimedOut)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn can_be_cancelled_from_another_thread() {
    let handoff = start(Duration::from_secs(30));
    let cancel = handoff.cancel_handle();
    let waiter = thread::spawn(move || handoff.wait());
    cancel.cancel();
    assert_eq!(waiter.join().expect("join"), Err(HandoffError::Cancelled));
}

#[test]
fn a_silent_connection_does_not_block_later_callbacks_forever() {
    let handoff = start(Duration::from_secs(20));
    let (result, _) = run(handoff, |port, state| {
        let silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        drop(silent);
        vec![get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &format!("127.0.0.1:{port}"),
        )]
    });
    assert_eq!(result.expect("grant").code, CODE);
}

#[test]
fn a_silent_open_connection_delays_neither_cancel_nor_timeout() {
    // Cancel: the connection stays open and sends nothing.
    let handoff = start(Duration::from_secs(30));
    let cancel = handoff.cancel_handle();
    let port = handoff.port;
    let waiter = thread::spawn(move || handoff.wait());
    let silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    thread::sleep(Duration::from_millis(300)); // the listener is now reading this connection
    let started = Instant::now();
    cancel.cancel();
    assert_eq!(waiter.join().expect("join"), Err(HandoffError::Cancelled));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cancel took {:?}",
        started.elapsed()
    );
    drop(silent);

    // Timeout: the same, with a deadline of 600 ms. A half-sent head changes nothing.
    let handoff = start(Duration::from_millis(600));
    let port = handoff.port;
    let started = Instant::now();
    let waiter = thread::spawn(move || handoff.wait());
    let mut silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    silent.write_all(b"GET /callback?").expect("write");
    assert_eq!(waiter.join().expect("join"), Err(HandoffError::TimedOut));
    assert!(
        started.elapsed() < Duration::from_millis(1800),
        "timeout took {:?}",
        started.elapsed()
    );
}

#[test]
fn the_callback_path_follows_the_rule_of_the_server_and_the_browser_clients() {
    for path in [
        "/cb?x=1",
        "",
        "callback",
        "/call back",
        "/cb#x",
        "/a.b",
        "/a%2Fb",
        "/@evil.example",
        "/\\evil",
        "/caf\u{e9}",
        "/cb\r\nX: y",
        "@evil.example/",
    ] {
        let config = HandoffConfig {
            callback_path: path.to_owned(),
            ..HandoffConfig::default()
        };
        assert!(
            matches!(Handoff::start(config), Err(HandoffError::Setup(_))),
            "{path:?}"
        );
    }
    for path in ["/", "/callback", "/app/done_1-2", "//x"] {
        let config = HandoffConfig {
            callback_path: path.to_owned(),
            ..HandoffConfig::default()
        };
        assert!(Handoff::start(config).is_ok(), "{path:?}");
    }
}

fn body_of(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").expect("a body").1
}

#[test]
fn the_answer_page_keeps_its_defaults() {
    let host = |port: u16| format!("127.0.0.1:{port}");
    let (_, answers) = run(start(Duration::from_secs(10)), |port, state| {
        vec![
            get(port, "/callback?code=x&state=wrong", &host(port)),
            get(
                port,
                &format!("/callback?code={CODE}&state={state}"),
                &host(port),
            ),
        ]
    });
    let failure = "<p>Sign-in did not complete. Return to the app and try again.</p></main></body>";
    let success = "<p>Signed in. You can close this tab and return to the app.</p></main></body>";
    assert!(body_of(&answers[0]).contains(failure));
    assert!(body_of(&answers[1]).contains(success));
    for answer in &answers {
        let body = body_of(answer);
        assert!(body.contains("<title>Sign-in</title>"));
        assert!(body.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
        assert!(body.contains("color-scheme:light dark"));
        assert_eq!(
            body.matches("<p>").count(),
            1,
            "no extra sentence by default"
        );
    }
    let (_, answers) = run(start(Duration::from_secs(10)), |port, state| {
        vec![get(
            port,
            &format!("/callback?error=denied&state={state}"),
            &host(port),
        )]
    });
    assert!(body_of(&answers[0]).contains(failure));
}

#[test]
fn the_answer_page_has_a_text_per_outcome_and_escapes_all_of_it() {
    let config = || HandoffConfig {
        timeout: Duration::from_secs(10),
        page_title: "Aanmelden </title><script>t()</script> & \"co\"".to_owned(),
        success_text: "Gelukt <b>&</b> 'klaar'".to_owned(),
        failure_text: "never shown".to_owned(),
        denied_text: Some("Geweigerd <i>".to_owned()),
        invalid_text: Some("Ongeldig of verlopen <img src=x onerror=a()>".to_owned()),
        success_note: Some("U bent in deze browser weer afgemeld. <script>n()</script>".to_owned()),
        ..HandoffConfig::default()
    };
    let host = |port: u16| format!("127.0.0.1:{port}");
    let title =
        "<title>Aanmelden &lt;/title&gt;&lt;script&gt;t()&lt;/script&gt; &amp; &quot;co&quot;</title>";
    let invalid = "<p>Ongeldig of verlopen &lt;img src=x onerror=a()&gt;</p></main></body>";
    let note = "<p>U bent in deze browser weer afgemeld. &lt;script&gt;n()&lt;/script&gt;</p>";

    // Success, after a wrong path and a wrong state.
    let (result, answers) = run(Handoff::start(config()).unwrap(), |port, state| {
        vec![
            get(port, "/other", &host(port)),
            get(port, "/callback?code=x&state=wrong", &host(port)),
            get(
                port,
                &format!("/callback?code={CODE}&state={state}"),
                &host(port),
            ),
        ]
    });
    assert!(result.is_ok());
    assert!(answers[0].starts_with("HTTP/1.1 404"));
    assert!(answers[1].starts_with("HTTP/1.1 400"));
    assert!(body_of(&answers[0]).contains(invalid));
    assert!(body_of(&answers[1]).contains(invalid));
    assert!(body_of(&answers[2]).contains(&format!(
        "<p>Gelukt &lt;b&gt;&amp;&lt;/b&gt; &#39;klaar&#39;</p>{note}</main></body>"
    )));

    // Declined.
    let (result, declined) = run(Handoff::start(config()).unwrap(), |port, state| {
        vec![get(
            port,
            &format!("/callback?error=denied&state={state}"),
            &host(port),
        )]
    });
    assert_eq!(result, Err(HandoffError::Denied));
    assert!(body_of(&declined[0]).contains("<p>Geweigerd &lt;i&gt;</p></main></body>"));

    // The right state with malformed parameters.
    let (result, malformed) = run(Handoff::start(config()).unwrap(), |port, state| {
        vec![get(
            port,
            &format!("/callback?error=other&state={state}"),
            &host(port),
        )]
    });
    assert_eq!(result, Err(HandoffError::InvalidCallback));
    assert!(body_of(&malformed[0]).contains(invalid));

    for answer in answers.iter().chain(&declined).chain(&malformed) {
        let body = body_of(answer);
        assert!(body.contains(title), "{body}");
        assert!(!body.contains("never shown"));
        // The only tags are the page's own: nothing configured became markup.
        assert!(!body.contains("<script") && !body.contains("<img") && !body.contains("<b>"));
        assert!(!body.contains("<i>"));
    }
    // The extra sentence belongs to success only.
    for answer in answers[..2].iter().chain(&declined).chain(&malformed) {
        assert!(!body_of(answer).contains("afgemeld"));
    }
}

#[test]
fn a_grant_wipes_its_secrets() {
    let mut grant = HandoffGrant {
        code: "CODEcodeCODEcode".into(),
        code_verifier: "VERIFIERverifier".into(),
    };
    assert_eq!(
        format!("{grant:?}"),
        "HandoffGrant { code: <redacted>, code_verifier: <redacted> }"
    );
    grant.wipe();
    assert_eq!(grant.code, "");
    assert_eq!(grant.code_verifier, "");
}

#[test]
fn requests_that_are_not_on_the_callback_do_not_count_against_the_handoff() {
    let handoff = start(Duration::from_secs(20));
    let (result, answers) = run(handoff, |port, state| {
        let host = format!("127.0.0.1:{port}");
        // Three times the bound of other requests: another path, another method, another host,
        // and connections that close without a word.
        let mut answers = Vec::new();
        for n in 0..3 * MAX_IGNORED_REQUESTS {
            match n % 4 {
                0 => answers.push(get(port, "/favicon.ico", &host)),
                1 => answers.push(get(
                    port,
                    &format!("/callback?code={CODE}&state={state}"),
                    "evil.example",
                )),
                2 => {
                    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("c");
                    write!(stream, "POST /callback HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("w");
                    let mut answer = String::new();
                    stream.read_to_string(&mut answer).expect("read");
                    answers.push(answer);
                }
                _ => drop(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect")),
            }
        }
        assert!(answers.iter().all(|a| a.starts_with("HTTP/1.1 404")));
        // The bound of wrong states is still whole.
        for n in 0..MAX_IGNORED_REQUESTS {
            let answer = get(port, &format!("/callback?state=wrong-{n}"), &host);
            assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        }
        vec![get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &host,
        )]
    });
    assert_eq!(result.expect("grant").code, CODE);
    assert!(answers[0].starts_with("HTTP/1.1 200"));
}

#[test]
fn a_connection_that_stays_silent_does_not_delay_the_real_callback() {
    let handoff = start(Duration::from_secs(20));
    let (result, _) = run(handoff, |port, state| {
        // Open and silent, for the whole test; one of them with half a request.
        let silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        let mut half = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        half.write_all(b"GET /callback?state=").expect("write");
        thread::sleep(Duration::from_millis(200)); // both are being read now
        let started = Instant::now();
        let answer = get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &format!("127.0.0.1:{port}"),
        );
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "the callback took {:?}",
            started.elapsed()
        );
        drop((silent, half));
        vec![answer]
    });
    assert_eq!(result.expect("grant").code, CODE);
}

#[test]
fn only_a_few_connections_are_read_at_a_time_and_their_number_is_bounded() {
    // More silent connections than are read at once: the extra ones are closed unread, and the
    // callback is served as soon as the silent ones have had their time.
    let handoff = start(Duration::from_secs(20));
    let (result, _) = run(handoff, |port, state| {
        let silent: Vec<TcpStream> = (0..MAX_OPEN_CONNECTIONS)
            .map(|_| TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect"))
            .collect();
        thread::sleep(Duration::from_millis(300));
        let mut extra = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        extra
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .expect("timeout");
        let started = Instant::now();
        let mut byte = [0u8; 1];
        let closed = matches!(extra.read(&mut byte), Ok(0))
            || extra
                .read(&mut byte)
                .is_err_and(|e| e.kind() == ErrorKind::ConnectionReset);
        assert!(closed, "the extra connection is closed without an answer");
        assert!(started.elapsed() < Duration::from_millis(600));
        thread::sleep(HEAD_TIMEOUT);
        drop(silent);
        vec![get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &format!("127.0.0.1:{port}"),
        )]
    });
    assert_eq!(result.expect("grant").code, CODE);

    // In all: one connection more than the bound ends the handoff.
    let handoff = start(Duration::from_secs(60));
    let (result, _) = run(handoff, |port, _| {
        let host = format!("127.0.0.1:{port}");
        for n in 0..MAX_CONNECTIONS {
            let answer = get(port, "/x", &host);
            assert!(
                answer.starts_with("HTTP/1.1 404"),
                "request {n}: {answer:?}"
            );
        }
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, port));
        Vec::new()
    });
    assert_eq!(result, Err(HandoffError::InvalidCallback));
}

#[test]
fn the_answer_page_names_its_language_and_has_a_main_landmark() {
    let config = HandoffConfig {
        timeout: Duration::from_secs(10),
        page_lang: "nl-NL".to_owned(),
        ..HandoffConfig::default()
    };
    let (result, answers) = run(Handoff::start(config).unwrap(), |port, state| {
        vec![get(
            port,
            &format!("/callback?code={CODE}&state={state}"),
            &format!("127.0.0.1:{port}"),
        )]
    });
    assert!(result.is_ok());
    let body = body_of(&answers[0]);
    assert!(
        body.starts_with("<!doctype html><html lang=\"nl-NL\"><head>"),
        "{body}"
    );
    assert!(
        body.contains("<main><p>") && body.contains("</p></main></body>"),
        "{body}"
    );
    assert_eq!(body.matches("<main>").count(), 1);
}

#[test]
fn the_default_page_language_is_english() {
    assert_eq!(HandoffConfig::default().page_lang, "en");
}

#[test]
fn an_invalid_page_language_is_refused_at_start() {
    for lang in [
        "",
        "n",
        "nl_NL",
        "nl-",
        "-nl",
        "nl--NL",
        "1nl",
        "nl-NLNLNLNLN",
        "\"><script>x()</script>",
        "nl\" onload=\"x()",
        "nl NL",
        "né",
        "abcdefgh-abcdefgh-abcdefgh-abcdefgh-a",
    ] {
        let config = HandoffConfig {
            page_lang: lang.to_owned(),
            ..HandoffConfig::default()
        };
        assert!(
            matches!(Handoff::start(config), Err(HandoffError::Setup(_))),
            "accepted {lang:?}"
        );
    }
}

#[test]
fn valid_page_languages_are_accepted() {
    for lang in [
        "en",
        "nl",
        "nl-NL",
        "zh-Hant-TW",
        "de-CH-1996",
        "es-419",
        "nl-x-intern",
    ] {
        assert!(is_page_lang(lang), "refused {lang:?}");
    }
}
