//! Every flow of the client against a scripted transport and authenticator (design §12).

mod common;

use std::sync::Arc;

use common::*;
use passkey_client::{
    ErrorCode, HandoffRequest, HeaderProvider, Method, NoAuthenticator, PasskeyClient,
    PasskeyError, PasskeySummary, Request, Response,
};
use serde_json::{json, Value};

fn handoff_request() -> HandoffRequest {
    HandoffRequest {
        challenge: "C".repeat(43),
        port: 51234,
        state: "S".repeat(43),
    }
}

// --- Flows -------------------------------------------------------------------------------------

#[tokio::test]
async fn register_asks_options_creates_and_stores_the_passkey() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-1", "publicKey": creation_options() }),
        )
        .json(201, json!({ "passkey": summary_json("Y3JlZA", "Laptop") }));
    let authenticator = ScriptedAuthenticator::working();

    let passkey = client(&transport, &authenticator)
        .register(Some("Laptop"))
        .await
        .unwrap();

    assert_eq!(
        passkey,
        PasskeySummary {
            id: "Y3JlZA".into(),
            name: "Laptop".into(),
            created_at: "2026-12-09T10:00:00Z".into(),
            last_used_at: None,
            synced: true,
            transports: vec!["internal".into(), "hybrid".into()],
            aaguid: None,
        }
    );
    assert_eq!(authenticator.calls(), vec![("create", creation_options())]);
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, Method::Post);
    assert_eq!(
        requests[0].url,
        "https://app.example/passkey/register/options"
    );
    assert_eq!(requests[0].body, None);
    assert_eq!(header(&requests[0], "Accept"), ["application/json"]);
    assert!(header(&requests[0], "Content-Type").is_empty());
    assert_eq!(requests[1].method, Method::Post);
    assert_eq!(
        requests[1].url,
        "https://app.example/passkey/register/verify"
    );
    assert_eq!(header(&requests[1], "Content-Type"), ["application/json"]);
    assert_eq!(
        body(&requests[1]),
        json!({ "ceremony": "cer-1", "credential": registration_response(), "name": "Laptop" })
    );
}

#[tokio::test]
async fn register_without_a_name_sends_no_name() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-1", "publicKey": creation_options() }),
        )
        .json(201, json!({ "passkey": summary_json("Y3JlZA", "Passkey") }));
    let authenticator = ScriptedAuthenticator::working();

    client(&transport, &authenticator)
        .register(None)
        .await
        .unwrap();

    assert_eq!(
        body(&transport.requests()[1]),
        json!({ "ceremony": "cer-1", "credential": registration_response() })
    );
}

#[tokio::test]
async fn the_account_name_goes_to_register_options_only_when_given() {
    use passkey_client::AccountName;

    let script = || {
        ScriptedTransport::new()
            .json(
                200,
                json!({ "ceremony": "cer-1", "publicKey": creation_options() }),
            )
            .json(201, json!({ "passkey": summary_json("Y3JlZA", "Laptop") }))
    };
    let authenticator = ScriptedAuthenticator::working();

    // Name and display name.
    let transport = script();
    let user = AccountName {
        name: "ada@example.com".into(),
        display_name: Some("Ada".into()),
    };
    client(&transport, &authenticator)
        .register_as(Some("Laptop"), Some(&user))
        .await
        .unwrap();
    let requests = transport.requests();
    assert_eq!(
        body(&requests[0]),
        json!({ "user": { "name": "ada@example.com", "displayName": "Ada" } })
    );
    assert_eq!(header(&requests[0], "Content-Type"), ["application/json"]);
    assert_eq!(
        body(&requests[1]),
        json!({ "ceremony": "cer-1", "credential": registration_response(), "name": "Laptop" }),
        "the account name is not repeated at verify"
    );

    // Without a display name the field is absent, not null.
    let transport = script();
    let user = AccountName {
        name: "ada".into(),
        display_name: None,
    };
    let start = client(&transport, &authenticator)
        .begin_registration_as(Some(&user))
        .await
        .unwrap();
    assert_eq!(start.ceremony, "cer-1");
    assert_eq!(
        transport.requests()[0].body.as_deref(),
        Some(r#"{"user":{"name":"ada"}}"#)
    );

    // Not given: no body at all, exactly as `register`.
    let transport = script();
    client(&transport, &authenticator)
        .register_as(None, None)
        .await
        .unwrap();
    assert_eq!(transport.requests()[0].body, None);
    assert!(header(&transport.requests()[0], "Content-Type").is_empty());

    // The server's refusals arrive with their codes.
    for (status, code) in [
        (403, "registration_disabled"),
        (422, "account_name_required"),
    ] {
        let transport = ScriptedTransport::new().json(
            status,
            json!({ "error": { "code": code, "message": "No." } }),
        );
        let error = client(&transport, &authenticator)
            .register_as(None, Some(&user))
            .await
            .unwrap_err();
        assert_eq!(
            (error.code, error.status, error.server_code.as_deref()),
            (ErrorCode::Server, Some(status), Some(code))
        );
    }
}

#[tokio::test]
async fn a_failed_sign_in_tells_which_passkey_was_chosen() {
    let refusal = || {
        ScriptedTransport::new()
            .json(
                200,
                json!({ "ceremony": "cer-2", "publicKey": request_options() }),
            )
            .json(
                401,
                json!({ "error": { "code": "unknown_credential", "message": "Unknown." } }),
            )
    };
    let chosen = authentication_response()["id"].as_str().unwrap().to_owned();

    // Both forms of sign_in.
    let authenticator = ScriptedAuthenticator::working();
    let transport = refusal();
    let plain = client(&transport, &authenticator)
        .sign_in()
        .await
        .unwrap_err();
    let transport = refusal();
    let secret = client(&transport, &authenticator)
        .sign_in_secret()
        .await
        .unwrap_err();
    for error in [&plain, &secret] {
        assert_eq!(error.credential_id.as_deref(), Some(chosen.as_str()));
        assert_eq!(
            (error.code, error.status, error.server_code.as_deref()),
            (ErrorCode::Server, Some(401), Some("unknown_credential"))
        );
        assert_eq!(error.message, "Unknown.");
        let wire = serde_json::to_value(error).unwrap();
        assert_eq!(wire["credentialId"], json!(chosen));
        let back: PasskeyError = serde_json::from_value(wire).unwrap();
        assert_eq!(&back, error);
    }

    // A failure of the connection after the authenticator answered knows the passkey too.
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-2", "publicKey": request_options() }),
        )
        .unreachable("down");
    let error = client(&transport, &authenticator)
        .sign_in()
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Network);
    assert_eq!(error.credential_id.as_deref(), Some(chosen.as_str()));

    // An `id` that is not base64url of 1 to 1400 characters is left out.
    let long = "A".repeat(1401);
    for id in [
        "",
        "has space",
        "a+b",
        "a/b",
        "a=",
        "caf\u{e9}",
        long.as_str(),
    ] {
        let mut answer = authentication_response();
        answer["id"] = json!(id);
        answer["rawId"] = json!(id);
        let authenticator = ScriptedAuthenticator::getting(Ok(answer));
        let transport = refusal();
        let error = client(&transport, &authenticator)
            .sign_in()
            .await
            .unwrap_err();
        assert_eq!(error.credential_id, None, "{:?}", &id[..id.len().min(12)]);
        assert!(serde_json::to_value(&error)
            .unwrap()
            .get("credentialId")
            .is_none());
    }
    let longest = "A".repeat(1400);
    assert_eq!(
        PasskeyError::new(ErrorCode::Unknown, "x")
            .with_credential_id(Some(&longest))
            .credential_id
            .map(|id| id.len()),
        Some(1400)
    );

    // Before the authenticator answered there is no passkey to name, and neither when the
    // caller drives the halves itself.
    let no = json!({ "error": { "code": "unauthenticated", "message": "No." } });
    let transport = ScriptedTransport::new().json(401, no.clone()).json(401, no);
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);
    assert_eq!(client.sign_in().await.unwrap_err().credential_id, None);
    let error = client
        .finish_sign_in("cer", authentication_response())
        .await
        .unwrap_err();
    assert_eq!(error.credential_id, None);
}

#[tokio::test]
async fn a_redirect_is_network_whatever_it_carries() {
    for status in [300, 301, 302, 303, 307, 308, 399] {
        let transport = ScriptedTransport::new().raw(
            status,
            r#"{"error":{"code":"moved","message":"session-token-41"},"token":"session-token-41"}"#,
        );
        let authenticator = ScriptedAuthenticator::working();
        let error = client(&transport, &authenticator)
            .exchange_handoff("c", "v")
            .await
            .unwrap_err();
        assert_eq!(
            (error.code, error.status, error.server_code.as_deref()),
            (ErrorCode::Network, None, None),
            "{status}"
        );
        assert!(!format!("{error} {error:?}").contains("session-token-41"));
    }
}

#[tokio::test]
async fn sign_in_returns_the_servers_answer_unchanged() {
    let session = json!({ "token": "t-123", "next": ["second-factor"], "nested": { "n": 1.5, "nothing": null } });
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-2", "publicKey": request_options() }),
        )
        .json(200, session.clone());
    let authenticator = ScriptedAuthenticator::working();

    let answer = client(&transport, &authenticator).sign_in().await.unwrap();

    assert_eq!(answer, session);
    assert_eq!(authenticator.calls(), vec![("get", request_options())]);
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        (requests[0].method, requests[0].url.as_str()),
        (Method::Post, "https://app.example/passkey/login/options")
    );
    assert_eq!(requests[0].body, None);
    assert_eq!(
        (requests[1].method, requests[1].url.as_str()),
        (Method::Post, "https://app.example/passkey/login/verify")
    );
    assert_eq!(
        body(&requests[1]),
        json!({ "ceremony": "cer-2", "credential": authentication_response() })
    );
}

#[tokio::test]
async fn the_two_halves_of_a_ceremony_can_be_driven_separately() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-r", "publicKey": creation_options() }),
        )
        .json(201, json!({ "passkey": summary_json("Y3JlZA", "Phone") }))
        .json(
            200,
            json!({ "ceremony": "cer-s", "publicKey": request_options() }),
        )
        .json(200, json!({ "ok": true }));
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);

    let start = client.begin_registration().await.unwrap();
    assert_eq!(
        (start.ceremony.as_str(), &start.public_key),
        ("cer-r", &creation_options())
    );
    let stored = client
        .finish_registration(&start.ceremony, registration_response(), Some("Phone"))
        .await
        .unwrap();
    assert_eq!(stored.name, "Phone");
    let start = client.begin_sign_in().await.unwrap();
    assert_eq!(
        (start.ceremony.as_str(), &start.public_key),
        ("cer-s", &request_options())
    );
    let answer = client
        .finish_sign_in(&start.ceremony, authentication_response())
        .await
        .unwrap();
    assert_eq!(answer, json!({ "ok": true }));
    assert!(
        authenticator.calls().is_empty(),
        "the halves do not call the authenticator"
    );
}

#[tokio::test]
async fn list_reads_the_summaries_in_the_servers_order() {
    let mut used = summary_json("b", "Second");
    used["lastUsedAt"] = json!("2026-12-09T11:00:00Z");
    used["synced"] = json!(false);
    used["transports"] = json!([]);
    let transport = ScriptedTransport::new().json(
        200,
        json!({ "passkeys": [summary_json("a", "First"), used] }),
    );
    let authenticator = ScriptedAuthenticator::working();

    let list = client(&transport, &authenticator).list().await.unwrap();

    assert_eq!(
        list.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(
        list[1].last_used_at.as_deref(),
        Some("2026-12-09T11:00:00Z")
    );
    assert!(!list[1].synced);
    assert!(list[1].transports.is_empty());
    let requests = transport.requests();
    assert_eq!(
        (requests[0].method, requests[0].url.as_str()),
        (Method::Get, "https://app.example/passkey/passkeys")
    );
    assert_eq!(requests[0].body, None);
}

#[tokio::test]
async fn an_empty_list_is_a_list() {
    let transport = ScriptedTransport::new().json(200, json!({ "passkeys": [] }));
    let authenticator = ScriptedAuthenticator::working();
    assert_eq!(
        client(&transport, &authenticator).list().await.unwrap(),
        vec![]
    );
}

#[tokio::test]
async fn rename_patches_the_passkey() {
    let transport = ScriptedTransport::new().json(
        200,
        json!({ "passkey": summary_json("Y3JlZA", "Work laptop") }),
    );
    let authenticator = ScriptedAuthenticator::working();

    let renamed = client(&transport, &authenticator)
        .rename("Y3JlZA", "Work laptop")
        .await
        .unwrap();

    assert_eq!(renamed.name, "Work laptop");
    let requests = transport.requests();
    assert_eq!(
        (requests[0].method, requests[0].url.as_str()),
        (Method::Patch, "https://app.example/passkey/passkeys/Y3JlZA")
    );
    assert_eq!(body(&requests[0]), json!({ "name": "Work laptop" }));
}

#[tokio::test]
async fn remove_deletes_the_passkey_and_accepts_an_empty_204() {
    let transport = ScriptedTransport::new().raw(204, "");
    let authenticator = ScriptedAuthenticator::working();

    client(&transport, &authenticator)
        .remove("Y3JlZA")
        .await
        .unwrap();

    let requests = transport.requests();
    assert_eq!(
        (requests[0].method, requests[0].url.as_str()),
        (
            Method::Delete,
            "https://app.example/passkey/passkeys/Y3JlZA"
        )
    );
    assert_eq!(requests[0].body, None);
}

#[tokio::test]
async fn a_credential_id_is_one_path_segment_whatever_it_holds() {
    let cases = [
        ("AZaz09-_.~", "AZaz09-_.~"),
        ("a/b", "a%2Fb"),
        ("../register/options", "..%2Fregister%2Foptions"),
        ("a?b#c", "a%3Fb%23c"),
        ("a+b=c d", "a%2Bb%3Dc%20d"),
        ("100%", "100%25"),
        ("é\\@:", "%C3%A9%5C%40%3A"),
        // Dots inside a longer ID are ordinary characters; `.` and `..` alone are refused (below).
        (".a", ".a"),
        ("..a", "..a"),
    ];
    for (id, encoded) in cases {
        let transport = ScriptedTransport::new()
            .raw(204, "")
            .json(200, json!({ "passkey": summary_json(id, "n") }));
        let authenticator = ScriptedAuthenticator::working();
        let client = client(&transport, &authenticator);
        client.remove(id).await.unwrap();
        client.rename(id, "n").await.unwrap();
        let expected = format!("https://app.example/passkey/passkeys/{encoded}");
        for request in transport.requests() {
            assert_eq!(request.url, expected, "id {id:?}");
        }
    }
}

#[tokio::test]
async fn an_id_that_a_url_parser_would_remove_is_refused_before_anything_is_sent() {
    for id in ["", ".", ".."] {
        let transport = ScriptedTransport::new();
        let authenticator = ScriptedAuthenticator::working();
        let client = client(&transport, &authenticator);
        let renamed = client.rename(id, "x").await.unwrap_err();
        let removed = client.remove(id).await.unwrap_err();
        assert_eq!(renamed.code, ErrorCode::Unknown, "{id:?}");
        assert_eq!(removed.code, ErrorCode::Unknown, "{id:?}");
        assert!(transport.requests().is_empty(), "{id:?}");
    }
    // Dots inside a longer ID are ordinary characters.
    let transport = ScriptedTransport::new().raw(204, "");
    let authenticator = ScriptedAuthenticator::working();
    client(&transport, &authenticator)
        .remove("...")
        .await
        .unwrap();
    assert_eq!(
        transport.requests()[0].url,
        "https://app.example/passkey/passkeys/..."
    );
}

#[tokio::test]
async fn is_supported_is_the_authenticators_answer() {
    let transport = ScriptedTransport::new();
    let yes = ScriptedAuthenticator::working();
    let no = ScriptedAuthenticator {
        supported: false,
        ..ScriptedAuthenticator::working()
    };
    assert!(client(&transport, &yes).is_supported().await);
    assert!(!client(&transport, &no).is_supported().await);
    assert!(transport.requests().is_empty());
}

// --- Handoff -----------------------------------------------------------------------------------

#[tokio::test]
async fn authorize_handoff_returns_the_loopback_address_of_the_requested_port() {
    let redirect = format!(
        "http://127.0.0.1:51234/callback?code=abc&state={}",
        "S".repeat(43)
    );
    let transport = ScriptedTransport::new().json(200, json!({ "redirect": redirect }));
    let authenticator = ScriptedAuthenticator::working();

    let got = client(&transport, &authenticator)
        .authorize_handoff(&handoff_request())
        .await
        .unwrap();

    assert_eq!(got, redirect);
    let requests = transport.requests();
    assert_eq!(
        (requests[0].method, requests[0].url.as_str()),
        (
            Method::Post,
            "https://app.example/passkey/handoff/authorize"
        )
    );
    assert_eq!(
        body(&requests[0]),
        json!({ "challenge": "C".repeat(43), "port": 51234, "state": "S".repeat(43) })
    );
}

#[tokio::test]
async fn authorize_handoff_refuses_every_address_that_is_not_the_requested_loopback() {
    let foreign = [
        json!("https://evil.example/callback?code=abc"),
        json!("http://evil.example:51234/callback?code=abc"),
        json!("http://127.0.0.1:51235/callback?code=abc"),
        json!("http://127.0.0.1:512345/callback?code=abc"),
        json!("http://127.0.0.1:5123/callback?code=abc"),
        json!("http://127.0.0.1/callback?code=abc"),
        json!("http://127.0.0.1:51234"),
        json!("http://127.0.0.1:51234@evil.example/callback"),
        json!("http://127.0.0.1:51234.evil.example/callback"),
        json!("http://127.0.0.1.evil.example:51234/callback"),
        json!("https://127.0.0.1:51234/callback?code=abc"),
        json!("HTTP://127.0.0.1:51234/callback?code=abc"),
        json!("http://localhost:51234/callback?code=abc"),
        json!("http://[::1]:51234/callback?code=abc"),
        json!("http://user@127.0.0.1:51234/callback"),
        json!(" http://127.0.0.1:51234/callback"),
        json!("//127.0.0.1:51234/callback"),
        json!("/callback?code=abc"),
        json!("javascript:alert(1)"),
        json!(""),
        json!(null),
        json!(51234),
        json!(["http://127.0.0.1:51234/callback"]),
        json!({ "url": "http://127.0.0.1:51234/callback" }),
    ];
    for redirect in foreign {
        let transport = ScriptedTransport::new().json(200, json!({ "redirect": redirect }));
        let authenticator = ScriptedAuthenticator::working();
        let error = client(&transport, &authenticator)
            .authorize_handoff(&handoff_request())
            .await
            .expect_err(&format!("{redirect} must be refused"));
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{redirect}");
    }
    // No redirect field at all.
    let transport = ScriptedTransport::new().json(200, json!({ "ok": true }));
    let authenticator = ScriptedAuthenticator::working();
    let error = client(&transport, &authenticator)
        .authorize_handoff(&handoff_request())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidResponse);
}

#[tokio::test]
async fn exchange_handoff_sends_code_and_verifier_and_nothing_of_the_session() {
    let transport = ScriptedTransport::new().json(200, json!({ "token": "desktop-session" }));
    let authenticator = ScriptedAuthenticator::working();
    let (provider, asked) = counting_headers();
    let client = client(&transport, &authenticator).with_headers(provider);

    let answer = client
        .exchange_handoff("the-code", "the-verifier")
        .await
        .unwrap();

    assert_eq!(answer, json!({ "token": "desktop-session" }));
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        (requests[0].method, requests[0].url.as_str()),
        (Method::Post, "https://app.example/passkey/handoff/exchange")
    );
    assert_eq!(
        body(&requests[0]),
        json!({ "code": "the-code", "code_verifier": "the-verifier" })
    );
    assert_eq!(
        requests[0].headers,
        vec![
            ("Accept".to_owned(), "application/json".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ],
        "the exchange is anonymous: no CSRF token, no bearer token"
    );
    assert_eq!(
        *asked.lock().unwrap(),
        0,
        "the header provider is not even asked"
    );
}

// --- Extra headers -----------------------------------------------------------------------------

#[tokio::test]
async fn the_extra_headers_go_with_every_request_but_the_exchange() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": creation_options() }),
        )
        .json(201, json!({ "passkey": summary_json("a", "n") }))
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": request_options() }),
        )
        .json(200, json!({ "ok": true }))
        .json(200, json!({ "passkeys": [] }))
        .json(200, json!({ "passkey": summary_json("a", "n") }))
        .raw(204, "")
        .json(
            200,
            json!({ "redirect": "http://127.0.0.1:51234/callback?code=x" }),
        );
    let authenticator = ScriptedAuthenticator::working();
    let (provider, asked) = counting_headers();
    let client = client(&transport, &authenticator).with_headers(provider);

    client.register(None).await.unwrap();
    client.sign_in().await.unwrap();
    client.list().await.unwrap();
    client.rename("a", "n").await.unwrap();
    client.remove("a").await.unwrap();
    client.authorize_handoff(&handoff_request()).await.unwrap();

    let requests = transport.requests();
    assert_eq!(requests.len(), 8);
    for (index, request) in requests.iter().enumerate() {
        // Asked anew for each request, so a refreshed token is used.
        assert_eq!(
            header(request, "X-CSRF-Token"),
            [format!("csrf-{}", index + 1)],
            "{}",
            request.url
        );
        // The two requests of a plain sign-in stay discoverable: a bearer token on `login/options`
        // would turn it into a re-confirmation (L18).
        if request.url.ends_with("/login/options") || request.url.ends_with("/login/verify") {
            assert!(
                header(request, "Authorization").is_empty(),
                "{}",
                request.url
            );
        } else {
            assert_eq!(
                header(request, "Authorization"),
                ["Bearer s3cr3t-bearer"],
                "{}",
                request.url
            );
        }
        assert_eq!(header(request, "Accept"), ["application/json"]);
    }
    assert_eq!(*asked.lock().unwrap(), 8);
}

#[tokio::test]
async fn the_extra_headers_cannot_replace_the_contracts_own() {
    let transport =
        ScriptedTransport::new().json(200, json!({ "passkey": summary_json("a", "n") }));
    let authenticator = ScriptedAuthenticator::working();
    let provider: HeaderProvider = Arc::new(|| {
        vec![
            ("accept".to_owned(), "text/html".to_owned()),
            ("CONTENT-TYPE".to_owned(), "text/plain".to_owned()),
            ("X-Trace".to_owned(), "1".to_owned()),
        ]
    });

    client(&transport, &authenticator)
        .with_headers(provider)
        .rename("a", "n")
        .await
        .unwrap();

    assert_eq!(
        transport.requests()[0].headers,
        vec![
            ("Accept".to_owned(), "application/json".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("X-Trace".to_owned(), "1".to_owned()),
        ]
    );
}

#[tokio::test]
async fn an_extra_header_that_is_not_valid_http_stops_the_call_before_it_is_sent() {
    let invalid = [
        ("X-Token", "abc\r\nX-Injected: 1"),
        ("X-Token", "abc\ndef"),
        ("X-Token", "abc\u{0}"),
        ("X-Token", "abc\u{7f}"),
        // Not ASCII: a browser's fetch refuses these later, and a native stack sends raw bytes.
        ("X-Token", "abc caf\u{e9}"),
        ("X-Token", "abc\u{a0}def"),
        ("X-Token", "abc \u{65e5}\u{672c}"),
        ("X-Token", "abc\u{85}"),
        ("X-Token", "abc\u{2028}"),
        ("X Token", "abc"),
        ("X-Token:", "abc"),
        ("X-Token\r\nX-Injected", "abc"),
        ("", "abc"),
        ("Tökén", "abc"),
    ];
    for (name, value) in invalid {
        let transport = ScriptedTransport::new();
        let authenticator = ScriptedAuthenticator::working();
        let provider: HeaderProvider = Arc::new(move || vec![(name.to_owned(), value.to_owned())]);
        let error = client(&transport, &authenticator)
            .with_headers(provider)
            .list()
            .await
            .expect_err("an invalid header must stop the call");
        assert_eq!(error.code, ErrorCode::Unknown, "{name:?}: {value:?}");
        assert!(!error.message.contains("abc"), "the value is not repeated");
        assert!(transport.requests().is_empty(), "{name:?}: {value:?}");
    }
    // Visible ASCII, a space and a tab in a value are fine.
    let transport = ScriptedTransport::new().json(200, json!({ "passkeys": [] }));
    let authenticator = ScriptedAuthenticator::working();
    let provider: HeaderProvider =
        Arc::new(|| vec![("X-Note".to_owned(), "a\tb c ~!\"=;".to_owned())]);
    client(&transport, &authenticator)
        .with_headers(provider)
        .list()
        .await
        .unwrap();
    assert_eq!(
        header(&transport.requests()[0], "X-Note"),
        ["a\tb c ~!\"=;"]
    );
}

// --- Error mapping -----------------------------------------------------------------------------

/// Runs each operation that talks to the server first against one scripted answer.
async fn each_first_call(
    answer: impl Fn(ScriptedTransport) -> ScriptedTransport,
    check: impl Fn(&str, PasskeyError),
) {
    macro_rules! run {
        ($name:literal, |$client:ident| $call:expr) => {{
            let transport = answer(ScriptedTransport::new());
            let authenticator = ScriptedAuthenticator::working();
            let $client = client(&transport, &authenticator);
            let error = $call.await.expect_err(concat!($name, " must fail"));
            assert_eq!(
                transport.requests().len(),
                1,
                "{}: nothing is sent after a failure",
                $name
            );
            assert!(
                authenticator.calls().is_empty(),
                "{}: the authenticator is not asked",
                $name
            );
            check($name, error);
        }};
    }
    run!("register", |c| c.register(Some("n")));
    run!("sign_in", |c| c.sign_in());
    run!("begin_registration", |c| c.begin_registration());
    run!("finish_registration", |c| c.finish_registration(
        "c",
        registration_response(),
        None
    ));
    run!("begin_sign_in", |c| c.begin_sign_in());
    run!("finish_sign_in", |c| c
        .finish_sign_in("c", authentication_response()));
    run!("list", |c| c.list());
    run!("rename", |c| c.rename("a", "n"));
    run!("remove", |c| c.remove("a"));
    run!("authorize_handoff", |c| c
        .authorize_handoff(&handoff_request()));
    run!("exchange_handoff", |c| c
        .exchange_handoff("the-code", "the-verifier"));
}

#[tokio::test]
async fn a_failed_connection_is_network_and_keeps_the_transports_text_out() {
    each_first_call(
        |t| t.unreachable("error sending request for url (https://user:pw@internal.example/x)"),
        |name, error| {
            assert_eq!(error.code, ErrorCode::Network, "{name}");
            assert_eq!(error.message, "The server could not be reached.", "{name}");
            assert_eq!((error.status, error.server_code), (None, None), "{name}");
        },
    )
    .await;
}

#[tokio::test]
async fn a_refusal_is_server_with_status_server_code_and_the_servers_message() {
    let refusals = [
        (422, "invalid_request", "A field is missing."),
        (400, "ceremony_expired", "Start again."),
        (
            400,
            "invalid_registration",
            "The registration did not verify.",
        ),
        (401, "invalid_passkey", "This passkey is not valid."),
        (409, "already_registered", "Already stored."),
        (409, "too_many_passkeys", "Too many."),
        (404, "not_found", "No such passkey."),
        (400, "invalid_handoff", "The code is not valid."),
        (419, "csrf", "The page has expired. Reload it."),
        (500, "boom", "Server error."),
        (199, "odd", "Odd."),
    ];
    for (status, code, message) in refusals {
        each_first_call(
            |t| {
                t.json(
                    status,
                    json!({ "error": { "code": code, "message": message } }),
                )
            },
            |name, error| {
                assert_eq!(
                    error,
                    PasskeyError {
                        code: ErrorCode::Server,
                        message: message.to_owned(),
                        status: Some(status),
                        server_code: Some(code.to_owned()),
                        credential_id: None,
                        unknown_credential: false,
                    },
                    "{name}"
                );
            },
        )
        .await;
    }
}

#[tokio::test]
async fn a_refusal_without_the_documented_body_is_still_server_with_its_status() {
    let bodies = [
        "",
        "<html>Bad gateway</html>",
        "null",
        "[]",
        "\"text\"",
        "{}",
        r#"{"error":"text"}"#,
        r#"{"error":null}"#,
        r#"{"error":[]}"#,
        r#"{"error":{"code":7,"message":{"x":1}}}"#,
        r#"{"message":"Unauthenticated."}"#,
        r#"{"error":{"code":"#,
    ];
    for body in bodies {
        each_first_call(
            |t| t.raw(503, body),
            |name, error| {
                assert_eq!(
                    error,
                    PasskeyError {
                        code: ErrorCode::Server,
                        message: "The server answered with status 503.".into(),
                        status: Some(503),
                        server_code: None,
                        credential_id: None,
                        unknown_credential: false,
                    },
                    "{name} with body {body:?}"
                );
            },
        )
        .await;
    }
    // Code without message, message without code.
    each_first_call(
        |t| t.raw(401, r#"{"error":{"code":"invalid_passkey"}}"#),
        |_, error| {
            assert_eq!(error.server_code.as_deref(), Some("invalid_passkey"));
            assert_eq!(error.message, "The server answered with status 401.");
        },
    )
    .await;
    each_first_call(
        |t| t.raw(401, r#"{"error":{"message":"No."}}"#),
        |_, error| {
            assert_eq!((error.server_code, error.message.as_str()), (None, "No."));
        },
    )
    .await;
}

#[tokio::test]
async fn a_success_that_is_not_json_is_invalid_response() {
    for (status, body) in [
        (200, ""),
        (200, "   "),
        (200, "<html>ok</html>"),
        (201, "OK"),
        (200, "{\"ceremony\":"),
        (200, "\u{feff}{}"),
        (205, ""),
    ] {
        each_first_call(
            |t| t.raw(status, body),
            |name, error| {
                assert_eq!(
                    error.code,
                    ErrorCode::InvalidResponse,
                    "{name} with {status} {body:?}"
                );
                assert_eq!((error.status, error.server_code), (None, None));
            },
        )
        .await;
    }
}

async fn expect_invalid<F, Fut, T>(bodies: &[Value], call: F)
where
    F: Fn(TestClientOwned) -> Fut,
    Fut: std::future::Future<Output = Result<T, PasskeyError>>,
    T: std::fmt::Debug,
{
    for body in bodies {
        let transport = Arc::new(ScriptedTransport::new().json(200, body.clone()));
        let authenticator = Arc::new(ScriptedAuthenticator::working());
        let client = TestClientOwned {
            transport: transport.clone(),
            authenticator: authenticator.clone(),
        };
        let error = call(client)
            .await
            .expect_err(&format!("{body} must be refused"));
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{body}");
        assert_eq!(
            transport.requests().len(),
            1,
            "{body}: nothing follows a malformed answer"
        );
        assert!(
            authenticator.calls().is_empty(),
            "{body}: the authenticator is not asked"
        );
    }
}

struct TestClientOwned {
    transport: Arc<ScriptedTransport>,
    authenticator: Arc<ScriptedAuthenticator>,
}

impl TestClientOwned {
    fn client(&self) -> TestClient<'_> {
        client(&self.transport, &self.authenticator)
    }
}

fn malformed_options() -> Vec<Value> {
    vec![
        json!(null),
        json!([]),
        json!("text"),
        json!(42),
        json!({}),
        json!({ "ceremony": "c" }),
        json!({ "publicKey": creation_options() }),
        json!({ "ceremony": "", "publicKey": creation_options() }),
        json!({ "ceremony": 7, "publicKey": creation_options() }),
        json!({ "ceremony": null, "publicKey": creation_options() }),
        json!({ "ceremony": ["c"], "publicKey": creation_options() }),
        json!({ "ceremony": "c", "publicKey": null }),
        json!({ "ceremony": "c", "publicKey": "text" }),
        json!({ "ceremony": "c", "publicKey": [creation_options()] }),
        json!({ "ceremony": "c", "publicKey": {} }),
        json!({ "ceremony": "c", "publicKey": { "challenge": null } }),
        json!({ "ceremony": "c", "publicKey": { "challenge": 5 } }),
        json!({ "ceremony": "c", "publicKey": { "challenge": ["x"] } }),
        json!({ "ceremony": "c", "publickey": creation_options() }),
    ]
}

#[tokio::test]
async fn malformed_options_are_invalid_response_before_the_authenticator_is_asked() {
    let bodies = malformed_options();
    expect_invalid(&bodies, |c| async move { c.client().register(None).await }).await;
    expect_invalid(&bodies, |c| async move { c.client().sign_in().await }).await;
    expect_invalid(
        &bodies,
        |c| async move { c.client().begin_registration().await },
    )
    .await;
    expect_invalid(&bodies, |c| async move { c.client().begin_sign_in().await }).await;
}

fn malformed_summaries() -> Vec<Value> {
    let without = |field: &str| {
        let mut summary = summary_json("a", "n");
        summary.as_object_mut().unwrap().remove(field);
        json!({ "passkey": summary })
    };
    let with = |field: &str, value: Value| {
        let mut summary = summary_json("a", "n");
        summary[field] = value;
        json!({ "passkey": summary })
    };
    vec![
        json!(null),
        json!([]),
        json!({}),
        json!({ "passkey": null }),
        json!({ "passkey": "a" }),
        json!({ "passkey": [summary_json("a", "n")] }),
        json!({ "passkeys": summary_json("a", "n") }),
        summary_json("a", "n"),
        without("id"),
        without("name"),
        without("createdAt"),
        without("synced"),
        without("transports"),
        with("id", json!(7)),
        with("id", json!(null)),
        with("name", json!(null)),
        with("name", json!(["n"])),
        with("createdAt", json!(1765274400)),
        with("lastUsedAt", json!(1765274400)),
        with("lastUsedAt", json!(false)),
        with("synced", json!("yes")),
        with("synced", json!(1)),
        with("synced", json!(null)),
        with("transports", json!("internal")),
        with("transports", json!(null)),
        with("transports", json!([1, 2])),
        with("transports", json!({ "0": "internal" })),
    ]
}

#[tokio::test]
async fn a_malformed_passkey_summary_is_invalid_response() {
    let bodies = malformed_summaries();
    expect_invalid(&bodies, |c| async move {
        c.client()
            .finish_registration("c", registration_response(), None)
            .await
    })
    .await;
    expect_invalid(
        &bodies,
        |c| async move { c.client().rename("a", "n").await },
    )
    .await;
}

#[tokio::test]
async fn a_malformed_summary_at_the_end_of_register_is_invalid_response() {
    for body in malformed_summaries() {
        let transport = ScriptedTransport::new()
            .json(
                200,
                json!({ "ceremony": "c", "publicKey": creation_options() }),
            )
            .json(201, body.clone());
        let authenticator = ScriptedAuthenticator::working();
        let error = client(&transport, &authenticator)
            .register(None)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{body}");
    }
}

#[tokio::test]
async fn a_malformed_passkey_list_is_invalid_response() {
    let mut bodies = vec![
        json!(null),
        json!([]),
        json!([summary_json("a", "n")]),
        json!({}),
        json!({ "passkeys": null }),
        json!({ "passkeys": "none" }),
        json!({ "passkeys": {} }),
        json!({ "passkeys": summary_json("a", "n") }),
        json!({ "passkeys": [null] }),
        json!({ "passkeys": ["a"] }),
        json!({ "passkeys": [summary_json("a", "n"), {}] }),
        json!({ "passkey": [] }),
    ];
    // One bad entry spoils the list: the application must not show half of it as the whole.
    for bad in malformed_summaries()
        .into_iter()
        .filter_map(|b| b.get("passkey").cloned())
        .filter(Value::is_object)
    {
        bodies.push(json!({ "passkeys": [summary_json("ok", "ok"), bad] }));
    }
    expect_invalid(&bodies, |c| async move { c.client().list().await }).await;
}

#[tokio::test]
async fn unknown_fields_in_an_answer_are_ignored() {
    let mut summary = summary_json("a", "n");
    summary["aaguid"] = json!("0000");
    let transport = ScriptedTransport::new()
        .json(200, json!({ "passkeys": [summary], "total": 1 }))
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": request_options(), "extra": true }),
        );
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);
    assert_eq!(client.list().await.unwrap().len(), 1);
    assert_eq!(client.begin_sign_in().await.unwrap().ceremony, "c");
}

// --- Authenticator -----------------------------------------------------------------------------

#[tokio::test]
async fn without_passkey_support_nothing_is_asked_of_the_server() {
    let transport = ScriptedTransport::new();
    let client = PasskeyClient::new(BASE, &transport, NoAuthenticator).unwrap();

    assert!(!client.is_supported().await);
    let register = client.register(Some("n")).await.unwrap_err();
    let sign_in = client.sign_in().await.unwrap_err();

    assert_eq!(register.code, ErrorCode::Unsupported);
    assert_eq!(sign_in.code, ErrorCode::Unsupported);
    assert!(
        transport.requests().is_empty(),
        "no ceremony is started that cannot be finished"
    );
}

#[tokio::test]
async fn the_no_authenticator_itself_answers_unsupported() {
    use passkey_client::Authenticator;
    assert!(!NoAuthenticator.is_supported().await);
    assert_eq!(
        NoAuthenticator
            .create(creation_options())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );
    assert_eq!(
        NoAuthenticator
            .get(request_options())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );
}

#[tokio::test]
async fn managing_passkeys_and_the_handoff_work_without_an_authenticator() {
    let transport = ScriptedTransport::new()
        .json(200, json!({ "passkeys": [summary_json("a", "n")] }))
        .json(200, json!({ "passkey": summary_json("a", "m") }))
        .raw(204, "")
        .json(200, json!({ "token": "t" }));
    let client = PasskeyClient::new(BASE, &transport, NoAuthenticator).unwrap();

    assert_eq!(client.list().await.unwrap().len(), 1);
    assert_eq!(client.rename("a", "m").await.unwrap().name, "m");
    client.remove("a").await.unwrap();
    assert_eq!(
        client.exchange_handoff("c", "v").await.unwrap(),
        json!({ "token": "t" })
    );
}

#[tokio::test]
async fn an_authenticator_failure_is_passed_on_and_nothing_is_verified() {
    let failures = [
        PasskeyError::new(ErrorCode::Cancelled, "The passkey prompt was closed."),
        PasskeyError::new(ErrorCode::AlreadyRegistered, "Already here."),
        PasskeyError::new(ErrorCode::NoCredentials, "No passkey on this device."),
        PasskeyError::new(ErrorCode::Security, "Not associated."),
        PasskeyError::new(ErrorCode::Unsupported, "Too old."),
        PasskeyError::new(ErrorCode::Unknown, "Failed.").with_detail("busy"),
    ];
    for failure in failures {
        let transport = ScriptedTransport::new().json(
            200,
            json!({ "ceremony": "c", "publicKey": creation_options() }),
        );
        let authenticator = ScriptedAuthenticator::creating(Err(failure.clone()));
        assert_eq!(
            client(&transport, &authenticator)
                .register(None)
                .await
                .unwrap_err(),
            failure
        );
        assert_eq!(
            transport.requests().len(),
            1,
            "register/verify is not called"
        );

        let transport = ScriptedTransport::new().json(
            200,
            json!({ "ceremony": "c", "publicKey": request_options() }),
        );
        let authenticator = ScriptedAuthenticator::getting(Err(failure.clone()));
        assert_eq!(
            client(&transport, &authenticator)
                .sign_in()
                .await
                .unwrap_err(),
            failure
        );
        assert_eq!(transport.requests().len(), 1, "login/verify is not called");
    }
}

fn malformed_credentials(good: Value, response_fields: &[&str]) -> Vec<Value> {
    let mut bad = vec![
        json!(null),
        json!("credential"),
        json!([]),
        json!({}),
        json!([good.clone()]),
    ];
    for field in ["id", "rawId", "response"] {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(field);
        bad.push(missing);
        for value in [json!(null), json!(7), json!(["x"])] {
            let mut wrong = good.clone();
            wrong[field] = value;
            bad.push(wrong);
        }
    }
    for field in response_fields {
        let mut missing = good.clone();
        missing["response"].as_object_mut().unwrap().remove(*field);
        bad.push(missing);
        for value in [json!(null), json!(7), json!({ "0": 1 }), json!([1, 2, 3])] {
            let mut wrong = good.clone();
            wrong["response"][*field] = value;
            bad.push(wrong);
        }
    }
    bad
}

#[tokio::test]
async fn a_malformed_authenticator_answer_is_invalid_response_and_never_reaches_the_server() {
    for credential in malformed_credentials(
        registration_response(),
        &["clientDataJSON", "attestationObject"],
    ) {
        let transport = ScriptedTransport::new().json(
            200,
            json!({ "ceremony": "c", "publicKey": creation_options() }),
        );
        let authenticator = ScriptedAuthenticator::creating(Ok(credential.clone()));
        let error = client(&transport, &authenticator)
            .register(None)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{credential}");
        assert_eq!(transport.requests().len(), 1, "{credential}");

        let transport = ScriptedTransport::new();
        let authenticator = ScriptedAuthenticator::working();
        let error = client(&transport, &authenticator)
            .finish_registration("c", credential.clone(), None)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{credential}");
        assert!(transport.requests().is_empty());
    }
    for credential in malformed_credentials(
        authentication_response(),
        &["clientDataJSON", "authenticatorData", "signature"],
    ) {
        let transport = ScriptedTransport::new().json(
            200,
            json!({ "ceremony": "c", "publicKey": request_options() }),
        );
        let authenticator = ScriptedAuthenticator::getting(Ok(credential.clone()));
        let error = client(&transport, &authenticator)
            .sign_in()
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{credential}");
        assert_eq!(transport.requests().len(), 1, "{credential}");

        let transport = ScriptedTransport::new();
        let authenticator = ScriptedAuthenticator::working();
        let error = client(&transport, &authenticator)
            .finish_sign_in("c", credential.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{credential}");
        assert!(transport.requests().is_empty());
    }
}

#[tokio::test]
async fn a_registration_answer_is_not_accepted_as_a_sign_in_answer() {
    let transport = ScriptedTransport::new();
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);
    assert_eq!(
        client
            .finish_sign_in("c", registration_response())
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidResponse
    );
    assert_eq!(
        client
            .finish_registration("c", authentication_response(), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidResponse
    );
    assert!(transport.requests().is_empty());
}

// --- Secrets (CR-7) ----------------------------------------------------------------------------

#[tokio::test]
async fn debug_output_and_errors_hold_no_secrets() {
    const SECRETS: [&str; 5] = [
        "s3cr3t-bearer",
        "csrf-1",
        "the-code-9f2",
        "the-verifier-77c",
        "session-token-41",
    ];
    let leaks = |text: &str| {
        SECRETS
            .iter()
            .copied()
            .filter(|s| text.contains(s))
            .collect::<Vec<_>>()
    };

    // A request with headers and a body, as a transport sees it.
    let request = Request {
        method: Method::Post,
        url: "https://app.example/passkey/handoff/exchange".into(),
        headers: vec![
            ("Authorization".into(), "Bearer s3cr3t-bearer".into()),
            ("X-CSRF-Token".into(), "csrf-1".into()),
        ],
        body: Some(
            json!({ "code": "the-code-9f2", "code_verifier": "the-verifier-77c" }).to_string(),
        ),
    };
    let shown = format!("{request:?} {request:#?}");
    assert_eq!(leaks(&shown), Vec::<&str>::new(), "{shown}");
    assert!(
        shown.contains("Authorization") && shown.contains("/handoff/exchange"),
        "names and the address stay useful: {shown}"
    );

    let response = Response {
        status: 200,
        body: json!({ "token": "session-token-41" }).to_string(),
    };
    let shown = format!("{response:?} {response:#?}");
    assert_eq!(leaks(&shown), Vec::<&str>::new(), "{shown}");
    assert!(shown.contains("200"));

    // The client itself, with a header provider.
    let transport = ScriptedTransport::new();
    let authenticator = ScriptedAuthenticator::working();
    let (provider, _) = counting_headers();
    let with_headers = client(&transport, &authenticator).with_headers(provider);
    let shown = format!("{with_headers:?} {with_headers:#?}");
    assert_eq!(leaks(&shown), Vec::<&str>::new(), "{shown}");
    assert!(shown.contains("https://app.example/passkey"));

    // Every way the exchange and an authenticated call can fail.
    let answers: [fn(ScriptedTransport) -> ScriptedTransport; 5] = [
        |t| t.unreachable("could not send {\"code\":\"the-code-9f2\"} with Bearer s3cr3t-bearer"),
        |t| {
            t.raw(
                400,
                r#"{"error":{"code":"invalid_handoff","message":"The code is not valid."}}"#,
            )
        },
        |t| t.raw(500, "the-code-9f2 the-verifier-77c s3cr3t-bearer"),
        |t| {
            t.raw(
                200,
                "not json: the-code-9f2 the-verifier-77c session-token-41",
            )
        },
        |t| {
            t.raw(200, r#"{"passkeys":"session-token-41","redirect":"https://evil.example/?code=the-code-9f2"}"#)
        },
    ];
    for answer in answers {
        for call in 0..3 {
            let transport = answer(ScriptedTransport::new());
            let authenticator = ScriptedAuthenticator::working();
            let (provider, _) = counting_headers();
            let client = client(&transport, &authenticator).with_headers(provider);
            let error = match call {
                0 => client
                    .exchange_handoff("the-code-9f2", "the-verifier-77c")
                    .await
                    .err(),
                1 => client.list().await.err(),
                _ => client.authorize_handoff(&handoff_request()).await.err(),
            };
            let Some(error) = error else { continue };
            let shown = format!(
                "{error} {error:?} {}",
                serde_json::to_string(&error).unwrap()
            );
            assert_eq!(leaks(&shown), Vec::<&str>::new(), "{shown}");
        }
    }
}

#[tokio::test]
async fn a_sign_in_answer_is_available_as_a_value_that_shows_nothing_and_wipes_itself() {
    use passkey_client::{SecretAnswer, SecretString};

    let body = r#"{"firebase":{"customToken":"aaa.bbb.session-token-41","uid":7},"list":["x"],"token":"plain-token-9"}"#;
    let transport = ScriptedTransport::new()
        .raw(200, body)
        .json(
            200,
            json!({ "ceremony": "c-1", "publicKey": request_options() }),
        )
        .raw(200, body);
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);

    let exchanged: SecretAnswer = client
        .exchange_handoff_secret("the-code", "the-verifier")
        .await
        .unwrap();
    let signed_in: SecretAnswer = client.sign_in_secret().await.unwrap();

    for answer in [&exchanged, &signed_in] {
        // The server's own text, unchanged.
        assert_eq!(answer.expose_json(), body);
        // Nothing of it in Debug output.
        let shown = format!("{answer:?} {answer:#?}");
        assert_eq!(shown, "SecretAnswer(<redacted>) SecretAnswer(<redacted>)");
        // A text by its path, again without Debug output.
        let token: SecretString = answer.text("/firebase/customToken").expect("a token");
        assert_eq!(token.expose(), "aaa.bbb.session-token-41");
        assert_eq!(format!("{token:?}"), "SecretString(<redacted>)");
        assert_eq!(answer.text("/token").unwrap().expose(), "plain-token-9");
        for missing in [
            "",
            "/",
            "token",
            "/firebase",
            "/firebase/uid",
            "/firebase/customToken/x",
            "/firebase/missing",
            "/list",
            "/list/0",
            "/Token",
        ] {
            assert!(answer.text(missing).is_none(), "{missing:?}");
        }
        // The application's own type, with a field that wipes itself.
        #[derive(serde::Deserialize)]
        struct Answer {
            firebase: Firebase,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Firebase {
            custom_token: SecretString,
        }
        let parsed: Answer = answer.parse().unwrap();
        assert_eq!(
            parsed.firebase.custom_token.expose(),
            "aaa.bbb.session-token-41"
        );
        // A type the answer does not fit: an error that does not quote the answer.
        let error = answer.parse::<Vec<String>>().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse);
        assert!(!format!("{error:?}").contains("session-token-41"));
        // And, for callers that want it, the ordinary value.
        assert_eq!(answer.to_value().unwrap()["token"], "plain-token-9");
    }
    // The secret forms send exactly what the plain forms send.
    let requests = transport.requests();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].url.ends_with("/handoff/exchange"));
    assert_eq!(requests[0].headers.len(), 2, "the exchange stays anonymous");
    assert!(requests[2].url.ends_with("/login/verify"));
}

#[tokio::test]
async fn a_secret_answer_follows_the_rules_of_the_plain_one() {
    // Not JSON: invalid_response, and the text is not repeated.
    let transport = ScriptedTransport::new().raw(200, "not json: session-token-41");
    let authenticator = ScriptedAuthenticator::working();
    let error = client(&transport, &authenticator)
        .exchange_handoff_secret("c", "v")
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidResponse);
    assert!(!format!("{error} {error:?}").contains("session-token-41"));

    // A refusal: server, with status and code.
    let transport = ScriptedTransport::new().raw(
        400,
        r#"{"error":{"code":"invalid_handoff","message":"The code is not valid."}}"#,
    );
    let error = client(&transport, &authenticator)
        .exchange_handoff_secret("c", "v")
        .await
        .unwrap_err();
    assert_eq!(
        (error.code, error.status, error.server_code.as_deref()),
        (ErrorCode::Server, Some(400), Some("invalid_handoff"))
    );

    // An empty 204 is JSON null in both forms.
    let transport = ScriptedTransport::new().raw(204, "").raw(204, "");
    let client = client(&transport, &authenticator);
    assert_eq!(
        client
            .exchange_handoff_secret("c", "v")
            .await
            .unwrap()
            .expose_json(),
        "null"
    );
    assert_eq!(
        client.exchange_handoff("c", "v").await.unwrap(),
        Value::Null
    );

    // The types cannot be cloned (a copy would not be wiped with the original).
    trait NotClone<A> {
        fn check() {}
    }
    impl<T> NotClone<()> for T {}
    impl<T: Clone> NotClone<u8> for T {}
    <passkey_client::SecretAnswer as NotClone<_>>::check();
    <passkey_client::SecretString as NotClone<_>>::check();
}

// --- Threads -----------------------------------------------------------------------------------

#[test]
fn with_a_send_transport_and_authenticator_the_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let transport = ScriptedTransport::new();
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);
    assert_send(&client);
    assert_send(&client.register(None));
    assert_send(&client.sign_in());
    assert_send(&client.list());
    assert_send(&client.rename("a", "n"));
    assert_send(&client.remove("a"));
    assert_send(&client.authorize_handoff(&handoff_request()));
    assert_send(&client.exchange_handoff("c", "v"));
    assert_send(&client.exchange_handoff_secret("c", "v"));
    assert_send(&client.sign_in_secret());
}

// --- Purpose (L19) and re-confirmation (L18) -------------------------------------------------

#[tokio::test]
async fn a_purpose_goes_to_register_options_and_to_a_list_request_only_when_given() {
    use passkey_client::AccountName;

    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": creation_options() }),
        )
        .json(201, json!({ "passkey": summary_json("a", "n") }))
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": creation_options() }),
        )
        .json(201, json!({ "passkey": summary_json("a", "n") }))
        .json(200, json!({ "passkeys": [] }))
        .json(200, json!({ "passkeys": [] }));
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);
    let user = AccountName {
        name: "ada".into(),
        display_name: None,
    };

    client
        .register_for(Some("Laptop"), Some(&user), Some("hub"))
        .await
        .unwrap();
    client.register_for(None, None, None).await.unwrap();
    client.list_for(Some("app-lock")).await.unwrap();
    client.list_for(None).await.unwrap();

    let requests = transport.requests();
    assert_eq!(
        body(&requests[0]),
        json!({ "user": { "name": "ada" }, "purpose": "hub" })
    );
    assert_eq!(
        requests[2].body, None,
        "no purpose, no user: no body, as before"
    );
    assert_eq!(
        requests[4].url,
        "https://app.example/passkey/passkeys?purpose=app-lock"
    );
    assert_eq!(requests[5].url, "https://app.example/passkey/passkeys");
}

#[tokio::test]
async fn a_bad_purpose_is_refused_before_anything_is_sent() {
    for bad in [
        "",
        "Hub",
        "1hub",
        "a b",
        "hub&x=1",
        "hub/../x",
        &"a".repeat(33),
        "ünï",
    ] {
        let transport = ScriptedTransport::new();
        let authenticator = ScriptedAuthenticator::working();
        let client = client(&transport, &authenticator);
        let results = [
            client.register_for(None, None, Some(bad)).await.err(),
            client.list_for(Some(bad)).await.err(),
            client.reconfirm(Some(bad)).await.err(),
        ];
        for error in results {
            assert_eq!(error.expect("refused").code, ErrorCode::Unknown, "{bad:?}");
        }
        assert!(transport.requests().is_empty(), "{bad:?}");
        assert!(authenticator.calls().is_empty(), "{bad:?}");
    }
}

#[tokio::test]
async fn reconfirm_sends_the_bearer_token_with_the_options_request_and_not_with_the_verify_request()
{
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-9", "publicKey": request_options() }),
        )
        .json(200, json!({ "ok": true }));
    let authenticator = ScriptedAuthenticator::working();
    let (provider, _asked) = counting_headers();
    let client = client(&transport, &authenticator).with_headers(provider);

    let answer = client.reconfirm(Some("hub")).await.unwrap();

    assert_eq!(answer, json!({ "ok": true }));
    let requests = transport.requests();
    assert_eq!(requests[0].url, "https://app.example/passkey/login/options");
    assert_eq!(
        header(&requests[0], "Authorization"),
        ["Bearer s3cr3t-bearer"]
    );
    assert_eq!(body(&requests[0]), json!({ "purpose": "hub" }));
    assert!(header(&requests[1], "Authorization").is_empty());
    assert_eq!(
        body(&requests[1]),
        json!({ "ceremony": "cer-9", "credential": authentication_response() })
    );
}

#[tokio::test]
async fn a_refused_reconfirmation_names_the_chosen_passkey_and_a_missing_token_is_the_servers_refusal(
) {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": request_options() }),
        )
        .json(
            401,
            json!({ "error": { "code": "invalid_passkey", "message": "no" } }),
        )
        .json(
            401,
            json!({ "error": { "code": "unauthenticated", "message": "Please sign in again." } }),
        );
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);

    let refused = client.reconfirm(None).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::Server);
    assert_eq!(refused.server_code.as_deref(), Some("invalid_passkey"));
    assert!(
        refused.credential_id.is_some(),
        "the chosen passkey is named"
    );

    let unauthenticated = client.reconfirm(None).await.unwrap_err();
    assert_eq!(
        unauthenticated.server_code.as_deref(),
        Some("unauthenticated")
    );
    assert_eq!(
        authenticator.calls().len(),
        1,
        "no passkey was asked for without a token"
    );
}

#[tokio::test]
async fn a_plain_sign_in_never_sends_the_authorization_header_but_keeps_the_others() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "c", "publicKey": request_options() }),
        )
        .json(200, json!({ "ok": true }));
    let authenticator = ScriptedAuthenticator::working();
    let provider: HeaderProvider = Arc::new(|| {
        vec![
            ("authorization".to_owned(), "Bearer x".to_owned()),
            ("X-CSRF-Token".to_owned(), "t".to_owned()),
        ]
    });
    client(&transport, &authenticator)
        .with_headers(provider)
        .sign_in()
        .await
        .unwrap();
    for request in transport.requests() {
        assert!(
            header(&request, "authorization").is_empty(),
            "{}",
            request.url
        );
        assert_eq!(header(&request, "X-CSRF-Token"), ["t"]);
    }
}

// --- Proof before adding a passkey (Firebase hub, docs/protocol.md) ----------------------------

#[tokio::test]
async fn register_confirms_with_an_existing_passkey_before_creating_the_new_one() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({
                "ceremony": "cer-1",
                "publicKey": creation_options(),
                "proof": { "method": "passkey", "ceremony": "confirm-1", "publicKey": request_options() },
            }),
        )
        .json(201, json!({ "passkey": summary_json("Y3JlZA", "Laptop") }));
    let authenticator = ScriptedAuthenticator::working();

    client(&transport, &authenticator)
        .register(Some("Laptop"))
        .await
        .unwrap();

    // The existing factor comes first, then the new passkey is created.
    assert_eq!(
        authenticator.calls(),
        vec![("get", request_options()), ("create", creation_options())]
    );
    let sent = body(&transport.requests()[1]);
    assert_eq!(
        sent["proof"],
        json!({ "ceremony": "confirm-1", "credential": authentication_response() })
    );
    assert_eq!(sent["ceremony"], "cer-1");
}

#[tokio::test]
async fn register_without_a_way_to_sign_in_again_reports_reauthentication_required_before_creating()
{
    let transport = ScriptedTransport::new().json(
        200,
        json!({ "ceremony": "cer-1", "publicKey": creation_options(), "proof": { "method": "reauthentication" } }),
    );
    let authenticator = ScriptedAuthenticator::working();

    let error = client(&transport, &authenticator)
        .register(None)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::Server);
    assert_eq!(error.status, Some(403));
    assert_eq!(
        error.server_code.as_deref(),
        Some("reauthentication_required")
    );
    assert!(
        authenticator.calls().is_empty(),
        "no passkey is created that the server would refuse"
    );
    assert_eq!(transport.requests().len(), 1);
}

#[tokio::test]
async fn the_split_flow_sends_a_fresh_id_token_as_the_proof() {
    let transport = ScriptedTransport::new()
        .json(
            200,
            json!({ "ceremony": "cer-1", "publicKey": creation_options(), "proof": { "method": "reauthentication" } }),
        )
        .json(201, json!({ "passkey": summary_json("Y3JlZA", "Laptop") }));
    let authenticator = ScriptedAuthenticator::working();
    let client = client(&transport, &authenticator);

    let start = client.begin_registration().await.unwrap();
    assert_eq!(start.proof, Some(json!({ "method": "reauthentication" })));
    let credential = registration_response();
    client
        .finish_registration_with_proof(
            &start.ceremony,
            credential,
            None,
            Some(passkey_client::reauthentication_proof("fresh.id.token")),
        )
        .await
        .unwrap();
    assert_eq!(
        body(&transport.requests()[1])["proof"],
        json!({ "idToken": "fresh.id.token" })
    );
}

#[tokio::test]
async fn an_unknown_or_incomplete_proof_demand_is_refused_before_anything_is_created() {
    for proof in [
        json!({ "method": "sms" }),
        json!({ "method": "passkey", "ceremony": "c" }),
        json!({ "method": "passkey", "publicKey": request_options() }),
        json!("passkey"),
    ] {
        let transport = ScriptedTransport::new().json(
            200,
            json!({ "ceremony": "cer-1", "publicKey": creation_options(), "proof": proof }),
        );
        let authenticator = ScriptedAuthenticator::working();
        let error = client(&transport, &authenticator)
            .register(None)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidResponse, "{proof}");
        assert!(authenticator.calls().is_empty(), "{proof}");
    }
}

#[tokio::test]
async fn second_factor_required_and_unknown_credential_reach_the_application() {
    let transport = ScriptedTransport::new().json(
        403,
        json!({ "error": { "code": "second_factor_required", "message": "Please sign in with your second factor first." } }),
    );
    let authenticator = ScriptedAuthenticator::working();
    let error = client(&transport, &authenticator)
        .register(None)
        .await
        .unwrap_err();
    assert_eq!(error.server_code.as_deref(), Some("second_factor_required"));
    assert!(!error.unknown_credential);

    let transport = ScriptedTransport::new()
        .json(200, json!({ "ceremony": "cer-2", "publicKey": request_options() }))
        .json(
            401,
            json!({ "error": { "code": "invalid_passkey", "message": "This passkey is not valid.", "unknownCredential": true } }),
        );
    let error = client(&transport, &authenticator)
        .sign_in()
        .await
        .unwrap_err();
    assert!(error.unknown_credential);
    assert_eq!(error.credential_id.as_deref(), Some("Y3JlZA"));
    assert_eq!(
        serde_json::to_value(&error).unwrap()["unknownCredential"],
        json!(true)
    );
}

#[tokio::test]
async fn the_summary_keeps_the_aaguid_the_server_reports() {
    let mut passkey = summary_json("Y3JlZA", "Laptop");
    passkey["aaguid"] = json!("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4");
    let transport = ScriptedTransport::new().json(
        200,
        json!({ "passkeys": [passkey, summary_json("b3RoZXI", "Old")] }),
    );
    let authenticator = ScriptedAuthenticator::working();
    let list = client(&transport, &authenticator).list().await.unwrap();
    assert_eq!(
        list[0].aaguid.as_deref(),
        Some("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4")
    );
    assert_eq!(list[1].aaguid, None);
}
