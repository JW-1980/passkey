//! `ReqwestTransport` against a local TCP server that answers scripted bytes.
#![cfg(feature = "reqwest")]

use std::sync::{Arc, Mutex};

use passkey_client::native::ReqwestTransport;
use passkey_client::{
    ErrorCode, Method, NoAuthenticator, PasskeyClient, Request, Response, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves every connection one answer and records the raw requests.
struct FakeServer {
    address: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeServer {
    async fn start(answer: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let answer = answer.clone();
                let record = record.clone();
                tokio::spawn(async move {
                    let request = read_request(&mut socket).await;
                    record.lock().unwrap().push(request);
                    // The client may hang up before everything is written (an oversized answer).
                    let _ = socket.write_all(&answer).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { address, seen }
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// Reads the head and, by its Content-Length, the body.
async fn read_request(socket: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(head_end) = text.find("\r\n\r\n") {
            let length = text[..head_end]
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if bytes.len() >= head_end + 4 + length {
                return text;
            }
        }
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return String::from_utf8_lossy(&bytes).into_owned(),
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    }
}

fn http(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status_line}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn get(url: String) -> Request {
    Request {
        method: Method::Get,
        url,
        headers: vec![("Accept".into(), "application/json".into())],
        body: None,
    }
}

#[tokio::test]
async fn status_and_body_come_back_as_they_are() {
    let cases: [(&str, u16, &str); 6] = [
        ("200 OK", 200, r#"{"passkeys":[]}"#),
        ("201 Created", 201, r#"{"passkey":{"id":"a"}}"#),
        ("204 No Content", 204, ""),
        (
            "401 Unauthorized",
            401,
            r#"{"error":{"code":"invalid_passkey","message":"This passkey is not valid."}}"#,
        ),
        ("422 Unprocessable Content", 422, "not json at all"),
        ("500 Internal Server Error", 500, "<html>é</html>"),
    ];
    for (status_line, status, body) in cases {
        let server = FakeServer::start(http(
            status_line,
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        ))
        .await;
        let response = ReqwestTransport::new()
            .unwrap()
            .send(get(format!("{}/passkey/passkeys", server.address)))
            .await
            .unwrap();
        assert_eq!(
            response,
            Response {
                status,
                body: body.to_owned()
            },
            "{status_line}"
        );
    }
}

#[tokio::test]
async fn method_path_headers_and_body_arrive_on_the_wire() {
    for (method, verb) in [
        (Method::Post, "POST"),
        (Method::Patch, "PATCH"),
        (Method::Delete, "DELETE"),
        (Method::Get, "GET"),
    ] {
        let server = FakeServer::start(http("200 OK", &[], b"{}")).await;
        let body = (method != Method::Get && method != Method::Delete)
            .then(|| r#"{"name":"Laptop é"}"#.to_owned());
        let mut headers = vec![
            ("Accept".to_owned(), "application/json".to_owned()),
            ("Authorization".to_owned(), "Bearer abc".to_owned()),
            ("X-CSRF-Token".to_owned(), "tok".to_owned()),
        ];
        if body.is_some() {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        let request = Request {
            method,
            url: format!("{}/passkey/passkeys/a%2Fb", server.address),
            headers,
            body: body.clone(),
        };

        ReqwestTransport::new()
            .unwrap()
            .send(request)
            .await
            .unwrap();

        let seen = server.requests();
        assert_eq!(seen.len(), 1);
        let (head, sent_body) = seen[0].split_once("\r\n\r\n").unwrap();
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with(&format!("{verb} /passkey/passkeys/a%2Fb HTTP/1.1\r\n")),
            "{head}"
        );
        assert!(lower.contains("\r\naccept: application/json"), "{head}");
        assert!(lower.contains("\r\nauthorization: bearer abc"), "{head}");
        assert!(lower.contains("\r\nx-csrf-token: tok"), "{head}");
        assert!(!lower.contains("\r\ncookie:"), "no cookie store: {head}");
        assert_eq!(lower.matches("\r\naccept:").count(), 1, "{head}");
        match body {
            Some(body) => {
                assert!(
                    lower.contains("\r\ncontent-type: application/json"),
                    "{head}"
                );
                assert_eq!(sent_body, body);
            }
            None => assert_eq!(sent_body, ""),
        }
    }
}

#[tokio::test]
async fn a_redirect_is_returned_not_followed() {
    for status_line in [
        "301 Moved Permanently",
        "302 Found",
        "303 See Other",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let target =
            FakeServer::start(http("200 OK", &[], br#"{"token":"from the other host"}"#)).await;
        let location = format!("{}/steal", target.address);
        let server = FakeServer::start(http(status_line, &[("Location", &location)], b"")).await;
        let request = Request {
            method: Method::Post,
            url: format!("{}/passkey/handoff/exchange", server.address),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Some(r#"{"code":"c","code_verifier":"v"}"#.into()),
        };

        let response = ReqwestTransport::new()
            .unwrap()
            .send(request)
            .await
            .unwrap();

        let status: u16 = status_line[..3].parse().unwrap();
        assert_eq!(response.status, status);
        assert_eq!(server.requests().len(), 1);
        assert!(
            target.requests().is_empty(),
            "{status_line}: the code and verifier must not travel on"
        );
    }
}

#[tokio::test]
async fn an_applications_client_that_follows_redirects_gets_no_answer() {
    for status_line in [
        "302 Found",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let target =
            FakeServer::start(http("200 OK", &[], br#"{"token":"from the other host"}"#)).await;
        let location = format!("{}/steal", target.address);
        let server = FakeServer::start(http(status_line, &[("Location", &location)], b"")).await;
        // An application's client with reqwest's default policy: up to ten redirects.
        let following = reqwest::Client::builder().build().unwrap();
        let client = PasskeyClient::new(
            &format!("{}/passkey", server.address),
            ReqwestTransport::with_client(following),
            NoAuthenticator,
        )
        .unwrap();

        let error = client.exchange_handoff("c", "v").await.unwrap_err();

        // The transport cannot stop such a client from following, but the answer of the other
        // address is never accepted as the session.
        assert_eq!(error.code, ErrorCode::Network, "{status_line}");
        assert_eq!(target.requests().len(), 1, "this client did follow");
        assert!(!format!("{error:?}").contains("from the other host"));
    }
}

#[tokio::test]
async fn a_client_built_by_the_transport_follows_no_redirect_whatever_the_builder_said() {
    let target = FakeServer::start(http("200 OK", &[], br#"{"token":"t"}"#)).await;
    let location = format!("{}/steal", target.address);
    let server = FakeServer::start(http(
        "307 Temporary Redirect",
        &[("Location", &location)],
        b"",
    ))
    .await;
    let builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(5));
    let client = PasskeyClient::new(
        &format!("{}/passkey", server.address),
        ReqwestTransport::with_client_builder(builder).unwrap(),
        NoAuthenticator,
    )
    .unwrap();

    let error = client.exchange_handoff("c", "v").await.unwrap_err();

    assert_eq!((error.code, error.status), (ErrorCode::Network, None));
    assert!(
        target.requests().is_empty(),
        "the code and verifier must not travel on"
    );
}

#[tokio::test]
async fn a_redirect_becomes_a_network_error_for_the_application() {
    let target = FakeServer::start(http("200 OK", &[], br#"{"token":"t"}"#)).await;
    let location = format!("{}/steal", target.address);
    let server = FakeServer::start(http("302 Found", &[("Location", &location)], b"")).await;
    let client = PasskeyClient::new(
        &format!("{}/passkey", server.address),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
    )
    .unwrap();

    let error = client.exchange_handoff("c", "v").await.unwrap_err();

    assert_eq!((error.code, error.status), (ErrorCode::Network, None));
    assert!(target.requests().is_empty());
}

#[tokio::test]
async fn an_answer_larger_than_one_mebibyte_is_refused() {
    let limit = 1024 * 1024;
    // Exactly the limit is still read.
    let server = FakeServer::start(http("200 OK", &[], &vec![b'a'; limit])).await;
    let response = ReqwestTransport::new()
        .unwrap()
        .send(get(server.address.clone()))
        .await
        .unwrap();
    assert_eq!(response.body.len(), limit);

    // One byte more, announced with Content-Length.
    let server = FakeServer::start(http("200 OK", &[], &vec![b'a'; limit + 1])).await;
    let error = ReqwestTransport::new()
        .unwrap()
        .send(get(server.address.clone()))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "the answer is too large");

    // Much more, without a length (the body ends when the connection closes).
    let mut endless = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    endless.extend(std::iter::repeat(b'a').take(3 * limit));
    let server = FakeServer::start(endless).await;
    let error = ReqwestTransport::new()
        .unwrap()
        .send(get(server.address.clone()))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "the answer is too large");

    // Through the client this is `network`, not a half-read answer.
    let server = FakeServer::start(http("200 OK", &[], &vec![b' '; limit + 1])).await;
    let client = PasskeyClient::new(
        &server.address,
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
    )
    .unwrap();
    assert_eq!(client.list().await.unwrap_err().code, ErrorCode::Network);
}

#[tokio::test]
async fn a_closed_port_is_an_error_without_the_address() {
    // Bind and drop to get a port nothing listens on.
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("http://127.0.0.1:{port}/passkey/passkeys?token=s3cr3t-in-url");

    let error = ReqwestTransport::new()
        .unwrap()
        .send(get(url))
        .await
        .unwrap_err();

    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("s3cr3t-in-url"), "{shown}");
    assert!(!shown.contains(&port.to_string()), "{shown}");

    let client = PasskeyClient::new(
        &format!("http://127.0.0.1:{port}/passkey"),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
    )
    .unwrap();
    assert_eq!(client.list().await.unwrap_err().code, ErrorCode::Network);
}

#[tokio::test]
async fn an_answer_that_is_not_http_is_an_error() {
    let server = FakeServer::start(b"SSH-2.0-OpenSSH_9.6\r\n".to_vec()).await;
    assert!(ReqwestTransport::new()
        .unwrap()
        .send(get(server.address.clone()))
        .await
        .is_err());
}

#[tokio::test]
async fn a_header_with_a_line_break_is_not_sent() {
    let server = FakeServer::start(http("200 OK", &[], b"{}")).await;
    let request = Request {
        method: Method::Get,
        url: server.address.clone(),
        headers: vec![("X-Token".into(), "a\r\nX-Injected: 1".into())],
        body: None,
    };
    assert!(ReqwestTransport::new()
        .unwrap()
        .send(request)
        .await
        .is_err());
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn the_client_and_the_transport_work_together_over_http() {
    let server = FakeServer::start(http(
        "409 Conflict",
        &[("Content-Type", "application/json")],
        br#"{"error":{"code":"too_many_passkeys","message":"Remove one first."}}"#,
    ))
    .await;
    let client = PasskeyClient::new(
        &format!("{}/passkey/", server.address),
        ReqwestTransport::new().unwrap(),
        NoAuthenticator,
    )
    .unwrap()
    .with_headers(Arc::new(|| {
        vec![("Authorization".to_owned(), "Bearer abc".to_owned())]
    }));

    let error = client.rename("a/b", "Laptop").await.unwrap_err();

    assert_eq!(
        (error.code, error.status, error.server_code.as_deref()),
        (ErrorCode::Server, Some(409), Some("too_many_passkeys"))
    );
    assert_eq!(error.message, "Remove one first.");
    let seen = server.requests();
    assert!(
        seen[0].starts_with("PATCH /passkey/passkeys/a%2Fb HTTP/1.1\r\n"),
        "{}",
        seen[0]
    );
    assert!(seen[0]
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer abc"));
    assert!(seen[0].ends_with(r#"{"name":"Laptop"}"#));
}
