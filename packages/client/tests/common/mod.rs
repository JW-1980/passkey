//! A scripted transport and authenticator: they answer what the test queued and record what the
//! client asked.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use passkey_client::{
    Authenticator, HeaderProvider, PasskeyClient, PasskeyError, Request, Response, Transport,
    TransportError,
};
use serde_json::{json, Value};

pub const BASE: &str = "https://app.example/passkey";

#[derive(Default)]
pub struct ScriptedTransport {
    answers: Mutex<VecDeque<Result<Response, TransportError>>>,
    requests: Mutex<Vec<Request>>,
}

impl ScriptedTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues an answer with a JSON body.
    pub fn json(self, status: u16, body: Value) -> Self {
        self.raw(status, &body.to_string())
    }

    /// Queues an answer with this exact body text.
    pub fn raw(self, status: u16, body: &str) -> Self {
        self.answers.lock().unwrap().push_back(Ok(Response {
            status,
            body: body.to_owned(),
        }));
        self
    }

    /// Queues a failed connection.
    pub fn unreachable(self, text: &str) -> Self {
        self.answers
            .lock()
            .unwrap()
            .push_back(Err(TransportError(text.to_owned())));
        self
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Transport for ScriptedTransport {
    async fn send(&self, request: Request) -> Result<Response, TransportError> {
        self.requests.lock().unwrap().push(request);
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("the client sent a request the test did not script")
    }
}

pub struct ScriptedAuthenticator {
    pub supported: bool,
    pub create: Result<Value, PasskeyError>,
    pub get: Result<Value, PasskeyError>,
    /// `("create" | "get", options)` per call.
    pub calls: Mutex<Vec<(&'static str, Value)>>,
}

impl ScriptedAuthenticator {
    pub fn working() -> Self {
        Self {
            supported: true,
            create: Ok(registration_response()),
            get: Ok(authentication_response()),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn creating(create: Result<Value, PasskeyError>) -> Self {
        Self {
            create,
            ..Self::working()
        }
    }

    pub fn getting(get: Result<Value, PasskeyError>) -> Self {
        Self {
            get,
            ..Self::working()
        }
    }

    pub fn calls(&self) -> Vec<(&'static str, Value)> {
        self.calls.lock().unwrap().clone()
    }
}

impl Authenticator for ScriptedAuthenticator {
    async fn is_supported(&self) -> bool {
        self.supported
    }
    async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        self.calls.lock().unwrap().push(("create", options));
        self.create.clone()
    }
    async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        self.calls.lock().unwrap().push(("get", options));
        self.get.clone()
    }
}

pub type TestClient<'a> = PasskeyClient<&'a ScriptedTransport, &'a ScriptedAuthenticator>;

pub fn client<'a>(
    transport: &'a ScriptedTransport,
    authenticator: &'a ScriptedAuthenticator,
) -> TestClient<'a> {
    PasskeyClient::new(BASE, transport, authenticator).expect("the test base URL is valid")
}

/// A provider that gives a CSRF header and a bearer token, and counts how often it is asked.
pub fn counting_headers() -> (HeaderProvider, Arc<Mutex<u32>>) {
    let count = Arc::new(Mutex::new(0_u32));
    let seen = count.clone();
    let provider: HeaderProvider = Arc::new(move || {
        let mut count = seen.lock().unwrap();
        *count += 1;
        vec![
            ("X-CSRF-Token".to_owned(), format!("csrf-{count}")),
            (
                "Authorization".to_owned(),
                "Bearer s3cr3t-bearer".to_owned(),
            ),
        ]
    });
    (provider, count)
}

pub fn header<'r>(request: &'r Request, name: &str) -> Vec<&'r str> {
    request
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

pub fn body(request: &Request) -> Value {
    serde_json::from_str(request.body.as_deref().expect("the request has a body"))
        .expect("the request body is JSON")
}

pub fn creation_options() -> Value {
    json!({
        "rp": { "id": "app.example", "name": "App" },
        "user": { "id": "dXNlcg", "name": "ada", "displayName": "Ada" },
        "challenge": "Y2hhbGxlbmdl",
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        "excludeCredentials": [],
    })
}

pub fn request_options() -> Value {
    json!({ "challenge": "c2lnbi1pbg", "rpId": "app.example", "allowCredentials": [], "userVerification": "required" })
}

pub fn registration_response() -> Value {
    json!({
        "id": "Y3JlZA", "rawId": "Y3JlZA", "type": "public-key",
        "response": { "clientDataJSON": "e30", "attestationObject": "o2M", "transports": ["internal"] },
        "clientExtensionResults": {},
    })
}

pub fn authentication_response() -> Value {
    json!({
        "id": "Y3JlZA", "rawId": "Y3JlZA", "type": "public-key",
        "response": { "clientDataJSON": "e30", "authenticatorData": "SZY", "signature": "MEU", "userHandle": "dXNlcg" },
        "clientExtensionResults": {},
    })
}

pub fn summary_json(id: &str, name: &str) -> Value {
    json!({
        "id": id, "name": name, "createdAt": "2026-12-09T10:00:00Z",
        "lastUsedAt": null, "synced": true, "transports": ["internal", "hybrid"],
    })
}
