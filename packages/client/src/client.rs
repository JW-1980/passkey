use std::fmt;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::base_url::encode_segment;
use crate::{
    Authenticator, BaseUrl, ConfigError, ErrorCode, Method, PasskeyError, Request, SecretAnswer,
    Transport,
};

/// Gives the extra headers of every request at the moment it is sent: a bearer token, or a CSRF
/// token for a cookie session.
#[cfg(not(target_arch = "wasm32"))]
pub type HeaderProvider = std::sync::Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>;
/// Gives the extra headers of every request at the moment it is sent: a bearer token, or a CSRF
/// token for a cookie session.
#[cfg(target_arch = "wasm32")]
pub type HeaderProvider = std::rc::Rc<dyn Fn() -> Vec<(String, String)>>;

/// Which of the application's extra headers a request carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Headers {
    /// All of them.
    All,
    /// All but `Authorization`: a discoverable sign-in must stay one, whatever session the
    /// application holds (a bearer token on `login/options` means re-confirmation, L18).
    WithoutAuthorization,
    /// None (the handoff exchange is anonymous by contract).
    Nothing,
}

/// The purposes a passkey can have (L19): 1 to 32 of `a-z`, `0-9`, `-` and `_`, starting with a
/// letter. Checked before anything is sent; the server checks it again.
fn check_purpose(purpose: Option<&str>) -> Result<Option<&str>, PasskeyError> {
    match purpose {
        None => Ok(None),
        Some(text)
            if (1..=32).contains(&text.len())
                && text.as_bytes()[0].is_ascii_lowercase()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') =>
        {
            Ok(Some(text))
        }
        Some(_) => Err(PasskeyError::new(
            ErrorCode::Unknown,
            "A purpose is 1 to 32 characters: lower-case letters, digits, - and _, starting with a letter.",
        )),
    }
}

/// A stored passkey as the server describes it. Never holds key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeySummary {
    /// The credential ID (base64url).
    pub id: String,
    /// The name the person gave it.
    pub name: String,
    /// ISO 8601 time of creation.
    pub created_at: String,
    /// ISO 8601 time of the last sign-in, if any.
    pub last_used_at: Option<String>,
    /// Whether the passkey can be synced to other devices.
    pub synced: bool,
    /// WebAuthn transports (`internal`, `hybrid`, `usb`, …).
    pub transports: Vec<String>,
    /// The authenticator's AAGUID (RFC 4122 form) when the server reports one; `None` when it
    /// sends none or the all-zero AAGUID (`null`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
}

/// The account name a new passkey is stored under on the device, for servers that accept it from
/// the client (`register/options` with a `user` body, see `docs/protocol.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountName {
    /// The account name (WebAuthn `user.name`), for example an e-mail address.
    pub name: String,
    /// The name shown to the person (WebAuthn `user.displayName`). Left out when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// A started registration or sign-in: give `public_key` to the authenticator and send its response
/// back with `ceremony`.
#[derive(Debug, Clone, PartialEq)]
pub struct Ceremony {
    /// The server's ID of this ceremony.
    pub ceremony: String,
    /// WebAuthn's `publicKey` options in their JSON form.
    pub public_key: Value,
    /// What the server asks as proof before a passkey is added (`register/options` of the Firebase
    /// hub, `docs/protocol.md`): `{"method":"passkey","ceremony":…,"publicKey":…}` or
    /// `{"method":"reauthentication"}`. `None` when the server asks for none.
    pub proof: Option<Value>,
}

/// The `proof` of `register/verify` for `{"method":"reauthentication"}`: the ID token of a sign-in
/// that took place after the registration was started (see
/// [`finish_registration_with_proof`](PasskeyClient::finish_registration_with_proof)).
pub fn reauthentication_proof(id_token: &str) -> Value {
    json!({ "idToken": id_token })
}

/// What a desktop app asks of the browser page in a handoff. A browser page reads it from its
/// address with [`HandoffRequest::from_address`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffRequest {
    /// PKCE S256 challenge of the app.
    pub challenge: String,
    /// Loopback port the app listens on.
    pub port: u16,
    /// The app's `state`.
    pub state: String,
}

/// Runs the passkey flows against one server. See the crate documentation.
pub struct PasskeyClient<T, A> {
    base: BaseUrl,
    transport: T,
    authenticator: A,
    headers: Option<HeaderProvider>,
}

impl<T, A> fmt::Debug for PasskeyClient<T, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyClient")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

impl<T: Transport, A: Authenticator> PasskeyClient<T, A> {
    /// `base_url` is where the server's passkey routes live, for example
    /// `https://app.example/passkey`. It must be `https://`, or `http://` on a loopback host; in a
    /// browser (WASM) a path such as `/passkey` is accepted too.
    pub fn new(base_url: &str, transport: T, authenticator: A) -> Result<Self, ConfigError> {
        Ok(Self::with_base(
            BaseUrl::parse(base_url, cfg!(target_arch = "wasm32"))?,
            transport,
            authenticator,
        ))
    }

    /// With an already checked base URL.
    pub fn with_base(base: BaseUrl, transport: T, authenticator: A) -> Self {
        Self {
            base,
            transport,
            authenticator,
            headers: None,
        }
    }

    /// Sets the provider of extra headers (see [`HeaderProvider`]). They go with every request
    /// except the handoff exchange, which is anonymous by contract. `Accept` and `Content-Type`
    /// are the client's own and are not replaced. A name that is not an HTTP token, or a value
    /// that holds anything but visible ASCII, spaces and tabs, fails the call with
    /// [`ErrorCode::Unknown`] before anything is sent (a browser's `fetch` refuses other values,
    /// and a native HTTP stack may send them as bytes the server reads differently).
    pub fn with_headers(mut self, headers: HeaderProvider) -> Self {
        self.headers = Some(headers);
        self
    }

    /// The base URL this client talks to.
    pub fn base_url(&self) -> &BaseUrl {
        &self.base
    }

    /// Whether the authenticator can work here.
    pub async fn is_supported(&self) -> bool {
        self.authenticator.is_supported().await
    }

    /// Creates a passkey for the signed-in account and stores it at the server.
    pub async fn register(&self, name: Option<&str>) -> Result<PasskeySummary, PasskeyError> {
        self.register_as(name, None).await
    }

    /// [`register`](Self::register) with the account name for the passkey (see [`AccountName`]).
    /// `None` sends nothing, exactly as `register`. A server that takes the account name from
    /// its own session ignores or refuses it (`docs/protocol.md`, *register/options*).
    pub async fn register_as(
        &self,
        name: Option<&str>,
        user: Option<&AccountName>,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.register_for(name, user, None).await
    }

    /// [`register_as`](Self::register_as) for a purpose (L19): each purpose has its own `user.id`
    /// at the authenticator, so passkeys of different purposes under one relying party never
    /// replace each other. Only a server that knows purposes accepts it (the Firebase hub).
    pub async fn register_for(
        &self,
        name: Option<&str>,
        user: Option<&AccountName>,
        purpose: Option<&str>,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.require_support().await?;
        let start = self.begin_registration_for(user, purpose).await?;
        // The existing factor comes first, then the new passkey is created (as the JS client).
        let proof = self.confirm_registration(&start).await?;
        let credential = self.authenticator.create(start.public_key).await?;
        self.finish_registration_with_proof(&start.ceremony, credential, name, proof)
            .await
    }

    /// Gathers the proof a started registration asks for (see [`Ceremony::proof`]):
    ///
    /// - none asked: `Ok(None)`;
    /// - `passkey`: the person confirms with an existing passkey of the account (one extra
    ///   prompt of the authenticator); returns `{"ceremony":…,"credential":…}`;
    /// - `reauthentication`: this client cannot sign the person in to the identity provider
    ///   again, so it fails with the server code `reauthentication_required` (status 403), as the
    ///   JavaScript client does without `reauthenticate`. Sign in again after
    ///   [`begin_registration_for`](Self::begin_registration_for) and pass
    ///   [`reauthentication_proof`] to
    ///   [`finish_registration_with_proof`](Self::finish_registration_with_proof) instead.
    ///
    /// Any other demand is `invalid_response`.
    pub async fn confirm_registration(
        &self,
        start: &Ceremony,
    ) -> Result<Option<Value>, PasskeyError> {
        let Some(proof) = &start.proof else {
            return Ok(None);
        };
        match proof.get("method").and_then(Value::as_str) {
            Some("passkey") => {
                let ceremony = proof.get("ceremony").and_then(Value::as_str);
                let options = proof.get("publicKey").filter(|value| value.is_object());
                let (Some(ceremony), Some(options)) = (ceremony, options) else {
                    return Err(unknown_proof());
                };
                let credential = self.authenticator.get(options.clone()).await?;
                check_credential(
                    &credential,
                    &["clientDataJSON", "authenticatorData", "signature"],
                )?;
                Ok(Some(
                    json!({ "ceremony": ceremony, "credential": credential }),
                ))
            }
            Some("reauthentication") => Err(PasskeyError::server(
                403,
                Some("reauthentication_required".to_owned()),
                Some("Sign in again to add a passkey.".to_owned()),
            )),
            _ => Err(unknown_proof()),
        }
    }

    /// Signs in with a passkey. Returns the server's own answer to a successful sign-in; what it
    /// holds is the application's choice (a token, a next step).
    pub async fn sign_in(&self) -> Result<Value, PasskeyError> {
        self.require_support().await?;
        let start = self.begin_sign_in().await?;
        let credential = self.authenticator.get(start.public_key).await?;
        let id = credential_id(&credential);
        self.finish_sign_in(&start.ceremony, credential)
            .await
            .map_err(|error| error.with_credential_id(id.as_deref()))
    }

    /// [`sign_in`](Self::sign_in) with the answer as a value that is wiped from memory when it is
    /// dropped (see [`SecretAnswer`]).
    pub async fn sign_in_secret(&self) -> Result<SecretAnswer, PasskeyError> {
        self.require_support().await?;
        let start = self.begin_sign_in().await?;
        let credential = self.authenticator.get(start.public_key).await?;
        let id = credential_id(&credential);
        self.finish_sign_in_secret(&start.ceremony, credential)
            .await
            .map_err(|error| error.with_credential_id(id.as_deref()))
    }

    /// First half of [`register`](Self::register), for callers that drive the authenticator
    /// themselves.
    pub async fn begin_registration(&self) -> Result<Ceremony, PasskeyError> {
        self.begin_registration_as(None).await
    }

    /// [`begin_registration`](Self::begin_registration) with the account name for the passkey:
    /// the body `{"user":{"name":…,"displayName":…}}`, sent only when `user` is given.
    pub async fn begin_registration_as(
        &self,
        user: Option<&AccountName>,
    ) -> Result<Ceremony, PasskeyError> {
        self.begin_registration_for(user, None).await
    }

    /// [`begin_registration_as`](Self::begin_registration_as) for a purpose (L19): the body
    /// `{"user":…,"purpose":…}`, with only the fields that are given.
    pub async fn begin_registration_for(
        &self,
        user: Option<&AccountName>,
        purpose: Option<&str>,
    ) -> Result<Ceremony, PasskeyError> {
        let purpose = check_purpose(purpose)?;
        let mut body = serde_json::Map::new();
        if let Some(user) = user {
            body.insert("user".to_owned(), json!(user));
        }
        if let Some(purpose) = purpose {
            body.insert("purpose".to_owned(), json!(purpose));
        }
        let body = (!body.is_empty()).then_some(Value::Object(body));
        ceremony(
            self.call(Method::Post, "/register/options", body, Headers::All)
                .await?,
        )
    }

    /// Second half of [`register`](Self::register): `credential` is the `RegistrationResponseJSON`.
    /// Sends no proof: for a server that asks for one, use
    /// [`finish_registration_with_proof`](Self::finish_registration_with_proof).
    pub async fn finish_registration(
        &self,
        ceremony: &str,
        credential: Value,
        name: Option<&str>,
    ) -> Result<PasskeySummary, PasskeyError> {
        self.finish_registration_with_proof(ceremony, credential, name, None)
            .await
    }

    /// [`finish_registration`](Self::finish_registration) with the `proof` the server asked for
    /// (from [`confirm_registration`](Self::confirm_registration), or [`reauthentication_proof`]).
    pub async fn finish_registration_with_proof(
        &self,
        ceremony: &str,
        credential: Value,
        name: Option<&str>,
        proof: Option<Value>,
    ) -> Result<PasskeySummary, PasskeyError> {
        check_credential(&credential, &["clientDataJSON", "attestationObject"])?;
        let mut body = json!({ "ceremony": ceremony, "credential": credential });
        if let Some(name) = name {
            body["name"] = json!(name);
        }
        if let Some(proof) = proof {
            body["proof"] = proof;
        }
        summary(
            self.call(Method::Post, "/register/verify", Some(body), Headers::All)
                .await?,
        )
    }

    /// First half of [`sign_in`](Self::sign_in).
    pub async fn begin_sign_in(&self) -> Result<Ceremony, PasskeyError> {
        ceremony(
            self.call(
                Method::Post,
                "/login/options",
                None,
                Headers::WithoutAuthorization,
            )
            .await?,
        )
    }

    /// Re-confirms the signed-in account with one of its own passkeys (L18). The options request
    /// carries the client's `Authorization` header (see [`with_headers`](Self::with_headers)), so
    /// the server lists only that account's passkeys, never an empty list, and refuses an answer
    /// of anyone else's passkey. `purpose` limits the passkeys to one purpose (L19). The answer is
    /// the server's, as with [`sign_in`](Self::sign_in).
    pub async fn reconfirm(&self, purpose: Option<&str>) -> Result<Value, PasskeyError> {
        self.reconfirm_secret(purpose).await?.to_value()
    }

    /// [`reconfirm`](Self::reconfirm) with the answer as a [`SecretAnswer`].
    pub async fn reconfirm_secret(
        &self,
        purpose: Option<&str>,
    ) -> Result<SecretAnswer, PasskeyError> {
        self.require_support().await?;
        let start = self.begin_reconfirm(purpose).await?;
        let credential = self.authenticator.get(start.public_key).await?;
        let id = credential_id(&credential);
        self.finish_sign_in_secret(&start.ceremony, credential)
            .await
            .map_err(|error| error.with_credential_id(id.as_deref()))
    }

    /// First half of [`reconfirm`](Self::reconfirm).
    pub async fn begin_reconfirm(&self, purpose: Option<&str>) -> Result<Ceremony, PasskeyError> {
        let body = check_purpose(purpose)?.map(|purpose| json!({ "purpose": purpose }));
        ceremony(
            self.call(Method::Post, "/login/options", body, Headers::All)
                .await?,
        )
    }

    /// Second half of [`sign_in`](Self::sign_in): `credential` is the `AuthenticationResponseJSON`.
    pub async fn finish_sign_in(
        &self,
        ceremony: &str,
        credential: Value,
    ) -> Result<Value, PasskeyError> {
        self.finish_sign_in_secret(ceremony, credential)
            .await?
            .to_value()
    }

    /// [`finish_sign_in`](Self::finish_sign_in) with the answer as a [`SecretAnswer`].
    pub async fn finish_sign_in_secret(
        &self,
        ceremony: &str,
        credential: Value,
    ) -> Result<SecretAnswer, PasskeyError> {
        check_credential(
            &credential,
            &["clientDataJSON", "authenticatorData", "signature"],
        )?;
        self.call_secret(
            Method::Post,
            "/login/verify",
            Some(json!({ "ceremony": ceremony, "credential": credential })),
            Headers::WithoutAuthorization,
        )
        .await
    }

    /// The passkeys of the signed-in account, oldest first.
    pub async fn list(&self) -> Result<Vec<PasskeySummary>, PasskeyError> {
        self.list_for(None).await
    }

    /// [`list`](Self::list) limited to the passkeys of one purpose (L19).
    pub async fn list_for(
        &self,
        purpose: Option<&str>,
    ) -> Result<Vec<PasskeySummary>, PasskeyError> {
        let path = match check_purpose(purpose)? {
            None => "/passkeys".to_owned(),
            Some(purpose) => format!("/passkeys?purpose={purpose}"),
        };
        let answer = self.call(Method::Get, &path, None, Headers::All).await?;
        answer
            .get("passkeys")
            .cloned()
            .and_then(|list| serde_json::from_value(list).ok())
            .ok_or_else(|| {
                PasskeyError::invalid_response(
                    "The server sent a passkey list this client cannot read.",
                )
            })
    }

    /// Renames a passkey of the signed-in account.
    pub async fn rename(&self, id: &str, name: &str) -> Result<PasskeySummary, PasskeyError> {
        let path = passkey_path(id)?;
        summary(
            self.call(
                Method::Patch,
                &path,
                Some(json!({ "name": name })),
                Headers::All,
            )
            .await?,
        )
    }

    /// Deletes a passkey of the signed-in account.
    pub async fn remove(&self, id: &str) -> Result<(), PasskeyError> {
        let path = passkey_path(id)?;
        self.call(Method::Delete, &path, None, Headers::All)
            .await
            .map(|_| ())
    }

    /// Browser page of the desktop handoff: asks the server for a single-use code for the
    /// signed-in account and returns the loopback URL to send the browser to. An answer that does
    /// not point at `http://127.0.0.1:<the requested port>/` is refused.
    pub async fn authorize_handoff(
        &self,
        request: &HandoffRequest,
    ) -> Result<String, PasskeyError> {
        let body =
            json!({ "challenge": request.challenge, "port": request.port, "state": request.state });
        let answer = self
            .call(Method::Post, "/handoff/authorize", Some(body), Headers::All)
            .await?;
        let expected = format!("http://127.0.0.1:{}/", request.port);
        match answer.get("redirect").and_then(Value::as_str) {
            Some(redirect) if redirect.starts_with(&expected) => Ok(redirect.to_owned()),
            _ => Err(PasskeyError::invalid_response(
                "The server sent a handoff address this client refuses.",
            )),
        }
    }

    /// Desktop side of the handoff: redeems the code with the PKCE verifier. Sent without the
    /// extra headers. Returns the server's own answer (the app's session).
    pub async fn exchange_handoff(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<Value, PasskeyError> {
        self.exchange_handoff_secret(code, code_verifier)
            .await?
            .to_value()
    }

    /// [`exchange_handoff`](Self::exchange_handoff) with the answer as a value that is wiped from
    /// memory when it is dropped (see [`SecretAnswer`]).
    pub async fn exchange_handoff_secret(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<SecretAnswer, PasskeyError> {
        self.call_secret(
            Method::Post,
            "/handoff/exchange",
            Some(json!({ "code": code, "code_verifier": code_verifier })),
            Headers::Nothing,
        )
        .await
    }

    async fn require_support(&self) -> Result<(), PasskeyError> {
        if self.authenticator.is_supported().await {
            Ok(())
        } else {
            Err(PasskeyError::new(
                ErrorCode::Unsupported,
                "Passkeys are not supported on this device.",
            ))
        }
    }

    /// A call whose answer is plain data (options, summaries).
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        with_headers: Headers,
    ) -> Result<Value, PasskeyError> {
        match self.send(method, path, body, with_headers).await? {
            None => Ok(Value::Null),
            Some(text) => serde_json::from_str(&text).map_err(|_| not_json()),
        }
    }

    /// A call whose answer is the application's session: the text is checked to be JSON and
    /// handed on without an unwiped copy.
    async fn call_secret(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        with_headers: Headers,
    ) -> Result<SecretAnswer, PasskeyError> {
        match self.send(method, path, body, with_headers).await? {
            None => Ok(SecretAnswer::new(Zeroizing::new("null".to_owned()))),
            Some(text) => {
                serde_json::from_str::<IgnoredAny>(&text).map_err(|_| not_json())?;
                Ok(SecretAnswer::new(text))
            }
        }
    }

    /// Sends one request. `Ok(None)` is a `204`; `Ok(Some(text))` the body of another success,
    /// not yet read as JSON. A refusal is the error.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        with_headers: Headers,
    ) -> Result<Option<Zeroizing<String>>, PasskeyError> {
        let mut headers = vec![("Accept".to_owned(), "application/json".to_owned())];
        if body.is_some() {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        if with_headers != Headers::Nothing {
            if let Some(provider) = &self.headers {
                for (name, value) in provider() {
                    if !valid_header(&name, &value) {
                        // Neither the name nor the value is repeated: the value can be a token.
                        return Err(PasskeyError::new(
                            ErrorCode::Unknown,
                            "An extra request header is not a valid HTTP header.",
                        ));
                    }
                    // The contract's own two headers are not the application's to change.
                    if name.eq_ignore_ascii_case("accept")
                        || name.eq_ignore_ascii_case("content-type")
                    {
                        continue;
                    }
                    if with_headers == Headers::WithoutAuthorization
                        && name.eq_ignore_ascii_case("authorization")
                    {
                        continue;
                    }
                    headers.push((name, value));
                }
            }
        }
        let request = Request {
            method,
            url: self.base.join(path),
            headers,
            body: body.map(|value| value.to_string()),
        };
        let response = self.transport.send(request).await.map_err(|_| {
            // The transport's text can hold addresses; it is not passed on.
            PasskeyError::new(ErrorCode::Network, "The server could not be reached.")
        })?;

        let status = response.status;
        if (300..400).contains(&status) {
            // A redirect is never followed and is not an answer of the passkey server: the same
            // `network` the JavaScript client reports (its `fetch` runs with `redirect: "error"`).
            return Err(PasskeyError::new(
                ErrorCode::Network,
                "The server answered with a redirect, which is never followed.",
            ));
        }
        // From here on the body can be a session: it is wiped wherever this function drops it.
        let text = Zeroizing::new(response.body);
        let ok = (200..300).contains(&status);
        if ok && status == 204 {
            return Ok(None);
        }
        if !ok {
            let payload: Option<Value> = serde_json::from_str(&text).ok();
            let error = payload.as_ref().and_then(|value| value.get("error"));
            let field = |name: &str| {
                error
                    .and_then(|e| e.get(name))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            };
            let mut refusal = PasskeyError::server(status, field("code"), field("message"));
            refusal.unknown_credential = error
                .and_then(|e| e.get("unknownCredential"))
                .and_then(Value::as_bool)
                == Some(true);
            return Err(refusal);
        }
        Ok(Some(text))
    }
}

/// The route of one passkey. An empty ID, `.` and `..` are refused before anything is sent: a
/// URL parser removes dot segments (also in their `%2E` form), so they would address the list
/// route or the base itself instead of a passkey.
fn passkey_path(id: &str) -> Result<String, PasskeyError> {
    if matches!(id, "" | "." | "..") {
        return Err(PasskeyError::new(
            ErrorCode::Unknown,
            "This is not the ID of a passkey.",
        ));
    }
    Ok(format!("/passkeys/{}", encode_segment(id)))
}

/// The `id` of an authenticator's answer, for [`PasskeyError::credential_id`].
fn credential_id(credential: &Value) -> Option<String> {
    credential
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn unknown_proof() -> PasskeyError {
    PasskeyError::invalid_response("The server asked for a proof this client does not know.")
}

fn not_json() -> PasskeyError {
    PasskeyError::invalid_response("The server did not answer with JSON.")
}

/// A header name is an HTTP token; a value holds visible ASCII, spaces and tabs only (so no line
/// break, no other control character, and nothing a browser's `fetch` refuses as a `ByteString`).
fn valid_header(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && value.bytes().all(|b| matches!(b, b'\t' | 0x20..=0x7e))
}

fn ceremony(answer: Value) -> Result<Ceremony, PasskeyError> {
    let id = answer.get("ceremony").and_then(Value::as_str);
    let public_key = answer.get("publicKey");
    match (id, public_key) {
        (Some(id), Some(public_key))
            if !id.is_empty()
                && public_key.is_object()
                && public_key.get("challenge").is_some_and(Value::is_string) =>
        {
            Ok(Ceremony {
                ceremony: id.to_owned(),
                public_key: public_key.clone(),
                proof: answer
                    .get("proof")
                    .filter(|proof| !proof.is_null())
                    .cloned(),
            })
        }
        _ => Err(PasskeyError::invalid_response(
            "The server sent passkey options this client cannot read.",
        )),
    }
}

fn summary(answer: Value) -> Result<PasskeySummary, PasskeyError> {
    answer
        .get("passkey")
        .cloned()
        .and_then(|passkey| serde_json::from_value(passkey).ok())
        .ok_or_else(|| {
            PasskeyError::invalid_response("The server sent a passkey this client cannot read.")
        })
}

/// An authenticator answer must at least be the documented shape before it goes to the server.
fn check_credential(credential: &Value, response_fields: &[&str]) -> Result<(), PasskeyError> {
    let is_text = |value: Option<&Value>| value.is_some_and(Value::is_string);
    let response = credential.get("response");
    if is_text(credential.get("id"))
        && is_text(credential.get("rawId"))
        && response_fields
            .iter()
            .all(|field| is_text(response.and_then(|r| r.get(*field))))
    {
        Ok(())
    } else {
        Err(PasskeyError::invalid_response(
            "The device returned a passkey answer this client cannot read.",
        ))
    }
}
