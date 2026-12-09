//! Browser implementations (feature `web`, target `wasm32-unknown-unknown`): the browser's own
//! passkey API as an [`Authenticator`], and `fetch` as a [`Transport`].
//!
//! Both reach the browser through reflection on the global object, so they work in a window and in
//! a worker, and need no typed bindings.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use serde_json::{Map, Value};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::{
    Authenticator, ConfigError, ErrorCode, HeaderProvider, PasskeyClient, PasskeyError, Request,
    Response, Transport, TransportError,
};

/// A client for the page's own server: [`FetchTransport`] with same-origin cookies and
/// [`WebAuthenticator`]. `base_url` may be a path such as `/passkey`.
pub fn browser_client(
    base_url: &str,
) -> Result<PasskeyClient<FetchTransport, WebAuthenticator>, ConfigError> {
    PasskeyClient::new(base_url, FetchTransport::default(), WebAuthenticator)
}

/// Headers for a Laravel cookie session: echoes the `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`, read
/// at the moment of each request.
pub fn laravel_csrf_headers() -> HeaderProvider {
    std::rc::Rc::new(|| {
        let cookies = get(&js_sys::global(), "document")
            .and_then(|document| get(&document, "cookie"))
            .and_then(|cookie| cookie.as_string())
            .unwrap_or_default();
        cookies
            .split(';')
            .filter_map(|pair| pair.trim().strip_prefix("XSRF-TOKEN="))
            .next()
            .and_then(|raw| js_sys::decode_uri_component(raw).ok())
            .and_then(|decoded| decoded.as_string())
            .map(|token| vec![("X-XSRF-TOKEN".to_owned(), token)])
            .unwrap_or_default()
    })
}

// --- Transport ---------------------------------------------------------------------------------

/// Cookie policy of `fetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Credentials {
    /// Cookies only to the page's own origin (the default).
    #[default]
    SameOrigin,
    /// Cookies also across origins (the server must allow it with CORS).
    Include,
    /// Never cookies: for bearer-token APIs.
    Omit,
}

/// The global `fetch`, with `cache: "no-store"` and `redirect: "error"`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FetchTransport {
    /// Cookie policy.
    pub credentials: Credentials,
}

impl Transport for FetchTransport {
    async fn send(&self, request: Request) -> Result<Response, TransportError> {
        let failed = |what: &str| TransportError(what.to_owned());
        let init = Object::new();
        let headers = Object::new();
        for (name, value) in &request.headers {
            set(&headers, name, &JsValue::from_str(value));
        }
        set(&init, "method", &JsValue::from_str(request.method.as_str()));
        set(&init, "headers", &headers);
        set(&init, "cache", &JsValue::from_str("no-store"));
        set(&init, "redirect", &JsValue::from_str("error"));
        set(
            &init,
            "credentials",
            &JsValue::from_str(match self.credentials {
                Credentials::SameOrigin => "same-origin",
                Credentials::Include => "include",
                Credentials::Omit => "omit",
            }),
        );
        if let Some(body) = &request.body {
            set(&init, "body", &JsValue::from_str(body));
        }

        let global = js_sys::global();
        let fetch: Function = get(&global, "fetch")
            .and_then(|f| f.dyn_into().ok())
            .ok_or_else(|| failed("fetch is not available"))?;
        let promise: Promise = fetch
            .call2(&global, &JsValue::from_str(&request.url), &init)
            .ok()
            .and_then(|p| p.dyn_into().ok())
            .ok_or_else(|| failed("fetch could not start"))?;
        let response = JsFuture::from(promise)
            .await
            .map_err(|_| failed("the request failed"))?;
        let status = get(&response, "status")
            .and_then(|s| s.as_f64())
            .ok_or_else(|| failed("the answer has no status"))? as u16;
        let text: Promise = call0(&response, "text")
            .and_then(|p| p.dyn_into().ok())
            .ok_or_else(|| failed("the answer has no body"))?;
        let body = JsFuture::from(text)
            .await
            .map_err(|_| failed("the answer could not be read"))?
            .as_string()
            .unwrap_or_default();
        Ok(Response { status, body })
    }
}

// --- Authenticator -----------------------------------------------------------------------------

/// The browser's own WebAuthn API (`navigator.credentials`).
///
/// Options are converted from their JSON form by hand (base64url text to bytes for `challenge`,
/// `user.id` and the credential IDs), and results back, so no browser support for
/// `parseCreationOptionsFromJSON` is needed. Binary values inside *extensions* are not converted.
#[derive(Debug, Clone, Copy, Default)]
pub struct WebAuthenticator;

impl WebAuthenticator {
    /// Whether passkeys can be offered in the autofill of an input with
    /// `autocomplete="username webauthn"` (conditional mediation).
    pub async fn supports_autofill(&self) -> bool {
        let Some(class) = get(&js_sys::global(), "PublicKeyCredential") else {
            return false;
        };
        let Some(promise) = call0(&class, "isConditionalMediationAvailable")
            .and_then(|p| p.dyn_into::<Promise>().ok())
        else {
            return false;
        };
        JsFuture::from(promise)
            .await
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    /// Like [`Authenticator::get`], but offers the passkeys in the autofill instead of a prompt.
    /// Resolves when the person picks one; call it when the page loads.
    pub async fn get_with_autofill(&self, options: Value) -> Result<Value, PasskeyError> {
        self.request(options, true).await
    }

    async fn request(&self, options: Value, conditional: bool) -> Result<Value, PasskeyError> {
        let public_key = to_js_options(options, &["allowCredentials"], false)?;
        let wrapper = Object::new();
        set(&wrapper, "publicKey", &public_key);
        if conditional {
            set(&wrapper, "mediation", &JsValue::from_str("conditional"));
        }
        let credential = credentials_call("get", &wrapper).await?;
        if credential.is_null() || credential.is_undefined() {
            return Err(PasskeyError::new(
                ErrorCode::Cancelled,
                "The passkey prompt was closed.",
            ));
        }
        let response = get(&credential, "response").ok_or_else(unreadable)?;
        let mut out = Map::new();
        out.insert(
            "clientDataJSON".into(),
            bytes_field(&response, "clientDataJSON")?,
        );
        out.insert(
            "authenticatorData".into(),
            bytes_field(&response, "authenticatorData")?,
        );
        out.insert("signature".into(), bytes_field(&response, "signature")?);
        if let Some(handle) =
            get(&response, "userHandle").filter(|v| !v.is_null() && !v.is_undefined())
        {
            out.insert("userHandle".into(), Value::String(encode(&handle)?));
        }
        credential_json(&credential, out)
    }
}

impl Authenticator for WebAuthenticator {
    async fn is_supported(&self) -> bool {
        let global = js_sys::global();
        get(&global, "PublicKeyCredential").is_some_and(|c| c.is_function())
            && credentials_container().is_some()
    }

    async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        let public_key = to_js_options(options, &["excludeCredentials"], true)?;
        let wrapper = Object::new();
        set(&wrapper, "publicKey", &public_key);
        let credential = credentials_call("create", &wrapper).await?;
        if credential.is_null() || credential.is_undefined() {
            return Err(PasskeyError::new(
                ErrorCode::Cancelled,
                "The passkey prompt was closed.",
            ));
        }
        let response = get(&credential, "response").ok_or_else(unreadable)?;
        let mut out = Map::new();
        out.insert(
            "clientDataJSON".into(),
            bytes_field(&response, "clientDataJSON")?,
        );
        out.insert(
            "attestationObject".into(),
            bytes_field(&response, "attestationObject")?,
        );
        // Level 3 fields; older browsers lack the methods, and the server does not need them.
        if let Some(data) = call0(&response, "getAuthenticatorData").and_then(|v| encode(&v).ok()) {
            out.insert("authenticatorData".into(), Value::String(data));
        }
        if let Some(algorithm) = call0(&response, "getPublicKeyAlgorithm").and_then(|v| v.as_f64())
        {
            out.insert("publicKeyAlgorithm".into(), Value::from(algorithm as i64));
        }
        if let Some(key) = call0(&response, "getPublicKey").and_then(|v| encode(&v).ok()) {
            out.insert("publicKey".into(), Value::String(key));
        }
        let transports: Vec<Value> = call0(&response, "getTransports")
            .and_then(|list| list.dyn_into::<Array>().ok())
            .map(|list| {
                list.iter()
                    .filter_map(|t| t.as_string())
                    .map(Value::String)
                    .collect()
            })
            .unwrap_or_default();
        out.insert("transports".into(), Value::Array(transports));
        credential_json(&credential, out)
    }

    async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        self.request(options, false).await
    }
}

impl<T: Transport> PasskeyClient<T, WebAuthenticator> {
    /// See [`WebAuthenticator::supports_autofill`].
    pub async fn supports_autofill(&self) -> bool {
        WebAuthenticator.supports_autofill().await
    }

    /// Signs in with a passkey picked from the autofill of an input with
    /// `autocomplete="username webauthn"`.
    pub async fn sign_in_with_autofill(&self) -> Result<Value, PasskeyError> {
        let start = self.begin_sign_in().await?;
        let credential = WebAuthenticator.get_with_autofill(start.public_key).await?;
        self.finish_sign_in(&start.ceremony, credential).await
    }
}

fn credentials_container() -> Option<JsValue> {
    get(&js_sys::global(), "navigator")
        .and_then(|navigator| get(&navigator, "credentials"))
        .filter(|c| c.is_object())
}

async fn credentials_call(method: &str, options: &Object) -> Result<JsValue, PasskeyError> {
    let unsupported = || {
        PasskeyError::new(
            ErrorCode::Unsupported,
            "Passkeys are not supported in this browser.",
        )
    };
    let container = credentials_container().ok_or_else(unsupported)?;
    let function: Function = get(&container, method)
        .and_then(|f| f.dyn_into().ok())
        .ok_or_else(unsupported)?;
    let promise: Promise = function
        .call1(&container, options)
        .map_err(|thrown| from_dom_error(&thrown))?
        .dyn_into()
        .map_err(|_| unreadable())?;
    JsFuture::from(promise)
        .await
        .map_err(|thrown| from_dom_error(&thrown))
}

/// The browser reports a closed prompt, a timeout and a refused permission the same way on purpose.
fn from_dom_error(thrown: &JsValue) -> PasskeyError {
    let name = get(thrown, "name")
        .and_then(|n| n.as_string())
        .unwrap_or_default();
    match name.as_str() {
        "NotAllowedError" | "AbortError" => {
            PasskeyError::new(ErrorCode::Cancelled, "The passkey prompt was closed.")
        }
        "InvalidStateError" => PasskeyError::new(
            ErrorCode::AlreadyRegistered,
            "This device already has a passkey for this account.",
        ),
        "SecurityError" => PasskeyError::new(
            ErrorCode::Security,
            "This page may not use passkeys of this site.",
        ),
        "NotSupportedError" => PasskeyError::new(
            ErrorCode::Unsupported,
            "This device cannot create the requested passkey.",
        ),
        _ => PasskeyError::new(ErrorCode::Unknown, "The passkey prompt failed."),
    }
}

fn unreadable() -> PasskeyError {
    PasskeyError::new(
        ErrorCode::InvalidResponse,
        "The browser returned a passkey answer this client cannot read.",
    )
}

/// Builds the browser's options object: the JSON as an object, with the binary fields as bytes.
fn to_js_options(
    options: Value,
    descriptor_lists: &[&str],
    has_user: bool,
) -> Result<JsValue, PasskeyError> {
    let bad = || {
        PasskeyError::new(
            ErrorCode::InvalidResponse,
            "The server sent passkey options this client cannot read.",
        )
    };
    let challenge = options
        .get("challenge")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(bad)?;
    let object = js_sys::JSON::parse(&options.to_string()).map_err(|_| bad())?;
    set(&object, "challenge", &decode(&challenge).ok_or_else(bad)?);
    if has_user {
        let id = options
            .pointer("/user/id")
            .and_then(Value::as_str)
            .ok_or_else(bad)?;
        let user = get(&object, "user").ok_or_else(bad)?;
        set(&user, "id", &decode(id).ok_or_else(bad)?);
    }
    for list in descriptor_lists {
        let Some(entries) = options.get(*list).and_then(Value::as_array) else {
            continue;
        };
        let js_list: Array = get(&object, list)
            .and_then(|l| l.dyn_into().ok())
            .ok_or_else(bad)?;
        for (index, entry) in entries.iter().enumerate() {
            let id = entry.get("id").and_then(Value::as_str).ok_or_else(bad)?;
            set(
                &js_list.get(index as u32),
                "id",
                &decode(id).ok_or_else(bad)?,
            );
        }
    }
    Ok(object)
}

/// The common part of both response forms.
fn credential_json(
    credential: &JsValue,
    response: Map<String, Value>,
) -> Result<Value, PasskeyError> {
    let id = get(credential, "id")
        .and_then(|v| v.as_string())
        .ok_or_else(unreadable)?;
    let raw_id = bytes_field(credential, "rawId")?;
    let mut out = Map::new();
    out.insert("id".into(), Value::String(id));
    out.insert("rawId".into(), raw_id);
    out.insert("type".into(), Value::String("public-key".into()));
    out.insert("response".into(), Value::Object(response));
    if let Some(attachment) = get(credential, "authenticatorAttachment").and_then(|v| v.as_string())
    {
        out.insert("authenticatorAttachment".into(), Value::String(attachment));
    }
    // Extension results are plain data for the extensions this library asks for (none); binary
    // values in them do not survive JSON and are left out by the browser's own stringify.
    let extensions = call0(credential, "getClientExtensionResults")
        .and_then(|results| js_sys::JSON::stringify(&results).ok())
        .and_then(|text| text.as_string())
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| Value::Object(Map::new()));
    out.insert("clientExtensionResults".into(), extensions);
    Ok(Value::Object(out))
}

fn bytes_field(target: &JsValue, field: &str) -> Result<Value, PasskeyError> {
    let value = get(target, field).ok_or_else(unreadable)?;
    encode(&value).map(Value::String)
}

/// An `ArrayBuffer` (or a view on one) as base64url text.
fn encode(value: &JsValue) -> Result<String, PasskeyError> {
    let bytes = if value.is_instance_of::<js_sys::ArrayBuffer>() {
        Uint8Array::new(value).to_vec()
    } else if let Some(view) = value.dyn_ref::<Uint8Array>() {
        view.to_vec()
    } else {
        return Err(unreadable());
    };
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode(text: &str) -> Option<JsValue> {
    let bytes = URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()?;
    Some(Uint8Array::from(bytes.as_slice()).into())
}

fn get(target: &JsValue, key: &str) -> Option<JsValue> {
    if target.is_null() || target.is_undefined() {
        return None;
    }
    Reflect::get(target, &JsValue::from_str(key))
        .ok()
        .filter(|value| !value.is_undefined())
}

fn set(target: &JsValue, key: &str, value: &JsValue) {
    let _ = Reflect::set(target, &JsValue::from_str(key), value);
}

/// Calls a method without arguments, if it exists.
fn call0(target: &JsValue, method: &str) -> Option<JsValue> {
    get(target, method)
        .and_then(|f| f.dyn_into::<Function>().ok())
        .and_then(|f| f.call0(target).ok())
}
