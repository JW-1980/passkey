//! Example: passkeys from Rust in the browser.
//!
//! The whole integration is `browser_client(base)` plus one call per action; this file only wraps
//! those calls for the page's JavaScript (`www/app.js`). A Rust front end (Leptos, Yew, Dioxus)
//! calls the client directly and needs none of the wrapping.
//!
//! Build with `./build.sh`; the plain-PHP example serves the page at `/wasm`.
#![forbid(unsafe_code)]

use std::rc::Rc;

use passkey_client::web::{browser_client, FetchTransport, WebAuthenticator};
use passkey_client::{ErrorCode, PasskeyClient, PasskeyError};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// The passkey actions of the page, bound to one server.
#[wasm_bindgen]
pub struct Passkeys {
    client: PasskeyClient<FetchTransport, WebAuthenticator>,
}

#[wasm_bindgen]
impl Passkeys {
    /// `base_url` is where the server's passkey routes live (`/passkey`). `csrf_token` is the
    /// token the example server expects in `X-CSRF-Token` on every state-changing request.
    #[wasm_bindgen(constructor)]
    pub fn new(base_url: &str, csrf_token: String) -> Result<Passkeys, JsValue> {
        let client = browser_client(base_url)
            .map_err(|error| js_error(&PasskeyError::new(ErrorCode::Unknown, error.to_string())))?
            .with_headers(Rc::new(move || {
                vec![("X-CSRF-Token".to_owned(), csrf_token.clone())]
            }));
        Ok(Self { client })
    }

    /// For a server with a Laravel cookie session: the `XSRF-TOKEN` cookie is echoed as
    /// `X-XSRF-TOKEN`, and only to the page's own origin. This is all a Laravel page needs.
    #[wasm_bindgen(js_name = forLaravel)]
    pub fn for_laravel(base_url: &str) -> Result<Passkeys, JsValue> {
        let client = PasskeyClient::for_browser(base_url)
            .map_err(|error| js_error(&PasskeyError::new(ErrorCode::Unknown, error.to_string())))?
            .with_laravel_csrf();
        Ok(Self { client })
    }

    /// Whether this browser can use passkeys.
    #[wasm_bindgen(js_name = isSupported)]
    pub async fn is_supported(&self) -> bool {
        self.client.is_supported().await
    }

    /// Creates a passkey for the signed-in account; resolves with its summary.
    pub async fn register(&self, name: Option<String>) -> Result<JsValue, JsValue> {
        answer(self.client.register(name.as_deref()).await)
    }

    /// Signs in with a passkey; resolves with the server's own answer.
    #[wasm_bindgen(js_name = signIn)]
    pub async fn sign_in(&self) -> Result<JsValue, JsValue> {
        answer(self.client.sign_in().await)
    }

    /// The passkeys of the signed-in account, as an array of summaries.
    pub async fn list(&self) -> Result<JsValue, JsValue> {
        answer(self.client.list().await)
    }

    /// Renames a passkey; resolves with its summary.
    pub async fn rename(&self, id: String, name: String) -> Result<JsValue, JsValue> {
        answer(self.client.rename(&id, &name).await)
    }

    /// Deletes a passkey.
    pub async fn remove(&self, id: String) -> Result<(), JsValue> {
        self.client
            .remove(&id)
            .await
            .map_err(|error| js_error(&error))
    }
}

/// A result as a plain JavaScript value, or the error as
/// `{ code, message, status?, serverCode?, credentialId?, unknownCredential? }`.
fn answer<T: Serialize>(result: Result<T, PasskeyError>) -> Result<JsValue, JsValue> {
    let value = result.map_err(|error| js_error(&error))?;
    to_js(&value).ok_or_else(|| {
        js_error(&PasskeyError::new(
            ErrorCode::InvalidResponse,
            "The answer could not be handed to the page.",
        ))
    })
}

fn js_error(error: &PasskeyError) -> JsValue {
    to_js(error).unwrap_or_else(|| JsValue::from_str(error.code.as_str()))
}

fn to_js<T: Serialize>(value: &T) -> Option<JsValue> {
    let text = serde_json::to_string(value).ok()?;
    js_sys::JSON::parse(&text).ok()
}
