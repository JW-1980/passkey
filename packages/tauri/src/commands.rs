//! The webview commands (functional design §8.2). Each one is the method of the same name on
//! [`Passkey`](crate::Passkey); none of them accepts an address.

use passkey_client::{PasskeyError, PasskeySummary};
use serde_json::Value;
use tauri::{command, AppHandle, Runtime};

use crate::{Headers, PasskeyExt, Support};

#[command]
pub(crate) async fn support<R: Runtime>(app: AppHandle<R>) -> Support {
    app.passkey().support().await
}

#[command]
pub(crate) async fn sign_in<R: Runtime>(
    app: AppHandle<R>,
    headers: Option<Headers>,
) -> Result<Value, PasskeyError> {
    app.passkey().sign_in(&headers.unwrap_or_default()).await
}

#[command]
pub(crate) async fn register<R: Runtime>(
    app: AppHandle<R>,
    name: Option<String>,
    headers: Option<Headers>,
) -> Result<PasskeySummary, PasskeyError> {
    app.passkey()
        .register(name.as_deref(), &headers.unwrap_or_default())
        .await
}

#[command]
pub(crate) async fn list<R: Runtime>(
    app: AppHandle<R>,
    headers: Option<Headers>,
) -> Result<Vec<PasskeySummary>, PasskeyError> {
    app.passkey().list(&headers.unwrap_or_default()).await
}

#[command]
pub(crate) async fn rename<R: Runtime>(
    app: AppHandle<R>,
    id: String,
    name: String,
    headers: Option<Headers>,
) -> Result<PasskeySummary, PasskeyError> {
    app.passkey()
        .rename(&id, &name, &headers.unwrap_or_default())
        .await
}

#[command]
pub(crate) async fn remove<R: Runtime>(
    app: AppHandle<R>,
    id: String,
    headers: Option<Headers>,
) -> Result<(), PasskeyError> {
    app.passkey()
        .remove(&id, &headers.unwrap_or_default())
        .await
}

#[command]
pub(crate) async fn browser_sign_in<R: Runtime>(app: AppHandle<R>) -> Result<Value, PasskeyError> {
    app.passkey().browser_sign_in().await
}

#[command]
pub(crate) async fn cancel_browser_sign_in<R: Runtime>(app: AppHandle<R>) -> bool {
    app.passkey().cancel_browser_sign_in()
}

#[command]
pub(crate) async fn create<R: Runtime>(
    app: AppHandle<R>,
    options: Value,
) -> Result<Value, PasskeyError> {
    app.passkey().create(options).await
}

#[command]
pub(crate) async fn get<R: Runtime>(
    app: AppHandle<R>,
    options: Value,
) -> Result<Value, PasskeyError> {
    app.passkey().get(options).await
}
