//! The webview commands (functional design §8.2). Each one is the method of the same name on
//! [`Passkey`](crate::Passkey); none of them accepts an address.

use passkey_client::{AccountName, PasskeyError, PasskeySummary};
use serde_json::Value;
use tauri::{command, AppHandle, Runtime, Webview};

use crate::{BrowserSignIn, Headers, Owner, PasskeyExt, Support};

/// The webview that called: a browser sign-in it starts ends with it, and only it can finish it.
fn owner<R: Runtime>(webview: &Webview<R>) -> Owner {
    Owner {
        window: webview.window().label().to_owned(),
        webview: webview.label().to_owned(),
    }
}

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
    user: Option<AccountName>,
    purpose: Option<String>,
    headers: Option<Headers>,
) -> Result<PasskeySummary, PasskeyError> {
    app.passkey()
        .register_for(
            name.as_deref(),
            user.as_ref(),
            purpose.as_deref(),
            &headers.unwrap_or_default(),
        )
        .await
}

#[command]
pub(crate) async fn list<R: Runtime>(
    app: AppHandle<R>,
    purpose: Option<String>,
    headers: Option<Headers>,
) -> Result<Vec<PasskeySummary>, PasskeyError> {
    app.passkey()
        .list_for(purpose.as_deref(), &headers.unwrap_or_default())
        .await
}

#[command]
pub(crate) async fn reconfirm<R: Runtime>(
    app: AppHandle<R>,
    purpose: Option<String>,
    headers: Option<Headers>,
) -> Result<Value, PasskeyError> {
    app.passkey()
        .reconfirm(purpose.as_deref(), &headers.unwrap_or_default())
        .await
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
pub(crate) async fn browser_sign_in<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
) -> Result<Value, PasskeyError> {
    app.passkey()
        .platform_core()?
        .browser_sign_in_for(Some(owner(&webview)))
        .await?
        .to_value()
}

#[command]
pub(crate) async fn begin_browser_sign_in<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
) -> Result<BrowserSignIn, PasskeyError> {
    app.passkey()
        .platform_core()?
        .begin_browser_sign_in_for(Some(owner(&webview)))
        .await
}

#[command]
pub(crate) async fn finish_browser_sign_in<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
) -> Result<Value, PasskeyError> {
    app.passkey()
        .platform_core()?
        .finish_browser_sign_in_for(Some(&owner(&webview)))
        .await?
        .to_value()
}

/// Only the sign-in this webview started: a page cannot end the sign-in of another window, nor
/// one that the application started from Rust. The Rust API cancels whatever is waiting.
#[command]
pub(crate) async fn cancel_browser_sign_in<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
) -> bool {
    app.passkey().cancel_browser_sign_in_of(&owner(&webview))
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
