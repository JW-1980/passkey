//! The two parts that differ per platform: the authenticator and the way the browser is opened.
//!
//! - Android: both go through the plugin's Kotlin part (Credential Manager, a view intent).
//! - Windows, macOS, Linux: there is no authenticator (a webview is not the site; sign-in goes
//!   through the system browser), and the browser is opened with the system's default handler.
//! - iOS: no native part exists. There is no authenticator and no default opener; an application
//!   supplies its own with [`Builder::opener`](crate::Builder::opener).

use std::sync::Arc;

use passkey_client::{Authenticator, PasskeyError};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tauri::plugin::PluginApi;
use tauri::Runtime;

use crate::core::Opener;

/// The application's own way to open an address in the browser.
pub(crate) type OpenFn = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

#[cfg(target_os = "android")]
mod android {
    use passkey_client::PasskeyError;
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use tauri::plugin::mobile::PluginInvokeError;
    use tauri::plugin::PluginHandle;
    use tauri::Runtime;

    use crate::bridge;

    /// Package and class of the Kotlin part (`android/src/main/java/…/PasskeyPlugin.kt`).
    pub(super) const PACKAGE: &str = "com.jw1980.passkey.tauri";
    pub(super) const CLASS: &str = "PasskeyPlugin";

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CredentialArgs {
        request_json: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CredentialAnswer {
        response_json: String,
    }

    #[derive(Deserialize)]
    struct SupportAnswer {
        native: bool,
    }

    #[derive(Serialize)]
    struct OpenArgs<'a> {
        url: &'a str,
    }

    fn failure(error: PluginInvokeError) -> PasskeyError {
        match error {
            PluginInvokeError::InvokeRejected(rejected) => {
                bridge::rejection(rejected.code.as_deref(), rejected.message.as_deref())
            }
            other => bridge::bridge_failure(&other.to_string()),
        }
    }

    pub(super) async fn is_supported<R: Runtime>(handle: &PluginHandle<R>) -> bool {
        handle
            .run_mobile_plugin_async::<SupportAnswer>("nativeSupport", ())
            .await
            .map(|answer| answer.native)
            .unwrap_or(false)
    }

    /// `command` is `nativeCreate` or `nativeGet`; `options` are WebAuthn's JSON options.
    pub(super) async fn credential<R: Runtime>(
        handle: &PluginHandle<R>,
        command: &str,
        options: Value,
    ) -> Result<Value, PasskeyError> {
        let answer: CredentialAnswer = handle
            .run_mobile_plugin_async(
                command,
                CredentialArgs {
                    request_json: options.to_string(),
                },
            )
            .await
            .map_err(failure)?;
        bridge::credential(&answer.response_json)
    }

    pub(super) async fn open<R: Runtime>(
        handle: &PluginHandle<R>,
        url: &str,
    ) -> Result<(), String> {
        handle
            .run_mobile_plugin_async::<()>("nativeOpenUrl", OpenArgs { url })
            .await
            .map_err(|error| match error {
                PluginInvokeError::InvokeRejected(rejected) => rejected
                    .message
                    .unwrap_or_else(|| "the browser could not be opened".to_owned()),
                other => other.to_string(),
            })
    }
}

/// The platform's passkey API: Credential Manager on Android, nothing elsewhere.
pub(crate) struct PlatformAuthenticator<R: Runtime> {
    #[cfg(target_os = "android")]
    handle: tauri::plugin::PluginHandle<R>,
    #[cfg(not(target_os = "android"))]
    runtime: std::marker::PhantomData<fn() -> R>,
}

#[cfg(target_os = "android")]
impl<R: Runtime> Authenticator for PlatformAuthenticator<R> {
    async fn is_supported(&self) -> bool {
        android::is_supported(&self.handle).await
    }
    async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        android::credential(&self.handle, "nativeCreate", options).await
    }
    async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        android::credential(&self.handle, "nativeGet", options).await
    }
}

#[cfg(not(target_os = "android"))]
impl<R: Runtime> Authenticator for PlatformAuthenticator<R> {
    async fn is_supported(&self) -> bool {
        passkey_client::NoAuthenticator.is_supported().await
    }
    async fn create(&self, options: Value) -> Result<Value, PasskeyError> {
        passkey_client::NoAuthenticator.create(options).await
    }
    async fn get(&self, options: Value) -> Result<Value, PasskeyError> {
        passkey_client::NoAuthenticator.get(options).await
    }
}

/// Opens the browser: the application's own function when it gave one, else the platform's way.
pub(crate) struct PlatformOpener<R: Runtime> {
    custom: Option<OpenFn>,
    #[cfg(target_os = "android")]
    handle: tauri::plugin::PluginHandle<R>,
    #[cfg(not(target_os = "android"))]
    runtime: std::marker::PhantomData<fn() -> R>,
}

impl<R: Runtime> Opener for PlatformOpener<R> {
    fn is_available(&self) -> bool {
        Self::has_a_way(self.custom.is_some(), cfg!(target_os = "ios"))
    }

    async fn open(&self, url: &str) -> Result<(), String> {
        if let Some(custom) = &self.custom {
            return custom(url);
        }
        #[cfg(target_os = "android")]
        {
            android::open(&self.handle, url).await
        }
        #[cfg(desktop)]
        {
            // The launcher can take a moment (the `open` crate waits up to 250 ms to see whether
            // it fails at once): not on a thread of the asynchronous runtime.
            let url = url.to_owned();
            off_the_runtime(move || open_with_system_handler(&url)).await
        }
        #[cfg(target_os = "ios")]
        {
            let _ = url;
            Err("this platform has no default way to open the browser; set Builder::opener".into())
        }
    }
}

impl<R: Runtime> PlatformOpener<R> {
    /// iOS has no native part and so no default way to open the browser.
    pub(crate) fn has_a_way(custom: bool, ios: bool) -> bool {
        custom || !ios
    }
}

/// Runs a blocking step on the runtime's thread pool for blocking work.
#[cfg_attr(not(any(desktop, test)), allow(dead_code))]
pub(crate) async fn off_the_runtime<F>(step: F) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(step)
        .await
        .map_err(|e| e.to_string())?
}

/// The operating system's default handler for the address (`xdg-open` and friends, `open`,
/// `explorer`), through the `open` crate. A launcher that cannot be started or fails at once is an
/// error; it is never silent.
#[cfg(desktop)]
fn open_with_system_handler(url: &str) -> Result<(), String> {
    // Without the address: it holds the handoff's `state`.
    open::that_detached(url).map_err(|e| format!("{:?}", e.kind()))
}

/// Builds the two parts for this platform. On Android this registers the Kotlin part.
pub(crate) fn parts<R: Runtime, C: DeserializeOwned>(
    api: &PluginApi<R, C>,
    custom_opener: Option<OpenFn>,
) -> Result<(PlatformAuthenticator<R>, PlatformOpener<R>), Box<dyn std::error::Error>> {
    #[cfg(target_os = "android")]
    {
        let handle = api.register_android_plugin(android::PACKAGE, android::CLASS)?;
        Ok((
            PlatformAuthenticator {
                handle: handle.clone(),
            },
            PlatformOpener {
                custom: custom_opener,
                handle,
            },
        ))
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = api;
        Ok((
            PlatformAuthenticator {
                runtime: std::marker::PhantomData,
            },
            PlatformOpener {
                custom: custom_opener,
                runtime: std::marker::PhantomData,
            },
        ))
    }
}
