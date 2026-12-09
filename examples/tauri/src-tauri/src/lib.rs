//! The smallest Tauri application with `tauri-plugin-passkey`.
//!
//! The whole integration is the `.plugin(…)` line below, the two values under `plugins.passkey`
//! in `tauri.conf.json`, the permission `passkey:default` in `capabilities/default.json`, and one
//! call in the page (`ui/app.js`, built from `src/main.ts`): `tauriPasskeys().signInWithBrowser()`.

/// Adds the application's plugins to a builder (the real one, or the mock one of the tests).
pub fn with_plugins<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.plugin(tauri_plugin_passkey::init())
}

/// Starts the application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    with_plugins(tauri::Builder::default())
        .run(tauri::generate_context!())
        .expect("the application could not start");
}
