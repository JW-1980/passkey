# Tauri example

A Tauri 2 application that signs in with a passkey through `tauri-plugin-passkey`. The whole
integration is:

1. One dependency: `tauri-plugin-passkey` in `src-tauri/Cargo.toml`.
2. One line: `.plugin(tauri_plugin_passkey::init())` in `src-tauri/src/lib.rs`.
3. Two configuration values, `plugins.passkey.baseUrl` and `plugins.passkey.handoffPage`, in
   `src-tauri/tauri.conf.json`.
4. The permission `passkey:default` in `src-tauri/capabilities/default.json` (or single
   `passkey:allow-…` permissions when the webview should reach fewer commands).
5. One call in the webview: `await tauriPasskeys().signInWithBrowser()` (`src/main.ts`), or in
   Rust: `app.passkey().browser_sign_in().await`.

On Android the same application also offers `signIn()` through Credential Manager; that needs the
server's Android settings (the app's origin and `assetlinks.json`, see `docs/protocol.md`).
`tauriPasskeys().support()` says which of the two the current platform offers.

The content security policy needs no `connect-src` for the passkey server: every call to it is
made from Rust.

## Running it

The example expects a passkey server at `http://localhost:8765/passkey` with a handoff page at
`http://localhost:8765/desktop-sign-in` (change both in `tauri.conf.json`). Bundle the webview
script, then start the application:

```sh
cd packages/js
npx esbuild ../../examples/tauri/src/main.ts --bundle --format=esm --target=es2022 \
    --outfile=../../examples/tauri/ui/app.js
cd ../../examples/tauri/src-tauri
cargo run
```

`cargo test` in `src-tauri` drives the plugin's commands through Tauri's real IPC and permission
checks with a mock window; it needs no server and no display.
