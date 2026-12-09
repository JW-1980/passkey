/// The webview commands of the plugin. Each gets an `allow-…` and a `deny-…` permission; the
/// default permission set (`permissions/default.toml`) allows all of them.
const COMMANDS: &[&str] = &[
    "support",
    "sign_in",
    "register",
    "list",
    "reconfirm",
    "rename",
    "remove",
    "browser_sign_in",
    "begin_browser_sign_in",
    "finish_browser_sign_in",
    "cancel_browser_sign_in",
    "create",
    "get",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
