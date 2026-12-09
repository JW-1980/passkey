//! The plugin's settings: what `tauri.conf.json` holds under `plugins.passkey`, what the Rust
//! builder overrides, and the checked result both produce.

use std::fmt;
use std::time::Duration;

use passkey_client::BaseUrl;
use passkey_desktop::HandoffConfig;
use serde::Deserialize;

/// Shortest and longest time a browser sign-in may wait, in seconds.
pub const TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 10..=900;
/// How long a browser sign-in waits when nothing is configured.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 300;

/// `plugins.passkey` of `tauri.conf.json`. Every field can also be set with the
/// [`Builder`](crate::Builder), which wins.
///
/// ```json
/// { "plugins": { "passkey": {
///     "baseUrl": "https://app.example/passkey",
///     "handoffPage": "https://app.example/desktop-sign-in"
/// } } }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// The server's passkey base URL. Required (here or in the builder).
    pub base_url: Option<String>,
    /// The page the system browser opens for a browser sign-in. Without it a browser sign-in is
    /// `unsupported`.
    pub handoff_page: Option<String>,
    /// Loopback path; must match the server (`passkey.handoff.callback_path`). Default `/callback`.
    pub callback_path: Option<String>,
    /// How long a browser sign-in waits, 10 to 900 seconds. Default 300.
    pub timeout_seconds: Option<u64>,
    /// Title of the page the browser tab shows after the redirect. Default `Sign-in`.
    pub page_title: Option<String>,
    /// Language of that page, a BCP 47 tag such as `nl` (the `lang` of the page). Default `en`.
    pub page_lang: Option<String>,
    /// What the browser tab shows after a successful redirect.
    pub success_text: Option<String>,
    /// What the browser tab shows after a declined or invalid redirect, when `deniedText` or
    /// `invalidText` is not set.
    pub failure_text: Option<String>,
    /// What the browser tab shows after the person declined. Default: `failureText`.
    pub denied_text: Option<String>,
    /// What the browser tab shows for a request that is not a valid answer of this sign-in (for
    /// example a link of an earlier, expired sign-in). Default: `failureText`.
    pub invalid_text: Option<String>,
    /// An extra sentence below `successText`, for example "You have been signed out in this
    /// browser again." Default: none.
    pub success_note: Option<String>,
}

/// The configuration is not acceptable. The application does not start with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "passkey plugin configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// The checked settings the plugin runs with.
#[derive(Debug, Clone)]
pub struct Settings {
    pub(crate) base: BaseUrl,
    pub(crate) handoff_page: Option<String>,
    pub(crate) handoff: HandoffConfig,
}

impl Settings {
    /// Merges the file's configuration with the builder's (`overrides` wins per field) and checks
    /// the result.
    pub fn resolve(file: Option<Config>, overrides: Config) -> Result<Self, ConfigError> {
        let file = file.unwrap_or_default();
        let base_url = overrides.base_url.or(file.base_url).ok_or_else(|| {
            ConfigError(
                "`baseUrl` is missing (set plugins.passkey.baseUrl or Builder::base_url)".into(),
            )
        })?;
        let base = BaseUrl::parse(&base_url, false)
            .map_err(|e| ConfigError(format!("`baseUrl`: {}", e.0)))?;

        let handoff_page = overrides.handoff_page.or(file.handoff_page);
        if let Some(page) = &handoff_page {
            check_page(page)?;
        }

        let defaults = HandoffConfig::default();
        let callback_path = overrides
            .callback_path
            .or(file.callback_path)
            .unwrap_or(defaults.callback_path);
        // The rule of the server and of the browser clients, which build the decline address
        // from this path: nothing that could continue the host or start a query.
        if !callback_path.starts_with('/')
            || !callback_path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
        {
            return Err(ConfigError(
                "`callbackPath` must start with '/' and hold only letters, digits, '/', '_' and '-'"
                    .into(),
            ));
        }

        let seconds = overrides
            .timeout_seconds
            .or(file.timeout_seconds)
            .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
        if !TIMEOUT_RANGE.contains(&seconds) {
            return Err(ConfigError(format!(
                "`timeoutSeconds` must be between {} and {}",
                TIMEOUT_RANGE.start(),
                TIMEOUT_RANGE.end()
            )));
        }

        let page_lang = overrides
            .page_lang
            .or(file.page_lang)
            .unwrap_or(defaults.page_lang);
        if !passkey_desktop::is_page_lang(&page_lang) {
            return Err(ConfigError(
                "`pageLang` must be a language tag such as 'en' or 'nl-NL'".into(),
            ));
        }

        Ok(Self {
            base,
            handoff_page,
            handoff: HandoffConfig {
                callback_path,
                timeout: Duration::from_secs(seconds),
                page_title: overrides
                    .page_title
                    .or(file.page_title)
                    .unwrap_or(defaults.page_title),
                page_lang,
                denied_text: overrides.denied_text.or(file.denied_text),
                invalid_text: overrides.invalid_text.or(file.invalid_text),
                success_note: overrides.success_note.or(file.success_note),
                success_text: overrides
                    .success_text
                    .or(file.success_text)
                    .unwrap_or(defaults.success_text),
                failure_text: overrides
                    .failure_text
                    .or(file.failure_text)
                    .unwrap_or(defaults.failure_text),
            },
        })
    }

    /// The server's passkey base URL, without a trailing slash.
    pub fn base_url(&self) -> &str {
        self.base.as_str()
    }

    /// The page a browser sign-in opens, if one is configured.
    pub fn handoff_page(&self) -> Option<&str> {
        self.handoff_page.as_deref()
    }
}

/// The handoff page follows the rule of the base URL (`https://`, or `http://` on a loopback
/// host; no user info), but may carry a query or a hash route: the handoff parameters are appended.
fn check_page(page: &str) -> Result<(), ConfigError> {
    if page.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ConfigError(
            "`handoffPage` is empty or holds whitespace".into(),
        ));
    }
    let address = page.split(['?', '#']).next().unwrap_or(page);
    BaseUrl::parse(address, false).map(|_| ()).map_err(|e| {
        ConfigError(format!(
            "`handoffPage`: {}",
            e.0.replace("base URL", "address")
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(json: serde_json::Value) -> Config {
        serde_json::from_value(json).expect("a readable configuration")
    }

    fn error(file: Option<Config>, overrides: Config) -> String {
        Settings::resolve(file, overrides)
            .expect_err("the configuration must be refused")
            .to_string()
    }

    #[test]
    fn reads_the_file_and_fills_in_the_defaults() {
        let settings = Settings::resolve(
            Some(config(
                serde_json::json!({ "baseUrl": "https://app.example/passkey/" }),
            )),
            Config::default(),
        )
        .unwrap();
        assert_eq!(settings.base_url(), "https://app.example/passkey");
        assert_eq!(settings.handoff_page(), None);
        assert_eq!(settings.handoff.callback_path, "/callback");
        assert_eq!(settings.handoff.timeout, Duration::from_secs(300));
        assert_eq!(
            settings.handoff.success_text,
            HandoffConfig::default().success_text
        );
        assert_eq!(
            settings.handoff.failure_text,
            HandoffConfig::default().failure_text
        );
        assert_eq!(settings.handoff.page_title, "Sign-in");
        assert_eq!(settings.handoff.page_lang, "en");
        assert_eq!(settings.handoff.denied_text, None);
        assert_eq!(settings.handoff.invalid_text, None);
        assert_eq!(settings.handoff.success_note, None);
    }

    #[test]
    fn reads_every_setting_of_the_file() {
        let settings = Settings::resolve(
            Some(config(serde_json::json!({
                "baseUrl": "https://app.example/passkey",
                "handoffPage": "https://app.example/#/desktop-sign-in",
                "callbackPath": "/done",
                "timeoutSeconds": 60,
                "pageTitle": "Aanmelden",
                "pageLang": "nl",
                "successText": "Ingelogd.",
                "failureText": "Mislukt.",
                "deniedText": "Geweigerd.",
                "invalidText": "Ongeldig of verlopen.",
                "successNote": "U bent in deze browser weer afgemeld."
            }))),
            Config::default(),
        )
        .unwrap();
        assert_eq!(
            settings.handoff_page(),
            Some("https://app.example/#/desktop-sign-in")
        );
        assert_eq!(settings.handoff.callback_path, "/done");
        assert_eq!(settings.handoff.timeout, Duration::from_secs(60));
        assert_eq!(settings.handoff.success_text, "Ingelogd.");
        assert_eq!(settings.handoff.failure_text, "Mislukt.");
        assert_eq!(settings.handoff.page_title, "Aanmelden");
        assert_eq!(settings.handoff.page_lang, "nl");
        assert_eq!(settings.handoff.denied_text.as_deref(), Some("Geweigerd."));
        assert_eq!(
            settings.handoff.invalid_text.as_deref(),
            Some("Ongeldig of verlopen.")
        );
        assert_eq!(
            settings.handoff.success_note.as_deref(),
            Some("U bent in deze browser weer afgemeld.")
        );
    }

    #[test]
    fn the_builder_wins_over_the_file_per_field() {
        let settings = Settings::resolve(
            Some(config(serde_json::json!({
                "baseUrl": "https://file.example/passkey",
                "handoffPage": "https://file.example/sign-in",
                "timeoutSeconds": 60
            }))),
            Config {
                base_url: Some("https://builder.example/passkey".into()),
                timeout_seconds: Some(120),
                ..Config::default()
            },
        )
        .unwrap();
        assert_eq!(settings.base_url(), "https://builder.example/passkey");
        assert_eq!(
            settings.handoff_page(),
            Some("https://file.example/sign-in")
        );
        assert_eq!(settings.handoff.timeout, Duration::from_secs(120));
    }

    #[test]
    fn a_missing_base_url_is_refused() {
        assert!(error(None, Config::default()).contains("`baseUrl` is missing"));
        assert!(error(Some(Config::default()), Config::default()).contains("`baseUrl` is missing"));
    }

    #[test]
    fn a_base_url_that_is_not_https_or_loopback_http_is_refused() {
        for bad in [
            "",
            "http://app.example/passkey",
            "ftp://app.example/passkey",
            "app.example/passkey",
            "/passkey",
            "https://user@app.example/passkey",
            "https://app.example/passkey?x=1",
            "https://app.example/pass key",
            "http://127.0.0.1.evil.example/passkey",
        ] {
            let overrides = Config {
                base_url: Some(bad.into()),
                ..Config::default()
            };
            assert!(
                error(None, overrides).contains("`baseUrl`"),
                "{bad:?} must be refused"
            );
        }
        for good in [
            "https://app.example/passkey",
            "http://127.0.0.1:8000/passkey",
            "http://localhost:8000/passkey",
        ] {
            let overrides = Config {
                base_url: Some(good.into()),
                ..Config::default()
            };
            assert!(
                Settings::resolve(None, overrides).is_ok(),
                "{good:?} must be accepted"
            );
        }
    }

    #[test]
    fn a_handoff_page_that_is_not_a_web_address_is_refused() {
        for bad in [
            "",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://app.example/sign-in",
            "https://user:secret@app.example/sign-in",
            "https://app.example/sign in",
            "https://app.example/sign-in\r\nX: y",
            "intent://app.example/#Intent;scheme=https;end",
            "//app.example/sign-in",
        ] {
            let overrides = Config {
                base_url: Some("https://app.example/passkey".into()),
                handoff_page: Some(bad.into()),
                ..Config::default()
            };
            assert!(
                error(None, overrides).contains("`handoffPage`"),
                "{bad:?} must be refused"
            );
        }
        for good in [
            "https://app.example/sign-in",
            "https://app.example/sign-in?from=app",
            "https://app.example/#/sign-in",
            "http://localhost:8000/sign-in",
        ] {
            let overrides = Config {
                base_url: Some("https://app.example/passkey".into()),
                handoff_page: Some(good.into()),
                ..Config::default()
            };
            assert!(
                Settings::resolve(None, overrides).is_ok(),
                "{good:?} must be accepted"
            );
        }
    }

    #[test]
    fn a_timeout_outside_the_range_is_refused() {
        for bad in [0, 9, 901, u64::MAX] {
            let overrides = Config {
                base_url: Some("https://app.example/passkey".into()),
                timeout_seconds: Some(bad),
                ..Config::default()
            };
            assert!(error(None, overrides).contains("`timeoutSeconds`"), "{bad}");
        }
        for good in [10, 900] {
            let overrides = Config {
                base_url: Some("https://app.example/passkey".into()),
                timeout_seconds: Some(good),
                ..Config::default()
            };
            assert!(Settings::resolve(None, overrides).is_ok(), "{good}");
        }
    }

    #[test]
    fn a_callback_path_with_a_query_or_without_a_slash_is_refused() {
        for bad in [
            "",
            "callback",
            "/callback?x=1",
            "/call back",
            "/callback#x",
            "/a\r\nb",
            "/a.b",
            "/a%2Fb",
            "/@evil.example",
            "/a\\b",
            "/caf\u{e9}",
            "/a:b",
        ] {
            let overrides = Config {
                base_url: Some("https://app.example/passkey".into()),
                callback_path: Some(bad.into()),
                ..Config::default()
            };
            assert!(error(None, overrides).contains("`callbackPath`"), "{bad:?}");
        }
        for good in ["/", "/callback", "/app/done_1-2"] {
            let overrides = Config {
                base_url: Some("https://app.example/passkey".into()),
                callback_path: Some(good.into()),
                ..Config::default()
            };
            assert!(Settings::resolve(None, overrides).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn an_unknown_setting_in_the_file_is_refused() {
        // A misspelt key must not silently fall back to a default.
        assert!(serde_json::from_value::<Config>(
            serde_json::json!({ "baseUrl": "https://app.example/passkey", "handoffpage": "x" })
        )
        .is_err());
    }

    #[test]
    fn refuses_a_page_language_that_is_not_a_language_tag() {
        for lang in [
            "",
            "nl_NL",
            "\"><script>x()</script>",
            "nl\" onload=\"x()",
            "nl-",
        ] {
            let result = Settings::resolve(
                Some(config(serde_json::json!({
                    "baseUrl": "https://app.example/passkey",
                    "pageLang": lang
                }))),
                Config::default(),
            );
            assert!(
                matches!(&result, Err(e) if e.0.contains("pageLang")),
                "accepted {lang:?}"
            );
        }
    }
}
