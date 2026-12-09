//! The decision behind [`web::laravel_csrf_headers`](crate::web::laravel_csrf_headers), apart
//! from the browser so that it is tested on every target.

use crate::BaseUrl;

/// The header a Laravel cookie session expects, or nothing.
///
/// - `page_origin` is `location.origin`; the token only goes to a base URL on that origin. A
///   token that went to another origin would hand that server the means to forge requests to the
///   page's own.
/// - `cookies` is the page's cookie string; the first non-empty `XSRF-TOKEN` counts.
/// - `decode` is `decodeURIComponent`; a value it refuses gives no header.
pub(crate) fn laravel_headers(
    base: &BaseUrl,
    page_origin: Option<&str>,
    cookies: Option<&str>,
    decode: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    if !page_origin.is_some_and(|origin| base.is_same_origin(origin)) {
        return Vec::new();
    }
    cookies
        .unwrap_or("")
        .split(';')
        .filter_map(|pair| pair.trim_start().strip_prefix("XSRF-TOKEN="))
        .find(|raw| !raw.is_empty())
        .and_then(decode)
        .map(|token| vec![("X-XSRF-TOKEN".to_owned(), token)])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(base: &str, origin: Option<&str>, cookies: Option<&str>) -> Vec<(String, String)> {
        let base = BaseUrl::parse(base, true).expect("a valid base");
        laravel_headers(&base, origin, cookies, |raw| Some(raw.replace("%3D", "=")))
    }

    fn token(value: &str) -> Vec<(String, String)> {
        vec![("X-XSRF-TOKEN".to_owned(), value.to_owned())]
    }

    const PAGE: Option<&str> = Some("https://app.example");

    #[test]
    fn the_token_goes_to_the_pages_own_origin() {
        let cookies = Some("theme=dark; XSRF-TOKEN=abc%3D; other=1");
        assert_eq!(headers("/passkey", PAGE, cookies), token("abc="));
        assert_eq!(
            headers("https://app.example/passkey", PAGE, cookies),
            token("abc=")
        );
        assert_eq!(
            headers("https://app.example:443/passkey", PAGE, cookies),
            token("abc=")
        );
    }

    #[test]
    fn the_token_never_goes_to_another_origin() {
        let cookies = Some("XSRF-TOKEN=abc");
        for base in [
            "https://api.example/passkey",
            "https://app.example.evil.test/passkey",
            "https://app.example:8443/passkey",
            "http://localhost:8080/passkey",
        ] {
            assert_eq!(headers(base, PAGE, cookies), vec![], "{base}");
        }
        // Without a page origin (a sandboxed page, no `location`) an absolute base gets nothing.
        assert_eq!(
            headers("https://app.example/passkey", None, cookies),
            vec![]
        );
        assert_eq!(
            headers("https://app.example/passkey", Some("null"), cookies),
            vec![]
        );
        // And nothing at all when the origin of the page is unknown, also for a relative base.
        assert_eq!(headers("/passkey", None, cookies), vec![]);
    }

    #[test]
    fn the_cookie_is_found_by_its_exact_name() {
        assert_eq!(headers("/passkey", PAGE, None), vec![]);
        assert_eq!(headers("/passkey", PAGE, Some("")), vec![]);
        assert_eq!(
            headers("/passkey", PAGE, Some("NOT-XSRF-TOKEN=abc")),
            vec![]
        );
        assert_eq!(headers("/passkey", PAGE, Some("xsrf-token=abc")), vec![]);
        assert_eq!(headers("/passkey", PAGE, Some("XSRF-TOKEN=")), vec![]);
        assert_eq!(
            headers("/passkey", PAGE, Some("a=XSRF-TOKEN=no;XSRF-TOKEN=yes")),
            token("yes")
        );
        assert_eq!(
            headers(
                "/passkey",
                PAGE,
                Some("XSRF-TOKEN=first; XSRF-TOKEN=second")
            ),
            token("first")
        );
    }

    #[test]
    fn a_value_that_cannot_be_decoded_gives_no_header() {
        let base = BaseUrl::parse("/passkey", true).unwrap();
        assert_eq!(
            laravel_headers(&base, PAGE, Some("XSRF-TOKEN=%E0%A4%A"), |_| None),
            vec![]
        );
    }
}
