#![cfg(feature = "verify")]
mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{now, unsigned_jwt, Answer, FakeServer};
use firebase_login::verify::IdTokenVerifier;
use firebase_login::Error;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::OnceLock;

const PROJECT: &str = "shop-test-123";

fn keys() -> &'static (RsaPrivateKey, RsaPrivateKey) {
    static KEYS: OnceLock<(RsaPrivateKey, RsaPrivateKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut rng = rand::thread_rng();
        (
            RsaPrivateKey::new(&mut rng, 2048).expect("key"),
            RsaPrivateKey::new(&mut rng, 2048).expect("key"),
        )
    })
}

fn google_pem() -> String {
    keys()
        .0
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("pem")
}

fn claims(overrides: Value) -> Value {
    let now = now();
    let mut base = json!({
        "iss": format!("https://securetoken.google.com/{PROJECT}"), "aud": PROJECT,
        "auth_time": now - 30, "iat": now - 30, "exp": now + 3570,
        "sub": "uid-1", "user_id": "uid-1", "email": "ann@example.com", "email_verified": true,
        "firebase": { "sign_in_provider": "password" },
    });
    for (key, value) in overrides.as_object().expect("object") {
        if value.is_null() {
            base.as_object_mut().expect("object").remove(key);
        } else {
            base[key] = value.clone();
        }
    }
    base
}

fn sign(header: Value, claims: &Value, key: &RsaPrivateKey) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = SigningKey::<Sha256>::new(key.clone()).sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn token(overrides: Value) -> String {
    sign(
        json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" }),
        &claims(overrides),
        &keys().0,
    )
}

fn verifier() -> IdTokenVerifier {
    IdTokenVerifier::with_static_keys(PROJECT, &[("k1", &google_pem())]).expect("verifier")
}

#[tokio::test]
async fn a_valid_token_gives_the_identity() {
    let identity = verifier().verify(&token(json!({}))).await.expect("valid");
    assert_eq!(identity.uid, "uid-1");
    assert_eq!(identity.email.as_deref(), Some("ann@example.com"));
    assert!(identity.email_verified);
    assert_eq!(identity.method(), "password");
    assert!(!identity.is_multi_factor());
    assert!(identity.is_recent(60));
    assert!(!identity.is_recent(10));
}

#[tokio::test]
async fn broken_tokens_are_refused() {
    let now = now();
    let cases: Vec<(&str, String)> = vec![
        ("alg none", unsigned_jwt(&claims(json!({})))),
        (
            "HS256",
            sign(
                json!({ "alg": "HS256", "kid": "k1" }),
                &claims(json!({})),
                &keys().0,
            ),
        ),
        (
            "no kid",
            sign(json!({ "alg": "RS256" }), &claims(json!({})), &keys().0),
        ),
        (
            "unknown kid",
            sign(
                json!({ "alg": "RS256", "kid": "k9" }),
                &claims(json!({})),
                &keys().0,
            ),
        ),
        (
            "other key",
            sign(
                json!({ "alg": "RS256", "kid": "k1" }),
                &claims(json!({})),
                &keys().1,
            ),
        ),
        (
            "iss",
            token(json!({ "iss": "https://securetoken.google.com/other-project" })),
        ),
        ("aud", token(json!({ "aud": "other-project" }))),
        ("expired", token(json!({ "exp": now - 61 }))),
        ("iat future", token(json!({ "iat": now + 120 }))),
        ("auth_time future", token(json!({ "auth_time": now + 120 }))),
        ("empty sub", token(json!({ "sub": "", "user_id": "" }))),
        (
            "long sub",
            token(json!({ "sub": "a".repeat(129), "user_id": "a".repeat(129) })),
        ),
        ("user_id differs", token(json!({ "user_id": "mallory" }))),
        ("no provider", token(json!({ "firebase": {} }))),
        ("exp text", token(json!({ "exp": "soon" }))),
        ("garbage", "a.b".to_owned()),
    ];
    for (name, bad) in cases {
        match verifier().verify(&bad).await {
            Err(Error::InvalidToken(_)) => {}
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn tampered_payload_is_refused() {
    let good = token(json!({}));
    let evil = token(json!({ "sub": "mallory", "user_id": "mallory" }));
    let parts: Vec<&str> = good.split('.').collect();
    let evil_payload = evil.split('.').nth(1).expect("payload");
    let forged = format!("{}.{}.{}", parts[0], evil_payload, parts[2]);
    assert!(matches!(
        verifier().verify(&forged).await,
        Err(Error::InvalidToken(_))
    ));
}

#[tokio::test]
async fn passkey_claims_count_only_for_custom_sign_ins() {
    let passkey = verifier()
        .verify(&token(json!({ "login_method": "passkey", "login_mfa": true, "firebase": { "sign_in_provider": "custom" } })))
        .await
        .expect("valid");
    assert_eq!(passkey.method(), "passkey");
    assert!(passkey.is_multi_factor());

    let fake = verifier()
        .verify(&token(
            json!({ "login_method": "passkey", "login_mfa": true }),
        ))
        .await
        .expect("valid");
    assert_eq!(fake.login_method(), None);
    assert!(!fake.is_multi_factor());

    let handoff = verifier()
        .verify(&token(json!({ "login_method": "handoff", "login_via": "google.com", "login_mfa": false, "firebase": { "sign_in_provider": "custom" } })))
        .await
        .expect("valid");
    assert_eq!(handoff.method(), "google.com");
    assert!(!handoff.is_multi_factor());
}

#[tokio::test]
async fn a_handoff_keeps_the_browser_sign_in_time() {
    let now = now();
    let identity = verifier()
        .verify(&token(json!({ "auth_time": now - 5, "login_method": "handoff", "login_via": "password",
            "login_mfa": false, "login_auth_time": now - 700, "firebase": { "sign_in_provider": "custom" } })))
        .await
        .expect("valid");
    assert_eq!(identity.effective_auth_time(), now - 700);
    assert!(!identity.is_recent(600));
    // The claim means nothing outside a custom sign-in.
    let other = verifier()
        .verify(&token(json!({ "auth_time": now - 5, "login_method": "handoff", "login_auth_time": now - 700 })))
        .await
        .expect("valid");
    assert!(other.is_recent(600));
}

/// PK-08: the same vector as the PHP `RecencyVectorTest`.
#[tokio::test]
async fn recency_follows_the_shared_vector() {
    let vector: Value =
        serde_json::from_str(include_str!("fixtures/recency.json")).expect("vector");
    let window = vector["window"].as_i64().expect("window");
    let cases = vector["cases"].as_array().expect("cases");
    assert!(cases.len() >= 8);
    for case in cases {
        let now = now();
        let at = |name: &str| case[name].as_i64().map(|offset| now + offset);
        let identity = verifier()
            .verify(&token(json!({
                "auth_time": at("auth_time"),
                "login_method": case["login_method"],
                "login_auth_time": at("login_auth_time"),
                "firebase": { "sign_in_provider": case["provider"] },
            })))
            .await
            .expect("valid");
        assert_eq!(
            Some(identity.effective_auth_time()),
            at("effective"),
            "{}",
            case["name"]
        );
        assert_eq!(
            Some(identity.is_recent(window)),
            case["recent"].as_bool(),
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn a_tenant_token_counts_only_for_the_configured_tenant() {
    let tenant = |name: Option<&str>| {
        let mut firebase = json!({ "sign_in_provider": "password" });
        if let Some(name) = name {
            firebase["tenant"] = json!(name);
        }
        token(json!({ "firebase": firebase }))
    };
    assert!(verifier().verify(&tenant(None)).await.is_ok());
    assert!(verifier().verify(&tenant(Some("shop-a"))).await.is_err());
    let scoped = verifier().with_tenant("shop-a");
    assert!(scoped.verify(&tenant(Some("shop-a"))).await.is_ok());
    assert!(scoped.verify(&tenant(Some("shop-b"))).await.is_err());
    assert!(scoped.verify(&tenant(None)).await.is_err());
}

#[tokio::test]
async fn extreme_times_do_not_panic() {
    // Only that it returns (a debug build panics on an overflow); the values are signed nonsense.
    for claims in [
        json!({ "exp": i64::MAX, "iat": i64::MIN, "auth_time": i64::MIN }),
        json!({ "exp": i64::MIN, "iat": i64::MAX, "auth_time": i64::MAX }),
    ] {
        let _ = verifier().verify(&token(claims)).await;
    }
}

#[tokio::test]
async fn keys_come_from_the_jwks_and_are_cached() {
    let public = keys().0.to_public_key();
    let jwks = json!({ "keys": [{
        "kid": "k1", "kty": "RSA", "alg": "RS256", "use": "sig",
        "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
    }]});
    let server = FakeServer::start(move |_| {
        let mut answer = Answer::json(200, jwks.clone());
        answer.headers.push((
            "Cache-Control".into(),
            "public, max-age=19000, must-revalidate".into(),
        ));
        answer
    });
    let verifier = IdTokenVerifier::with_keys_url(
        PROJECT,
        &format!("http://{}/jwks", server.host()),
        reqwest::Client::new(),
    )
    .expect("verifier");
    verifier.verify(&token(json!({}))).await.expect("valid");
    verifier.verify(&token(json!({}))).await.expect("valid");
    assert!(verifier
        .verify(&sign(
            json!({ "alg": "RS256", "kid": "nope" }),
            &claims(json!({})),
            &keys().0
        ))
        .await
        .is_err());
    assert!(verifier
        .verify(&sign(
            json!({ "alg": "RS256", "kid": "nope" }),
            &claims(json!({})),
            &keys().0
        ))
        .await
        .is_err());
    assert_eq!(
        server.requests().len(),
        1,
        "an unknown kid within a minute of the last fetch does not fetch again"
    );
}

#[tokio::test]
async fn missing_keys_are_unavailable_not_a_refusal() {
    let server = FakeServer::start(|_| Answer::json(500, json!({})));
    let verifier = IdTokenVerifier::with_keys_url(
        PROJECT,
        &format!("http://{}/jwks", server.host()),
        reqwest::Client::new(),
    )
    .expect("verifier");
    assert!(matches!(
        verifier.verify(&token(json!({}))).await,
        Err(Error::Unavailable(_))
    ));
}

/// Moves the clock of the key cache forward; tokens keep their real times.
async fn skip(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn expired_keys_are_refused_an_hour_after_their_expiry() {
    let public = keys().0.to_public_key();
    let jwks = json!({ "keys": [{
        "kid": "k1", "kty": "RSA", "alg": "RS256", "use": "sig",
        "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
    }]});
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let server = FakeServer::start(move |_| {
        if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
            return Answer::json(503, json!({}));
        }
        let mut answer = Answer::json(200, jwks.clone());
        answer
            .headers
            .push(("Cache-Control".into(), "max-age=100".into()));
        answer
    });
    let verifier = IdTokenVerifier::with_keys_url(
        PROJECT,
        &format!("http://{}/jwks", server.host()),
        reqwest::Client::new(),
    )
    .expect("verifier");
    verifier.verify(&token(json!({}))).await.expect("valid");

    // Half a minute before the limit: the fetch fails, and within the next minute the old key
    // still counts until the limit is reached.
    skip(100 + 3600 - 30).await;
    assert!(matches!(
        verifier.verify(&token(json!({}))).await,
        Err(Error::Unavailable(_))
    ));
    skip(10).await;
    verifier
        .verify(&token(json!({})))
        .await
        .expect("still within the hour");
    skip(25).await;
    assert!(matches!(
        verifier.verify(&token(json!({}))).await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(server.requests().len(), 2, "no new fetch within the minute");
}

#[tokio::test]
async fn emulator_mode_is_for_demo_projects_and_unsigned_tokens_only() {
    assert!(IdTokenVerifier::for_emulator("shop-test-123").is_err());
    let verifier = IdTokenVerifier::for_emulator("demo-shop").expect("verifier");
    let now = now();
    let ok = unsigned_jwt(&json!({
        "iss": "https://securetoken.google.com/demo-shop", "aud": "demo-shop", "auth_time": now, "iat": now,
        "exp": now + 3600, "sub": "u", "firebase": { "sign_in_provider": "custom" } }));
    assert_eq!(verifier.verify(&ok).await.expect("valid").uid, "u");
    assert!(verifier
        .verify(&token(
            json!({ "iss": "https://securetoken.google.com/demo-shop", "aud": "demo-shop" })
        ))
        .await
        .is_err());
}
