//! The TLS key exchange of the HTTP clients this crate builds: the hybrid post-quantum group
//! X25519MLKEM768 comes first, so a server that supports it agrees on it without a second round
//! trip, while classical groups stay available for servers that do not.

use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use firebase_login::HubClient;
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{HandshakeKind, NamedGroup, ServerConfig, ServerConnection};

/// reqwest takes the process-wide provider when the application installed one, and otherwise
/// `aws_lc_rs::default_provider()`: the provider asserted here.
#[test]
fn the_default_provider_offers_the_hybrid_group_first_and_keeps_classical_ones() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no process-wide provider is installed, so reqwest uses aws-lc-rs' default"
    );
    let groups: Vec<NamedGroup> = aws_lc_rs::default_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    assert!(groups.contains(&NamedGroup::X25519), "classical fallback");
    assert!(
        groups.contains(&NamedGroup::secp256r1),
        "classical fallback"
    );
}

/// What a TLS server that offers only X25519MLKEM768 saw of one connection.
struct Seen {
    group: Option<NamedGroup>,
    kind: Option<HandshakeKind>,
}

/// Accepts one connection with a server that knows no other key exchange group, runs the handshake
/// as far as the client lets it (the client does not trust the test certificate and aborts after
/// the server's first flight) and reports the group and whether a HelloRetryRequest was needed.
fn hybrid_only_server() -> (u16, thread::JoinHandle<Seen>) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let cert = CertificateDer::from(include_bytes!("fixtures/loopback-cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/loopback-key.der").to_vec(),
    ));
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server certificate");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();

    let handle = thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut connection = ServerConnection::new(Arc::new(config)).expect("server connection");
        // Read and answer until the client gives up (it rejects the certificate) or finishes.
        while connection.is_handshaking() {
            if connection.wants_write() && connection.write_tls(&mut socket).is_err() {
                break;
            }
            if connection.wants_read() {
                match connection.read_tls(&mut socket) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                if connection.process_new_packets().is_err() {
                    break;
                }
            }
        }
        Seen {
            group: connection.negotiated_key_exchange_group().map(|g| g.name()),
            kind: connection.handshake_kind(),
        }
    });
    (port, handle)
}

#[tokio::test]
async fn the_hub_client_sends_a_hybrid_key_share_in_its_first_client_hello() {
    let (port, server) = hybrid_only_server();
    let hub = HubClient::new(&format!("https://127.0.0.1:{port}/passkey")).expect("hub client");

    // The request itself fails: the test certificate is not trusted, which is correct.
    assert!(hub.begin_sign_in().await.is_err());

    let seen = server.join().expect("server thread");
    assert_eq!(seen.group, Some(NamedGroup::X25519MLKEM768));
    // `Full` and not `FullWithHelloRetryRequest`: the client's first key share was already the
    // hybrid one. Without `prefer-post-quantum` the client leads with X25519 and the server must
    // ask again.
    assert_eq!(seen.kind, Some(HandshakeKind::Full));
}
