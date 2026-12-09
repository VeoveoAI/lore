// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
//! The TLS profile: its suite and groups, what two ends of it negotiate over TLS and over QUIC,
//! and what it refuses.

use std::net::SocketAddr;
use std::sync::Arc;

use lore_transport::tls;
use parking_lot::Mutex;
use quinn::crypto::rustls::HandshakeData;
use rustls::CipherSuite;
use rustls::ClientConfig;
use rustls::ClientConnection;
use rustls::KeyLog;
use rustls::NamedGroup;
use rustls::ProtocolVersion;
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::ServerConnection;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;

#[test]
fn the_profile_is_one_suite_and_three_groups_in_order() {
    let profile = tls::provider();
    assert_eq!(
        profile
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect::<Vec<_>>(),
        [CipherSuite::TLS13_AES_256_GCM_SHA384]
    );
    assert_eq!(
        profile
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect::<Vec<_>>(),
        [
            NamedGroup::MLKEM1024,
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp384r1
        ]
    );
}

#[test]
fn installing_again_keeps_the_profile() {
    tls::install().expect("first install");
    tls::install().expect("second install");
    let installed = CryptoProvider::get_default().expect("an installed provider");
    assert!(tls::is_profile(installed));
}

#[test]
fn aws_lc_defaults_are_not_the_profile() {
    assert!(!tls::is_profile(&aws_lc_rs::default_provider()));
}

#[test]
fn a_generated_certificate_is_p384() {
    let certificate =
        tls::generate_self_signed(vec!["localhost".to_string()]).expect("certificate");
    let key = rcgen::KeyPair::from_pem(&certificate.key_pem).expect("key");
    assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
}

/// A server certificate for `localhost`, as Lore generates one, and its key.
fn server_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let generated = tls::generate_self_signed(vec!["localhost".to_string(), "127.0.0.1".into()])
        .expect("certificate");
    (
        CertificateDer::from_pem_slice(generated.cert_pem.as_bytes()).expect("certificate"),
        PrivateKeyDer::from_pem_slice(generated.key_pem.as_bytes()).expect("key"),
    )
}

fn server_config(
    provider: CryptoProvider,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
}

fn client_config(
    provider: CryptoProvider,
    certificate: CertificateDer<'static>,
) -> Result<ClientConfig, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate)?;
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Drives a TLS handshake in memory. `Ok` carries the negotiated version, suite and group.
fn handshake(
    client: CryptoProvider,
    server: CryptoProvider,
) -> Result<(ProtocolVersion, CipherSuite, NamedGroup), rustls::Error> {
    let (certificate, key) = server_identity();
    let server = server_config(server, certificate.clone(), key)?;
    let client = client_config(client, certificate)?;
    let name = ServerName::try_from("localhost").expect("server name");
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    while client.is_handshaking() || server.is_handshaking() {
        let mut buffer = Vec::new();
        client.write_tls(&mut buffer).expect("client writes");
        server
            .read_tls(&mut buffer.as_slice())
            .expect("server reads");
        server.process_new_packets()?;
        let mut buffer = Vec::new();
        server.write_tls(&mut buffer).expect("server writes");
        client
            .read_tls(&mut buffer.as_slice())
            .expect("client reads");
        client.process_new_packets()?;
    }
    Ok((
        client.protocol_version().expect("version"),
        client.negotiated_cipher_suite().expect("suite").suite(),
        client
            .negotiated_key_exchange_group()
            .expect("group")
            .name(),
    ))
}

#[test]
fn two_ends_of_the_profile_negotiate_ml_kem_1024_on_tls_1_3() {
    assert_eq!(
        handshake(tls::provider(), tls::provider()).expect("handshake"),
        (
            ProtocolVersion::TLSv1_3,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            NamedGroup::MLKEM1024
        )
    );
}

#[test]
fn a_peer_with_only_the_hybrid_gets_it() {
    let hybrid_only = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    assert_eq!(
        handshake(hybrid_only.clone(), tls::provider())
            .expect("client handshake")
            .2,
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        handshake(tls::provider(), hybrid_only)
            .expect("server handshake")
            .2,
        NamedGroup::X25519MLKEM768
    );
}

#[test]
fn a_peer_with_only_p384_gets_it() {
    let p384_only = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::SECP384R1],
        ..aws_lc_rs::default_provider()
    };
    assert_eq!(
        handshake(p384_only, tls::provider()).expect("handshake").2,
        NamedGroup::secp384r1
    );
}

#[test]
fn classical_x25519_and_p256_are_refused() {
    let classical = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
        ..aws_lc_rs::default_provider()
    };
    assert!(handshake(classical.clone(), tls::provider()).is_err());
    assert!(handshake(tls::provider(), classical).is_err());
}

#[test]
fn aes_128_is_refused() {
    let aes_128_only = CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
        ..aws_lc_rs::default_provider()
    };
    assert!(handshake(aes_128_only.clone(), tls::provider()).is_err());
    assert!(handshake(tls::provider(), aes_128_only).is_err());
}

#[test]
fn tls_1_2_is_refused() {
    let tls12_only = CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        ..aws_lc_rs::default_provider()
    };
    assert!(handshake(tls12_only.clone(), tls::provider()).is_err());
    assert!(handshake(tls::provider(), tls12_only).is_err());
}

/// The length of each secret the TLS key schedule derived, by its label. A TLS 1.3 suite's hash
/// sets the length: 48 bytes is SHA-384.
#[derive(Debug, Default)]
struct SecretLengths(Mutex<Vec<(String, usize)>>);

impl KeyLog for SecretLengths {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        self.0.lock().push((label.to_string(), secret.len()));
    }
}

/// What a QUIC handshake between `client` and `server` settled on.
struct QuicHandshake {
    group: NamedGroup,
    secrets: Vec<(String, usize)>,
}

/// Connects a QUIC client on `client` to a server on `server`, both over loopback, with the
/// configurations Lore builds for QUIC.
async fn quic_handshake(
    client: CryptoProvider,
    server: CryptoProvider,
) -> Result<QuicHandshake, quinn::ConnectionError> {
    let (certificate, key) = server_identity();
    let mut server_tls = ServerConfig::builder_with_provider(Arc::new(server))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .expect("server certificate");
    server_tls.alpn_protocols = vec![b"lore-test".to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        tls::quic_server_config(Arc::new(server_tls)).expect("QUIC server crypto"),
    ));
    let loopback: SocketAddr = "127.0.0.1:0".parse().expect("loopback address");
    let server = quinn::Endpoint::server(server_config, loopback).expect("server endpoint");

    let mut roots = RootCertStore::empty();
    roots.add(certificate).expect("trusted certificate");
    let mut client_tls = ClientConfig::builder_with_provider(Arc::new(client))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"lore-test".to_vec()];
    let secrets = Arc::new(SecretLengths::default());
    client_tls.key_log = secrets.clone();
    let mut endpoint = quinn::Endpoint::client(loopback).expect("client endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        tls::quic_client_config(Arc::new(client_tls)).expect("QUIC client crypto"),
    )));

    let connecting = endpoint
        .connect(server.local_addr().expect("server address"), "localhost")
        .expect("connect");
    let accepting = async {
        match server.accept().await {
            Some(incoming) => incoming.await.map(Some),
            None => Ok(None),
        }
    };
    let (client_side, server_side) = tokio::join!(connecting, accepting);
    let connection = client_side?;
    drop(server_side);
    let group = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .expect("handshake data")
        .negotiated_key_exchange_group;
    connection.close(0u32.into(), b"done");
    let secrets = std::mem::take(&mut *secrets.0.lock());
    Ok(QuicHandshake { group, secrets })
}

#[tokio::test]
async fn quic_ends_of_the_profile_negotiate_aes_256_and_ml_kem_1024() {
    let handshake = quic_handshake(tls::provider(), tls::provider())
        .await
        .expect("QUIC handshake");
    assert_eq!(handshake.group, NamedGroup::MLKEM1024);
    // TLS13_AES_256_GCM_SHA384 is the one TLS 1.3 suite whose hash is SHA-384, and the 1-RTT
    // secrets are its hash's length.
    let traffic = handshake
        .secrets
        .iter()
        .filter(|(label, _)| label.ends_with("TRAFFIC_SECRET_0"))
        .map(|(_, length)| *length)
        .collect::<Vec<_>>();
    assert_eq!(traffic, [48, 48]);
}

#[tokio::test]
async fn a_quic_peer_with_only_aes_128_is_refused() {
    let aes_128_only = CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
        ..aws_lc_rs::default_provider()
    };
    assert!(quic_handshake(aes_128_only, tls::provider()).await.is_err());
}
