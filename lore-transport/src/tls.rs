// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
//! TLS for the transport layer: the profile every connection uses, and the certificate helpers
//! shared across it.
//!
//! The profile is TLS 1.3 with `TLS13_AES_256_GCM_SHA384` only, and ML-KEM-1024 key establishment,
//! falling back to the hybrid `X25519MLKEM768` and then to P-384 for a peer without it, all on
//! AWS-LC ([`provider`]). A process calls [`install`] before it builds a client or a server, so
//! that reqwest and tonic, which take the process's provider, build their configurations from it.
//! The QUIC configurations name [`provider`] themselves ([`quic_client_config`],
//! [`quic_server_config`]).
//!
//! This module also owns the PEM loading primitives used by both the QUIC client and the server
//! endpoints, the roots clients verify servers against ([`client_root_store`]), plus
//! [`generate_self_signed`] for producing ephemeral certificates when none have been supplied via
//! configuration (zero-config local development).

use std::path::Path;
use std::sync::Arc;
use std::sync::LazyLock;

use lore_base::lore_warn;
use lore_error_set::prelude::*;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::crypto::rustls::QuicServerConfig;
use rcgen::CertificateParams;
use rcgen::KeyPair;
use rcgen::PKCS_ECDSA_P384_SHA384;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls_native_certs::load_native_certs;
use tonic::transport::ClientTlsConfig;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::error::ProtocolError;

/// The key-establishment groups the profile offers and accepts, in preference order.
pub fn key_exchange_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP384R1,
    ]
}

/// The profile as a rustls provider: AWS-LC with the one TLS 1.3 suite and the profile's groups.
/// It has no TLS 1.2 suite, so no configuration built from it negotiates TLS 1.2.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: key_exchange_groups(),
        ..aws_lc_rs::default_provider()
    }
}

/// Installs [`provider`] as the process's provider. Installing it again is a no-op. Fails when
/// another provider is installed, since a process's provider cannot be replaced.
pub fn install() -> Result<(), TlsProfileError> {
    if let Some(installed) = CryptoProvider::get_default() {
        return is_profile(installed)
            .then_some(())
            .ok_or(TlsProfileError::OtherProviderInstalled);
    }
    match provider().install_default() {
        Ok(()) => Ok(()),
        // Another thread installed one first.
        Err(_) => CryptoProvider::get_default()
            .filter(|installed| is_profile(installed))
            .map(|_| ())
            .ok_or(TlsProfileError::OtherProviderInstalled),
    }
}

/// Whether `candidate` offers exactly the profile's suites and groups, in its order.
#[lore_macro::test_pub]
fn is_profile(candidate: &CryptoProvider) -> bool {
    let profile = provider();
    candidate
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .eq(profile.cipher_suites.iter().map(|suite| suite.suite()))
        && candidate
            .kx_groups
            .iter()
            .map(|group| group.name())
            .eq(profile.kx_groups.iter().map(|group| group.name()))
}

/// Why the profile is not the process's provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TlsProfileError {
    #[error(
        "another TLS provider is already installed; install the TLS profile before any client or server is built"
    )]
    OtherProviderInstalled,
    #[error("the TLS provider has no QUIC Initial suite")]
    NoQuicInitialSuite,
}

/// The suite that protects QUIC Initial packets: `TLS13_AES_128_GCM_SHA256`.
///
/// RFC 9001 §5.2 fixes Initial packet protection to this suite, keyed from the connection ID the
/// client chose, so it hides nothing from an observer of the connection. It is protocol-fixed
/// Initial protection, not a negotiable suite: it is never offered to the peer, and the handshake
/// negotiates only the profile's `TLS13_AES_256_GCM_SHA384`.
fn quic_initial_suite() -> Result<rustls::quic::Suite, TlsProfileError> {
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .ok_or(TlsProfileError::NoQuicInitialSuite)
}

/// The QUIC client configuration for `crypto`, which is built from [`provider`]; see
/// [`quic_initial_suite`] for its Initial packet protection.
pub fn quic_client_config(
    crypto: Arc<rustls::ClientConfig>,
) -> Result<QuicClientConfig, ProtocolError> {
    let initial = quic_initial_suite().internal("QUIC Initial protection")?;
    Ok(QuicClientConfig::with_initial(crypto, initial)
        .internal("configuring QUIC client crypto")?)
}

/// The QUIC server configuration for `crypto`, which is built from [`provider`]; see
/// [`quic_initial_suite`] for its Initial packet protection.
pub fn quic_server_config(
    crypto: Arc<rustls::ServerConfig>,
) -> Result<QuicServerConfig, ProtocolError> {
    let initial = quic_initial_suite().internal("QUIC Initial protection")?;
    Ok(QuicServerConfig::with_initial(crypto, initial)
        .internal("configuring QUIC server crypto")?)
}

/// Load one or more certificates from a PEM file.
pub fn load_certs(path: impl AsRef<Path>) -> Result<Vec<CertificateDer<'static>>, ProtocolError> {
    CertificateDer::pem_file_iter(path)
        .map_err(|e| ProtocolError::internal(format!("failed to read certificate file: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ProtocolError::internal(format!("invalid certificate: {e}")))
}

/// Load a private key from a PEM file.
pub fn load_private_key(path: impl AsRef<Path>) -> Result<PrivateKeyDer<'static>, ProtocolError> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => {
            ProtocolError::internal("no private keys found")
        }
        other => ProtocolError::internal(format!("malformed private key: {other}")),
    })
}

/// A freshly generated self-signed certificate and its private key, both
/// PEM-encoded.
///
/// Intended for ephemeral, zero-config use where no certificate has been
/// supplied via configuration. These certificates are not trusted by any CA and
/// must never be relied on for production traffic.
pub struct SelfSignedCert {
    /// PEM-encoded certificate.
    pub cert_pem: String,
    /// PEM-encoded private key (PKCS#8).
    pub key_pem: String,
}

/// Generate an ephemeral self-signed P-384 certificate covering the given subject
/// alternative names.
///
/// Each entry that parses as an IP address is added as an IP SAN; everything
/// else is treated as a DNS name. The returned key/cert pair lives only as long
/// as the caller keeps it — nothing is persisted by this function.
pub fn generate_self_signed(
    subject_alt_names: Vec<String>,
) -> Result<SelfSignedCert, ProtocolError> {
    let generate = || {
        let signing_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let cert = CertificateParams::new(subject_alt_names)?.self_signed(&signing_key)?;
        Ok::<_, rcgen::Error>((cert, signing_key))
    };
    let (cert, signing_key) = generate().map_err(|e| {
        ProtocolError::internal(format!("failed to generate self-signed certificate: {e}"))
    })?;

    Ok(SelfSignedCert {
        cert_pem: cert.pem(),
        key_pem: signing_key.serialize_pem(),
    })
}

static CLIENT_ROOT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut store = RootCertStore {
        roots: TLS_SERVER_ROOTS.to_vec(),
    };
    let native_certs = load_native_certs();
    if native_certs.certs.is_empty() {
        lore_warn!(
            "no certificates loaded from the OS trust store, continuing with the built-in webpki roots: {:?}",
            native_certs.errors
        );
    }
    store.add_parsable_certificates(native_certs.certs);
    Arc::new(store)
});

/// Roots for verifying servers: the bundled webpki roots and the certificates in the OS trust
/// store, loaded once per process.
pub fn client_root_store() -> Arc<RootCertStore> {
    CLIENT_ROOT_STORE.clone()
}

/// TLS configuration for gRPC clients, trusting [`client_root_store`]. tonic builds it from the
/// process's provider, so this installs the profile first, and fails where another provider is
/// installed.
pub fn grpc_client_tls_config() -> Result<ClientTlsConfig, TlsProfileError> {
    install()?;
    Ok(ClientTlsConfig::new()
        .assume_http2(true)
        .trust_anchors(client_root_store().roots.iter().cloned()))
}
