// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
//! The TLS profile in a process that installed another provider first. A process's provider
//! cannot be replaced, so these run in a process of their own.

use lore_transport::tls;
use lore_transport::tls::TlsProfileError;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;

/// Installs AWS-LC's default provider, as a host program that chose its own would.
#[ctor::ctor]
fn install_another_provider() {
    aws_lc_rs::default_provider()
        .install_default()
        .expect("the first provider installs");
}

#[test]
fn install_refuses_another_provider() {
    assert_eq!(tls::install(), Err(TlsProfileError::OtherProviderInstalled));
    let installed = CryptoProvider::get_default().expect("an installed provider");
    assert!(!tls::is_profile(installed));
}

#[test]
fn grpc_clients_refuse_another_provider() {
    assert_eq!(
        tls::grpc_client_tls_config().err(),
        Some(TlsProfileError::OtherProviderInstalled)
    );
}
