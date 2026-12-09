// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lore_base::runtime::LORE_CONTEXT;
use lore_base::test_util::TempDir;
use lore_server::auth::jwt::TokenVerification;
use lore_server::authnz::repository_authorizer::AllowAllRepositoryAuthorizer;
use lore_server::http::LoreHttpServer;
use lore_server::http::server::LoreHttpServerSettings;
use lore_server::tls::CertificateSettings;
use lore_transport::tls::generate_self_signed;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::store::test_support::test_store_create;

fn write_certificate(dir: &Path) -> (CertificateSettings, String) {
    let generated = generate_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_file = dir.join("cert.pem");
    let pkey_file = dir.join("key.pem");
    std::fs::write(&cert_file, &generated.cert_pem).unwrap();
    std::fs::write(&pkey_file, &generated.key_pem).unwrap();
    (
        CertificateSettings {
            cert_chain: None,
            cert_file,
            pkey_file,
        },
        generated.cert_pem,
    )
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// Runs `check` against a server on a free port with `certificate`, and shuts it down.
async fn with_server<F: Future<Output = ()>>(
    certificate: Option<CertificateSettings>,
    check: impl FnOnce(u16) -> F,
) {
    let (immutable_store, mutable_store, execution) = test_store_create().await.unwrap();
    LORE_CONTEXT
        .scope(execution, async move {
            let port = free_port().await;
            let settings = LoreHttpServerSettings {
                certificate,
                host: "127.0.0.1".to_string(),
                port: i32::from(port),
                ..LoreHttpServerSettings::test_default()
            };
            let (stop, stopped) = oneshot::channel::<()>();
            let server = lore_base::lore_spawn!(LoreHttpServer::serve(
                settings,
                immutable_store,
                mutable_store,
                TokenVerification::Ignore,
                Arc::new(AllowAllRepositoryAuthorizer),
                async move {
                    let _ = stopped.await;
                },
            ));
            check(port).await;
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), server)
                .await
                .expect("the server stops")
                .unwrap()
                .unwrap();
        })
        .await;
}

async fn health(client: &reqwest::Client, url: &str) -> reqwest::Result<reqwest::StatusCode> {
    let mut last = None;
    for _ in 0..100 {
        match client.get(url).send().await {
            Ok(response) => return Ok(response.status()),
            Err(err) => last = Some(err),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(last.unwrap())
}

#[tokio::test]
async fn a_configured_certificate_serves_https_and_nothing_else() {
    let dir = TempDir::new("lore-http-tls");
    let (certificate, cert_pem) = write_certificate(dir.path());
    with_server(Some(certificate), |port| async move {
        let trusted = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap())
            .build()
            .unwrap();
        let status = health(&trusted, &format!("https://localhost:{port}/health_check"))
            .await
            .unwrap();
        assert_eq!(status, reqwest::StatusCode::OK);

        // The client that does not trust the certificate is refused by its own TLS.
        let untrusted = reqwest::Client::new()
            .get(format!("https://localhost:{port}/health_check"))
            .send()
            .await;
        assert!(untrusted.is_err(), "an untrusted certificate was accepted");

        // Plain HTTP on the port gets no answer: no token may cross it in the clear.
        let plain = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
            .get(format!("http://localhost:{port}/health_check"))
            .send()
            .await;
        assert!(plain.is_err(), "plain HTTP reached a TLS endpoint");
    })
    .await;
}

#[tokio::test]
async fn without_a_certificate_the_endpoint_stays_plain_http() {
    with_server(None, |port| async move {
        let status = health(
            &reqwest::Client::new(),
            &format!("http://127.0.0.1:{port}/health_check"),
        )
        .await
        .unwrap();
        assert_eq!(status, reqwest::StatusCode::OK);
    })
    .await;
}

#[tokio::test]
async fn a_certificate_that_will_not_load_stops_the_server() {
    let dir = TempDir::new("lore-http-tls");
    let (immutable_store, mutable_store, execution) = test_store_create().await.unwrap();
    LORE_CONTEXT
        .scope(execution, async move {
            let settings = LoreHttpServerSettings {
                certificate: Some(CertificateSettings {
                    cert_chain: None,
                    cert_file: dir.path().join("missing-cert.pem"),
                    pkey_file: dir.path().join("missing-key.pem"),
                }),
                host: "127.0.0.1".to_string(),
                port: i32::from(free_port().await),
                ..LoreHttpServerSettings::test_default()
            };
            let result = LoreHttpServer::serve(
                settings,
                immutable_store,
                mutable_store,
                TokenVerification::Ignore,
                Arc::new(AllowAllRepositoryAuthorizer),
                async {},
            )
            .await;
            let err = result.expect_err("a missing certificate must stop the server");
            assert!(err.to_string().contains("missing-cert.pem"), "{err}");
        })
        .await;
}

#[tokio::test]
async fn plain_and_tls_listeners_preserve_the_native_peer_address() {
    use std::net::SocketAddr;

    use axum::Router;
    use axum::extract::ConnectInfo;
    use axum::routing::get;

    LORE_CONTEXT
        .scope(Arc::new(()), async {
            for encrypted in [false, true] {
                let dir = TempDir::new("http-peer-");
                let (certificate, pem) = write_certificate(dir.path());
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let app = Router::new().route(
                    "/peer",
                    get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                        peer.ip().to_string()
                    }),
                );
                let (stop, stopped) = oneshot::channel::<()>();
                let server = lore_base::lore_spawn!(async move {
                    let signal = async move {
                        let _ = stopped.await;
                    };
                    if encrypted {
                        let tls = lore_server::http::tls::TlsListener::new(
                            listener,
                            lore_server::http::tls::server_config(&certificate).unwrap(),
                        )
                        .unwrap();
                        lore_server::http::server::serve_app(tls, app, signal).await
                    } else {
                        lore_server::http::server::serve_app(listener, app, signal).await
                    }
                });
                let client = reqwest::Client::builder()
                    .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
                    .build()
                    .unwrap();
                let scheme = if encrypted { "https" } else { "http" };
                let response = client
                    .get(format!("{scheme}://localhost:{port}/peer"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), reqwest::StatusCode::OK);
                assert_eq!(response.text().await.unwrap(), "127.0.0.1");
                let _ = stop.send(());
                tokio::time::timeout(Duration::from_secs(10), server)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            }
        })
        .await;
}

#[tokio::test]
async fn handshake_capacity_refuses_excess_and_recovers_after_disconnect() {
    use lore_server::http::tls::TlsListener;
    use tokio::net::TcpStream;
    use tokio::sync::Semaphore;
    use tokio_rustls::TlsConnector;

    LORE_CONTEXT
        .scope(Arc::new(()), async {
            let dir = TempDir::new("http-handshake-capacity-");
            let (certificate, _pem) = write_certificate(dir.path());
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let permits = Arc::new(Semaphore::new(2));
            let listener = TlsListener::with_handshakes(
                socket,
                lore_server::http::tls::server_config(&certificate).unwrap(),
                permits.clone(),
            )
            .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for cert in lore_transport::tls::load_certs(&certificate.cert_file).unwrap() {
                roots.add(cert).unwrap();
            }
            let client = TlsConnector::from(Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    lore_transport::tls::provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
            ));
            let first = TcpStream::connect(address).await.unwrap();
            let second = TcpStream::connect(address).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while permits.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            // Two pending handshakes occupy the bound; a third is refused, not spawned.
            let overflow = TcpStream::connect(address).await.unwrap();
            let refused = tokio::time::timeout(
                Duration::from_secs(5),
                client.connect("localhost".try_into().unwrap(), overflow),
            )
            .await
            .expect("overflow admission must finish without waiting for a handshake timeout");
            assert!(refused.is_err());
            assert_eq!(permits.available_permits(), 0);

            drop(first);
            drop(second);
            tokio::time::timeout(Duration::from_secs(5), async {
                while permits.available_permits() != 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let recovered = TcpStream::connect(address).await.unwrap();
            let connected = tokio::time::timeout(
                Duration::from_secs(5),
                client.connect("localhost".try_into().unwrap(), recovered),
            )
            .await
            .unwrap()
            .expect("a disconnected client releases admission for a valid TLS handshake");
            drop(connected);
            drop(listener);
        })
        .await;
}
