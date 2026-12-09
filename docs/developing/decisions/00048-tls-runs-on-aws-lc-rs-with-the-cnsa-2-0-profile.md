---
status: accepted
date: 2026-12-08
---

# ADR-00048: Lore's TLS runs on aws-lc-rs with the CNSA 2.0 profile

## Context and Problem Statement

Lore's TLS ran on `ring` through rustls. The workspace manifest named `ring` the provider because `aws-lc-rs` was harder to build on Windows. No ADR recorded that choice. `ring` offered X25519, P-256 and P-384 key exchange, and every client and server negotiated TLS 1.2, AES-128 and ChaCha20 with any peer that asked.

The [post-quantum cryptography profile](../../proposals/2026-12-08-post-quantum-cryptography-profile.md) requires TLS 1.3 with `TLS_AES_256_GCM_SHA384` only, and ML-KEM-1024, X25519MLKEM768 and P-384 key exchange, in that order. `ring` has no ML-KEM. The question was which provider Lore's TLS runs on, and how every client and server in a process comes to use the profile and nothing else.

## Decision Drivers

- ML-KEM-1024 and X25519MLKEM768 key exchange for every connection, over TCP and QUIC.
- Nothing weaker than the profile negotiable, whatever the peer offers.
- `reqwest`, `tonic` and OpenTelemetry's exporter take the process's rustls provider rather than one Lore passes them.
- A process that can't use the profile fails rather than falling back.

## Considered Options

- AWS-LC through `aws-lc-rs`, restricted to the profile and installed as the process's provider.
- `ring` for everything but key exchange, with an ML-KEM group from a second provider.
- AWS-LC's default provider, with the profile's suite and groups preferred.

## Decision Outcome

Chosen option: "AWS-LC through `aws-lc-rs`, restricted to the profile and installed as the process's provider", because it's the one rustls provider with ML-KEM, and one process-wide provider is what the clients that take the default can use.

The rules that follow:

- `lore_transport::tls::provider()` is the profile: AWS-LC's provider with `TLS13_AES_256_GCM_SHA384` as its only suite and `MLKEM1024`, `X25519MLKEM768` and `SECP384R1` as its groups. It has no TLS 1.2 suite, so nothing built from it negotiates TLS 1.2.
- Every entry point calls `lore_transport::tls::install()` before it builds a client or a server: the `lore` CLI, Lore Server, the chaos client and the Lore library's initialization. A test binary that builds a client does the same. `install()` fails when another provider is installed: the CLI, the server and the chaos client stop, and the library's initialization logs the error, after which its gRPC and identity-provider clients refuse to build.
- A client that takes the process's provider builds after the install. The gRPC client TLS configuration and the OIDC HTTP client call `install()` themselves and refuse to build when it fails.
- QUIC endpoints, the HTTP TLS listener, the mutual-TLS verifier and the Consul topology client name `provider()` directly.
- QUIC configurations come from `tls::quic_client_config` and `tls::quic_server_config`, which supply `TLS13_AES_128_GCM_SHA256` for Initial packet protection, as RFC 9001 §5.2 fixes it. The profile can't supply that suite, so `QuicClientConfig::try_from` refuses it.
- Certificates Lore generates are P-384.
- No crate Lore builds depends on `ring`. The PostgreSQL driver, `sqlx`, builds from AWS-LC's default provider, which Lore can't replace.

### Consequences

- Good, because every connection Lore makes or accepts negotiates ML-KEM-1024 with a peer that supports it, and AES-256 with every peer.
- Good, because a peer can't negotiate TLS 1.2, AES-128 or a classical group the profile leaves out.
- Good, because one provider serves every client, so no client builds from a configuration Lore never chose.
- Bad, because AWS-LC needs a C compiler and CMake to build, which `ring` doesn't on every target.
- Bad, because a peer limited to AES-128, ChaCha20 or TLS 1.2 can't connect.
- Bad, because a program embedding the Lore library that installs a different provider first can't use Lore's gRPC and identity-provider clients.

## Pros and Cons of the Options

### `ring` with an ML-KEM group from a second provider

- Good, because it keeps the build `ring` has.
- Bad, because rustls takes one provider per configuration, and the clients that take the process's provider would get only one of the two.

### AWS-LC's default provider, with the profile preferred

- Good, because peers that support only AES-128 or TLS 1.2 still connect.
- Bad, because a peer, or anything between Lore and the peer, could choose the weaker configuration, so the profile would guarantee nothing.

## More Information

The [post-quantum cryptography profile](../../proposals/2026-12-08-post-quantum-cryptography-profile.md) LEP states the profile and its compatibility. [ADR-00049](00049-tokens-verify-with-ml-dsa-87-or-an-accepted-classical-algorithm.md) records the token side. The tests in `lore-transport/tests/unit/tls.rs` hold the negotiated version, suite and group for TCP and QUIC, and `lore-transport/tests/tls_other_provider.rs` the refusal when another provider is installed.
