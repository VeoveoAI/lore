---
lep: 2026-12-08-post-quantum-cryptography-profile
title: A post-quantum cryptography profile for TLS and token signatures
authors:
  - rozgo
status: Accepted
created: 2026-12-08
updated: 2026-12-08
---

# A post-quantum cryptography profile for TLS and token signatures

## Summary

Lore protects its connections with TLS and authenticates its callers with signed JSON Web Tokens (JWTs). This proposal fixes the cryptography both use to one profile, aligned with the NSA's Commercial National Security Algorithm Suite 2.0 (CNSA 2.0). Every Lore TLS connection but the PostgreSQL store's, over TCP and QUIC, uses TLS 1.3 with the `TLS_AES_256_GCM_SHA384` cipher suite only, and establishes its keys with ML-KEM-1024, then the hybrid X25519MLKEM768, then P-384, in that order. TLS runs on AWS-LC through `aws-lc-rs`, and Lore no longer reaches `ring`. Lore Server verifies tokens signed with ML-DSA-87 (FIPS 204, RFC 9964), and from other identity providers only RS256, RS384, RS512, PS256, PS384, PS512 and ES384. It refuses HMAC, ES256 and EdDSA tokens and keys. Certificates Lore generates are P-384.

## Motivation

A connection recorded today can be decrypted once a quantum computer can solve the key exchange it used. Lore carries source code, assets and bearer tokens, so its traffic is worth recording now. Its TLS offered X25519, P-256 and P-384 key exchange through `ring`, which has no ML-KEM, and it negotiated AES-128 and TLS 1.2 with any peer that asked.

Token verification had the same gap. Lore Server accepted every algorithm `jsonwebtoken` implements, including HMAC, ES256 and EdDSA. An HMAC key in a JSON Web Key Set (JWKS) is a shared secret published to its readers, and neither CNSA suite names ES256 or EdDSA. An issuer that signs with ML-DSA-87 couldn't be served at all: `jsonwebtoken` can't name the algorithm, so Lore failed to read the header of such a token before it chose a key.

The installations this fork serves follow CNSA 2.0, the algorithm suite the NSA announced in its September 2022 cybersecurity advisory "Announcing the Commercial National Security Algorithm Suite 2.0" for national security systems through the quantum transition. It names ML-KEM-1024 (FIPS 203) for key establishment, ML-DSA-87 (FIPS 204) for signatures, AES-256 for encryption and SHA-384 for hashing. Outside identity providers commonly sign with RSA or ECDSA, and can't all move at once, so the profile keeps RSA and ES384 for their tokens.

## Goals / Non-Goals

### Goals

- Every TLS connection Lore makes or accepts, over TCP and QUIC, except the PostgreSQL connection, negotiates TLS 1.3, `TLS_AES_256_GCM_SHA384` and a post-quantum key exchange when the peer offers one.
- A process that can't use the profile fails to start rather than falling back to another configuration.
- Lore Server verifies ML-DSA-87 tokens, and holds every accepted algorithm to the same claim checks.
- Lore Server refuses the algorithms outside the profile: HMAC, whose key a JWKS would publish, and ES256 and EdDSA.
- Lore reads a token's claims before verifying it, where it has to, whatever algorithm signed it.

### Non-Goals

- The PostgreSQL connection of the S3/PostgreSQL store. Its driver builds TLS from a provider of its own choosing.
- Signing tokens. Lore verifies tokens; the identity provider signs them.
- The presigned URL HMAC and the credential store's digests. They protect data Lore both writes and reads, and keep SHA-256 in this proposal.
- Certificate policy for certificates an operator supplies. Lore verifies peer certificates with the signature algorithms AWS-LC supports, since public identity providers and object stores present RSA and P-256 certificates.

## Proposed Design

### TLS

The profile is one rustls provider, built from AWS-LC's: its only cipher suite is `TLS13_AES_256_GCM_SHA384`, and its key exchange groups are `MLKEM1024`, `X25519MLKEM768` and `SECP384R1`, in that order. With no TLS 1.2 suite, no configuration built from it offers or accepts TLS 1.2. A peer that offers only other suites or groups fails the handshake.

Every entry point installs the profile as the process's provider before it builds a client or a server: the `lore` CLI, Lore Server, the chaos client and the Lore library's initialization. A process whose provider is already another one fails: the CLI and the server exit, and the library's gRPC and identity-provider clients refuse to build, while its QUIC client names the profile itself. The Lore library exports the install so an embedding program can call it first. Clients and servers that take the process's provider — `reqwest`, `tonic` and OpenTelemetry's exporter — build from the profile, and the QUIC and HTTP endpoints and the Consul client name it themselves.

QUIC protects its Initial packets with `TLS_AES_128_GCM_SHA256` keyed from the client's connection ID (RFC 9001 §5.2). That protection is fixed by the protocol, hides nothing from an observer of the connection and is never negotiated, so Lore supplies it to QUIC beside the profile. The handshake itself negotiates `TLS_AES_256_GCM_SHA384` and ML-KEM-1024.

The certificate Lore Server generates for zero-config local development is P-384.

The S3/PostgreSQL store's PostgreSQL driver, `sqlx`, moves from `ring` to `aws-lc-rs`, with the same root certificates and verification. It builds its connections from AWS-LC's default provider and takes no provider from Lore, so they keep TLS 1.2 and AES-128 beside the profile's suite and X25519MLKEM768.

### Tokens

Lore Server reads each key of a key set on its own and keeps the ones it can use:

- An `AKP` key (RFC 9964) verifies ML-DSA-87 when it declares `alg` `ML-DSA-87`, carries a 2,592-byte `pub`, and its `kid` is the key's RFC 7638 thumbprint, which every token naming it must match.
- Any other key verifies one of RS256, RS384, RS512, PS256, PS384, PS512 and ES384, when the algorithm belongs to the key's type. An EC key must be on P-384.

A key outside these rules is skipped with a warning naming why, as an encryption key already was, and a key set with no usable key fails the fetch. The key cache, its refresh on a signature failure and its throttle are unchanged.

Before it looks up a key, the server reads a token's header with base64url and JSON alone, so a header naming any algorithm reads the same way. A token naming an algorithm outside the accepted set is refused there, with no key lookup and no outbound request. A token whose algorithm isn't its key's is refused before its signature is checked.

An ML-DSA-87 token's claims pass the same checks as a classical token's, from the same settings: `typ` against `jwt_typ`, `iss` against `jwt_issuer`, `aud` against `jwt_audience`, `exp` required and checked with 60 seconds of leeway. A token fails with the same error whichever family signed it.

Every place that reads a token's claims without verifying it — `trust_unsigned_identity` on the server, and the client reading its own tokens — reads the claims with base64url and JSON, and never reads the header.

Goals map to the design as follows: the TLS profile and the install address the first two goals, the key rules and the shared claim checks the third and fourth, and the header and claim reads the fifth.

## Compatibility

- **Wire format** — N/A — QUIC framing and protobuf messages are unchanged.
- **Client/server protocols** — A Lore CLI or server from before this change can connect to one with the profile only through TLS 1.3 with `TLS_AES_256_GCM_SHA384` and P-384, X25519MLKEM768 or ML-KEM-1024 key exchange. Earlier builds use `ring`'s rustls provider, which offers X25519, P-256 and P-384 and every TLS 1.3 suite, AES-256-GCM included (`rustls::crypto::ring::DEFAULT_KX_GROUPS` and `DEFAULT_CIPHER_SUITES`), so they connect through P-384. A peer that offers only TLS 1.2, only AES-128 or ChaCha20, or only X25519 and P-256 fails the handshake. Token authentication refuses tokens signed with HS256, HS384, HS512, ES256 or EdDSA, which earlier servers accepted.
- **On-disk format** — N/A — no stored data changes.
- **CLI and public API** — The `lore` CLI exits with an error before any command when it can't install the profile. The Lore library exports `install_tls_profile` and `TlsProfileError`. A program embedding the Lore library that installs a different rustls provider first can't use Lore's gRPC and identity-provider clients.

Configuration:

- **Server configuration** — The `[server.auth]` settings are unchanged. A JWKS whose only keys are HMAC, ES256 or EdDSA keys now fails at startup with no usable keys.

## Non-Functional Considerations

- **Concurrency** — Preserved. The install is idempotent, safe from any thread, and the key cache keeps its single-flight refresh.
- **Memory** — An ML-DSA-87 public key is 2,592 bytes and a signature 4,627 bytes (FIPS 204, Table 2), so a cached key and a token are larger than their classical counterparts. Nothing scales with repository size.
- **Statelessness** — The profile is process-wide state the process sets once at startup, as the rustls provider already was.
- **Determinism** — Preserved.
- **Latency** — An ML-KEM-1024 key share adds about 1.5 KiB to each ClientHello and 1.5 KiB to each ServerHello, its 1,568-byte encapsulation key and 1,568-byte ciphertext (FIPS 203, Table 3), and a peer without it costs a HelloRetryRequest round trip to reach P-384.

## Migration Plan

1. **Identity providers.** Before a server with the profile is deployed, its issuers sign with an accepted algorithm. A JWKS keeps its ML-DSA-87 and classical keys side by side for as long as both sign.
2. **Servers and clients.** Deploy servers and clients with the profile in either order. Both earlier builds and builds with the profile offer P-384 with AES-256 under TLS 1.3, so mixed versions connect.
3. **Embedding programs.** A program embedding the Lore library calls `install_tls_profile` before it installs any provider of its own, or leaves the provider to Lore's initialization.

Rollback is a deployment of the earlier build. No state is written that an earlier build can't read.

## Security Considerations

The trust model is unchanged: Lore Server trusts the same issuers, through the same key sets. What changes is the set of algorithms a token or a connection can use:

- Recorded connections no longer depend only on a classical key exchange when the peer supports ML-KEM.
- An HMAC key in a key set can no longer verify a token, which closes the algorithm-confusion path at the algorithm list as well as at the key type.
- A crafted token can't make the server fetch keys by naming an algorithm the server doesn't accept, since it's refused before any lookup.
- An ML-DSA-87 key is bound to its `kid` by its thumbprint, so a token can't name one key and be checked against another.

A peer that supports only P-384 still negotiates a classical key exchange. The profile prefers ML-KEM and accepts P-384 for interoperability.

## Privacy Considerations

No implications: no new data leaves the process, and the claims Lore reads, logs and forwards are unchanged.

## Risks and Assumptions

**Assumptions**

- **Assumption:** The identity providers Lore Server serves sign with RS256 to RS512, PS256 to PS512, ES384 or ML-DSA-87. — *invalidated if:* a provider can only sign with ES256 or EdDSA, which Lore then refuses.
- **Assumption:** Lore's peers offer TLS 1.3 with AES-256-GCM. — *invalidated if:* an object store, OTLP collector or identity provider in use supports only AES-128 or TLS 1.2.

**Risks**

- **Risk:** A program that embeds the Lore library installs its own rustls provider first, and Lore's gRPC and identity-provider clients then refuse to build. — *mitigation:* the Lore library exports the install, and the error names the cause.
- **Risk:** The ML-DSA-87 claim checks drift from `jsonwebtoken`'s across a version upgrade. — *mitigation:* one table-driven test verifies tokens of both families against the same cases and requires the same verdict.

## Drawbacks

- Peers limited to AES-128, ChaCha20 or TLS 1.2 can't connect.
- ML-DSA-87 tokens are about 6 KiB larger than ES384 tokens on every request that carries one: a 4,627-byte signature is 6,170 base64url characters, where an ES384 signature is 96 bytes and 128 characters.
- Lore Server depends on a JOSE implementation outside `jsonwebtoken` for ML-DSA-87.

## Alternatives Considered

### Keep `ring` and add the hybrid group only

`ring` offers no ML-KEM, so Lore would depend on a second provider for key exchange and keep `ring` for everything else.

*Rejected because:* two providers in one process have to be kept apart by every client, and `reqwest`, `tonic` and OpenTelemetry take the one process-wide provider.

### Offer the profile first and keep the defaults as a fallback

Lore would prefer the profile's suite and groups and still accept AES-128, TLS 1.2 and classical groups.

*Rejected because:* a peer, or anything between Lore and it, could then choose the weaker configuration, and the profile would guarantee nothing.

### Wait for `jsonwebtoken` to support ML-DSA-87

*Rejected because:* identity providers serving Lore already sign with ML-DSA-87, and every token from them fails until then.

## Prior Art

rustls's AWS-LC provider offers X25519MLKEM768 among its default key exchange groups, and ML-KEM-1024 as an option (`rustls::crypto::aws_lc_rs::kx_group`, <https://docs.rs/rustls/0.23.46/rustls/crypto/aws_lc_rs/kx_group/index.html>). OpenSSH 10.0 uses the hybrid `mlkem768x25519-sha256` for key agreement by default (<https://www.openssh.org/txt/release-10.0>). RFC 9964 defines ML-DSA for JOSE, and `veoveo-jose` implements its ML-DSA-87 algorithm and `AKP` key type.

## Unresolved Questions

- None.
