---
type: breaking
---

- `lore-transport`: every TLS connection, over TCP and QUIC, uses TLS 1.3 with `TLS_AES_256_GCM_SHA384` only, and
  ML-KEM-1024, X25519MLKEM768 or P-384 key exchange, in that order, on AWS-LC. A peer that offers only TLS 1.2,
  AES-128, ChaCha20, X25519 or P-256 fails the handshake. Clients and servers from earlier releases still connect
  through P-384. The S3/PostgreSQL store's PostgreSQL connection moves from `ring` to AWS-LC with its driver's
  default suites and groups.
- `lore`: the `lore` CLI and Lore Server install this profile as the process's rustls provider, and stop with an
  error when another provider is already installed. The Lore library's initialization installs it too. A program
  embedding the library that installs a provider of its own first can't use Lore's gRPC and identity-provider
  clients, so it calls `lore::install_tls_profile()` before that, or leaves the provider to Lore.
- `lore-server`: `[server.auth]` verifies tokens signed with ML-DSA-87, from `AKP` keys whose `kid` is their RFC 7638
  thumbprint, and with RS256, RS384, RS512, PS256, PS384, PS512 and ES384 on P-384. Tokens and keys for HS256,
  HS384, HS512, ES256 and EdDSA are refused, so a JWKS holding only such keys fails at startup. Move an identity
  provider that signs with one of them to an accepted algorithm before upgrading.
- `lore-server`: the self-signed certificate generated for zero-config local development is P-384.
