---
status: accepted
date: 2026-12-08
---

# ADR-00049: Tokens verify with ML-DSA-87 or an accepted classical algorithm, under one set of claim checks

## Context and Problem Statement

Lore Server verified every token with `jsonwebtoken`, which pairs each key of a JSON Web Key Set (JWKS) with the algorithm it declares, and accepted every algorithm `jsonwebtoken` implements: HMAC, RSA, ECDSA on P-256 and P-384, and EdDSA. Before choosing a key, the server and the client read a token's header and claims through `jsonwebtoken` too.

The [post-quantum cryptography profile](../../proposals/2026-12-08-post-quantum-cryptography-profile.md) requires Lore Server to verify ML-DSA-87 tokens (RFC 9964), to keep RS256, RS384, RS512, PS256, PS384, PS512 and ES384 for identity providers that sign classically, and to refuse HMAC, ES256 and EdDSA. `jsonwebtoken` has no ML-DSA, and its `Algorithm` can't name `ML-DSA-87`, so reading an ML-DSA-87 token's header through it fails before any key is chosen. The question was how Lore verifies both families, and how it keeps a token's claim checks independent of the family that signed it.

## Decision Drivers

- Both families verify under one key cache, with its refresh, rotation and throttle unchanged.
- `typ`, `iss`, `aud`, leeway and `exp` are checked the same way whichever family signed the token, from the same settings.
- An algorithm outside the profile is refused before a key lookup can cost an outbound request.
- Lore depends on no client SDK, and implements no signature algorithm itself.

## Considered Options

- `veoveo-jose` for ML-DSA-87 beside `jsonwebtoken` for the classical algorithms, behind one key type.
- `veoveo-jose` for every algorithm.
- A fork of `jsonwebtoken` with ML-DSA-87.

## Decision Outcome

Chosen option: "`veoveo-jose` for ML-DSA-87 beside `jsonwebtoken` for the classical algorithms, behind one key type", because each library verifies the algorithms it already implements, and the claim checks are shared above both.

The rules that follow:

- The key service returns a `VerificationKey`: `MlDsa87` with a `veoveo_jose::VerifyingKey`, or `Classical` with a `ClassicalKey`, which pairs a `jsonwebtoken` key with one of the accepted classical algorithms of its type and can't be built otherwise.
- The key set is read key by key. An `AKP` key must declare `alg` `ML-DSA-87`, and its `kid` must be its RFC 7638 thumbprint. An EC key must be on P-384. A key that fails a rule is skipped with its reason.
- A token's header is read with base64url and JSON, never through `jsonwebtoken`. Its `typ` is checked, then its algorithm: one outside the profile is refused as `InvalidAlgorithm` before a key is looked up. A token whose algorithm isn't its key's is `InvalidAlgorithm` before its signature is checked.
- A classical token is verified by `jsonwebtoken::decode`. An ML-DSA-87 token's signature is verified by `veoveo_jose`, its claims are decoded as the same `AuthorizationToken`, and its registered claims are checked against the same `jsonwebtoken::Validation` the classical token gets, with `jsonwebtoken`'s rules and errors. A signature that doesn't verify, or a key that isn't the one the header names, is `InvalidSignature` in both families, which is what asks the key service for a refresh.
- Every unverified read of claims, on the server for `trust_unsigned_identity` and on the client for its own tokens, decodes the claims with base64url and JSON and doesn't read the header.

### Consequences

- Good, because an identity provider can sign with ML-DSA-87 and a classical algorithm at once, from one key set, during a transition.
- Good, because a test verifies tokens of both families against one table of cases and requires the same verdict, so the families can't drift apart unnoticed.
- Good, because HMAC can't verify a token at all, so a public key labelled with an HMAC algorithm is refused twice: by algorithm and by key type.
- Bad, because Lore Server mirrors `jsonwebtoken`'s registered-claim rules for ML-DSA-87, and a `jsonwebtoken` upgrade that changes them needs the mirror changed with it.
- Bad, because Lore Server depends on `veoveo-jose` from a pinned Git revision rather than a registry release.

## Pros and Cons of the Options

### `veoveo-jose` for every algorithm

- Good, because one library would read every token.
- Bad, because `veoveo-jose` implements ML-DSA-87 only, and Lore would take on its own RSA and ECDSA verification.

### A fork of `jsonwebtoken` with ML-DSA-87

- Good, because the claim checks would stay inside one library.
- Bad, because Lore would maintain a fork of a security library, and its `Algorithm` change would break every crate that matches on it.

## More Information

The [post-quantum cryptography profile](../../proposals/2026-12-08-post-quantum-cryptography-profile.md) LEP states the accepted algorithms and their compatibility. [ADR-00048](00048-tls-runs-on-aws-lc-rs-with-the-cnsa-2-0-profile.md) records the TLS side. `every_family_gets_the_same_verdicts` in `lore-server/tests/unit/auth/jwt.rs` holds the families to the same claim checks, and `a_key_is_used_only_with_an_accepted_algorithm_of_its_type` in `lore-server/tests/unit/auth/jwk.rs` the key rules.
