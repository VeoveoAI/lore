# Check that Lore Server accepts an identity provider

Use this guide before you point `[server.auth]` at an identity provider, or before you upgrade a server to the release with the post-quantum cryptography profile. Lore Server verifies tokens signed with ML-DSA-87, RS256, RS384, RS512, PS256, PS384, PS512 and ES384 only, and it reaches the provider over TLS 1.3 with AES-256-GCM only. You'll check the provider's TLS, its keys and one of its tokens, then read what the server says about the keys at startup.

## Prerequisites

- The provider's issuer URL, or its JWKS URL if it has no OIDC discovery document.
- A token the provider issued for your server's audience.
- `curl`, `jq` and Python 3.
- OpenSSL 3.5 or later, for the ML-KEM key exchange groups.

## Steps

1. **Find the JWKS URL.**

   Skip this step if you set `[server.auth.jwk].endpoint`. Otherwise, the server reads `jwks_uri` from the issuer's discovery document, the way this command does:

   ```bash
   ISSUER=https://accounts.example.com
   JWKS_URL=$(curl -fsS "$ISSUER/.well-known/openid-configuration" | jq -r .jwks_uri)
   echo "$JWKS_URL"
   ```

2. **Check that the provider speaks the TLS profile.**

   The server fetches the discovery document and the JWKS with TLS 1.3, `TLS_AES_256_GCM_SHA384` only, and the ML-KEM-1024, X25519MLKEM768 and P-384 key exchange groups. Offer the provider exactly that:

   ```bash
   HOST=$(echo "$JWKS_URL" | awk -F/ '{print $3}')
   openssl s_client -connect "$HOST:443" -servername "$HOST" -tls1_3 \
     -ciphersuites TLS_AES_256_GCM_SHA384 -groups MLKEM1024:X25519MLKEM768:secp384r1 \
     -brief </dev/null
   ```

   A provider the server can reach prints `CONNECTION ESTABLISHED`, with `TLS_AES_256_GCM_SHA384` as the cipher. A handshake failure means the server can't fetch the keys either.

3. **List the keys and compare them with the rules.**

   ```bash
   curl -fsS "$JWKS_URL" | jq '.keys[] | {kid, kty, alg, crv, use}'
   ```

   The server keeps a key that matches a row of this table and skips the rest:

   | `kty` | `alg` | Other requirements |
   | --- | --- | --- |
   | `AKP` | `ML-DSA-87` | `kid` is the key's RFC 7638 thumbprint. |
   | `RSA` | `RS256`, `RS384`, `RS512`, `PS256`, `PS384` or `PS512` | With no `alg`, a signing key reads as `RS256`. |
   | `EC` | `ES384` | `crv` is `P-384`. |

   A key with `use` `enc` is skipped whatever its type. Keep at least one key that matches. If every key is skipped, the server refuses to start.

4. **Read a token's header.**

   ```bash
   TOKEN='<a token from the provider>'
   python3 -c 'import base64, json, sys; h = sys.argv[1].split(".")[0]; print(json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))))' "$TOKEN"
   ```

   Its `alg` has to be one of the algorithms in the table, and its `kid` has to be one of the keys you kept in the previous step. The server refuses `HS256`, `HS384`, `HS512`, `ES256` and `EdDSA` tokens before it looks at the keys.

5. **Start the server and read its key warnings.**

   Start Lore Server with your `[server.auth]` settings, then search its log for skipped keys:

   ```bash
   loreserver --config server.toml > loreserver.log 2>&1 &
   grep 'Skipping JWK' loreserver.log
   ```

   Each line names the key's `kid` and why the server skipped it, such as `its algorithm is not one this server accepts` or `it is an EC key on a curve other than P-384`. A key you meant to keep shouldn't be on this list.

6. **Send a request with the token.**

   ```bash
   lore auth login
   lore repository list
   ```

## Result

`lore repository list` answers without an authentication error, and the server's log names no key you meant to keep.

## See also

- [Lore Server configuration: Authentication](../reference/lore-server-config.md#authentication)
- [Lore Server configuration: TLS](../reference/lore-server-config.md#tls)
- [ADR-00048: Lore's TLS runs on aws-lc-rs with the CNSA 2.0 profile](../developing/decisions/00048-tls-runs-on-aws-lc-rs-with-the-cnsa-2-0-profile.md)
- [ADR-00049: Tokens verify with ML-DSA-87 or an accepted classical algorithm](../developing/decisions/00049-tokens-verify-with-ml-dsa-87-or-an-accepted-classical-algorithm.md)
