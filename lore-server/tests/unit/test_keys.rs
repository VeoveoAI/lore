// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
//! Keys that sign the tests' tokens, and the keys and JWKs that verify them.
//!
//! A key is named, and a name gives the same key for the life of the test process, so a test that
//! serves one key and signs with another says so by name.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::LazyLock;

use aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING;
use aws_lc_rs::signature::EcdsaKeyPair;
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::Algorithm;
use jsonwebtoken::DecodingKey;
use jsonwebtoken::EncodingKey;
use jsonwebtoken::Header;
use lore_server::auth::jwk::ClassicalKey;
use lore_server::auth::jwk::VerificationKey;
use parking_lot::Mutex;
use serde::Serialize;

/// The algorithm a test key signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// ML-DSA-87, verified by `veoveo_jose`.
    MlDsa87,
    /// ES384, verified by `jsonwebtoken`, as every classical algorithm is.
    Es384,
}

/// Every family, for tests that hold both to the same rule.
pub const FAMILIES: [Family; 2] = [Family::MlDsa87, Family::Es384];

enum Signer {
    MlDsa87(veoveo_jose::SigningKey),
    Es384 {
        encoding: EncodingKey,
        /// The uncompressed public point: `0x04`, then x and y.
        public: Vec<u8>,
    },
}

/// A key that signs tokens.
pub struct TestKey {
    name: String,
    signer: Signer,
}

impl TestKey {
    fn generate(family: Family, name: &str) -> Self {
        let signer = match family {
            Family::MlDsa87 => Signer::MlDsa87(
                veoveo_jose::SigningKey::generate()
                    .expect("ML-DSA-87 key")
                    .0,
            ),
            Family::Es384 => {
                let pair =
                    EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).expect("P-384 key");
                Signer::Es384 {
                    encoding: EncodingKey::from_ec_der(pair.to_pkcs8v1().expect("PKCS#8").as_ref()),
                    public: pair.public_key().as_ref().to_vec(),
                }
            }
        };
        TestKey {
            name: name.to_string(),
            signer,
        }
    }

    /// The id a token signed by this key names: the RFC 7638 thumbprint of an ML-DSA-87 key, the
    /// name of an ES384 key.
    pub fn kid(&self) -> String {
        match &self.signer {
            Signer::MlDsa87(key) => key.key_id().to_string(),
            Signer::Es384 { .. } => self.name.clone(),
        }
    }

    /// The key a server verifies this key's tokens with.
    pub fn verification_key(&self) -> VerificationKey {
        match &self.signer {
            Signer::MlDsa87(key) => VerificationKey::MlDsa87(key.verifying_key()),
            Signer::Es384 { public, .. } => VerificationKey::Classical(
                ClassicalKey::new(DecodingKey::from_ec_der(public), Algorithm::ES384)
                    .expect("ES384 is accepted"),
            ),
        }
    }

    /// The key as a member of a JWKS, under [`kid`](Self::kid).
    pub fn jwk(&self) -> serde_json::Value {
        self.jwk_as(&self.kid())
    }

    /// The key as a member of a JWKS under `kid`. An ML-DSA-87 key under any id but its
    /// thumbprint is a JWK no server accepts.
    pub fn jwk_as(&self, kid: &str) -> serde_json::Value {
        match &self.signer {
            Signer::MlDsa87(key) => serde_json::json!({
                "kty": veoveo_jose::KEY_TYPE,
                "alg": veoveo_jose::ALGORITHM,
                "use": "sig",
                "kid": kid,
                "pub": URL_SAFE_NO_PAD.encode(key.public_key()),
            }),
            Signer::Es384 { public, .. } => serde_json::json!({
                "kty": "EC",
                "crv": "P-384",
                "alg": "ES384",
                "use": "sig",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(&public[1..49]),
                "y": URL_SAFE_NO_PAD.encode(&public[49..]),
            }),
        }
    }

    /// A token over `claims` whose header carries `typ: JWT`, as `jsonwebtoken::Header::new`
    /// sets it.
    pub fn sign(&self, claims: &impl Serialize) -> String {
        self.sign_with_typ(Some("JWT"), claims)
    }

    /// A token over `claims` whose header carries `typ`, or none.
    pub fn sign_with_typ(&self, typ: Option<&str>, claims: &impl Serialize) -> String {
        match &self.signer {
            Signer::MlDsa87(key) => key.sign(typ, claims).expect("signs"),
            Signer::Es384 { .. } => self.sign_es384(&self.kid(), typ, claims),
        }
    }

    /// A token over `claims` naming the key `kid`, which only an ES384 key can sign: an
    /// ML-DSA-87 token names its key's thumbprint.
    pub fn sign_as(&self, kid: &str, claims: &impl Serialize) -> String {
        self.sign_es384(kid, Some("JWT"), claims)
    }

    fn sign_es384(&self, kid: &str, typ: Option<&str>, claims: &impl Serialize) -> String {
        let Signer::Es384 { encoding, .. } = &self.signer else {
            panic!("veoveo_jose names the key's thumbprint");
        };
        let mut header = Header::new(Algorithm::ES384);
        header.kid = Some(kid.to_string());
        header.typ = typ.map(str::to_string);
        jsonwebtoken::encode(&header, claims, encoding).expect("signs")
    }

    /// The signature of `signing_input`, the encoded header and claims joined by `.`, for a
    /// test that writes them itself.
    pub fn signature(&self, signing_input: &str) -> String {
        match &self.signer {
            Signer::MlDsa87(_) => panic!("veoveo_jose signs only claims it serializes"),
            Signer::Es384 { encoding, .. } => {
                jsonwebtoken::crypto::sign(signing_input.as_bytes(), encoding, Algorithm::ES384)
                    .expect("signs")
            }
        }
    }
}

/// Each key a test has named, generated once, so that a name gives every test the same key.
type KeyCache = HashMap<(Family, String), Arc<TestKey>>;

static KEYS: LazyLock<Mutex<KeyCache>> = LazyLock::new(Mutex::default);

/// The `family` key named `name`.
pub fn key(family: Family, name: &str) -> Arc<TestKey> {
    KEYS.lock()
        .entry((family, name.to_string()))
        .or_insert_with(|| Arc::new(TestKey::generate(family, name)))
        .clone()
}

/// The ML-DSA-87 key named `name`, which the tests sign with unless a test is about a family.
pub fn ml_dsa(name: &str) -> Arc<TestKey> {
    key(Family::MlDsa87, name)
}
