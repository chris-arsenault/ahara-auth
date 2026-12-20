//! Ahara API keys and the short-lived JWTs they are exchanged for.
//!
//! A key is shown once as `ahara_<id>_<secret>`. Only the SHA-256 of the
//! secret is stored. The token endpoint exchanges a valid key for an RS256 JWT
//! signed by a KMS key; the ALB checks that JWT against the JWKS published
//! here.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::{Rng, RngCore};
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const KEY_PREFIX: &str = "ahara_";
const ID_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const ID_LEN: usize = 16;
const SECRET_BYTES: usize = 32;

/// Lifetime of an exchanged JWT.
pub const TOKEN_LIFETIME_SECS: u64 = 900;

/// A freshly generated key. `full` is shown to the user once.
pub struct NewKey {
    pub id: String,
    pub full: String,
    pub secret_hash: String,
}

pub fn generate(rng: &mut impl RngCore) -> NewKey {
    let id: String = (0..ID_LEN)
        .map(|_| ID_ALPHABET[rng.gen_range(0..ID_ALPHABET.len())] as char)
        .collect();
    let mut secret = [0u8; SECRET_BYTES];
    rng.fill_bytes(&mut secret);
    let secret = URL_SAFE_NO_PAD.encode(secret);
    NewKey {
        full: format!("{KEY_PREFIX}{id}_{secret}"),
        secret_hash: hash_secret(&secret),
        id,
    }
}

/// Splits a presented key into its id and secret.
pub fn parse(key: &str) -> Option<(&str, &str)> {
    let rest = key.strip_prefix(KEY_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    let id_ok = id.len() == ID_LEN && id.bytes().all(|b| ID_ALPHABET.contains(&b));
    (id_ok && !secret.is_empty()).then_some((id, secret))
}

pub fn hash_secret(secret: &str) -> String {
    hex(&Sha256::digest(secret.as_bytes()))
}

/// Compares a presented secret with a stored hash in constant time.
pub fn secret_matches(secret: &str, stored_hash: &str) -> bool {
    hash_secret(secret)
        .as_bytes()
        .ct_eq(stored_hash.as_bytes())
        .into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Claims of an exchanged JWT. They mirror a Cognito access token where the
/// meaning is the same, so products read one shape.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub username: String,
    pub aud: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ahara_roles: Vec<String>,
    pub key_id: String,
    pub token_use: &'static str,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

impl Claims {
    pub fn new(
        issuer: &str,
        owner: Owner<'_>,
        audience: &str,
        scopes: &[String],
        ahara_roles: Vec<String>,
        now: u64,
        jti: String,
    ) -> Self {
        Self {
            iss: issuer.to_string(),
            sub: owner.sub.to_string(),
            username: owner.username.to_string(),
            aud: audience.to_string(),
            scope: scopes.join(" "),
            ahara_roles,
            key_id: owner.key_id.to_string(),
            token_use: "access",
            iat: now,
            exp: now + TOKEN_LIFETIME_SECS,
            jti,
        }
    }
}

/// The account a key belongs to.
#[derive(Clone, Copy)]
pub struct Owner<'a> {
    pub sub: &'a str,
    pub username: &'a str,
    pub key_id: &'a str,
}

/// `base64url(header).base64url(claims)`, the bytes KMS signs.
pub fn signing_input<T: Serialize>(kid: &str, claims: &T) -> String {
    let header = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": kid});
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"))
    )
}

pub fn assemble(signing_input: &str, signature: &[u8]) -> String {
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// JWKS document for an RSA public key in DER SubjectPublicKeyInfo form, as
/// KMS GetPublicKey returns it.
pub fn jwks(kid: &str, spki_der: &[u8]) -> Result<serde_json::Value, rsa::pkcs8::spki::Error> {
    let key = rsa::RsaPublicKey::from_public_key_der(spki_der)?;
    Ok(serde_json::json!({"keys": [{
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
    }]}))
}

#[cfg(test)]
mod tests;
