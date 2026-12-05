//! A licence token is a small signed statement: "this key, for this machine,
//! until this time, at this tier". Verification is offline — the client holds a
//! public key and never talks to a server to decide whether it may run.
//!
//! Wire format is two base64url segments joined by a dot:
//!
//! ```text
//! eyJrZXkiOiJ4Iiwi...   .   9jQ1m2...
//! claims JSON               Ed25519 signature over the JSON bytes
//! ```
//!
//! The signature covers the raw JSON, not the base64, so re-encoding the token
//! is enough to break it. That is the point.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// What the token asserts. Field names are short because the token travels in
/// files and registry values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claims {
    /// Licence key the buyer was given.
    pub key: String,
    /// Machine fingerprint from [`crate::hwid::machine_id`]. Empty means the
    /// token is not bound to a machine.
    #[serde(default)]
    pub hwid: String,
    /// Unix seconds. After this the token is dead even if the signature holds.
    pub exp: i64,
    /// Free-form tier string; the application decides what it unlocks.
    #[serde(default)]
    pub tier: String,
}

impl Claims {
    pub fn new(key: impl Into<String>, hwid: impl Into<String>, exp: i64, tier: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            hwid: hwid.into(),
            exp,
            tier: tier.into(),
        }
    }
}

/// Sign `claims` with a 32-byte seed given as hex.
pub fn issue(seed_hex: &str, claims: &Claims) -> Result<String> {
    let seed = hex::decode(seed_hex.trim()).map_err(|_| Error::BadKey("seed is not hex"))?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| Error::BadKey("seed must be 32 bytes"))?;

    let signing = SigningKey::from_bytes(&seed);
    let body = serde_json::to_vec(claims)?;
    let signature = signing.sign(&body);

    Ok(format!(
        "{}.{}",
        B64.encode(&body),
        B64.encode(signature.to_bytes())
    ))
}

/// Check a token against a public key, a machine id and a clock.
///
/// `now` and `skew` are parameters rather than reads from the system clock so a
/// caller can test without waiting and can decide its own tolerance. A token is
/// accepted while `now < exp + skew`.
pub fn verify(pub_hex: &str, token: &str, hwid: &str, now: i64, skew: i64) -> Result<Claims> {
    let (body_b64, sig_b64) = token
        .trim()
        .split_once('.')
        .ok_or(Error::Malformed("token has no separator"))?;

    let body = B64
        .decode(body_b64)
        .map_err(|_| Error::Malformed("claims are not base64url"))?;
    let sig_bytes = B64
        .decode(sig_b64)
        .map_err(|_| Error::Malformed("signature is not base64url"))?;
    let sig_bytes: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| Error::Malformed("signature is not 64 bytes"))?;

    let pub_bytes = hex::decode(pub_hex.trim()).map_err(|_| Error::BadKey("public key is not hex"))?;
    let pub_bytes: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| Error::BadKey("public key must be 32 bytes"))?;

    let verifying =
        VerifyingKey::from_bytes(&pub_bytes).map_err(|_| Error::BadKey("public key is not a point"))?;

    verifying
        .verify(&body, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| Error::BadSignature)?;

    let claims: Claims = serde_json::from_slice(&body)?;

    if now >= claims.exp.saturating_add(skew) {
        return Err(Error::Expired);
    }

    // An unbound token runs anywhere; a bound one is compared byte for byte.
    // Case is normalised first: the fingerprint is hex and callers are not
    // always careful about it.
    if !claims.hwid.is_empty() && !claims.hwid.eq_ignore_ascii_case(hwid.trim()) {
        return Err(Error::WrongMachine);
    }

    Ok(claims)
}

/// Convenience for tooling: derive the public key from a seed.
pub fn public_key(seed_hex: &str) -> Result<String> {
    let seed = hex::decode(seed_hex.trim()).map_err(|_| Error::BadKey("seed is not hex"))?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| Error::BadKey("seed must be 32 bytes"))?;
    Ok(hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()))
}

/// Fresh 32-byte seed, hex encoded. Run once per product; the hex is the secret.
pub fn new_seed() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
