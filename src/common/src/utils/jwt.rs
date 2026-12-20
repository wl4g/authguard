//! Shared RS256 compact-JWT signing primitive used at AuthN/AuthZ boundaries.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::signature::{SignatureEncoding, Signer as _, Verifier as _};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::Value;
use sha2::Sha256;
use thiserror::Error;

use crate::model::AuthenticatedPrincipalContext;

pub mod client_assertion;

const JWT_HEADER: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9";
const MIN_RSA_BITS: usize = 2_048;

#[derive(Debug, Error)]
pub enum JwtError {
    #[error("signing key must be a PKCS#8 RSA private key of at least {MIN_RSA_BITS} bits")]
    InvalidSigningKey,
    #[error("JWT is malformed")]
    InvalidTokenFormat,
    #[error("JWT signature is invalid")]
    InvalidSignature,
    #[error("verification key must be an RSA public key of at least {MIN_RSA_BITS} bits")]
    InvalidVerificationKey,
    #[error("client JWK must contain a supported public signing key")]
    InvalidClientKey,
}

#[derive(Clone)]
pub struct JwtSigningKey(rsa::pkcs1v15::SigningKey<Sha256>);

/// Claims of a canonical access token or browser session verified by `AuthGuard`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct CanonicalToken {
    #[serde(default)]
    pub federated: bool,
    pub principal: AuthenticatedPrincipalContext,
    pub auth_time: u64,
    pub expires_at: u64,
    pub scope: String,
    pub session_id: String,
}

/// Normalizes a PKCS#1 or `SubjectPublicKeyInfo` RSA public key to PKCS#1 PEM.
///
/// # Errors
/// Rejects malformed or undersized RSA public keys.
pub fn canonical_public_key(pem: &str) -> Result<String, JwtError> {
    let key = RsaPublicKey::from_pkcs1_pem(pem)
        .or_else(|_| RsaPublicKey::from_public_key_pem(pem))
        .map_err(|_| JwtError::InvalidVerificationKey)?;
    if key.n().bits() < MIN_RSA_BITS {
        return Err(JwtError::InvalidVerificationKey);
    }
    key.to_pkcs1_pem(rsa::pkcs8::LineEnding::LF).map_err(|_| JwtError::InvalidVerificationKey)
}

/// Verifies a canonical token's signature, issuer, audience, purpose and expiration.
///
/// # Errors
/// Rejects invalid signatures or canonical claims.
pub fn verify_canonical_token<'a>(
    public_key_pem: &str,
    token: &str,
    issuer: &str,
    audiences: impl IntoIterator<Item = &'a str>,
    token_use: &str,
) -> Result<CanonicalToken, JwtError> {
    let payload = verify(public_key_pem, token)?;
    let claims: Value =
        serde_json::from_slice(&payload).map_err(|_| JwtError::InvalidTokenFormat)?;
    let principal = AuthenticatedPrincipalContext::from_verified_claims(&claims)
        .map_err(|_| JwtError::InvalidTokenFormat)?;
    let expires_at = claims["exp"].as_u64().ok_or(JwtError::InvalidTokenFormat)?;
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or_default();
    if claims["sub"].as_str() != Some(principal.principal_id.as_str())
        || claims["iss"].as_str() != Some(issuer)
        || claims["authguard_token_use"].as_str() != Some(token_use)
        || !audiences
            .into_iter()
            .any(|audience| principal.audiences.iter().any(|value| value == audience))
        || expires_at <= now
    {
        return Err(JwtError::InvalidTokenFormat);
    }
    Ok(CanonicalToken {
        federated: claims["authguard_session_federated"].as_str() == Some("true"),
        principal,
        auth_time: claims["auth_time"].as_u64().ok_or(JwtError::InvalidTokenFormat)?,
        expires_at,
        scope: claims["scope"].as_str().unwrap_or_default().to_string(),
        session_id: claims["jti"].as_str().ok_or(JwtError::InvalidTokenFormat)?.to_string(),
    })
}

/// Loads an RS256 signing key from PKCS#8 PEM.
///
/// # Errors
///
/// Rejects malformed or RSA keys shorter than 2048 bits.
pub fn load_signing_key(private_key_pem: &str) -> Result<JwtSigningKey, JwtError> {
    let key =
        RsaPrivateKey::from_pkcs8_pem(private_key_pem).map_err(|_| JwtError::InvalidSigningKey)?;
    if key.n().bits() < MIN_RSA_BITS {
        return Err(JwtError::InvalidSigningKey);
    }
    key.validate().map_err(|_| JwtError::InvalidSigningKey)?;
    Ok(JwtSigningKey(rsa::pkcs1v15::SigningKey::new(key)))
}

/// Serializes the paired RSA public key as PKCS#1 PEM.
///
/// # Errors
///
/// Returns an error for an invalid in-memory key.
pub fn public_key_pem(key: &JwtSigningKey) -> Result<String, JwtError> {
    RsaPublicKey::from(key.0.as_ref())
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|_| JwtError::InvalidSigningKey)
}

/// Returns unsigned big-endian RSA modulus and exponent bytes for a public JWKS.
#[must_use]
pub fn public_key_jwk_components(key: &JwtSigningKey) -> (Vec<u8>, Vec<u8>) {
    let public = RsaPublicKey::from(key.0.as_ref());
    (public.n().to_bytes_be(), public.e().to_bytes_be())
}

/// Signs payload bytes as a compact RS256 JWT.
///
/// # Errors
///
/// Returns an error if signing fails.
pub fn sign(key: &JwtSigningKey, payload_bytes: &[u8]) -> Result<String, JwtError> {
    let signing_input = format!("{JWT_HEADER}.{}", URL_SAFE_NO_PAD.encode(payload_bytes));
    let signature = key.0.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
}

/// Signs an `AuthN` token with a stable JWKS key identifier.
///
/// # Errors
/// Returns an error if header encoding or signing fails.
pub fn sign_with_key_id(
    key: &JwtSigningKey,
    payload_bytes: &[u8],
    key_id: &str,
) -> Result<String, JwtError> {
    let header = serde_json::to_vec(&serde_json::json!({"alg":"RS256","typ":"JWT","kid":key_id}))
        .map_err(|_| JwtError::InvalidTokenFormat)?;
    let input =
        format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload_bytes));
    let signature = key.0.sign(input.as_bytes());
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
}

/// Verifies a compact JWT and returns its payload bytes.
///
/// # Errors
///
/// Rejects malformed tokens and invalid signatures.
pub fn verify(public_key_pem: &str, token: &str) -> Result<Vec<u8>, JwtError> {
    verify_with_type(public_key_pem, token, true)
}

/// Verifies an RFC 7523 assertion, whose JWS typ header is optional.
///
/// # Errors
/// Rejects invalid signatures and unsupported JWS headers.
pub fn verify_client_assertion(public_key_pem: &str, token: &str) -> Result<Vec<u8>, JwtError> {
    verify_with_type(public_key_pem, token, false)
}

fn verify_with_type(
    public_key_pem: &str,
    token: &str,
    require_type: bool,
) -> Result<Vec<u8>, JwtError> {
    let public =
        RsaPublicKey::from_pkcs1_pem(public_key_pem).map_err(|_| JwtError::InvalidSigningKey)?;
    let mut parts = token.split('.');
    let header_segment = parts.next();
    let payload = parts.next();
    let signature = parts.next();
    let Some((payload, signature)) = payload.zip(signature) else {
        return Err(JwtError::InvalidTokenFormat);
    };
    let header: serde_json::Value = header_segment
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        .and_then(|value| serde_json::from_slice(&value).ok())
        .ok_or(JwtError::InvalidTokenFormat)?;
    if header.get("alg").and_then(serde_json::Value::as_str) != Some("RS256")
        || (require_type && header.get("typ").is_none()
            || header.get("typ").is_some_and(|typ| typ.as_str() != Some("JWT")))
        || header.get("crit").is_some()
        || header.get("b64").is_some()
        || payload.is_empty()
        || signature.is_empty()
        || parts.next().is_some()
    {
        return Err(JwtError::InvalidTokenFormat);
    }
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| JwtError::InvalidTokenFormat)?;
    let signing_input =
        format!("{}.{payload}", header_segment.ok_or(JwtError::InvalidTokenFormat)?);
    verify_rs256(public, signing_input.as_bytes(), &signature)?;
    URL_SAFE_NO_PAD.decode(payload).map_err(|_| JwtError::InvalidTokenFormat)
}

fn verify_rs256(public: RsaPublicKey, input: &[u8], signature: &[u8]) -> Result<(), JwtError> {
    let verifying_key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public);
    let signature =
        rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| JwtError::InvalidTokenFormat)?;
    verifying_key.verify(input, &signature).map_err(|_| JwtError::InvalidSignature)
}

/// Converts a registered RS256 public JWK into the canonical PEM representation.
///
/// # Errors
/// Rejects unsupported keys, unsafe key sizes and malformed components.
pub fn public_key_from_jwk(jwk: &serde_json::Value) -> Result<String, JwtError> {
    if jwk.get("kty").and_then(serde_json::Value::as_str) != Some("RSA")
        || jwk.get("alg").is_some_and(|alg| alg.as_str() != Some("RS256"))
        || jwk.get("use").is_some_and(|usage| usage.as_str() != Some("sig"))
    {
        return Err(JwtError::InvalidSigningKey);
    }
    rsa_public_key_from_jwk(jwk)?
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .map_err(|_| JwtError::InvalidSigningKey)
}

fn rsa_public_key_from_jwk(jwk: &Value) -> Result<RsaPublicKey, JwtError> {
    let component = |name| {
        jwk.get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|value| value.len() <= 2048)
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
            .map(|bytes| rsa::BigUint::from_bytes_be(&bytes))
            .ok_or(JwtError::InvalidSigningKey)
    };
    let key = RsaPublicKey::new(component("n")?, component("e")?)
        .map_err(|_| JwtError::InvalidSigningKey)?;
    if !(MIN_RSA_BITS..=8192).contains(&key.n().bits()) {
        return Err(JwtError::InvalidSigningKey);
    }
    Ok(key)
}
