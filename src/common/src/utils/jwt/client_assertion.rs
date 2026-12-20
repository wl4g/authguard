//! JWS verification against the public key registered for an OAuth client.

use super::{rsa_public_key_from_jwk, verify_rs256, JwtError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rsa::{signature::Verifier as _, RsaPublicKey};
use serde_json::Value;
use sha2::Sha256;

const RS256: &str = "RS256";
const ES256: &str = "ES256";
const PS256: &str = "PS256";

pub const SUPPORTED_SIGNING_ALGORITHMS: [&str; 3] = [RS256, ES256, PS256];

pub struct ClientAssertion<'a> {
    header: Value,
    signing_input: &'a str,
    encoded_payload: &'a str,
    signature: Vec<u8>,
}

impl<'a> ClientAssertion<'a> {
    /// # Errors
    /// Rejects malformed JWS values and algorithms outside the asymmetric allowlist.
    pub fn parse(token: &'a str) -> Result<Self, JwtError> {
        let (signing_input, signature) =
            token.rsplit_once('.').ok_or(JwtError::InvalidTokenFormat)?;
        let (encoded_header, encoded_payload) =
            signing_input.split_once('.').ok_or(JwtError::InvalidTokenFormat)?;
        let header: Value = URL_SAFE_NO_PAD
            .decode(encoded_header)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(JwtError::InvalidTokenFormat)?;
        if !SUPPORTED_SIGNING_ALGORITHMS.contains(&header["alg"].as_str().unwrap_or_default())
            || header.get("typ").is_some_and(|typ| typ.as_str() != Some("JWT"))
            || header.get("crit").is_some()
            || header.get("b64").is_some()
            || encoded_payload.is_empty()
            || encoded_payload.contains('.')
            || signature.is_empty()
        {
            return Err(JwtError::InvalidTokenFormat);
        }
        let signature =
            URL_SAFE_NO_PAD.decode(signature).map_err(|_| JwtError::InvalidTokenFormat)?;
        Ok(Self { header, signing_input, encoded_payload, signature })
    }

    #[must_use]
    pub fn key_id(&self) -> Option<&str> {
        self.header["kid"].as_str()
    }

    /// # Errors
    /// Rejects a signature whose algorithm or key differs from the client's registration.
    pub fn verify(self, jwk: &Value) -> Result<Vec<u8>, JwtError> {
        let input = self.signing_input.as_bytes();
        match (ClientKey::from_jwk(jwk)?, self.header["alg"].as_str()) {
            (ClientKey::Rs256(key), Some(RS256)) => verify_rs256(key, input, &self.signature)?,
            (ClientKey::Es256(key), Some(ES256)) => {
                let signature = p256::ecdsa::Signature::from_slice(&self.signature)
                    .map_err(|_| JwtError::InvalidTokenFormat)?;
                key.verify(input, &signature).map_err(|_| JwtError::InvalidSignature)?;
            }
            (ClientKey::Ps256(key), Some(PS256)) => {
                let signature = rsa::pss::Signature::try_from(self.signature.as_slice())
                    .map_err(|_| JwtError::InvalidTokenFormat)?;
                rsa::pss::VerifyingKey::<Sha256>::new(key)
                    .verify(input, &signature)
                    .map_err(|_| JwtError::InvalidSignature)?;
            }
            _ => return Err(JwtError::InvalidSignature),
        }
        URL_SAFE_NO_PAD.decode(self.encoded_payload).map_err(|_| JwtError::InvalidTokenFormat)
    }
}

/// # Errors
/// Rejects mismatched algorithms, malformed public keys and unsupported key usages.
pub fn validate_public_jwk(jwk: &Value) -> Result<(), JwtError> {
    ClientKey::from_jwk(jwk).map(drop)
}

enum ClientKey {
    Rs256(RsaPublicKey),
    Es256(p256::ecdsa::VerifyingKey),
    Ps256(RsaPublicKey),
}

impl ClientKey {
    fn from_jwk(jwk: &Value) -> Result<Self, JwtError> {
        if jwk.get("use").is_some_and(|usage| usage.as_str() != Some("sig")) {
            return Err(JwtError::InvalidClientKey);
        }
        let alg =
            jwk.get("alg").map(|alg| alg.as_str().ok_or(JwtError::InvalidClientKey)).transpose()?;
        match (jwk["kty"].as_str(), alg) {
            (Some("RSA"), None | Some(RS256)) => rsa_public_key_from_jwk(jwk).map(Self::Rs256),
            (Some("RSA"), Some(PS256)) => rsa_public_key_from_jwk(jwk).map(Self::Ps256),
            (Some("EC"), None | Some(ES256)) if jwk["crv"].as_str() == Some("P-256") => {
                let x = jwk_bytes(jwk, "x", 43)?;
                let y = jwk_bytes(jwk, "y", 43)?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(JwtError::InvalidClientKey);
                }
                let mut point = [4; 65];
                point[1..33].copy_from_slice(&x);
                point[33..].copy_from_slice(&y);
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(Self::Es256)
                    .map_err(|_| JwtError::InvalidClientKey)
            }
            _ => Err(JwtError::InvalidClientKey),
        }
    }
}

fn jwk_bytes(jwk: &Value, name: &str, max_length: usize) -> Result<Vec<u8>, JwtError> {
    jwk[name]
        .as_str()
        .filter(|encoded| encoded.len() <= max_length)
        .and_then(|encoded| URL_SAFE_NO_PAD.decode(encoded).ok())
        .ok_or(JwtError::InvalidClientKey)
}
