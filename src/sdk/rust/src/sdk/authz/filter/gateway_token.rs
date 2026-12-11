use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use rsa::{pkcs1::DecodeRsaPublicKey as _, pkcs8::DecodePublicKey as _, signature::Verifier as _};
use rsa::{
    pkcs1v15::{Signature, VerifyingKey},
    RsaPublicKey,
};
use serde_json::Value;

use crate::sdk::authz::access::AccessError;

#[derive(Clone)]
pub(crate) struct GatewayTokenVerifier {
    key: VerifyingKey<sha2::Sha256>,
    audience: String,
}

impl GatewayTokenVerifier {
    pub(crate) fn from_env(audience: &str) -> Result<Self, AccessError> {
        let key =
            std::env::var("AUTHGUARD__SDK__AUTHZ__TOKEN_PUBLIC_KEY_BASE64").unwrap_or_default();
        if audience.is_empty() {
            return Err(Self::invalid());
        }
        let pem = String::from_utf8(STANDARD.decode(key).map_err(|_| Self::invalid())?)
            .map_err(|_| Self::invalid())?;
        let key = RsaPublicKey::from_public_key_pem(&pem)
            .or_else(|_| RsaPublicKey::from_pkcs1_pem(&pem))
            .map_err(|_| Self::invalid())?;
        Ok(Self { key: VerifyingKey::new(key), audience: audience.to_string() })
    }

    pub(crate) fn verify(&self, authorization: Option<&str>) -> Result<String, AccessError> {
        let token =
            authorization.and_then(|v| v.strip_prefix("Bearer ")).ok_or_else(Self::invalid)?;
        let parts = token.split('.').collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(Self::invalid());
        }
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).map_err(|_| Self::invalid())?)
                .map_err(|_| Self::invalid())?;
        if header.get("alg").and_then(Value::as_str) != Some("RS256") {
            return Err(Self::invalid());
        }
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| Self::invalid())?;
        let signature = Signature::try_from(signature.as_slice()).map_err(|_| Self::invalid())?;
        self.key
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .map_err(|_| Self::invalid())?;
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| Self::invalid())?)
                .map_err(|_| Self::invalid())?;
        let audience = match claims.get("aud") {
            Some(Value::String(value)) => value == &self.audience,
            Some(Value::Array(values)) => {
                values.iter().any(|v| v.as_str() == Some(self.audience.as_str()))
            }
            _ => false,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Self::invalid())?
            .as_secs();
        let principal = claims
            .get("principal_id")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .ok_or_else(Self::invalid)?;
        if !audience
            || claims.get("iss").and_then(Value::as_str) != Some("authguard-authz")
            || claims.get("authguardOrigin") != Some(&Value::Bool(true))
            || claims.get("sub").and_then(Value::as_str) != Some(principal)
            || claims.get("exp").and_then(Value::as_u64).is_none_or(|expiry| expiry <= now)
        {
            return Err(Self::invalid());
        }
        Ok(principal.to_string())
    }

    fn invalid() -> AccessError {
        AccessError::InvalidContext("invalid gateway token or backend audience".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, GatewayTokenVerifier) {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../../../testdata/gateway-token-cases.json"))
                .unwrap();
        let pem = String::from_utf8(
            STANDARD.decode(vectors["public_key_base64"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let key = RsaPublicKey::from_public_key_pem(&pem).unwrap();
        let verifier = GatewayTokenVerifier {
            key: VerifyingKey::new(key),
            audience: vectors["audience"].as_str().unwrap().to_string(),
        };
        (vectors, verifier)
    }

    #[test]
    fn verifies_shared_receiver_signature_and_identity_vectors() {
        let (vectors, verifier) = fixture();
        for sample in vectors["cases"].as_array().unwrap() {
            let result = verifier.verify(sample["authorization"].as_str());
            match sample["principal_id"].as_str() {
                Some(expected) => assert_eq!(result.unwrap(), expected, "{}", sample["name"]),
                None => assert!(result.is_err(), "{}", sample["name"]),
            }
        }
    }

    #[tokio::test]
    async fn gateway_token_cannot_reuse_another_principal_scope() {
        use crate::sdk::authz::{
            access::HeaderAccessContextResolver,
            model::{AccessContext, AccessContextInput},
            util::{sign_access_context, ACCESS_CONTEXT_HEADER},
            HttpHeaderAccessFilter,
        };
        use std::sync::Arc;
        let (vectors, verifier) = fixture();
        let key = b"test-access-context-hmac-key-32-bytes-minimum";
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let context = AccessContext::new(
            AccessContextInput {
                principal_id: "revenue-analyst".into(),
                action: "job.read".into(),
                resource_urn: "urn:iam:global:global:jobs:tenant:job/example".into(),
                allow_resource_urns: vec!["urn:iam:global:global:jobs:tenant:job/*".into()],
                deny_resource_urns: vec![],
                entitlement: Vec::new(),
                policy_revision: 1,
            },
            now,
            std::time::Duration::from_secs(30),
        );
        let signed = sign_access_context(&context, key).unwrap();
        let mut guard = HttpHeaderAccessFilter::new(vec![Arc::new(
            HeaderAccessContextResolver::new(key).unwrap(),
        )]);
        guard.access_filter.gateway = Some(verifier);
        for sample in vectors["cases"].as_array().unwrap() {
            let name = sample["name"].as_str().unwrap();
            if !matches!(name, "matching_receiver" | "another_principal") {
                continue;
            }
            let mut headers = http::HeaderMap::new();
            headers.insert(ACCESS_CONTEXT_HEADER, signed.parse().unwrap());
            headers.insert(
                "authorization",
                sample["authorization"].as_str().unwrap().parse().unwrap(),
            );
            let result = guard.enter_headers(&headers).await;
            if name == "matching_receiver" {
                assert_eq!(
                    result.unwrap().request_access().unwrap().principal_id,
                    "revenue-analyst"
                );
            } else {
                assert!(result.is_err());
            }
        }
    }
}
