use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};

use super::*;
use crate::config::{
    AuthorizationEndpointProperties, IdentityMappingProperties, TokenEndpointProperties,
};
use crate::provider::oauth2::{IdentityLookupRequest, TokenExchangeRequest};

const AUTHORITY: &str = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555";

#[derive(Clone, Default)]
struct Transport {
    exchanges: Arc<Mutex<Vec<TokenExchangeRequest>>>,
}

#[async_trait]
impl ProviderTransport for Transport {
    async fn exchange_token(&self, request: TokenExchangeRequest) -> Result<Value, ProviderError> {
        self.exchanges.lock().unwrap().push(request);
        Ok(json!({"access_token":"delegated-graph-token"}))
    }

    async fn lookup_identity(
        &self,
        request: IdentityLookupRequest,
    ) -> Result<Value, ProviderError> {
        assert_eq!(request.access_token, "delegated-graph-token");
        assert_eq!(request.endpoint, "https://graph.microsoft.com/v1.0/me");
        Ok(
            json!({"id":"714e5c0d-4839-431b-ac3a-6494a23200df", "userPrincipalName":"analyst@example.com", "mail":"analyst@example.com"}),
        )
    }
}

fn config(authority: &str) -> OAuthProviderProperties {
    OAuthProviderProperties {
        authorization: AuthorizationEndpointProperties {
            endpoint: format!("{authority}/oauth2/v2.0/authorize"),
            scopes: vec!["https://graph.microsoft.com/User.Read".into()],
            ..Default::default()
        },
        token: TokenEndpointProperties {
            endpoint: format!("{authority}/oauth2/v2.0/token"),
            ..Default::default()
        },
        identity: IdentityMappingProperties {
            endpoint: Some("https://graph.microsoft.com/v1.0/me".into()),
            subject: "$.id".into(),
            username: Some("$.userPrincipalName".into()),
            email: Some("$.mail".into()),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn tenant_pinned_code_exchange_uses_pkce_and_graph_object_identity() {
    let transport = Transport::default();
    let provider = OAuth2LikeEntraIdProvider::new(config(AUTHORITY), transport.clone()).unwrap();
    let authorization =
        provider.authorize("client", "https://app.example.com/callback", "state").unwrap();
    let query = authorization.url.query_pairs().collect::<std::collections::HashMap<_, _>>();
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(!query["code_challenge"].is_empty());
    let verifier = authorization.pkce_verifier.unwrap();
    let callback = OAuth2LikeCallback {
        authorization_code: "one-use-code".into(),
        redirect_uri: "https://app.example.com/callback".into(),
        client_id: "client".into(),
        client_secret: "test-client-secret".into(),
        nonce: None,
        pkce_verifier: Some(verifier.clone()),
    };
    let identity = provider.authenticate(callback.clone()).await.unwrap();
    assert_eq!(identity.provider, "oauth2:entraid");
    assert_eq!(identity.issuer, AUTHORITY);
    assert_eq!(identity.subject, "714e5c0d-4839-431b-ac3a-6494a23200df");
    assert_eq!(transport.exchanges.lock().unwrap()[0].body["code_verifier"], verifier);
    assert!(provider
        .authenticate(OAuth2LikeCallback { pkce_verifier: None, ..callback })
        .await
        .is_err());
    assert_eq!(transport.exchanges.lock().unwrap().len(), 1);
}

#[test]
fn rejects_multi_tenant_and_mixed_authorities() {
    for tenant in ["common", "organizations", "consumers", "%63ommon", "%6frganizations"] {
        assert!(OAuth2LikeEntraIdProvider::new(
            config(&format!("https://login.microsoftonline.com/{tenant}")),
            Transport::default()
        )
        .is_err());
    }
    let mut mixed = config(AUTHORITY);
    mixed.authorization.endpoint =
        "https://login.microsoftonline.com/other/oauth2/v2.0/authorize".into();
    assert!(OAuth2LikeEntraIdProvider::new(mixed, Transport::default()).is_err());
}
