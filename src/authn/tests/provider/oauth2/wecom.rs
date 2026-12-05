use std::sync::{Arc, Mutex};

use serde_json::json;

use super::*;
use crate::config::{
    AuthorizationEndpointProperties, IdentityMappingProperties, TokenEndpointProperties,
};

#[derive(Clone)]
struct StubTransport {
    token: Value,
    identity: Value,
    exchanges: Arc<Mutex<Vec<TokenExchangeRequest>>>,
    lookups: Arc<Mutex<Vec<IdentityLookupRequest>>>,
}

#[async_trait]
impl ProviderTransport for StubTransport {
    async fn exchange_token(&self, request: TokenExchangeRequest) -> Result<Value, ProviderError> {
        self.exchanges.lock().unwrap().push(request);
        Ok(self.token.clone())
    }

    async fn lookup_identity(
        &self,
        request: IdentityLookupRequest,
    ) -> Result<Value, ProviderError> {
        self.lookups.lock().unwrap().push(request);
        Ok(self.identity.clone())
    }
}

fn config() -> OAuthProviderProperties {
    OAuthProviderProperties {
        tls: None,
        issuer: "https://work.weixin.qq.com/corp-a".into(),
        authorization: AuthorizationEndpointProperties {
            endpoint: "https://open.weixin.qq.com/connect/oauth2/authorize".into(),
            scopes: vec!["snsapi_base".into()],
            query: BTreeMap::from([("agentid".into(), "100001".into())]),
        },
        token: TokenEndpointProperties {
            endpoint: "https://qyapi.weixin.qq.com/cgi-bin/gettoken".into(),
            method: HttpMethod::Get,
            ..TokenEndpointProperties::default()
        },
        identity: IdentityMappingProperties {
            endpoint: Some("https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo".into()),
            subject: "$.userid".into(),
            fallback_subject: Some("$.openid".into()),
            ..IdentityMappingProperties::default()
        },
        client_id: String::new(),
        client_secret: String::new(),
        callback_url: String::new(),
    }
}

fn transport(token: Value, identity: Value) -> StubTransport {
    StubTransport { token, identity, exchanges: Arc::default(), lookups: Arc::default() }
}

fn callback() -> OAuth2LikeCallback {
    OAuth2LikeCallback {
        authorization_code: "one-time+code".into(),
        redirect_uri: "https://app.example/auth/federation/oauth2/wecom/callback".into(),
        client_id: "corp-a".into(),
        client_secret: "corporate-secret".into(),
        nonce: None,
        pkce_verifier: None,
    }
}

#[tokio::test]
async fn application_token_then_code_bound_identity_use_wecom_parameters() {
    let transport = transport(
        json!({"errcode":0,"access_token":"app-token"}),
        json!({"errcode":0,"userid":"employee-1"}),
    );
    let provider = OAuth2LikeWecomProvider::new(config(), transport.clone()).unwrap();
    let url = provider.authorization_url("corp-a", &callback().redirect_uri, "flow-state").unwrap();
    let query = url.query_pairs().into_owned().collect::<BTreeMap<_, _>>();
    assert_eq!(query["appid"], "corp-a");
    assert_eq!(query["agentid"], "100001");
    assert_eq!(query["scope"], "snsapi_base");
    assert_eq!(query["state"], "flow-state");
    assert_eq!(url.fragment(), Some("wechat_redirect"));
    assert!(!query.contains_key("client_id"));
    let identity = provider.authenticate(callback()).await.unwrap();
    assert_eq!(identity.provider, "wecom");
    assert_eq!(identity.issuer, "https://work.weixin.qq.com/corp-a");
    assert_eq!(identity.subject, "employee-1");
    let exchanges = transport.exchanges.lock().unwrap();
    assert_eq!(exchanges.len(), 1);
    assert_eq!(exchanges[0].method, HttpMethod::Get);
    assert_eq!(exchanges[0].query["corpid"], "corp-a");
    assert_eq!(exchanges[0].query["corpsecret"], "corporate-secret");
    assert!(!exchanges[0].query.contains_key("code"));
    assert!(exchanges[0].body.is_empty());
    let lookups = transport.lookups.lock().unwrap();
    assert_eq!(lookups.len(), 1);
    assert_eq!(lookups[0].access_token, "app-token");
    assert_eq!(lookups[0].access_token_query.as_deref(), Some("access_token"));
    let url = reqwest::Url::parse(&lookups[0].endpoint).unwrap();
    assert_eq!(url.query_pairs().collect::<BTreeMap<_, _>>()["code"], "one-time+code");
}

#[tokio::test]
async fn api_errors_missing_token_and_missing_identity_fail_closed() {
    for (token, identity) in [
        (
            json!({"errcode":40013,"access_token":"must-not-use"}),
            json!({"errcode":0,"userid":"employee-1"}),
        ),
        (json!({"errcode":0}), json!({"errcode":0,"userid":"employee-1"})),
        (
            json!({"errcode":0,"access_token":"app-token"}),
            json!({"errcode":40029,"userid":"must-not-use"}),
        ),
        (json!({"errcode":0,"access_token":"app-token"}), json!({"errcode":0})),
    ] {
        let provider = OAuth2LikeWecomProvider::new(config(), transport(token, identity)).unwrap();
        assert!(provider.authenticate(callback()).await.is_err());
    }
    let provider = OAuth2LikeWecomProvider::new(
        config(),
        transport(
            json!({"access_token":"app-token"}),
            json!({"errcode":0,"openid":"external-open-id"}),
        ),
    )
    .unwrap();
    assert_eq!(provider.authenticate(callback()).await.unwrap().subject, "external-open-id");
}

#[test]
fn rejects_incomplete_or_incompatible_registration() {
    let stub = transport(json!({}), json!({}));
    let mut missing = config();
    missing.identity.endpoint = None;
    assert!(OAuth2LikeWecomProvider::new(missing, stub.clone()).is_err());
    let mut missing = config();
    missing.authorization.query.clear();
    assert!(OAuth2LikeWecomProvider::new(missing, stub.clone()).is_err());
    let mut wrong = config();
    wrong.token.method = HttpMethod::Post;
    assert!(OAuth2LikeWecomProvider::new(wrong, stub).is_err());
}
