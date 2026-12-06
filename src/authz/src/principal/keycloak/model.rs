use std::collections::BTreeMap;

use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct KeycloakUser {
    pub(super) id: Option<String>,
    pub(super) username: Option<String>,
    pub(super) first_name: Option<String>,
    pub(super) last_name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) email_verified: Option<bool>,
    pub(super) enabled: Option<bool>,
    pub(super) service_account_client_id: Option<String>,
    #[serde(default)]
    pub(super) attributes: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
pub(super) struct KeycloakGroup {
    pub(super) id: Option<String>,
    pub(super) name: Option<String>,
    pub(super) path: Option<String>,
    #[serde(default)]
    pub(super) attributes: BTreeMap<String, Value>,
}

#[derive(Debug)]
pub(super) struct KeycloakEndpoints {
    pub(super) issuer: String,
    pub(super) users: Url,
    pub(super) groups: Url,
    pub(super) token: Url,
}
