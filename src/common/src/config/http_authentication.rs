//! Public HTTP names shared by authentication, authorization, and the gateway.

use anyhow::ensure;
use serde::{Deserialize, Serialize};

pub const DEFAULT_ACCESS_COOKIE: &str = "authguard_token";
pub const DEFAULT_API_REALM: &str = "authguard-api";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpAuthenticationProperties {
    pub access_cookie: String,
    pub sso_cookie: String,
    pub interaction_cookie_prefix: String,
    pub federation_cookie_prefix: String,
    pub bearer_realm: String,
    pub api_realm: String,
    pub policy_realm: String,
}

impl Default for HttpAuthenticationProperties {
    fn default() -> Self {
        Self {
            access_cookie: DEFAULT_ACCESS_COOKIE.into(),
            sso_cookie: "authguard_sso".into(),
            interaction_cookie_prefix: "authguard_flow_".into(),
            federation_cookie_prefix: "authguard_federation_".into(),
            bearer_realm: "authguard".into(),
            api_realm: DEFAULT_API_REALM.into(),
            policy_realm: "authguard-policies".into(),
        }
    }
}

impl HttpAuthenticationProperties {
    pub(super) fn validate(&self) -> anyhow::Result<()> {
        for name in [
            &self.access_cookie,
            &self.sso_cookie,
            &self.interaction_cookie_prefix,
            &self.federation_cookie_prefix,
        ] {
            ensure!(
                (1..=64).contains(&name.len())
                    && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')),
                "authn.canonical.http_params cookie names and prefixes must be 1 to 64 ASCII letters, digits, underscores, hyphens or dots"
            );
        }
        let interaction = &self.interaction_cookie_prefix;
        let federation = &self.federation_cookie_prefix;
        ensure!(
            self.access_cookie != self.sso_cookie
                && !interaction.starts_with(federation)
                && !federation.starts_with(interaction)
                && [&self.access_cookie, &self.sso_cookie].iter().all(|name| {
                    !name.starts_with(interaction) && !name.starts_with(federation)
                }),
            "authn.canonical.http_params cookie names and prefixes must not overlap"
        );
        for realm in [&self.bearer_realm, &self.api_realm, &self.policy_realm] {
            ensure!(
                (1..=128).contains(&realm.len())
                    && realm
                        .bytes()
                        .all(|c| c == b' ' || (c.is_ascii_graphic() && !matches!(c, b'"' | b'\\'))),
                "authn.canonical.http_params realms must be printable ASCII without quotes or backslashes"
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn is_authentication_cookie(&self, name: &str) -> bool {
        name.starts_with("authguard_")
            || name == self.access_cookie
            || name == self.sso_cookie
            || name.starts_with(&self.interaction_cookie_prefix)
            || name.starts_with(&self.federation_cookie_prefix)
    }
}
