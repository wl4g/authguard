//! Public, secret-free authentication capability discovery.

use std::sync::Arc;

use authguard_common::config::{
    AppConfig, ApplicationThemeProperties, AuthnProperties, ProviderProperties,
};
use authguard_common::model::BoundIdentity;
use authguard_common::storage::IdentityBindingRepository;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::ApiError;
use crate::router::appresolver::ApplicationResolver;

#[derive(Clone)]
pub(crate) struct MetaState {
    pub(crate) oidc: Arc<OidcIssuer>,
    pub(crate) identities: Arc<dyn IdentityBindingRepository>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountBindings {
    identities: Vec<BoundIdentity>,
    standalone_account: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthnMetadata {
    version: &'static str,
    biz_app: Option<BizAppMetadata>,
    federation: FederationAuthnMetadata,
    standalone: StandaloneAuthnMetadata,
    account_linking: AccountLinkingMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BizAppMetadata {
    id: String,
    display_name: String,
    logo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    theme: Option<ApplicationThemeProperties>,
}

#[derive(Debug, Serialize)]
struct FederationAuthnMetadata {
    ldap: FederationProtocolMetadata<LdapMetadata>,
    oauth2: FederationProtocolMetadata<ProviderMetadata>,
    oidc: FederationProtocolMetadata<ProviderMetadata>,
    saml2: FederationProtocolMetadata<ProviderMetadata>,
}

#[derive(Debug, Serialize)]
struct FederationProtocolMetadata<T> {
    enabled: bool,
    providers: Vec<T>,
}

impl<T> FederationProtocolMetadata<T> {
    fn new(providers: Vec<T>) -> Self {
        Self { enabled: !providers.is_empty(), providers }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StandaloneAuthnMetadata {
    password: PasswordMetadata,
    webauthn: WebauthnMetadata,
    wallet: WalletMetadata,
    oidc_server: OidcMetadata,
    mobile: MobileLinkMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountLinkingMetadata {
    providers: Vec<AccountLinkingProviderMetadata>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountLinkingProviderMetadata {
    id: String,
    protocol: String,
    link_endpoint: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MobileLinkMetadata {
    enabled: bool,
    link_challenge_endpoint: &'static str,
    link_verify_endpoint: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderMetadata {
    enabled: bool,
    id: String,
    authorization_endpoint: String,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct OidcMetadata {
    enabled: bool,
    issuer: String,
    client_id: String,
    redirect_uri: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    scope: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordMetadata {
    enabled: bool,
    login_endpoint: &'static str,
    registration_endpoint: &'static str,
    registration: RegistrationMetadata,
    totp: FeatureMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationMetadata {
    public: PublicRegistrationMetadata,
    invitation: FeatureMetadata,
    challenge_ttl_seconds: u64,
    activation_info_endpoint: &'static str,
    activation_challenge_endpoint: &'static str,
    activation_verify_endpoint: &'static str,
    link_endpoint: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicRegistrationMetadata {
    enabled: bool,
    site_key: String,
    widget_script: String,
    action: String,
}

#[derive(Debug, Serialize)]
struct FeatureMetadata {
    enabled: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WebauthnMetadata {
    enabled: bool,
    registration_challenge_endpoint: &'static str,
    registration_verify_endpoint: &'static str,
    authentication_challenge_endpoint: &'static str,
    authentication_verify_endpoint: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WalletMetadata {
    enabled: bool,
    chains: Vec<String>,
    contract_verification_chains: Vec<String>,
    challenge_endpoint: &'static str,
    verify_endpoint: &'static str,
    link_endpoint: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LdapMetadata {
    enabled: bool,
    id: String,
    login_endpoint: &'static str,
    totp: FeatureMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionMetadata {
    principal: authguard_common::model::AuthenticatedPrincipalContext,
}

pub(crate) struct MetaHandler;

// Axum handlers must return futures even when their work is synchronous.
#[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
impl MetaHandler {
    pub(crate) async fn metadata(headers: HeaderMap) -> Result<Json<AuthnMetadata>, ApiError> {
        let application_config = AppConfig::get();
        let config = application_config.get_authn();
        let application =
            ApplicationResolver::new(&application_config, &headers).resolve()?.map(|application| {
                BizAppMetadata {
                    id: application.id,
                    display_name: application.display_name,
                    logo: application.logo,
                    theme: application.theme,
                }
            });
        let mut metadata = Self::build_metadata(config, application);
        if metadata.standalone.oidc_server.enabled {
            let server = &metadata.standalone.oidc_server;
            let issuer = reqwest::Url::parse(&server.issuer).ok();
            let origin = headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok())
                .zip(issuer.as_ref())
                .and_then(|(host, issuer)| {
                    reqwest::Url::parse(&format!("{}://{host}", issuer.scheme())).ok()
                });
            if origin
                .as_ref()
                .zip(issuer.as_ref())
                .is_none_or(|(origin, issuer)| origin.origin() != issuer.origin())
            {
                metadata.standalone.oidc_server = OidcMetadata::default();
            }
        }
        Ok(Json(metadata))
    }

    pub(crate) async fn session(
        State(state): State<MetaState>,
        headers: HeaderMap,
    ) -> Result<impl IntoResponse, ApiError> {
        let principal = state.oidc.authenticate_user(&headers).map_err(ApiError::token)?;
        let mut response = Json(SessionMetadata { principal }).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    /// Lists the identities explicitly bound to the current Principal so the
    /// Account and Security page can prompt for optional profile completion.
    pub(crate) async fn bindings(
        State(state): State<MetaState>,
        headers: HeaderMap,
    ) -> Result<impl IntoResponse, ApiError> {
        let principal = state.oidc.authenticate_user(&headers).map_err(ApiError::token)?;
        let identities = state
            .identities
            .list_identities(&principal.principal_id)
            .await
            .map_err(|_| ApiError::unavailable("identity bindings are unavailable"))?;
        let standalone_account =
            identities.iter().any(|identity| identity.provider == "standalone");
        let mut response = Json(AccountBindings { identities, standalone_account }).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    pub(crate) async fn logout() -> Response {
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "authguard_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
            ),
        );
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "authguard_sso=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
            ),
        );
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    fn server_metadata(
        config: &AuthnProperties,
        application: Option<&BizAppMetadata>,
    ) -> Option<OidcMetadata> {
        if config.standalone.oidc_server.enabled {
            application.as_ref().and_then(|application| {
                let client = config.standalone.oidc_server.clients.get(&application.id)?;
                if !client.browser_session
                    || client.auth_method != authguard_common::config::OidcClientAuthMethod::None
                {
                    return None;
                }
                let issuer = config.canonical.token.issuer.trim_end_matches('/');
                Some(OidcMetadata {
                    enabled: true,
                    issuer: config.canonical.token.issuer.clone(),
                    client_id: application.id.clone(),
                    redirect_uri: client.redirect_uris.iter().next()?.clone(),
                    authorization_endpoint: format!("{issuer}/auth/oidc/authorize"),
                    token_endpoint: format!("{issuer}/auth/oidc/token"),
                    jwks_uri: format!("{issuer}/auth/oidc/jwks"),
                    scope: client.scopes.iter().cloned().collect::<Vec<_>>().join(" "),
                })
            })
        } else {
            None
        }
    }

    fn wallet_metadata(wallet: &authguard_common::config::WalletAuthnProperties) -> WalletMetadata {
        let mut chains = wallet
            .chains
            .eip155
            .keys()
            .map(|reference| format!("eip155:{reference}"))
            .chain(wallet.chains.solana.iter().map(|reference| format!("solana:{reference}")))
            .chain(wallet.chains.bip122.keys().map(|reference| format!("bip122:{reference}")))
            .collect::<Vec<_>>();
        chains.sort();
        let contract_verification_chains = wallet
            .chains
            .eip155
            .iter()
            .filter(|(_, chain)| chain.rpc.is_some())
            .map(|(reference, _)| format!("eip155:{reference}"))
            .collect();
        WalletMetadata {
            enabled: wallet.enabled && cfg!(feature = "web3"),
            chains,
            contract_verification_chains,
            challenge_endpoint: "/auth/wallet/challenge",
            verify_endpoint: "/auth/wallet/verify",
            link_endpoint: "/auth/wallet/link",
        }
    }

    fn build_metadata(
        config: &AuthnProperties,
        application: Option<BizAppMetadata>,
    ) -> AuthnMetadata {
        let server = Self::server_metadata(config, application.as_ref());
        let account_linking = Self::account_linking_metadata(config);
        let mut oauth2 = Vec::new();
        let mut oidc = Vec::new();
        let mut saml = Vec::new();
        for (id, provider) in &config.provider_configs() {
            let (protocol, providers) = match provider {
                ProviderProperties::Oidc(_) => ("oidc", &mut oidc),
                ProviderProperties::OAuth2(_) | ProviderProperties::OAuth2Like(_) => {
                    ("oauth2", &mut oauth2)
                }
                ProviderProperties::Saml2(_) => ("saml2", &mut saml),
                ProviderProperties::Custom(_) => continue,
            };
            providers.push(ProviderMetadata {
                enabled: true,
                id: id.clone(),
                authorization_endpoint: format!("/auth/federation/{protocol}/{id}/connect"),
            });
        }
        let ldap = if config.federation.ldap.enabled {
            vec![LdapMetadata {
                enabled: true,
                id: "ldap".into(),
                login_endpoint: "/auth/federation/ldap/verify",
                totp: FeatureMetadata { enabled: config.standalone.password.totp.enabled },
            }]
        } else {
            Vec::new()
        };
        AuthnMetadata {
            version: "2",
            biz_app: application,
            federation: FederationAuthnMetadata {
                ldap: FederationProtocolMetadata::new(ldap),
                oauth2: FederationProtocolMetadata::new(oauth2),
                oidc: FederationProtocolMetadata::new(oidc),
                saml2: FederationProtocolMetadata::new(saml),
            },
            standalone: Self::standalone_metadata(config, server),
            account_linking,
        }
    }

    fn standalone_metadata(
        config: &AuthnProperties,
        server: Option<OidcMetadata>,
    ) -> StandaloneAuthnMetadata {
        let registration = &config.standalone.password.registration;
        StandaloneAuthnMetadata {
            oidc_server: server.unwrap_or_default(),
            mobile: MobileLinkMetadata {
                enabled: config.standalone.mobile.enabled,
                link_challenge_endpoint: "/auth/mobile/link/challenge",
                link_verify_endpoint: "/auth/mobile/link/verify",
            },
            password: PasswordMetadata {
                enabled: config.standalone.password.enabled,
                login_endpoint: "/auth/password/verify",
                registration_endpoint: "/auth/password/register",
                registration: RegistrationMetadata {
                    public: PublicRegistrationMetadata {
                        enabled: config.standalone.password.enabled && registration.public.enabled,
                        site_key: registration.public.turnstile.site_key.clone(),
                        widget_script: format!(
                            "{}/turnstile/v0/api.js?render=explicit",
                            registration.public.turnstile.origin()
                        ),
                        action: registration.public.turnstile.action.clone(),
                    },
                    invitation: FeatureMetadata {
                        enabled: config.standalone.password.enabled
                            && registration.invitation.enabled,
                    },
                    challenge_ttl_seconds: registration.challenge_ttl.as_secs(),
                    activation_info_endpoint: "/auth/password/activation/info",
                    activation_challenge_endpoint: "/auth/password/activation/challenge",
                    activation_verify_endpoint: "/auth/password/activation/verify",
                    link_endpoint: "/auth/password/link",
                },
                totp: FeatureMetadata { enabled: config.standalone.password.totp.enabled },
            },
            webauthn: WebauthnMetadata {
                enabled: config.standalone.password.enabled && config.standalone.webauthn.enabled,
                registration_challenge_endpoint: "/auth/webauthn/register/challenge",
                registration_verify_endpoint: "/auth/webauthn/register/verify",
                authentication_challenge_endpoint: "/auth/webauthn/authenticate/challenge",
                authentication_verify_endpoint: "/auth/webauthn/authenticate/verify",
            },
            wallet: Self::wallet_metadata(&config.standalone.wallet),
        }
    }

    fn account_linking_metadata(config: &AuthnProperties) -> AccountLinkingMetadata {
        let providers = config
            .canonical
            .account_linking
            .support_providers
            .iter()
            .map(|provider| match provider.strip_prefix("oauth2:") {
                Some(id) => AccountLinkingProviderMetadata {
                    id: id.to_string(),
                    protocol: "oauth2".into(),
                    link_endpoint: format!("/auth/federation/oauth2/{id}/link"),
                },
                None => AccountLinkingProviderMetadata {
                    id: provider.clone(),
                    protocol: provider.clone(),
                    link_endpoint: if provider == "ldap" {
                        "/auth/federation/ldap/link".into()
                    } else {
                        format!("/auth/federation/{provider}/{provider}/link")
                    },
                },
            })
            .collect();
        AccountLinkingMetadata { providers }
    }
}

#[cfg(test)]
#[path = "../../tests/handler/meta.rs"]
mod tests;
