//! Public, secret-free authentication capability discovery.

use authguard_common::config::{
    AppConfig, ApplicationThemeProperties, AuthnProperties, ProviderProperties,
};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::ApiError;
use crate::router::appresolver::ApplicationResolver;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthnMetadata {
    version: &'static str,
    biz_app: Option<BizAppMetadata>,
    federation: FederationAuthnMetadata,
    standalone: StandaloneAuthnMetadata,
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
    saml: FederationProtocolMetadata<ProviderMetadata>,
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
struct StandaloneAuthnMetadata {
    password: PasswordMetadata,
    webauthn: WebauthnMetadata,
    wallet: WalletMetadata,
    oidc: OidcMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderMetadata {
    enabled: bool,
    id: String,
    issuer: String,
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
    totp: TotpMetadata,
}

#[derive(Debug, Serialize)]
struct TotpMetadata {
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
    issuer: String,
    login_endpoint: &'static str,
    totp: TotpMetadata,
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
            ApplicationResolver::new(config, &headers).resolve()?.map(|application| {
                BizAppMetadata {
                    id: application.id,
                    display_name: application.display_name,
                    logo: application.logo,
                    theme: application.theme,
                }
            });
        let mut metadata = Self::build_metadata(config, application);
        if metadata.standalone.oidc.enabled {
            let server = &metadata.standalone.oidc;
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
                metadata.standalone.oidc = OidcMetadata::default();
            }
        }
        Ok(Json(metadata))
    }

    pub(crate) async fn session(
        State(oidc): State<std::sync::Arc<OidcIssuer>>,
        headers: HeaderMap,
    ) -> Result<impl IntoResponse, ApiError> {
        let principal = oidc.authenticate_cookie(&headers).map_err(ApiError::token)?;
        let mut response = Json(SessionMetadata { principal }).into_response();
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
        if config.standalone.oidc.enabled {
            application.as_ref().and_then(|application| {
                let client = config.standalone.oidc.clients.get(&application.id)?;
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
        let mut oauth2 = Vec::new();
        let mut oidc = Vec::new();
        let mut saml = Vec::new();
        for (id, provider) in &config.provider_configs() {
            let (protocol, issuer, providers) = match provider {
                ProviderProperties::Oidc(properties) => ("oidc", &properties.issuer, &mut oidc),
                ProviderProperties::OAuth2(properties)
                | ProviderProperties::OAuth2Like(properties) => {
                    ("oauth2", &properties.issuer, &mut oauth2)
                }
                ProviderProperties::Saml(properties) => ("saml", &properties.issuer, &mut saml),
                ProviderProperties::Custom(_) => continue,
            };
            providers.push(ProviderMetadata {
                enabled: true,
                id: id.clone(),
                issuer: issuer.clone(),
                authorization_endpoint: format!("/auth/federation/{protocol}/{id}/connect"),
            });
        }
        let ldap = if config.federation.ldap.enabled {
            vec![LdapMetadata {
                enabled: true,
                id: config.federation.ldap.provider_id.clone(),
                issuer: config.federation.ldap.issuer.clone(),
                login_endpoint: "/auth/federation/ldap/verify",
                totp: TotpMetadata { enabled: config.standalone.password.totp.enabled },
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
                saml: FederationProtocolMetadata::new(saml),
            },
            standalone: StandaloneAuthnMetadata {
                oidc: server.unwrap_or_default(),
                password: PasswordMetadata {
                    enabled: config.standalone.password.enabled,
                    login_endpoint: "/auth/password/verify",
                    registration_endpoint: "/auth/password/register",
                    totp: TotpMetadata { enabled: config.standalone.password.totp.enabled },
                },
                webauthn: WebauthnMetadata {
                    enabled: config.standalone.password.enabled
                        && config.standalone.webauthn.enabled,
                    registration_challenge_endpoint: "/auth/webauthn/register/challenge",
                    registration_verify_endpoint: "/auth/webauthn/register/verify",
                    authentication_challenge_endpoint: "/auth/webauthn/authenticate/challenge",
                    authentication_verify_endpoint: "/auth/webauthn/authenticate/verify",
                },
                wallet: Self::wallet_metadata(&config.standalone.wallet),
            },
        }
    }
}

#[cfg(test)]
#[path = "../../tests/handler/meta.rs"]
mod tests;
