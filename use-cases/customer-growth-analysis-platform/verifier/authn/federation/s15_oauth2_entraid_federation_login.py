"""Tenant-pinned Entra v2/PKCE and Graph profile via the local protocol IdP."""
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier


class E2ES15Oauth2EntraidFederationLoginVerifier(OAuth2LoginVerifier):
    scenario_id = "15"
    title = "AuthN: Entra enterprise tenant, PKCE and Graph profile (local IdP)"
    provider_id = "entraid"
