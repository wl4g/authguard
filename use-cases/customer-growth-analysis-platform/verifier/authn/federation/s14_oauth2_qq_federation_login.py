"""Qq OAuth2-like login through the deployed gateway and business APIs."""
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier


class E2ES14Oauth2QqFederationLoginVerifier(OAuth2LoginVerifier):
    scenario_id = "14"
    title = "AuthN: Qq external identity, login and business authorization"
    provider_id = "qq"
