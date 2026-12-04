"""Wecom OAuth2-like login through the deployed gateway and business APIs."""
from verifier.authn.federation.oauth2 import OAuth2LoginVerifier


class E2ES13Oauth2WecomLoginVerifier(OAuth2LoginVerifier):
    scenario_id = "13"
    title = "AuthN: Wecom external identity, login and business authorization"
    provider_id = "wecom"
