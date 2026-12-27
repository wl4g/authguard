"""Wechat OAuth2-like login through the deployed gateway and business APIs."""
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier


class E2ES12Oauth2WechatFederationLoginVerifier(OAuth2LoginVerifier):
    scenario_id = "12"
    title = "AuthN: Wechat external identity, login and business authorization"
    provider_id = "wechat"
