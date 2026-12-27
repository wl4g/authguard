"""Github OAuth2-like login through the deployed gateway and business APIs."""
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier


class E2ES10Oauth2GithubFederationLoginVerifier(OAuth2LoginVerifier):
    scenario_id = "10"
    title = "AuthN: Github external identity, login and business authorization"
    provider_id = "github"
