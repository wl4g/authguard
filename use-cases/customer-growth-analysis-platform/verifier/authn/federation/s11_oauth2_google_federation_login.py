"""Google OAuth2-like login through the deployed gateway and business APIs."""
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier


class E2ES11Oauth2GoogleFederationLoginVerifier(OAuth2LoginVerifier):
    scenario_id = "11"
    title = "AuthN: Google external identity, login and business authorization"
    provider_id = "google"
