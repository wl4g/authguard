"""AuthN s12 OIDC bearer-normalization verifier."""
from __future__ import annotations
from verifier.context import VerificationContext
import json
from urllib import parse, request
from verifier.authn.authn_protocol import AuthenticatedLogin, AuthnProtocolVerifier
from verifier.authz.s20_principal_preauthorization import E2ES20PrincipalPreauthorizationVerifier


class E2ES12OidcVerifier(AuthnProtocolVerifier):
    """Use a real Keycloak token, then converge twice through the shared pipeline."""

    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    def _verify_protocol(self) -> AuthenticatedLogin:
        envoy_service = self._envoy_proxy_service()
        with self._forward_service(
            self.keycloak_service, 8080
        ) as keycloak_port, self._forward_service(envoy_service, 8082) as authn_port:
            self.scenario.step('OIDC: pre-bind the test user before bearer normalization', self.authguard_bind_user)
            external = self.scenario.step(
                "OIDC: issue a real Keycloak user access token",
                lambda: self._password_token(
                    keycloak_port,
                    "authn-protocol-tester",
                    "authn-protocol-tester-password",
                ),
            )
            first = self.scenario.step(
                "OIDC: introspect and converge into the unified AuthGuard JWT",
                lambda: self._exchange(authn_port, external),
            )
            repeated = self.scenario.step(
                "OIDC: repeated proof reuses the canonical Principal",
                lambda: self._exchange(authn_port, external, first.principal_id),
            )
            self.scenario.step(
                "OIDC: reject GROUP authentication and unknown request fields",
                lambda: self._negative_contract(authn_port, external),
            )
        return repeated

    def authguard_bind_user(self):
        authguard_control = E2ES20PrincipalPreauthorizationVerifier(self.context)
        with authguard_control._forward_service(authguard_control.authguard_authz_service, 9090) as authguard_port:
            authguard_candidate = authguard_control._search_external_principal(authguard_port,
                provider_id=self.principal_scenarios['keycloak']['provider_id'],
                identity={'username': 'authn-protocol-tester', 'expected_kind': 'USER'}, expected_issuer=self.issuer)
            authguard_control._materialize_idempotently(authguard_port, authguard_candidate, '01a23497-772c-7142-8aca-8b8abf184069')
        self.scenario.commands.extend(authguard_control.commands)
        self.scenario.details.append('Bearer exchange used an existing trusted USER binding; request kind cannot provision or promote an identity.')

    def _exchange(
        self, port: int, external_token: str, expected_principal_id: str | None = None
    ) -> AuthenticatedLogin:
        status, payload = self.post(
            port,
            "/auth/federation/oidc/e2e-authguard-keycloak/token-exchange",
            {"subjectToken": external_token, "kind": "USER"},
        )
        return self.canonical_login(
            status,
            payload,
            expected_amr=["oidc"],
            expected_principal_id=expected_principal_id,
        )

    def _negative_contract(self, port: int, external_token: str) -> None:
        status, payload = self.post(
            port,
            "/auth/federation/oidc/e2e-authguard-keycloak/token-exchange",
            {"subjectToken": external_token, "kind": "GROUP"},
        )
        self.expect_error(status, payload, 400, "invalid_request")
        status, _ = self.post(
            port,
            "/auth/federation/oidc/e2e-authguard-keycloak/token-exchange",
            {"subjectToken": external_token, "kind": "USER", "signatureValid": True},
        )
        if status != 422:
            raise RuntimeError(
                f"OIDC unknown fields must be rejected with HTTP 422, got {status}"
            )

    @staticmethod
    def _password_token(port: int, username: str, password: str) -> str:
        payload = parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "customer-growth-job-service",
                "username": username,
                "password": password,
                "scope": "openid profile email",
            }
        ).encode()
        outgoing = request.Request(
            f"http://127.0.0.1:{port}/realms/example-corp/protocol/openid-connect/token",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with request.urlopen(outgoing, timeout=15) as response:
            return json.loads(response.read())["access_token"]

    def verifier(self, context: VerificationContext):
        return self._verify_protocol()
