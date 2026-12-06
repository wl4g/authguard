"""AuthN s16 OIDC federation, bearer normalization and browser login."""
from __future__ import annotations
from verifier.context import VerificationContext
import json
from urllib import parse, request
from playwright.sync_api import expect, sync_playwright
from util.constant import E2EOtherDefinitions
from verifier.authn.authn_protocol import AuthenticatedLogin, AuthnProtocolVerifier
from verifier.authz.s30_principal_preauthorization import (
    E2ES30PrincipalPreauthorizationVerifier,
)


class E2ES16OidcLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "16"
    title = "AuthN: OIDC federation login"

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
            self.step(
                "OIDC: pre-bind the test user before bearer normalization",
                self.authguard_bind_user,
            )
            external = self.step(
                "OIDC: issue a real Keycloak user access token",
                lambda: self._password_token(
                    keycloak_port,
                    "authn-protocol-tester",
                    "authn-protocol-tester-password",
                ),
            )
            first = self.step(
                "OIDC: introspect and converge into the unified AuthGuard JWT",
                lambda: self._exchange(authn_port, external),
            )
            repeated = self.step(
                "OIDC: repeated proof reuses the canonical Principal",
                lambda: self._exchange(authn_port, external, first.principal_id),
            )
            self.step(
                "OIDC: reject GROUP authentication and unknown request fields",
                lambda: self._negative_contract(authn_port, external),
            )
            browser_login = self.step(
                "real OIDC authorization-code/PKCE browser login and strict callback binding",
                lambda: self._browser_login(
                    authn_port, keycloak_port, repeated.principal_id
                ),
            )
        return browser_login

    def _browser_login(self, gateway_port, idp_port, principal_id):
        provider = "oidc"
        path = f"/auth/federation/oidc/{provider}"
        status, body, headers = self._http_response(
            gateway_port,
            E2EOtherDefinitions.AUTHN_HOST,
            path + "/connect",
            follow_redirects=False,
        )
        self._expect_status("OIDC connect", status, 200)
        authorization = parse.urlsplit(json.loads(body)["authorizationUri"])
        query = parse.parse_qs(authorization.query)
        assert query["response_type"] == ["code"] and query[
            "code_challenge_method"
        ] == ["S256"]
        assert query["state"][0] and query["nonce"][0] and query["code_challenge"][0]
        for cookie in ("", headers["Set-Cookie"].split(";", 1)[0]):
            status, _, _ = self._http_response(
                gateway_port,
                E2EOtherDefinitions.AUTHN_HOST,
                path + "/callback?code=invalid&state=invalid",
                headers={"Cookie": cookie},
                follow_redirects=False,
            )
            assert status in (400, 401)
        idp_host = parse.urlsplit(self.issuer).hostname
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                args=[
                    f"--ignore-certificate-errors-spki-list={self.tls_spki}",
                    "--proxy-server=direct://",
                    "--proxy-bypass-list=*",
                    f"--host-resolver-rules=MAP {E2EOtherDefinitions.AUTHN_HOST}:8082 127.0.0.1:{gateway_port}, MAP {idp_host}:8080 127.0.0.1:{idp_port}",
                ]
            )
            try:
                context = browser.new_context(
                    viewport={"width": 1440, "height": 1000}, locale="en-US"
                )
                page = context.new_page()
                issued = []
                page.on(
                    "response",
                    lambda response: issued.append(response.status)
                    if response.url == self.authn_issuer + "/auth/oidc/token"
                    else None,
                )
                page.goto(
                    self.authn_issuer + "/auth/login?return_to=/auth/account/security"
                )
                page.get_by_test_id("login-provider-" + provider).click()
                page.locator("#username").fill("authn-protocol-tester", timeout=60000)
                page.locator("#password").fill("authn-protocol-tester-password")
                page.locator("#kc-login").click()
                page.wait_for_url(
                    self.authn_issuer + "/auth/account/security", timeout=30000
                )
                expect(page.get_by_test_id("account-security-page")).to_be_visible()
                assert issued == [200]
                cookie = next(
                    item
                    for item in context.cookies(self.authn_issuer)
                    if item["name"] == "authguard_token"
                )
                assert cookie["secure"] and cookie["httpOnly"]
                claims = self._jwt_claims(cookie["value"])
                login = self.canonical_login(
                    200,
                    {
                        "principal": {
                            "principalId": claims["principal_id"],
                            "kind": "USER",
                            "amr": claims["amr"],
                        },
                        "tokenResponse": {"access_token": cookie["value"]},
                    },
                    expected_amr=["oidc"],
                    expected_principal_id=principal_id,
                )
                image = self.evidence_path(
                    self._active_case_id, "oidc_deployed_1440", "png"
                )
                page.screenshot(path=str(image), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "External OIDC and native OIDC completion",
                    "image/png",
                    image,
                )
                return login
            finally:
                browser.close()

    def authguard_bind_user(self):
        authguard_control = E2ES30PrincipalPreauthorizationVerifier(self.context)
        with authguard_control._forward_service(
            authguard_control.authguard_authz_service, 9090
        ) as authguard_port:
            authguard_candidate = authguard_control._search_external_principal(
                authguard_port,
                provider_id=self.principal_scenarios["keycloak"]["provider_id"],
                identity={"username": "authn-protocol-tester", "expected_kind": "USER"},
                expected_issuer=self.issuer,
            )
            authguard_control._materialize_idempotently(
                authguard_port,
                authguard_candidate,
                "01a23497-772c-7142-8aca-8b8abf184069",
            )
            authguard_control._bind_oidc_identity(
                authguard_candidate["reference"],
                "01a23497-772c-7142-8aca-8b8abf184069",
            )
        self.commands.extend(authguard_control.commands)
        self.details.append(
            "Bearer exchange used an existing trusted USER binding; request kind cannot provision or promote an identity."
        )

    def _exchange(
        self, port: int, external_token: str, expected_principal_id: str | None = None
    ) -> AuthenticatedLogin:
        status, payload = self.post(
            port,
            "/auth/federation/oidc/oidc/token-exchange",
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
            "/auth/federation/oidc/oidc/token-exchange",
            {"subjectToken": external_token, "kind": "GROUP"},
        )
        self.expect_error(status, payload, 400, "invalid_request")
        status, _ = self.post(
            port,
            "/auth/federation/oidc/oidc/token-exchange",
            {"subjectToken": external_token, "kind": "USER", "signatureValid": True},
        )
        if status != 422:
            raise RuntimeError(
                f"OIDC unknown fields must be rejected with HTTP 422, got {status}"
            )

    def _password_token(self, port: int, username: str, password: str) -> str:
        payload = parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "customer-growth-analysis-platform",
                "username": username,
                "password": password,
                "scope": "openid profile email",
            }
        ).encode()
        outgoing = request.Request(
            f"https://127.0.0.1:{port}/realms/example-corp/protocol/openid-connect/token",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with request.urlopen(outgoing, timeout=15, context=self.tls_context()) as response:
            return json.loads(response.read())["access_token"]

    def verifier(self, context):
        def verify():
            result = self._verify_protocol()
            self.context.state["oidc_login"] = result
            self.step(
                "cookie and bearer business access",
                lambda: self.verify_business_access(result),
            )

        return self.execute(verify)
