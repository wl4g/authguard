"""Real deployed SAML IdP -> Envoy -> AuthN -> native OIDC RP login."""

from __future__ import annotations
import base64
import json
from datetime import datetime
from urllib import parse
from xml.etree import ElementTree
from playwright.sync_api import expect, sync_playwright
from verifier.authn.authn_protocol import AuthnProtocolVerifier, AuthenticatedLogin
from verifier.context import VerificationContext
from util.constant import E2EOtherDefinitions


class E2ES17Saml2FederationLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "17"
    title = "AuthN: SAML federation login"

    def deploy(self, context: VerificationContext) -> None:
        """Reuse the deployed Keycloak SAML realm and real Envoy listener."""

    def init(self, context: VerificationContext) -> None:
        """The verified SAML proof JIT-provisions one independent local Principal."""

    def _verify_protocol(self) -> AuthenticatedLogin:
        with self._forward_service(
            self._envoy_proxy_service(), 8082
        ) as gateway_port, self._forward_service(
            self.keycloak_service, 8080
        ) as idp_port, sync_playwright() as playwright:
            idp_host = parse.urlsplit(self.issuer).hostname
            browser = playwright.chromium.launch(
                args=[
                    f"--ignore-certificate-errors-spki-list={self.tls_spki}",
                    "--proxy-server=direct://",
                    "--proxy-bypass-list=*",
                    "--disable-features=AsyncDns,UseDnsHttpsSvcbAlpn",
                    f"--host-resolver-rules=MAP {E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082 127.0.0.1:{gateway_port}, MAP {idp_host}:8080 127.0.0.1:{idp_port}",
                ]
            )
            context = browser.new_context(
                locale="en-US", viewport={"width": 1440, "height": 1000}
            )
            page = context.new_page()
            replies = []
            callbacks = []
            assertions = []
            failed_requests = []

            def request_received(request):
                if request.method == "POST" and request.url.endswith(
                    "/auth/federation/saml2/saml2/callback"
                ):
                    form = parse.parse_qs(request.post_data)
                    assertions.append(
                        ElementTree.fromstring(
                            base64.b64decode(form["SAMLResponse"][0])
                        )
                    )

            def response_received(response):
                if (
                    response.url == self.authn_issuer + "/auth/oidc/token"
                    and response.status == 200
                ):
                    replies.append(response.status)
                if "/auth/federation/saml2/saml2/callback" in response.url:
                    callbacks.append(
                        (response.status, response.header_values("set-cookie"))
                    )

            page.on("response", response_received)
            page.on("request", request_received)
            page.on(
                "requestfailed",
                lambda request: failed_requests.append(
                    {
                        "url": parse.urlsplit(request.url)
                        ._replace(query="", fragment="")
                        .geturl(),
                        "failure": request.failure,
                    }
                ),
            )
            try:
                page.goto(
                    self.authn_issuer + "/auth/login?return_to=/auth/account/security",
                    wait_until="domcontentloaded",
                )
                page.get_by_test_id("login-provider-saml2").click()
                page.locator("#username").fill("authn-protocol-tester", timeout=60000)
                page.locator("#password").fill("authn-protocol-tester-password")
                page.locator("#kc-login").click()
                page.wait_for_url(
                    self.authn_issuer + "/auth/account/security", timeout=30000
                )
                expect(page.get_by_test_id("account-security-page")).to_be_visible()
                expect(
                    page.get_by_test_id("account-profile-completion")
                ).to_be_visible()
                assert replies == [200]
                assert callbacks and callbacks[-1][0] == 303
                cookies = callbacks[-1][1]
                assert any(value.startswith("authguard_sso=") for value in cookies)
                assert not any(
                    value.startswith("authguard_token=") for value in cookies
                )
                token_cookie = next(
                    cookie
                    for cookie in context.cookies(self.authn_issuer)
                    if cookie["name"] == "authguard_token"
                )
                assert token_cookie["httpOnly"] and token_cookie["secure"]
                token = token_cookie["value"]
                claims = self._jwt_claims(token)
                assert len(assertions) == 1
                statement = assertions[0].find(
                    ".//{urn:oasis:names:tc:SAML:2.0:assertion}AuthnStatement"
                )
                assert statement is not None
                acr = statement.findtext(
                    ".//{urn:oasis:names:tc:SAML:2.0:assertion}AuthnContextClassRef"
                )
                assert acr
                assert claims["auth_time"] == int(
                    datetime.fromisoformat(
                        statement.attrib["AuthnInstant"].replace("Z", "+00:00")
                    ).timestamp()
                )
                if "SessionNotOnOrAfter" in statement.attrib:
                    assert claims["exp"] <= int(
                        datetime.fromisoformat(
                            statement.attrib["SessionNotOnOrAfter"].replace(
                                "Z", "+00:00"
                            )
                        ).timestamp()
                    )
                payload = {
                    "principal": {
                        "principalId": claims["principal_id"],
                        "kind": "USER",
                        "amr": claims["amr"],
                    },
                    "tokenResponse": {"access_token": token},
                }
                login = self.canonical_login(
                    200, payload, expected_amr=["saml"], expected_acr=acr
                )
                case = self._active_case_id
                image = self.evidence_path(case, "saml_deployed_1440", "png")
                page.screenshot(path=str(image), full_page=True)
                self.record_evidence(
                    case,
                    "Real Keycloak SAML and native OIDC through Envoy",
                    "image/png",
                    image,
                )
                return login
            except Exception:
                case = self._active_case_id
                diagnostic = self.evidence_path(case, "saml_failure", "json")
                diagnostic.write_text(
                    json.dumps(
                        {
                            "url": parse.urlsplit(page.url)
                            ._replace(query="", fragment="")
                            .geturl(),
                            "requests": failed_requests,
                        },
                        indent=2,
                    )
                )
                self.record_evidence(
                    case, "SAML browser failure", "application/json", diagnostic
                )
                image = self.evidence_path(case, "saml_failure", "png")
                page.screenshot(path=str(image), full_page=True, timeout=5000)
                self.record_evidence(case, "SAML failure page", "image/png", image)
                raise
            finally:
                context.close()
                browser.close()

    def verifier(self, context):
        def verify():
            result = self.step(
                "Keycloak signed SAML browser login through Envoy",
                self._verify_protocol,
            )
            self.context.state["saml_login"] = result
            self.step(
                "cookie and bearer business access",
                lambda: self.verify_business_access(result),
            )

        return self.execute(verify)
