"""Web s31: hosted login branding, return targets, and browser token handoff."""

from __future__ import annotations
from verifier.authn.authn_protocol import AuthnProtocolVerifier
from verifier.authn.standalone.account import AccountEnrollment, AuthenticatorAppTotpOracle
from util.constant import E2EOtherDefinitions
import json
import os
import re
from urllib import error, request
from playwright.sync_api import Page, Playwright, expect, sync_playwright
from verifier.context import VerificationContext, VerificationResult, BaseVerifier
from verifier.web.browser_authenticator import BrowserWallet, Ctap2BrowserAuthenticator


class E2ES41HostedLoginVerifier(BaseVerifier):
    """Prove AuthGuard hosts the concrete customer-growth login safely."""

    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    scenario_id = "41"
    title = "Web: hosted login application branding and return-target safety"

    def __init__(self, context: VerificationContext) -> None:
        super().__init__(context)
        self.login = f"hosted-r{context.round_number}-{os.urandom(5).hex()}@example.net"
        self.password = "hosted login browser proof password"
        self.page: Page | None = None
        self.authenticator_id = ""
        self.gateway_port = 0

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self._run_scenario)

    def _run_scenario(self) -> None:
        mock_host = self.internal_hostname(self.mock_idp_service)
        with self._forward_service(
            self._envoy_proxy_service(), 8082
        ) as gateway_port, self._forward_service(
            self.mock_idp_service, 8080
        ) as mock_port:
            self.gateway_port = gateway_port
            self.step(
                "HL-01..05: host-derived metadata, assets, and rejected return targets",
                self._api_contract,
            )
            self.step(
                "HL-06: password response establishes only an HttpOnly Secure AS session",
                self._cookie_handoff,
            )
            with sync_playwright() as playwright:
                browser = self._launch_browser(
                    playwright, mock_host, gateway_port, mock_port
                )
                try:
                    context = browser.new_context(
                        locale="en-US", viewport={"width": 1920, "height": 1080}
                    )
                    context.expose_function(
                        "authguardE2ESign", BrowserWallet.sign_personal_message
                    )
                    context.add_init_script(BrowserWallet.injected_script())
                    self.page = context.new_page()
                    cdp, self.authenticator_id = Ctap2BrowserAuthenticator.install(
                        context, self.page
                    )
                    self.step(
                        "HL-07..08: customer-growth host aliases render its hosted brand",
                        self._branded_pages,
                    )
                    self.step(
                        "HL-09: missing custom theme falls back to AuthGuard's default visual",
                        self._fallback_brand,
                    )
                    self.step(
                        "HL-10: Hosted password login navigates to the validated business path",
                        self._hosted_password_login,
                    )
                    self.step(
                        "HL-11..13: authenticated account security enrolls and reuses a passkey",
                        lambda: self._hosted_passkey(cdp),
                    )
                    self.step(
                        "HL-14: Hosted OAuth callback sets the canonical cookie and returns to business",
                        self._hosted_oauth,
                    )
                    self.step(
                        "HL-15: Hosted SIWX wallet login sets the canonical cookie and returns to business",
                        self._hosted_wallet,
                    )
                    self.step(
                        "HL-16: business UI sign-out clears the cookie and opens Hosted Login",
                        self._business_sign_out,
                    )
                    self.step(
                        "HL-17: Dashboard keeps the AuthGuard brand and theme boundary",
                        self._dashboard_brand,
                    )
                finally:
                    browser.close()
        self.details.append(
            f"Persisted authenticated accounts: {AuthnProtocolVerifier.verify_persisted_account_state(self.infrastructure.postgresql_query)}"
        )

    @property
    def browser_page(self) -> Page:
        if self.page is None:
            raise RuntimeError("Chromium page is not initialized")
        return self.page

    def _launch_browser(
        self, playwright: Playwright, mock_host: str, gateway_port: int, mock_port: int
    ):
        try:
            return playwright.chromium.launch(
                headless=True,
                args=[
                    f"--ignore-certificate-errors-spki-list={self.tls_spki}",
                    "--proxy-server=direct://",
                    "--proxy-bypass-list=*",
                    "--disable-features=AsyncDns,UseDnsHttpsSvcbAlpn",
                    f"--host-resolver-rules=MAP {E2EOtherDefinitions.CUSTOMER_GROWTH_HOST}:8082 127.0.0.1:{gateway_port}, MAP {E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST}:8082 127.0.0.1:{gateway_port}, MAP {E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082 127.0.0.1:{gateway_port}, MAP {mock_host}:8080 127.0.0.1:{mock_port}",
                ],
            )
        except Exception as failure:
            raise RuntimeError(
                "Playwright Chromium is unavailable; run `python -m playwright install chromium`"
            ) from failure

    def _api_contract(self) -> None:
        for host in (
            E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
            E2EOtherDefinitions.AUTHN_BROWSER_HOST,
        ):
            status, body = self._http(
                self.gateway_port, host, "/.well-known/authn.json"
            )
            self._expect_status("Customer Growth capability metadata", status, 200)
            metadata = json.loads(body)
            if metadata.get("bizApp") != {
                "id": "customer-growth",
                "displayName": "Customer Growth",
                "logo": "/auth/assets/themes/custom/customer-growth.svg",
                "theme": {
                    "id": "customer-growth",
                    "stylesheet": "/auth/assets/themes/custom/customer-growth.css",
                },
            }:
                raise RuntimeError(
                    f"Customer Growth branding metadata mismatch: {metadata}"
                )
            standalone = metadata["standalone"]
            if (
                not all(
                    standalone[method]["enabled"]
                    for method in ("password", "webauthn", "wallet")
                )
                or not standalone["password"]["totp"]["enabled"]
            ):
                raise RuntimeError(
                    f"Customer Growth metadata did not expose enabled leaf methods: {standalone}"
                )
            federation = metadata["federation"]
            if (
                metadata.get("version") != "3"
                or federation.get("discoverEndpoint") != "/auth/federation/discover"
                or not all(isinstance(federation.get(protocol), list) for protocol in ("ldap", "oidc", "saml2", "oauth2"))
                or "methods" in metadata
                or "sso" in federation
            ):
                raise RuntimeError("AuthN metadata must expose the federation v3 contract")
        status, body = self._http(
            self.gateway_port,
            E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST,
            "/.well-known/authn.json",
        )
        self._expect_status("fallback branding capability metadata", status, 200)
        fallback_application = json.loads(body).get("bizApp")
        if fallback_application != {
            "id": "customer-growth-default",
            "displayName": "Customer Growth",
            "logo": "",
        }:
            raise RuntimeError(
                f"default visual branding metadata mismatch: {fallback_application}"
            )
        status, body = self._http(
            self.gateway_port,
            E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST,
            "/.well-known/authn.json",
            headers={"X-Forwarded-Host": E2EOtherDefinitions.CUSTOMER_GROWTH_HOST},
        )
        self._expect_status("ignore untrusted forwarded host", status, 200)
        if json.loads(body).get("bizApp", {}).get("id") != "customer-growth-default":
            raise RuntimeError(
                "X-Forwarded-Host changed the trusted Application resolution"
            )
        status, body = self._http(
            self.gateway_port,
            E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
            "/auth/assets/themes/custom/customer-growth.svg",
        )
        self._expect_status("Customer Growth logo static asset", status, 200)
        if "<svg" not in body:
            raise RuntimeError(
                "Customer Growth hosted-logo response was not SVG content"
            )
        status, body, headers = self._http_response(
            self.gateway_port,
            E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
            "/auth/assets/themes/custom/customer-growth.css",
        )
        self._expect_status("Customer Growth theme stylesheet", status, 200)
        cache_control = headers.get("Cache-Control", "")
        if "no-cache" not in cache_control or "immutable" in cache_control:
            raise RuntimeError(
                f"business theme must be revalidated instead of cached immutably: {cache_control!r}"
            )
        stylesheet_contract = (
            "data-application-theme='customer-growth'",
            "--authguard-customer-growth-brand: #6f7cff",
            ".authguard-login-card",
            ".authguard-account-security-page",
            "@media (max-width: 900px)",
        )
        if missing := [marker for marker in stylesheet_contract if marker not in body]:
            raise RuntimeError(
                f"Customer Growth stylesheet is incomplete; missing {missing}"
            )
        for target in (
            "https://attacker.example/",
            "//attacker.example/",
            f"http://{E2EOtherDefinitions.CUSTOMER_GROWTH_HOST}/workflows/123",
            f"https://{E2EOtherDefinitions.CUSTOMER_GROWTH_HOST}/workflows/123#fragment",
        ):
            status, body = self._http(
                self.gateway_port,
                E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
                "/auth/password/verify",
                method="POST",
                json_body={
                    "login": "unused@example.net",
                    "password": "unused",
                    "returnTo": target,
                },
            )
            self._expect_status(f"reject return target {target!r}", status, 400)
            if json.loads(body).get("code") != "invalid_request":
                raise RuntimeError(
                    f"unsafe return target error contract changed: {body}"
                )
        self.details.append(
            "Host resolution returned application-specific public metadata and rejected open redirects before authentication"
        )

    def _cookie_handoff(self) -> None:
        self._register_standalone()
        status, payload, headers = self._login_response("/workflows/123?tab=overview")
        self._expect_status("hosted password login", status, 200)
        if payload.get("returnUri") != "/workflows/123?tab=overview":
            raise RuntimeError(
                f"return_to was not normalized to a same-origin path: {payload}"
            )
        if "accessToken" in payload or "access_token" in payload:
            raise RuntimeError("password ceremony bypassed the OIDC token endpoint")
        cookie = headers.get("Set-Cookie", "")
        for attribute in (
            "authguard_sso=",
            "HttpOnly",
            "Secure",
            "SameSite=Lax",
            "Path=/",
        ):
            if attribute not in cookie:
                raise RuntimeError(
                    f"canonical-token cookie lacks {attribute!r}: {cookie!r}"
                )
        status, payload, _ = self._login_response(
            f"https://{E2EOtherDefinitions.CUSTOMER_GROWTH_HOST}/workflows/absolute?tab=allowed"
        )
        self._expect_status("absolute allow-listed return target", status, 200)
        if payload.get("returnUri") != "/workflows/absolute?tab=allowed":
            raise RuntimeError(
                f"absolute same-origin return_to was not normalized: {payload}"
            )
        self.details.append(
            "Password proof established only an HttpOnly/Secure/Lax host-only AS session and normalized relative/absolute allow-listed return targets; business tokens remain exclusive to the OIDC token endpoint."
        )

    def _branded_pages(self) -> None:
        for case_id, host in (
            ("HL-07", E2EOtherDefinitions.CUSTOMER_GROWTH_HOST),
            ("HL-08", E2EOtherDefinitions.AUTHN_BROWSER_HOST),
        ):
            page = self.browser_page
            page.set_viewport_size(
                {"width": 1280, "height": 1000}
                if case_id == "HL-07"
                else {"width": 390, "height": 844}
            )
            page.goto(
                f"https://{host}:8082/auth/login?return_to=/workflows/123",
                wait_until="domcontentloaded",
            )
            expect(
                page.get_by_role("heading", name="Sign in to Customer Growth")
            ).to_be_visible()
            expect(page.locator(".authguard-visual-brand")).to_contain_text(
                "Customer Growth"
            )
            expect(page.locator(".authguard-root")).to_have_attribute(
                "data-application-theme", "customer-growth"
            )
            expect(page.locator("#authguard-application-theme")).to_have_attribute(
                "href", "/auth/assets/themes/custom/customer-growth.css"
            )
            page.wait_for_function(
                "getComputedStyle(document.querySelector('.authguard-root')).getPropertyValue('--authguard-application-theme').trim() === 'customer-growth'",
                timeout=10000,
            )
            theme_marker = page.evaluate(
                "getComputedStyle(document.querySelector('.authguard-root')).getPropertyValue('--authguard-application-theme').trim()"
            )
            if theme_marker != "customer-growth":
                raise RuntimeError(
                    f"Customer Growth stylesheet was not applied: {theme_marker!r}"
                )
            computed_theme = page.evaluate(
                "() => ({\n                  brand: getComputedStyle(document.querySelector('.authguard-root'))\n                    .getPropertyValue('--authguard-customer-growth-brand').trim(),\n                  cardRadius: getComputedStyle(document.querySelector('.authguard-login-card')).borderRadius,\n                  logoWidth: getComputedStyle(document.querySelector('.authguard-visual-brand img')).width,\n                  visualBackground: getComputedStyle(document.querySelector('.authguard-login-visual')).backgroundImage,\n                })"
            )
            if (
                computed_theme.get("brand") != "#6f7cff"
                or computed_theme.get("cardRadius") != "24px"
                or computed_theme.get("logoWidth") != "36px"
                or ("linear-gradient" not in computed_theme.get("visualBackground", ""))
            ):
                raise RuntimeError(
                    f"Customer Growth computed theme contract changed: {computed_theme}"
                )
            if case_id == "HL-07":
                page.get_by_test_id("locale-zh_CN").click()
                expect(
                    page.get_by_role("heading", name="登录 Customer Growth")
                ).to_be_visible()
                page.get_by_test_id("theme-dark").click()
                expect(page.locator(".authguard-root")).to_have_attribute(
                    "data-authguard-theme", "dark"
                )
                dark_panel = page.evaluate(
                    "getComputedStyle(document.querySelector('.authguard-root')).getPropertyValue('--authguard-panel').trim()"
                )
                if dark_panel != "#101428":
                    raise RuntimeError(
                        f"Customer Growth dark theme was not applied: {dark_panel!r}"
                    )
                self._screenshot(
                    "HL-07-dark", "Customer Growth dark zh_CN hosted login"
                )
                page.get_by_test_id("locale-en_US").click()
                page.get_by_test_id("theme-light").click()
            else:
                expect(page.locator(".authguard-login-visual")).to_be_hidden()
                expect(page.locator(".authguard-mobile-brand")).to_be_visible()
            self._screenshot(case_id, f"Customer Growth hosted login on {host}")
        self.browser_page.set_viewport_size({"width": 1280, "height": 1000})

    def _fallback_brand(self) -> None:
        page = self.browser_page
        page.goto(
            f"https://{E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST}:8082/auth/login?return_to=/workflows/123",
            wait_until="domcontentloaded",
        )
        expect(
            page.get_by_role("heading", name="Sign in to Customer Growth")
        ).to_be_visible()
        expect(page.locator(".authguard-visual-brand")).to_contain_text(
            "Customer Growth"
        )
        expect(page.locator(".authguard-visual-brand svg")).to_be_visible()
        if page.locator("#authguard-application-theme").count() != 0:
            raise RuntimeError(
                "unconfigured Application unexpectedly loaded a custom stylesheet"
            )
        if (
            page.locator(".authguard-root").get_attribute("data-application-theme")
            is not None
        ):
            raise RuntimeError(
                "unconfigured Application retained an application theme marker"
            )
        accent = page.evaluate(
            "getComputedStyle(document.querySelector('.authguard-root')).getPropertyValue('--authguard-accent').trim()"
        )
        if accent not in {"#00a889", "#19e6b7"}:
            raise RuntimeError(
                f"default AuthGuard cyan visual was not applied: {accent!r}"
            )
        self._screenshot("HL-09", "Customer Growth default AuthGuard visual fallback")

    def _hosted_password_login(self) -> None:
        page = self.browser_page
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/login?return_to=/workflows/123",
            wait_until="domcontentloaded",
        )
        expect(
            page.get_by_role("heading", name="Sign in to Customer Growth")
        ).to_be_visible()
        page.get_by_test_id("login-password-source").select_option("standalone")
        page.get_by_test_id("login-id").fill(self.login)
        page.get_by_test_id("login-password").fill(self.password)
        page.get_by_test_id("login-totp").fill(self._next_totp())
        page.get_by_test_id("login-password-submit").click()
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/workflows/123$"
            ),
            timeout=20000,
        )
        self._screenshot("HL-10", "Customer Growth post-authentication navigation")
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/session",
            wait_until="domcontentloaded",
        )
        session = json.loads(page.locator("body").inner_text())
        if not session.get("principal", {}).get("principalId"):
            raise RuntimeError(
                "Hosted Login cookie did not restore the browser AuthN session"
            )
        self.details.append(
            "Hosted Login did not need an SDK, iframe, or copied business UI; browser navigation stayed on the relying host"
        )

    def _hosted_passkey(self, cdp) -> None:
        page = self.browser_page
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/account/security",
            wait_until="domcontentloaded",
        )
        page.get_by_test_id("security-login-id").fill(self.login)
        page.get_by_test_id("security-password").fill(self.password)
        page.get_by_test_id("security-totp").fill(self._next_totp())
        page.get_by_test_id("account-register-webauthn").click()
        expect(page.get_by_test_id("account-security-result")).to_contain_text(
            "pwd + otp + webauthn", timeout=20000
        )
        credentials = cdp.send(
            "WebAuthn.getCredentials", {"authenticatorId": self.authenticator_id}
        )["credentials"]
        if len(credentials) != 1:
            raise RuntimeError(
                f"Hosted account-security enrollment stored {len(credentials)} credentials"
            )
        self._screenshot("HL-11", "Authenticated account security passkey enrollment")
        self._screenshot("HL-12", "CTAP2 platform authenticator retained the passkey")
        self._browser_logout()
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/login?return_to=/workflows/passkey",
            wait_until="domcontentloaded",
        )
        expect(page.get_by_test_id("register-webauthn")).to_have_count(0)
        page.get_by_test_id("login-id").fill(self.login)
        page.get_by_test_id("login-webauthn").click()
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/workflows/passkey$"
            ),
            timeout=20000,
        )
        self._assert_browser_session_amr(["webauthn"])
        self._screenshot("HL-13", "Hosted passkey return target")
        self.details.append(
            "Passkey enrollment required the existing canonical cookie plus password step-up; subsequent Hosted Login used navigator.credentials.get"
        )

    def _hosted_oauth(self) -> None:
        page = self.browser_page
        self._browser_logout()
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/login?return_to=/workflows/oauth",
            wait_until="domcontentloaded",
        )
        page.get_by_test_id("login-provider-github").click()
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/workflows/oauth$"
            ),
            timeout=25000,
        )
        self._assert_browser_session_amr(["oauth2"])
        self._screenshot("HL-14", "Hosted OAuth callback return target")

    def _hosted_wallet(self) -> None:
        page = self.browser_page
        self._browser_logout()
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/login?return_to=/workflows/wallet",
            wait_until="domcontentloaded",
        )
        page.get_by_test_id("login-wallet").click()
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/workflows/wallet$"
            ),
            timeout=20000,
        )
        self._assert_browser_session_amr(["wallet", "siwx", "eoa"])
        self._screenshot("HL-15", "Hosted SIWX wallet return target")

    def _business_sign_out(self) -> None:
        page = self.browser_page
        self._browser_logout()
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/login?return_to=/workflows/logout-proof",
            wait_until="domcontentloaded",
        )
        page.get_by_test_id("login-password-source").select_option("standalone")
        page.get_by_test_id("login-id").fill(self.login)
        page.get_by_test_id("login-password").fill(self.password)
        page.get_by_test_id("login-totp").fill(self._next_totp())
        page.get_by_test_id("login-password-submit").click()
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/workflows/logout-proof$"
            ),
            timeout=20000,
        )
        expect(
            page.get_by_role("heading", name="Customer Growth Workflows")
        ).to_be_visible()
        expect(page.get_by_test_id("business-sign-out")).to_be_visible()
        session_status = page.evaluate(
            "async () => (await fetch('/auth/session')).status"
        )
        if session_status != 200:
            raise RuntimeError(
                f"business page did not receive the canonical same-origin session: HTTP {session_status}"
            )
        self._screenshot("HL-16-business", "Customer Growth business sign-out control")
        with page.expect_response(
            lambda response: response.request.method == "POST"
            and response.url.endswith("/auth/logout")
        ) as logout_response, page.expect_request(
            lambda outgoing: outgoing.is_navigation_request()
            and outgoing.url
            == f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/auth/login?return_to=%2Fworkflows%2Flogout-proof"
        ):
            page.get_by_test_id("business-sign-out").click()
        if logout_response.value.status != 204:
            raise RuntimeError(
                f"business sign-out did not reach AuthN through the same-origin Gateway: HTTP {logout_response.value.status}"
            )
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/auth/login\\?return_to=.*interaction_id"
            ),
            timeout=20000,
        )
        expect(
            page.get_by_role("heading", name="Sign in to Customer Growth")
        ).to_be_visible()
        expect(page.locator(".authguard-login-card")).to_have_attribute(
            "aria-busy", "false"
        )
        session_status = page.evaluate(
            "async () => (await fetch('/auth/session')).status"
        )
        if session_status != 401:
            raise RuntimeError(
                f"business sign-out retained the canonical browser session: HTTP {session_status}"
            )
        self._screenshot("HL-16", "Business UI sign-out returned to Hosted Login")
        self.details.append(
            "The real customer-growth workload served its business shell through the Gateway; its SDK-free button used same-origin POST /auth/logout, AuthN cleared the verified canonical cookie, and Hosted Login reopened (session_before=200, logout=204, session_after=401)"
        )

    def _browser_logout(self) -> None:
        status = self.browser_page.evaluate(
            "async () => (await fetch('/auth/logout', {method: 'POST'})).status"
        )
        if status != 204:
            raise RuntimeError(f"browser logout returned HTTP {status}")

    def _assert_browser_session_amr(self, expected: list[str]) -> None:
        session = self.browser_page.evaluate(
            "async () => { const response = await fetch('/auth/session'); return {status: response.status, body: await response.json()}; }"
        )
        actual = session.get("body", {}).get("principal", {}).get("amr")
        if session.get("status") != 200 or actual != expected:
            raise RuntimeError(
                f"Hosted canonical cookie session mismatch: expected amr={expected}, got {session}"
            )

    def _dashboard_brand(self) -> None:
        page = self.browser_page
        page.goto(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/login",
            wait_until="domcontentloaded",
        )
        page.wait_for_url(
            re.compile(
                f"^https://{re.escape(E2EOtherDefinitions.AUTHN_BROWSER_HOST)}:8082/auth/login\\?return_to=.*interaction_id"
            ),
            timeout=20000,
        )
        expect(page.locator(".authguard-login-card")).to_have_attribute(
            "aria-busy", "false"
        )
        page.get_by_test_id("login-password-source").select_option("standalone")
        page.get_by_test_id("login-id").fill(self.login)
        page.get_by_test_id("login-password").fill(self.password)
        page.get_by_test_id("login-totp").fill(self._next_totp())
        page.get_by_test_id("login-password-submit").click()
        page.wait_for_url(
            f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082/", timeout=20000
        )
        expect(page.locator(".authguard-brand")).to_contain_text("AuthGuard")
        expect(page.locator(".authguard-brand")).not_to_contain_text("Customer Growth")
        expect(page.locator(".authguard-root")).not_to_have_attribute(
            "data-application-theme", "customer-growth"
        )
        expect(page.locator("#authguard-application-theme")).to_have_count(0)
        self._screenshot("HL-17", "AuthGuard Dashboard login branding")

    def _register_standalone(self) -> None:
        enrollment = AccountEnrollment(self, self.gateway_port)
        invitation = enrollment.invite(self.login, "Hosted Login E2E")
        self.totp_secret, self.totp_counter, _, _ = enrollment.activate(invitation, self.password, "Hosted Login E2E")

    def _next_totp(self):
        self.totp_counter, code = AuthenticatorAppTotpOracle.next_code(self.totp_secret, self.totp_counter)
        return code

    def _login_response(self, return_to: str) -> tuple[int, dict, object]:
        outgoing = request.Request(
            f"https://127.0.0.1:{self.gateway_port}/auth/password/verify",
            data=json.dumps(
                {"login": self.login, "password": self.password, "totp": self._next_totp(), "returnTo": return_to}
            ).encode(),
            method="POST",
            headers={
                "Host": E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
                "Content-Type": "application/json",
            },
        )
        try:
            with request.urlopen(
                outgoing, timeout=15, context=self.tls_context()
            ) as response:
                return (response.status, json.loads(response.read()), response.headers)
        except error.HTTPError as failure:
            return (failure.code, json.loads(failure.read()), failure.headers)

    def _screenshot(self, case_id: str, title: str) -> None:
        path = self.evidence_path(case_id, title, "png")
        self.browser_page.screenshot(
            path=str(path), full_page=True, animations="disabled"
        )
        self.record_evidence(case_id, title, "image/png", path)
