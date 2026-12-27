"""Web s30: real Chromium journeys through the shipped AuthGuard React UI."""
from __future__ import annotations
from verifier.authn.standalone.account import AuthenticatorAppTotpOracle
from util.postgres import E2EPostgresChecker
from util.constant import E2EOtherDefinitions
import json
import os
import re
from playwright.sync_api import (
    Page,
    Playwright,
    TimeoutError as PlaywrightTimeoutError,
    expect,
    sync_playwright,
)
from verifier.context import VerificationContext, VerificationResult, BaseVerifier
from verifier.web.browser_authenticator import BrowserWallet, Ctap2BrowserAuthenticator

UI_ORIGIN = f"https://{E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082"
UI_FEDERATED_PRINCIPAL_ID = "019c3a51-0000-7000-8000-000000000030"


class E2ES40AuthguardUiVerifier(BaseVerifier):
    """Exercise browser APIs and user controls, not bundle strings or HTTP mocks."""

    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        self.policy_counts = E2EPostgresChecker.check_counts(
            self.infrastructure.postgresql_query,
            {
                name: (f"(SELECT count(*) FROM authguard.{table})", 0, None)
                for name, table in (
                    ("role_count", "iam_authz_role"),
                    ("binding_count", "iam_authz_binding"),
                )
            },
        )

    scenario_id = "40"
    title = "Web: real Chromium authentication and Dashboard journeys"

    def __init__(self, context: VerificationContext) -> None:
        super().__init__(context)
        self.page: Page | None = None
        self.authenticator_id = ""
        self.standalone_login = (
            f"ui-r{context.round_number}-{os.urandom(5).hex()}@example.net"
        )
        self.standalone_password = "browser passkey verification password"
        self.standalone_display_name = f"Browser E2E {self.standalone_login}"
        self.policy_scope = f"ui.browser.verify.{os.urandom(4).hex()}"

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self._run_scenario)

    def _run_scenario(self) -> None:
        mock_host = self.internal_hostname(self.mock_idp_service)
        with self._forward_service(
            self._envoy_proxy_service(), 8082
        ) as gateway_port, self._forward_service(
            self.mock_idp_service, 8080
        ) as mock_port, sync_playwright() as playwright:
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
                    "Web UI-01..03: metadata controls login choices, locale, and theme",
                    self._capabilities_and_preferences,
                )
                self.step(
                    "Web UI-04..07: GitHub/Google/WeChat/WeCom/QQ redirect journeys issue unified JWTs",
                    self._oauth_journeys,
                )
                self.step(
                    "Web UI-08..10: administrator creates standalone and federated Principals",
                    self._principal_journeys,
                )
                self.step(
                    "Web UI-11..13: publish, revise, and disable a business policy",
                    self._policy_journey,
                )
                self.step(
                    "Web UI-14: password form authenticates the created standalone Principal",
                    self._password_journey,
                )
                self.step(
                    "Web UI-15..17: Chromium WebAuthn create/get use a CTAP2 virtual authenticator",
                    lambda: self._webauthn_journey(cdp),
                )
                self.step(
                    "Web UI-18: injected EIP-1193 wallet signs SIWX and verifies EOA offline",
                    self._wallet_journey,
                )
                self.step(
                    "Web UI-19..22: change Principal status and protect linked identity history",
                    self._principal_update_delete_journey,
                )
            finally:
                browser.close()

    def _launch_browser(
        self, playwright: Playwright, mock_host: str, gateway_port: int, mock_port: int
    ):
        resolver = ", ".join(
            (
                f"MAP {E2EOtherDefinitions.AUTHN_BROWSER_HOST}:8082 127.0.0.1:{gateway_port}",
                f"MAP {mock_host}:8080 127.0.0.1:{mock_port}",
            )
        )
        try:
            return playwright.chromium.launch(
                headless=True,
                args=[
                    f"--ignore-certificate-errors-spki-list={self.tls_spki}",
                    "--proxy-server=direct://",
                    "--proxy-bypass-list=*",
                    "--disable-features=AsyncDns,UseDnsHttpsSvcbAlpn",
                    f"--host-resolver-rules={resolver}",
                ],
            )
        except Exception as error:
            raise RuntimeError(
                "Playwright Chromium is unavailable; run `python -m playwright install chromium`"
            ) from error

    @property
    def browser_page(self) -> Page:
        if self.page is None:
            raise RuntimeError("Chromium page was not initialized")
        return self.page

    def _capabilities_and_preferences(self) -> None:
        page = self.browser_page
        page.goto(f"{UI_ORIGIN}/login", wait_until="domcontentloaded")
        self._wait_for_login()
        browser_security = page.evaluate(
            "({ secure: isSecureContext, credentials: typeof navigator.credentials, publicKey: typeof PublicKeyCredential })"
        )
        if browser_security != {
            "secure": True,
            "credentials": "object",
            "publicKey": "function",
        }:
            raise RuntimeError(
                f"WebAuthn browser security context is unavailable: {browser_security}"
            )
        required = [
            "login-password-submit",
            "login-method-passkey",
            "login-method-wallet",
            "login-provider-github",
            "login-provider-google",
            "login-provider-wechat",
            "login-provider-wecom",
            "login-provider-qq",
        ]
        for test_id in required:
            expect(page.get_by_test_id(test_id)).to_be_visible()
        expect(page.get_by_test_id("register-webauthn")).to_have_count(0)
        self._checkpoint("UI-01", "metadata-driven authentication choices")
        page.get_by_test_id("locale-zh_CN").click()
        expect(
            page.get_by_role("heading", name="登录 Customer Growth", exact=True)
        ).to_be_visible()
        self._checkpoint("UI-02", "zh_CN locale")
        # The initial system preference still resolves correctly before an explicit choice.
        page.emulate_media(color_scheme="dark")
        expect(page.locator(".authguard-root")).to_have_attribute(
            "data-authguard-theme", "dark"
        )
        expect(page.get_by_test_id("theme-dark")).to_have_attribute(
            "aria-pressed", "true"
        )
        page.emulate_media(color_scheme="light")
        expect(page.locator(".authguard-root")).to_have_attribute(
            "data-authguard-theme", "light"
        )
        page.get_by_test_id("theme-dark").click()
        expect(page.locator(".authguard-root")).to_have_attribute(
            "data-authguard-theme", "dark"
        )
        page.get_by_test_id("theme-light").click()
        expect(page.locator(".authguard-root")).to_have_attribute(
            "data-authguard-theme", "light"
        )
        self._checkpoint("UI-03", "dark light and system themes")
        page.get_by_test_id("locale-en_US").click()
        self.details.append(
            "Chromium rendered metadata-driven OAuth2, password, WebAuthn, and CAIP controls in zh_CN/en_US and dark/light/system themes"
        )

    def _wait_for_login(self) -> None:
        expect(self.browser_page).to_have_url(
            re.compile(
                f"^{re.escape(UI_ORIGIN)}/auth/login\\?return_to=.*interaction_id"
            ),
            timeout=20000,
        )
        expect(self.browser_page.locator(".authguard-login-card")).to_have_attribute(
            "aria-busy", "false"
        )

    def _oauth_journeys(self) -> None:
        page = self.browser_page
        for case_id, provider in zip(
            ("UI-04", "UI-05", "UI-06", "UI-06-wecom", "UI-07"),
            ("github", "google", "wechat", "wecom", "qq"),
            strict=True,
        ):
            self._wait_for_login()
            page.get_by_test_id(f"login-provider-{provider}").click()
            suffix = (
                "/?(?:#wechat_redirect)?" if provider in ("wechat", "wecom") else "/?"
            )
            page.wait_for_url(
                re.compile(f"^{re.escape(UI_ORIGIN)}{suffix}$"), timeout=25000
            )
            expect(page.get_by_test_id("authentication-amr")).to_have_text("oauth2")
            expect(page.get_by_test_id("authenticated-principal")).not_to_have_text("")
            self._checkpoint(case_id, f"{provider} OAuth redirect login")
            if provider != "qq":
                page.get_by_test_id("authguard-profile-trigger").click()
                page.get_by_test_id("sign-out").click()
                self._wait_for_login()
        self.details.append(
            "four real browser redirect/callback journeys converged on AuthGuard JWT amr=oauth2"
        )

    def _principal_journeys(self) -> None:
        page = self.browser_page
        page.get_by_test_id("authguard-profile-trigger").click()
        page.get_by_test_id("api-token").fill(E2EOtherDefinitions.AUTHGUARD_API_TOKEN)
        page.get_by_test_id("api-token-submit").click()
        page.get_by_test_id("authguard-profile-trigger").click()
        with page.expect_response(
            lambda authguard_response: "/auth/management/api/v1/principals?"
            in authguard_response.url
        ) as authguard_response:
            page.get_by_test_id("nav-principals").click()
        if authguard_response.value.status != 200:
            raise RuntimeError(
                f"Management namespace route failed: HTTP {authguard_response.value.status}"
            )
        page.wait_for_url(f"{UI_ORIGIN}/principals")
        page.get_by_test_id("principal-local-open").click()
        page.get_by_test_id("principal-local-login").fill(self.standalone_login)
        page.get_by_test_id("principal-local-display-name").fill(
            self.standalone_display_name
        )
        page.get_by_test_id("principal-local-submit").click()
        expect(page.get_by_test_id("principal-list")).to_contain_text(
            self.standalone_display_name
        )
        invitation_link = page.get_by_test_id("principal-invitation-link").input_value()
        page.locator(".authguard-modal footer").get_by_role("button", name="Cancel", exact=True).click()
        activation_context = page.context.browser.new_context(locale="en-US", viewport={"width": 1440, "height": 1000})
        try:
            activation = activation_context.new_page()
            activation.goto(invitation_link, wait_until="domcontentloaded")
            expect(activation.get_by_test_id("registration-email")).to_have_value(self.standalone_login)
            assert "code=" not in activation.url and "#" not in activation.url
            assert not activation.evaluate("Object.values(localStorage).some(value => value.includes('code='))")
            activation.get_by_test_id("registration-display-name").fill(self.standalone_display_name)
            activation.get_by_test_id("registration-password").fill(self.standalone_password)
            activation.get_by_test_id("registration-submit").click()
            expect(activation.get_by_test_id("registration-totp-qr")).to_be_visible()
            self.totp_secret = activation.get_by_test_id("registration-totp-secret").inner_text()
            self.totp_counter = AuthenticatorAppTotpOracle.counter() - 1
            activation.get_by_test_id("registration-totp").fill(AuthenticatorAppTotpOracle.code(self.totp_secret, self.totp_counter))
            activation.get_by_test_id("registration-submit").click()
            expect(activation.get_by_test_id("registration-complete")).to_be_visible()
            evidence = self.evidence_path("UI-08", "invited-user-email-and-mfa-activation", "png")
            activation.screenshot(path=str(evidence), full_page=True)
            self.record_evidence("UI-08", "Invited user completes mandatory MFA", "image/png", evidence)
        finally:
            activation_context.close()
        self._checkpoint("UI-08-admin", "administrator invitation preserves own session")
        page.get_by_test_id("principal-federated-open").click()
        page.get_by_test_id("principal-federated-query").fill("ui-federated-reviewer")

        def search():
            with page.expect_response(
                lambda response: response.request.method == "POST"
                and response.url.endswith("/api/v1/principal-discovery/search"),
                timeout=45000,
            ) as result:
                page.get_by_test_id("principal-federated-search").click()
            return result.value

        response = search()
        if response.status == 502:
            error = response.text()
            if "token endpoint unavailable" in error or "SCIM transport failed" in error:
                self.details.append("Retried read-only discovery after an upstream transport failure")
                response = search()
        assert response.status == 200, response.status
        candidate = page.get_by_test_id("principal-federated-results").get_by_text(
            "UI Federated Reviewer", exact=True
        )
        expect(candidate).to_be_visible(timeout=45000)
        self._checkpoint("UI-09", "federated Principal search")
        candidate.click()
        page.get_by_test_id("principal-federated-id").fill(UI_FEDERATED_PRINCIPAL_ID)
        page.get_by_test_id("principal-federated-materialize").click()
        expect(page.get_by_test_id("principal-list")).to_contain_text(
            "UI Federated Reviewer", timeout=45000
        )
        self._checkpoint("UI-10", "federated Principal materialization")
        self.details.append(
            "Administrator issued an invitation; the recipient chose a password and verified TOTP without replacing the administrator session. Federation materialization remained explicit."
        )

    def _policy_journey(self) -> None:
        page = self.browser_page
        page.get_by_test_id("nav-policy").click()
        page.wait_for_url(f"{UI_ORIGIN}/policy")
        page.get_by_test_id("policy-tab-published").click()
        system = page.get_by_test_id("published-policy").filter(has_text="authn.metadata.get")
        expect(system).to_be_visible()
        expect(system.get_by_role("button")).to_have_count(0)
        self._checkpoint("UI-11A", "read-only AuthGuard system policy definitions")
        page.get_by_test_id("policy-create").click()
        page.get_by_test_id("policy-json").fill(
            json.dumps(
                {
                    "scope": self.policy_scope,
                    "urn": "urn:iam:default:customer-growth:job:"
                    f"customer-growth/ui/verify/{self.policy_scope}",
                    "method": "GET",
                    "description": "Real Chromium policy revision one",
                }
            )
        )
        with page.expect_response(
            lambda response: response.request.method == "PUT"
            and response.url.endswith("/api/v1/policy")
        ) as created:
            page.get_by_test_id("policy-save").click()
        if created.value.status != 200:
            raise RuntimeError(
                f"Policy publication failed: HTTP {created.value.status}: {created.value.json()}"
            )
        policies = page.get_by_test_id("published-policy").filter(has_text=self.policy_scope)
        first = policies.filter(has_text="Real Chromium policy revision one")
        expect(first).to_be_visible()
        first.scroll_into_view_if_needed()
        self._checkpoint("UI-11", "business policy publication", full_page=False)
        first.get_by_role("button", name="Edit").click()
        page.get_by_test_id("policy-json").fill(
            json.dumps({"description": "Real Chromium policy revision two"})
        )
        page.get_by_test_id("policy-save").click()
        second = policies.filter(has_text="Real Chromium policy revision two")
        expect(second).to_be_visible()
        expect(policies).to_have_count(2)
        second.scroll_into_view_if_needed()
        self._checkpoint("UI-12", "immutable business policy revisions", full_page=False)
        for revision in (second, first):
            page.once("dialog", lambda dialog: dialog.accept())
            revision.locator("button.authguard-danger").click()
            expect(revision.locator("button.authguard-danger")).to_have_count(0)
            expect(revision).to_contain_text("Disabled")
        second.scroll_into_view_if_needed()
        self._checkpoint("UI-13", "explicit disablement preserves policy history", full_page=False)
        self.details.append(
            "Policy UI imported JSON through the AuthZ management API, retained both immutable revisions, and disabled them without creating a binding"
        )
        self._verify_policy_cleanup()

    def _password_journey(self) -> None:
        page = self.browser_page
        page.get_by_test_id("authguard-profile-trigger").click()
        page.get_by_test_id("sign-out").click()
        self._wait_for_login()
        self._fill_standalone_credentials()
        page.get_by_test_id("login-password-submit").click()
        page.wait_for_url(re.compile(f"^{re.escape(UI_ORIGIN)}/?$"))
        expect(page.get_by_test_id("authentication-amr")).to_have_text("pwd + otp")
        self._checkpoint("UI-14", "password authentication")

    def _webauthn_journey(self, cdp) -> None:
        page = self.browser_page
        password_principal = page.get_by_test_id("authenticated-principal").inner_text()
        self.standalone_principal_id = password_principal.strip()
        page.goto(f"{UI_ORIGIN}/auth/account/security", wait_until="domcontentloaded")
        page.get_by_test_id("security-login-id").fill(self.standalone_login)
        page.get_by_test_id("security-password").fill(self.standalone_password)
        page.get_by_test_id("security-totp").fill(self._next_totp())
        page.get_by_test_id("account-register-webauthn").click()
        try:
            expect(page.get_by_test_id("account-security-result")).to_contain_text(
                "pwd + otp + webauthn", timeout=20000
            )
        except PlaywrightTimeoutError as error:
            banner = page.locator(".authguard-error-banner")
            detail = banner.inner_text() if banner.count() else "no UI error banner"
            raise RuntimeError(
                f"WebAuthn registration did not complete: {detail}"
            ) from error
        self._checkpoint("UI-15", "WebAuthn credential registration")
        credentials = cdp.send(
            "WebAuthn.getCredentials", {"authenticatorId": self.authenticator_id}
        )["credentials"]
        if len(credentials) != 1:
            raise RuntimeError(
                f"Chromium virtual authenticator stored {len(credentials)} credentials"
            )
        self._checkpoint("UI-16", "CTAP2 authenticator credential persistence")
        page.get_by_test_id("authguard-profile-trigger").click()
        page.get_by_test_id("account-sign-out").click()
        self._wait_for_login()
        page.goto(f"{UI_ORIGIN}/login", wait_until="domcontentloaded")
        self._wait_for_login()
        page.get_by_test_id("login-method-passkey").click()
        page.get_by_test_id("login-id").fill(self.standalone_login)
        page.get_by_test_id("login-webauthn").click()
        page.wait_for_url(re.compile(f"^{re.escape(UI_ORIGIN)}/?$"), timeout=20000)
        expect(page.get_by_test_id("authentication-amr")).to_have_text("webauthn")
        expect(page.get_by_test_id("authenticated-principal")).to_have_text(
            password_principal
        )
        self._checkpoint("UI-17", "WebAuthn assertion authentication")
        self.details.append(
            "navigator.credentials.create/get completed in Chromium against a CTAP2 platform virtual authenticator and reused the canonical Principal"
        )

    def _wallet_journey(self) -> None:
        page = self.browser_page
        page.get_by_test_id("authguard-profile-trigger").click()
        page.get_by_test_id("sign-out").click()
        self._wait_for_login()
        page.get_by_test_id("login-method-wallet").click()
        page.get_by_test_id("login-wallet").click()
        page.wait_for_url(re.compile(f"^{re.escape(UI_ORIGIN)}/?$"), timeout=20000)
        expect(page.get_by_test_id("authentication-amr")).to_have_text(
            "wallet + siwx + eoa"
        )
        self._checkpoint("UI-18", "EIP-1193 SIWX wallet authentication")
        self.details.append(
            "the UI used a standard injected EIP-1193 wallet transport; AuthGuard authored SIWX and verified EIP-191 locally"
        )

    def _principal_update_delete_journey(self) -> None:
        before = self._browser_principal_history()
        page = self.browser_page
        page.get_by_test_id("nav-principals").click()
        page.wait_for_url(f"{UI_ORIGIN}/principals")
        standalone = page.locator(
            ".authguard-principal-table .authguard-table-row"
        ).filter(has_text=self.standalone_display_name)
        expect(standalone).to_have_count(1)
        standalone.get_by_title("Disabled", exact=True).click()
        expect(standalone.locator(".authguard-status")).to_have_text("Disabled")
        self._checkpoint("UI-19", "Principal disable")
        standalone.get_by_title("Active", exact=True).click()
        expect(standalone.locator(".authguard-status")).to_have_text("Active")
        self._checkpoint("UI-20", "Principal enable")
        for case_id, display_name in (
            ("UI-21", self.standalone_display_name),
            ("UI-22", "UI Federated Reviewer"),
        ):
            row = page.locator(
                ".authguard-principal-table .authguard-table-row"
            ).filter(has_text=display_name)
            expect(row).to_have_count(1)
            page.once("dialog", lambda dialog: dialog.accept())
            with page.expect_response(
                lambda response: response.request.method == "DELETE"
                and "/api/v1/principals/" in response.url
            ) as deletion:
                row.locator(".authguard-row-actions .authguard-danger").click()
            assert deletion.value.status == 409, (display_name, deletion.value.status)
            expect(row).to_have_count(1)
            expect(page.locator(".authguard-error-banner")).to_be_visible()
            self._checkpoint(case_id, f"Principal history retained: {display_name}")
        assert self._browser_principal_history() == before
        self.details.append(
            "Principal UI changed status and rejected deletion of linked Principals while preserving their identity and credential records"
        )

    def _fill_standalone_credentials(self) -> None:
        page = self.browser_page
        page.get_by_test_id("login-id").fill(self.standalone_login)
        page.get_by_test_id("login-password").fill(self.standalone_password)
        page.get_by_test_id("login-totp").fill(self._next_totp())

    def _next_totp(self):
        self.totp_counter, code = AuthenticatorAppTotpOracle.next_code(self.totp_secret, self.totp_counter)
        return code

    def _checkpoint(self, case_id: str, title: str, *, full_page: bool = True) -> None:
        path = self.evidence_path(case_id, title, "png")
        self.browser_page.screenshot(
            path=str(path), full_page=full_page, animations="disabled"
        )
        self.record_evidence(case_id, title, "image/png", path)

    def _verify_policy_cleanup(self) -> None:
        values = E2EPostgresChecker.check_counts(
            self.infrastructure.postgresql_query,
            {
                name: (
                    f"(SELECT count(*) FROM authguard.{table})",
                    self.policy_counts[name],
                    self.policy_counts[name],
                )
                for name, table in (
                    ("role_count", "iam_authz_role"),
                    ("binding_count", "iam_authz_binding"),
                )
            },
        )
        E2EPostgresChecker.check_counts(
            self.infrastructure.postgresql_query,
            {
                "disabled_revisions": (
                    "(SELECT count(*) FROM authguard.iam_authz_policy "
                    f"WHERE scope = '{self.policy_scope}' AND status = 'DISABLED')",
                    2,
                    2,
                ),
            },
        )
        self.details.append(f"Persisted scenario state: {values}")

    def _browser_principal_history(self) -> dict:
        principals = ",".join(
            (
                "'" + value.replace("'", "''") + "'"
                for value in (self.standalone_principal_id, UI_FEDERATED_PRINCIPAL_ID)
            )
        )
        return E2EPostgresChecker.check_counts(
            self.infrastructure.postgresql_query,
            {
                "principals": (
                    f"(SELECT count(*) FROM authguard.iam_principal WHERE id IN ({principals}))",
                    2, 2,
                ),
                "links": (
                    "(SELECT count(*) FROM authguard.iam_authn_principal_link "
                    f"WHERE principal_id IN ({principals}))",
                    2, None,
                ),
                "credentials": (
                    "(SELECT count(*) FROM authguard.iam_authn_credential "
                    f"WHERE principal_id IN ({principals}))",
                    1, None,
                ),
            },
        )
