"""Dynamic enterprise routing through the native OIDC and SAML servers."""

from __future__ import annotations

import base64
from contextlib import ExitStack
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from urllib import parse
import uuid

from playwright.sync_api import expect, sync_playwright
import yaml

from util.constant import E2EOtherDefinitions
from util.images import E2EImagesDefinitions
from verifier.authn.standalone.oidc_topology import OidcTopology
from verifier.authn.standalone.saml2_sp import (
    SP,
    SSO,
    UNSPECIFIED_AUTHN_CONTEXT,
    SamlSpTopology,
)
from verifier.context import BaseVerifier, VerificationContext


class E2ES08DynamicFederationLoginVerifier(OidcTopology, SamlSpTopology, BaseVerifier):
    scenario_id = "08"
    title = "AuthN: dynamic tenant federation through native OIDC and SAML"
    requires_deployer = False

    def deploy(self, context: VerificationContext) -> None:
        """Own the real AuthN, AuthZ, Envoy, Keycloak and OneLogin SP fixtures."""

    def init(self, context: VerificationContext) -> None:
        """Prepare isolated provider registrations and IAM storage per backend."""

    def verifier(self, context: VerificationContext):
        return self.execute(self.run)

    def run(self):
        self.root = E2EOtherDefinitions.PROJECT_ROOT
        self.images = E2EImagesDefinitions.E2EImageCatalog.from_environment()
        self.business_hits = 0
        with ExitStack() as stack:
            self.directory = Path(
                stack.enter_context(
                    tempfile.TemporaryDirectory(
                        prefix=".authguard-oidc-e2e-federation-",
                        dir=E2EOtherDefinitions.AUTHGUARD_DEPLOY_DIR,
                    )
                )
            )
            self.step(
                "Build the current AuthN, AuthZ and Hosted Login", self.build_authn
            )
            self.build_web()
            self.start_idp(stack)
            for self.backend in ("sqlite", "postgres"):
                with ExitStack() as runtime:
                    if self.backend == "postgres":
                        self.postgres(runtime)
                    self.tls(runtime)
                    self.start_ldap(runtime)
                    self.configure(federation_idp=True)
                    config = yaml.safe_load(self.config_path.read_text())
                    config["authn"]["standalone"][
                        "saml2_server"
                    ] = self.prepare_saml_server()
                    self.config_path.write_text(yaml.safe_dump(config))
                    with self.authn_env_file.open("a") as env:
                        env.writelines(
                            f"{key}={value}\n"
                            for key, value in self.saml_signing_environment().items()
                        )
                    self.start_envoy(runtime)
                    self.start(runtime)
                    self.start_pdp(runtime)
                    # This SP accepts the generic context used for federated sessions.
                    self.start_sp(
                        runtime, requested_authn_context=[UNSPECIFIED_AUTHN_CONTEXT]
                    )
                    self.prepare_reader_policy(
                        {"Authorization": "Bearer " + self.admin_token}
                    )
                    for title, operation in (
                        (
                            "Register enterprise providers and enforce one enabled IdP per tenant",
                            self.register_dynamic_federation_providers,
                        ),
                        (
                            "Native OIDC through email-domain routing to an upstream OIDC IdP",
                            self.federated_browser,
                        ),
                        (
                            "Native OIDC through email-domain routing to an upstream SAML IdP",
                            self.saml_browser,
                        ),
                        (
                            "Native SAML through email-domain routing to both upstream IdPs",
                            self.native_saml_browser,
                        ),
                        (
                            "Preserve registrations across restart and remove them from discovery",
                            self.restart_and_delete_registrations,
                        ),
                    ):
                        self.step(f"{self.backend}: {title}", operation)

    def restart_and_delete_registrations(self):
        self.stop()
        self.spawn()
        self.delete_dynamic_federation_providers()

    def federation_management(
        self, suffix="", body=None, method="GET", authorized=True
    ):
        headers = (
            {"Authorization": f"Bearer {self.federation_admin_key}"}
            if authorized
            else {}
        )
        return self.http(
            "/api/federation/providers" + suffix,
            json_body=body,
            headers=headers,
            method=method,
            origin=f"https://localhost:{self.federation_management_port}",
        )

    def register_dynamic_federation_providers(self):
        runtime = yaml.safe_load(self.config_path.read_text())["authn"]["federation"]
        static_oidc = runtime["oidc"]["static_providers"][0]
        static_saml = runtime["saml2"]["static_providers"][0]
        oidc = {
            "id": "customer-oidc",
            "tenant_id": "customer-oidc-tenant",
            "protocol": "oidc",
            "enabled": True,
            "display_name": "Customer OIDC",
            "email_domain": "Customer.Example.Org",
            **{
                key: static_oidc[key]
                for key in (
                    "issuer",
                    "tls",
                    "client_id",
                    "secret_ref",
                    "scopes",
                    "identity",
                )
            },
        }
        saml = {
            **static_saml,
            "id": "customer-saml",
            "tenant_id": "customer-saml-tenant",
            "protocol": "saml2",
            "display_name": "Customer SAML",
            "email_domain": "customer-saml.example.org",
            "entity_id": "urn:authguard:e2e:customer-saml",
            "callback_url": self.origin
            + "/auth/federation/saml2/customer-saml/callback",
        }
        assert (
            self.http(
                "/api/federation/providers", origin=f"https://localhost:{self.port}"
            )[0]
            == 404
        )
        assert self.federation_management(authorized=False)[0] == 401
        assert (
            self.federation_management(body=oidc, method="POST", authorized=False)[0]
            == 401
        )
        assert (
            self.federation_management(body={**oidc, "id": "corporate"}, method="POST")[
                0
            ]
            == 400
        )
        assert (
            self.federation_management(
                body={**oidc, "client_secret": "invalid-field"}, method="POST"
            )[0]
            == 400
        )
        assert (
            self.federation_management(
                body={**oidc, "issuer": oidc["issuer"] + "/missing"}, method="POST"
            )[0]
            == 400
        )
        assert self.federation_management()[1] == []
        status, created, _ = self.federation_management(body=oidc, method="POST")
        assert status == 201 and created["issuer"] == oidc["issuer"], created
        assert created["email_domain"] == "customer.example.org"
        assert created["config_json"]["jwks_uri"] == static_oidc["jwks_uri"]
        assert created["config_json"]["secret_ref"] == static_oidc["secret_ref"]
        assert "client_secret" not in created["config_json"]
        assert self.federation_management("/customer-oidc")[1] == created
        standby = {**saml, "tenant_id": oidc["tenant_id"]}
        assert self.federation_management(body=standby, method="POST")[0] == 409
        saml_path = "/" + saml["id"]
        assert (
            self.federation_management(
                body={**standby, "enabled": False}, method="POST"
            )[0]
            == 201
        )
        assert self.federation_management(saml_path, standby, "PUT")[0] == 409

        oidc_path = "/" + oidc["id"]
        assert (
            self.federation_management(oidc_path, {**oidc, "enabled": False}, "PUT")[0]
            == 200
        )
        assert self.federation_management(saml_path, standby, "PUT")[0] == 200
        assert self.federation_management(oidc_path, oidc, "PUT")[0] == 409
        assert (
            self.federation_management(saml_path, {**standby, "enabled": False}, "PUT")[
                0
            ]
            == 200
        )
        assert self.federation_management(oidc_path, oidc, "PUT")[0] == 200
        status, created_saml, _ = self.federation_management(saml_path, saml, "PUT")
        assert status == 200 and created_saml["config_json"]["sso_url"], created_saml
        oauth = {
            "id": "customer-oauth",
            "tenant_id": "customer",
            "protocol": "oauth2",
            "enabled": True,
            "display_name": "Customer OAuth",
            "email_domain": "customer-oauth.example.org",
            "client_id": "authguard",
            "authorize_url": "https://idp.example.invalid/authorize",
            "token_url": "https://idp.example.invalid/token",
            "identity": {
                "endpoint": "https://idp.example.invalid/userinfo",
                "subject": "$.sub",
            },
        }
        status, _, _ = self.federation_management(body=oauth, method="POST")
        assert status == 201
        status, route, _ = self.http(
            "/auth/federation/discover", json_body={"domain": oauth["email_domain"]}
        )
        assert status == 200 and route == {
            "protocol": "oauth2",
            "provider": oauth["id"],
            "displayName": oauth["display_name"],
            "endpoint": "/auth/federation/oauth2/customer-oauth/connect",
        }
        status, _, headers = self.http(route["endpoint"])
        assert status == 302 and headers["Location"].startswith(
            oauth["authorize_url"] + "?"
        )
        assert self.federation_management("/customer-oauth", method="DELETE")[0] == 204
        status, registered, _ = self.federation_management()
        assert status == 200
        assert {entry["id"]: entry["tenant_id"] for entry in registered} == {
            oidc["id"]: oidc["tenant_id"],
            saml["id"]: saml["tenant_id"],
        }
        statement = "SELECT CAST(config_json AS TEXT) FROM iam_authn_federation_provider WHERE name = 'customer-oidc'"
        if self.backend == "sqlite":
            with sqlite3.connect(self.database) as database:
                row = database.execute(statement).fetchone()[0]
        else:
            row = self.pg_query(statement).strip()
        assert (
            json.loads(row)["secret_ref"] == oidc["secret_ref"]
            and self.idp_secret not in row
        )

        conflict = {**oidc, "email_domain": "customer-saml.example.org"}
        assert self.federation_management("/customer-oidc", conflict, "PUT")[0] == 409
        assert self.federation_management()[1] == registered

        provider = "/customer-oidc"
        status, disabled, _ = self.federation_management(
            provider, {**oidc, "enabled": False}, "PUT"
        )
        assert status == 200 and disabled["enabled"] is False
        assert (
            self.http(
                "/auth/federation/discover",
                json_body={"domain": "customer.example.org"},
            )[0]
            == 404
        )
        assert self.http("/auth/federation/oidc/customer-oidc/connect")[0] == 404
        assert (
            self.federation_management(
                provider, {**oidc, "pkce_enabled": False}, "PUT"
            )[0]
            == 200
        )
        status, _, headers = self.http(
            "/auth/federation/oidc/customer-oidc/connect", opener=self.new_opener()
        )
        assert status == 302 and "code_challenge" not in parse.parse_qs(
            parse.urlsplit(headers["Location"]).query
        )
        assert self.federation_management(provider, oidc, "PUT")[0] == 200

        connect = "/auth/federation/oidc/customer-oidc"
        status, _, headers = self.http(connect + "/connect", opener=self.new_opener())
        assert status == 302
        query = parse.parse_qs(parse.urlsplit(headers["Location"]).query)
        assert query["code_challenge_method"] == ["S256"]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        assert (
            self.federation_management("/customer-oidc/refresh", method="POST")[0]
            == 200
        )
        callback = (
            connect
            + "/callback?"
            + parse.urlencode({"state": query["state"][0], "code": "unused"})
        )
        status, detail, _ = self.http(
            callback, headers={"Cookie": cookie}, opener=self.new_opener()
        )
        assert status == 400 and "provider changed" in detail["message"]

    def delete_dynamic_federation_providers(self):
        discovery = "/auth/federation/discover"
        assert (
            self.federation_management(
                "/customer-oidc", method="DELETE", authorized=False
            )[0]
            == 401
        )
        for provider, domain in (
            ("customer-oidc", "customer.example.org"),
            ("customer-saml", "customer-saml.example.org"),
        ):
            status, found, _ = self.http(discovery, json_body={"domain": domain})
            assert status == 200 and found["provider"] == provider
            assert self.federation_management("/" + provider, method="DELETE")[0] == 204
            assert self.federation_management("/" + provider)[0] == 404
            assert self.federation_management("/" + provider, method="DELETE")[0] == 404
            assert self.http(discovery, json_body={"domain": domain})[0] == 404
            assert self.http(found["endpoint"])[0] == 404
        assert self.federation_management()[1] == []

    def federated_browser(self):
        discovery = "/auth/federation/discover"
        for protocol, provider, email, label in (
            ("oidc", "customer-oidc", "reader@CUSTOMER.Example.Org", "Customer OIDC"),
            (
                "saml2",
                "customer-saml",
                "reader@customer-saml.example.org",
                "Customer SAML",
            ),
        ):
            status, result, headers = self.http(discovery, json_body={"email": email})
            assert status == 200 and result == {
                "protocol": protocol,
                "provider": provider,
                "displayName": label,
                "endpoint": f"/auth/federation/{protocol}/{provider}/connect",
            }
            assert headers["Cache-Control"] == "no-store"
        for domain in (
            "oidc.example.org",
            "saml.example.org",
            "sub.customer.example.org",
        ):
            status, result, headers = self.http(discovery, json_body={"domain": domain})
            assert status == 404 and result["error"] == "sso_not_enabled"
            assert headers["Cache-Control"] == "no-store"
        status, result, headers = self.http(discovery, json_body={"email": "invalid"})
        assert status == 400 and result["error"] == "invalid_email"
        assert headers["Cache-Control"] == "no-store"
        status, result, headers = self.http(discovery, json_body={"domain": "a" * 1024})
        assert status == 413 and result["error"] == "payload_too_large"
        assert headers["Cache-Control"] == "no-store"
        status, _, headers = self.http(
            "/auth/federation/oidc/corporate/connect", opener=self.new_opener()
        )
        assert status == 302 and headers["Location"].startswith(self.idp_origin)
        assert headers["Set-Cookie"].startswith(
            self.http_names["federation_cookie_prefix"]
        )
        assert (
            self.http(
                "/auth/federation/oauth2/corporate/connect", opener=self.new_opener()
            )[0]
            == 404
        )
        state = parse.parse_qs(parse.urlsplit(headers["Location"]).query)["state"][0]
        assert (
            self.http(
                "/auth/federation/oidc/corporate/callback?"
                + parse.urlencode({"state": state, "code": "not-used"}),
                opener=self.new_opener(),
            )[0]
            == 400
        )
        callback = "/auth/federation/oidc/corporate/callback?" + parse.urlencode(
            {"state": state, "code": "not-used"}
        )
        binding = headers.get("Set-Cookie", "").split(";", 1)[0]
        assert (
            self.http(callback, headers={"Cookie": binding}, opener=self.new_opener())[
                0
            ]
            == 503
        )
        assert (
            self.http(callback, headers={"Cookie": binding}, opener=self.new_opener())[
                0
            ]
            == 400
        )
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"],
            )
            try:
                context = browser.new_context(
                    ignore_https_errors=True,
                    viewport={"width": 1440, "height": 1080},
                    locale="en-US",
                )
                page = context.new_page()
                page.goto(
                    self.origin + "/auth/login?return_to=%2Fauth%2Faccount%2Fsecurity"
                )
                sso = page.get_by_test_id("login-sso")
                expect(sso).to_have_accessible_name("SSO with work email")
                static_oidc = page.get_by_test_id("login-provider-corporate")
                static_saml = page.get_by_test_id("login-provider-saml2")
                expect(static_oidc).to_have_text("Corporate OIDC")
                expect(static_saml).to_have_text("Corporate SAML")
                for viewport in (
                    {"width": 390, "height": 844},
                    {"width": 1440, "height": 1080},
                ):
                    page.set_viewport_size(viewport)
                    sso_box = sso.bounding_box()
                    assert sso_box is not None
                    for static_provider in (static_oidc, static_saml):
                        static_box = static_provider.bounding_box()
                        assert static_box is not None
                        assert static_box["y"] + static_box["height"] <= sso_box["y"]
                    assert page.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth"
                    )
                for provider in ("customer-oidc", "customer-saml"):
                    expect(
                        page.get_by_test_id(f"login-provider-{provider}")
                    ).to_have_count(0)
                sso.click()
                email = page.get_by_test_id("login-sso-email")
                submit = page.get_by_test_id("login-sso-continue")
                expect(page.get_by_test_id("login-password")).to_have_count(0)
                expect(page.get_by_test_id("login-provider-corporate")).to_have_count(0)
                expect(page.get_by_test_id("login-provider-saml2")).to_have_count(0)
                page.get_by_role("button", name="Cancel", exact=True).click()
                expect(page.get_by_test_id("login-password")).to_be_visible()
                sso.click()
                email.fill("invalid-email")
                submit.click()
                expect(page.locator("input:invalid")).to_have_count(1)
                email.fill("employee@unknown.example")
                submit.click()
                expect(page.get_by_role("alert")).to_have_text(
                    "SSO is not enabled for this account."
                )
                expect(page.get_by_test_id("login-method-password")).to_have_attribute(
                    "aria-pressed", "true"
                )
                directory_method = page.get_by_test_id("login-method-ldap")
                expect(directory_method).to_have_accessible_name("AD (LDAP)")
                expect(directory_method).to_have_attribute("aria-pressed", "false")
                expect(page.locator(".authguard-login-card select")).to_have_count(0)
                expect(page.get_by_test_id("login-totp")).to_be_visible()
                fallback = self.evidence_path(
                    self._active_case_id, f"sso_fallback_{self.backend}", "png"
                )
                page.screenshot(path=str(fallback), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "Unknown SSO domain and password/TOTP fallback",
                    "image/png",
                    fallback,
                )
                sso.click()
                email.clear()
                expect(email).to_have_attribute(
                    "placeholder", "Enter your business email"
                )
                screen = self.evidence_path(
                    self._active_case_id, f"sso_email_{self.backend}", "png"
                )
                page.screenshot(path=str(screen), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "Enterprise SSO email form",
                    "image/png",
                    screen,
                )
                email.fill("employee@Customer.Example.Org")
                with page.expect_request("**/auth/federation/discover") as request:
                    submit.click()
                assert request.value.post_data_json == {
                    "domain": "Customer.Example.Org"
                }
                page.locator("input[name=username]").fill("reader")
                page.locator("input[name=password]").fill("corporate-test-password")
                with page.expect_request(
                    lambda request: parse.urlsplit(request.url).path
                    == "/auth/federation/oidc/customer-oidc/callback"
                ):
                    page.locator("#kc-login").click()
                page.wait_for_url(self.origin + "/auth/account/security", timeout=30000)
                expect(page.get_by_test_id("account-security-page")).to_be_visible()
                expect(
                    page.get_by_test_id("account-profile-completion")
                ).to_be_visible()
                session = page.request.get(self.origin + "/auth/session").json()
                assert (
                    session["principal"]["kind"] == "USER"
                    and session["principal"]["amr"]
                )
                self.dynamic_oidc_principal = session["principal"]["principalId"]
                assert uuid.UUID(self.dynamic_oidc_principal).version == 7
                evidence = self.evidence_path(
                    self._active_case_id, f"keycloak_{self.backend}", "png"
                )
                page.screenshot(path=str(evidence), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "Real external OIDC IdP -> Authguard AS -> RP callback",
                    "screenshot",
                    evidence,
                )
                context.close()
            except Exception:
                evidence = self.evidence_path(
                    self._active_case_id, f"keycloak_failure_{self.backend}", "png"
                )
                page.screenshot(path=str(evidence), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "Federation browser failure",
                    "screenshot",
                    evidence,
                )
                self.details.append(
                    json.dumps(
                        {
                            "path": parse.urlsplit(page.url).path,
                            "body": page.locator("body").inner_text()[:1200],
                        }
                    )
                )
                raise
            finally:
                browser.close()

    def saml_browser(self):
        status, metadata, _ = self.http("/.well-known/authn.json")
        assert status == 200
        assert metadata["federation"]["saml2"] == [
            {
                "id": "saml2",
                "displayName": "Corporate SAML",
                "endpoint": "/auth/federation/saml2/saml2/connect",
                "callbackEndpoint": "/auth/federation/saml2/saml2/callback",
                "metadataEndpoint": "/auth/federation/saml2/saml2/metadata",
            }
        ]
        assert "methods" not in metadata and "oauth2" not in metadata
        templates = metadata["federation"]["dynamicRoutes"]
        assert "tokenExchangeEndpoint" not in templates["oauth2"]
        assert (
            templates["oidc"]["tokenExchangeEndpoint"]
            == "/auth/federation/oidc/{provider}/token-exchange"
        )
        endpoint = (
            templates["saml2"]["endpoint"]
            .removesuffix("/connect")
            .format(provider="customer-saml")
        )
        status, document, _ = self.http(
            templates["saml2"]["metadataEndpoint"].format(provider="customer-saml")
        )
        assert (
            status == 200
            and 'AuthnRequestsSigned="true"' in document
            and 'WantAssertionsSigned="true"' in document
        )
        assert self.http(endpoint + "/callback")[0] == 405
        assert self.http("/auth/federation/saml2/unknown/metadata")[0] == 404
        callbacks = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"]
            )
            try:
                for intercept in (True, False):
                    context = browser.new_context(
                        ignore_https_errors=True,
                        viewport={"width": 1440, "height": 1000}
                        if intercept
                        else {"width": 390, "height": 844},
                        locale="en-US",
                    )
                    page = context.new_page()
                    tokens = []

                    def capture_token(route):
                        # Read the real response before the RP navigates; forward it unchanged.
                        response = route.fetch()
                        if response.status == 200:
                            tokens.append(response.json())
                        route.fulfill(response=response)

                    page.route(self.origin + "/auth/oidc/token", capture_token)
                    if intercept:

                        def stop_callback(route):
                            callbacks.append(parse.parse_qs(route.request.post_data))
                            route.abort()

                        page.route(
                            "**" + endpoint + "/callback",
                            stop_callback,
                        )
                    try:
                        page.goto(
                            self.origin
                            + "/auth/login?return_to=/auth/account/security",
                            wait_until="domcontentloaded",
                        )
                        page.get_by_test_id("login-sso").click()
                        page.get_by_test_id("login-sso-email").fill(
                            "employee@customer-saml.example.org"
                        )
                        if not intercept:
                            image = self.evidence_path(
                                self._active_case_id,
                                f"sso_email_{self.backend}_390",
                                "png",
                            )
                            page.screenshot(path=str(image), full_page=True)
                            self.record_evidence(
                                self._active_case_id,
                                "Enterprise SSO on mobile",
                                "image/png",
                                image,
                            )
                        page.get_by_test_id("login-sso-continue").click()
                        page.locator("#username").fill("reader")
                        page.locator("#password").fill("corporate-test-password")
                        page.locator("#kc-login").click()
                        if intercept:
                            page.wait_for_timeout(100)
                            deadline = time.monotonic() + 15
                            while not callbacks and time.monotonic() < deadline:
                                page.wait_for_timeout(50)
                            assert (
                                callbacks
                            ), "real SAML IdP did not POST a signed response"
                            form = {
                                key: value[0] for key, value in callbacks[-1].items()
                            }
                            cookies = [
                                cookie
                                for cookie in context.cookies(self.origin)
                                if cookie["name"].startswith(
                                    self.http_names["federation_cookie_prefix"]
                                )
                            ]
                            assert cookies and all(
                                cookie["secure"]
                                and cookie["httpOnly"]
                                and cookie["sameSite"] == "None"
                                for cookie in cookies
                            )
                            binding = "; ".join(
                                cookie["name"] + "=" + cookie["value"]
                                for cookie in cookies
                            )
                            assert (
                                self.http(
                                    endpoint + "/callback",
                                    form=form,
                                    opener=self.new_opener(),
                                )[0]
                                == 400
                            )
                            xml = base64.b64decode(form["SAMLResponse"]).decode()
                            tampered, count = re.subn(
                                r"(<(?:[\w-]+:)?SignatureValue>\s*)([A-Za-z0-9+/])",
                                lambda match: match[1]
                                + ("A" if match[2] != "A" else "B"),
                                xml,
                                count=1,
                            )
                            assert count == 1
                            assert (
                                self.http(
                                    endpoint + "/callback",
                                    form=form
                                    | {
                                        "SAMLResponse": base64.b64encode(
                                            tampered.encode()
                                        ).decode()
                                    },
                                    headers={"Cookie": binding},
                                    opener=self.new_opener(),
                                )[0]
                                == 401
                            )
                            assert (
                                self.http(
                                    endpoint + "/callback",
                                    form=form,
                                    headers={"Cookie": binding},
                                    opener=self.new_opener(),
                                )[0]
                                == 400
                            )
                        else:
                            page.wait_for_url(
                                self.origin + "/auth/account/security", timeout=30_000
                            )
                            expect(
                                page.get_by_test_id("account-security-page")
                            ).to_be_visible()
                            expect(
                                page.get_by_test_id("account-profile-completion")
                            ).to_be_visible()
                            assert tokens and tokens[-1].get("id_token")
                            claims = self.claims(tokens[-1]["access_token"])
                            assert claims["principal_kind"] == "USER" and claims[
                                "amr"
                            ] == ["saml"]
                            assert uuid.UUID(claims["sub"]).version == 7
                            assert claims["sub"] != self.dynamic_oidc_principal
                            self.dynamic_saml_principal = claims["sub"]
                            headers = {"Authorization": "Bearer " + self.admin_token}
                            self.grant_reader(claims["sub"], headers)
                            assert (
                                self.http(
                                    "/customer-growth/jobs/daily",
                                    headers={
                                        "Authorization": "Bearer "
                                        + tokens[-1]["access_token"]
                                    },
                                    opener=self.new_opener(),
                                )[0]
                                == 200
                            )
                            assert page.evaluate(
                                "document.documentElement.scrollWidth <= innerWidth"
                            )
                            image = self.evidence_path(
                                self._active_case_id, f"saml_{self.backend}_390", "png"
                            )
                            page.screenshot(path=str(image), full_page=True)
                            self.record_evidence(
                                self._active_case_id,
                                "Real SAML login and native OIDC completion",
                                "image/png",
                                image,
                            )
                    except Exception as failure:
                        image = self.evidence_path(
                            self._active_case_id, "saml_failure", "png"
                        )
                        page.screenshot(path=str(image), full_page=True)
                        self.record_evidence(
                            self._active_case_id,
                            "SAML failure page",
                            "image/png",
                            image,
                        )
                        diagnostics = {
                            "url": page.url,
                            "body": page.locator("body").inner_text()[:1200],
                            "warnings": [
                                line
                                for line in (self.directory / "server.log")
                                .read_text()
                                .splitlines()
                                if "SAML" in line
                            ][-15:],
                        }
                        raise AssertionError(json.dumps(diagnostics)) from failure
                    context.close()
            finally:
                browser.close()
        self.details.append(
            f"{self.backend}: real Keycloak verified signed SP requests; signed SAML assertions established the AS session, native OIDC issued the business token, and Envoy/PDP admitted the granted principal. Missing browser binding, signature tampering and replay were denied."
        )

    def native_saml_browser(self):
        cases = (
            (
                "oidc",
                "customer-oidc",
                "customer.example.org",
                self.dynamic_oidc_principal,
            ),
            (
                "saml2",
                "customer-saml",
                "customer-saml.example.org",
                self.dynamic_saml_principal,
            ),
        )
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"],
            )
            try:
                for protocol, provider, domain, subject in cases:
                    context = browser.new_context(
                        ignore_https_errors=True, locale="en-US"
                    )
                    try:
                        page = context.new_page()
                        page.goto(self.sp_origin + SP + "/connect")
                        expect(page.get_by_test_id("login-sso")).to_be_visible()
                        return_to = parse.parse_qs(parse.urlsplit(page.url).query)[
                            "return_to"
                        ][0]
                        assert return_to.startswith(SSO + "?interaction_id=")
                        sso = page.get_by_test_id("login-sso")
                        sso.click()
                        email = page.get_by_test_id("login-sso-email")
                        submit = page.get_by_test_id("login-sso-continue")
                        email.fill("reader@unknown.example")
                        submit.click()
                        expect(page.get_by_role("alert")).to_have_text(
                            "SSO is not enabled for this account."
                        )
                        assert parse.parse_qs(parse.urlsplit(page.url).query)[
                            "return_to"
                        ] == [return_to]
                        sso.click()
                        email.fill("reader@" + domain)
                        expected_connect = (
                            f"/auth/federation/{protocol}/{provider}/connect"
                        )
                        with page.expect_request(
                            lambda outgoing: parse.urlsplit(outgoing.url).path
                            == expected_connect
                        ):
                            submit.click()
                        page.locator("#username").fill("reader")
                        page.locator("#password").fill("corporate-test-password")
                        expected_callback = (
                            f"/auth/federation/{protocol}/{provider}/callback"
                        )
                        with page.expect_request(
                            lambda outgoing: parse.urlsplit(outgoing.url).path
                            == expected_callback
                        ), page.expect_response(
                            lambda response: response.url == self.acs
                        ) as callback:
                            page.locator("#kc-login").click()
                        assert self.sp_subject(callback.value) == subject
                    finally:
                        context.close()
            finally:
                browser.close()
