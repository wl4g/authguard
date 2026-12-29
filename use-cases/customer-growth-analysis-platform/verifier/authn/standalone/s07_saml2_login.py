"""Native SAML IdP interoperability with OneLogin python3-saml over browser TLS."""

from __future__ import annotations

import base64
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
import os
import secrets
import socket
import sqlite3
import tempfile
from urllib import parse
from xml.etree import ElementTree as ET
import zlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from playwright.sync_api import expect, sync_playwright
import yaml

from util.constant import E2EOtherDefinitions
from util.images import E2EImagesDefinitions
from util.tls import E2ETls
from verifier.authn.standalone.oidc_topology import OidcTopology
from verifier.authn.standalone.saml2_sp import (
    METADATA,
    SAML,
    SP,
    SSO,
    SamlSigningMaterial,
    SamlSpTopology,
)
from verifier.context import BaseVerifier, VerificationContext


NS = {
    "saml": SAML + "assertion",
    "samlp": SAML + "protocol",
    "md": SAML + "metadata",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}


class PostForm(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.action = ""
        self.fields = {}
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.action = attrs["action"]
        if tag == "input" and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs["value"]


class E2ES07Saml2LoginVerifier(OidcTopology, SamlSpTopology, BaseVerifier):
    scenario_id = "07"
    title = "AuthN: native SAML IdP interoperability with OneLogin python3-saml"
    requires_deployer = False

    def deploy(self, context: VerificationContext) -> None:
        """The scenario owns AuthN, the independent SP, and the TLS edge."""

    def init(self, context: VerificationContext) -> None:
        """AuthN and the test SP receive separate credentials."""

    def verifier(self, context: VerificationContext):
        return self.execute(self.run)

    def run(self):
        self.root = E2EOtherDefinitions.PROJECT_ROOT
        self.backend = "sqlite"
        self.images = E2EImagesDefinitions.E2EImageCatalog.from_environment()
        with ExitStack() as stack:
            self.directory = Path(
                stack.enter_context(
                    tempfile.TemporaryDirectory(
                        prefix=".authguard-saml2-e2e-",
                        dir=E2EOtherDefinitions.AUTHGUARD_DEPLOY_DIR,
                    )
                )
            )
            self.step("Build current AuthN and Hosted Login", self.build_authn_web)
            self.pki = E2ETls(self.directory / "pki", ["localhost"])
            binding = stack.enter_context(socket.socket())
            binding.bind(("127.0.0.1", 0))
            self.edge_sockets = {self.backend: binding}
            self.edge_ports = {self.backend: binding.getsockname()[1]}
            self.tls(stack)
            self.configure_idp()
            self.start_envoy(stack)
            self.start(stack)
            self.principal = self.bootstrap_account("saml-reader", "SAML Reader")
            self.step(
                "Import IdP metadata with OneLogin python3-saml",
                lambda: self.start_sp(stack),
            )
            self.step(
                "Discover IdP metadata and reject untrusted or malformed requests",
                self.validate_requests,
            )
            self.step(
                "Chromium: real signed SAML login, session reuse and forced reauthentication",
                self.browser_login,
            )
            self.step(
                "Deny assertions to a disabled canonical Principal",
                self.disabled_principal,
            )

    def build_authn_web(self):
        self.build_authn()
        self.build_web()

    def configure_idp(self):
        self.password = secrets.token_urlsafe(24)
        self.port = self.free_port()
        self.pdp_port = self.free_port()
        self.database = self.directory / "idp.db"
        saml_server = self.prepare_saml_server()
        config = self.authn_config(self.origin, self.port, self.database)
        self.http_names = config["authn"]["canonical"]["http_params"]
        self.http_names.update(
            sso_cookie="customer_sso",
            interaction_cookie_prefix="customer_flow_",
        )
        config["server"]["authz"][
            "ext_auth_grpc_bind"
        ] = f"127.0.0.1:{self.free_port()}"
        config["backend-apps"] = {
            "browser": {
                "hosts": ["localhost"],
                "display_name": "Customer Growth SAML",
                "return_uris": [self.origin + "/**"],
            },
        }
        config["authn"]["standalone"].update(
            oidc_server={
                "enabled": True,
                "clients": {
                    "browser": {
                        "grant_types": ["authorization_code"],
                        "redirect_uris": [self.origin + "/auth/oidc/callback"],
                        "token_endpoint_auth_method": "none",
                        "scopes": ["openid"],
                        "browser_session": True,
                    },
                },
            },
            saml2_server=saml_server,
        )
        password = config["authn"]["standalone"]["password"]
        password["enabled"] = True
        for mode in ("public", "invitation"):
            password["registration"][mode]["enabled"] = False
        self.config_path = self.directory / "idp.yaml"
        self.config_path.write_text(yaml.safe_dump(config))
        self.authn_env_file = self.directory / "idp.env"
        self.write_environment(self.authn_env_file, self.saml_signing_environment())

    def authn_config(self, origin, port, database):
        config = yaml.safe_load((self.root / "etc/authguard.yaml").read_text())
        config["mgmt"]["enabled"] = False
        config["cache"]["provider"] = "Memory"
        config["storage"]["provider"] = "SQLite"
        config["storage"]["sqlite"]["url"] = f"sqlite://{database}"
        config["server"]["authn"]["api_http_bind"] = f"0.0.0.0:{port}"
        config["server"]["tls"] = {
            "certificate_base64": self.encoded(self.directory / "server.pem"),
            "private_key_base64": self.encoded(self.directory / "tls.key"),
        }
        config["authn"]["canonical"]["token"]["issuer"] = origin
        return config

    @staticmethod
    def encoded(path):
        return base64.b64encode(path.read_bytes()).decode()

    @staticmethod
    def write_environment(path, variables):
        variables = {
            **variables,
            "AG_AUTHN_CANONICAL_TOKEN_PRIVATE_KEY_BASE64": SamlSigningMaterial.private_base64(
                rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ),
        }
        with open(
            path, "x", opener=lambda path, flags: os.open(path, flags, 0o600)
        ) as env:
            env.writelines(f"{name}={value}\n" for name, value in variables.items())

    def authn_request(
        self, *, issuer="urn:customer-growth:test-sp", relay="case-state", **overrides
    ):
        attributes = {
            "ID": "_" + secrets.token_hex(16),
            "Version": "2.0",
            "IssueInstant": datetime.now(timezone.utc).isoformat(),
            "Destination": self.origin + SSO,
            "AssertionConsumerServiceURL": self.acs,
            "ProtocolBinding": SAML + "bindings:HTTP-POST",
            **overrides,
        }
        message = ET.Element(f"{{{NS['samlp']}}}AuthnRequest", attributes)
        ET.SubElement(message, f"{{{NS['saml']}}}Issuer").text = issuer
        compressed = zlib.compress(ET.tostring(message), wbits=-15)
        query = parse.urlencode(
            {"SAMLRequest": base64.b64encode(compressed), "RelayState": relay}
        )
        return SSO + "?" + query

    def validate_requests(self):
        status, xml, headers = self.http(METADATA)
        assert (
            status == 200
            and headers.get_content_type() == "application/samlmetadata+xml"
        )
        metadata = ET.fromstring(xml)
        assert metadata.attrib["entityID"] == self.idp_entity
        service = metadata.find(".//md:SingleSignOnService", NS)
        assert service.attrib == {
            "Binding": SAML + "bindings:HTTP-Redirect",
            "Location": self.saml_discovery["ssoEndpoint"],
        }
        certificate = metadata.findtext(".//ds:X509Certificate", namespaces=NS)
        configured = self.idp_keys.certificate
        assert base64.b64decode(certificate) == configured.public_bytes(
            serialization.Encoding.DER
        )
        assert self.http("/.well-known/openid-configuration")[0] == 200
        assert self.http(METADATA, origin=self.sp_origin)[0] == 404
        for path in (
            self.authn_request(Version="1.1"),
            self.authn_request(issuer="urn:external:unknown"),
            self.authn_request(issuer=self.sp_entity),
            self.authn_request(Destination="https://incorrect.example/sso"),
            self.authn_request(
                AssertionConsumerServiceURL="https://unregistered.example/acs"
            ),
            self.authn_request(ProtocolBinding=SAML + "bindings:HTTP-Artifact"),
            self.authn_request(
                IssueInstant=(
                    datetime.now(timezone.utc) - timedelta(minutes=10)
                ).isoformat()
            ),
            self.authn_request(relay="x" * 81),
            SSO + "?SAMLRequest=invalid",
            self.authn_request() + "&RelayState=duplicate",
        ):
            assert self.http(path)[0] == 400
        status, body, _ = self.http(self.authn_request(IsPassive="true"))
        assert status == 200
        _, xml = self.response_form(body)
        assert (
            xml.find(".//samlp:StatusCode/samlp:StatusCode", NS).attrib["Value"]
            == SAML + "status:NoPassive"
        )
        assert xml.find("saml:Assertion", NS) is None

    def response_form(self, body):
        form = PostForm(body)
        assert form.action == self.acs
        xml = ET.fromstring(base64.b64decode(form.fields["SAMLResponse"]))
        assert xml.attrib["Destination"] == self.acs
        assert xml.findtext("saml:Issuer", namespaces=NS) == self.idp_entity
        assert xml.find("ds:Signature", NS) is not None
        return form, xml

    def browser_login(self):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"]
            )
            with ExitStack() as stack:
                stack.callback(browser.close)
                desktop = browser.new_context(
                    ignore_https_errors=True, viewport={"width": 1440, "height": 900}
                )
                stack.callback(desktop.close)
                page = desktop.new_page()
                connect = self.sp_origin + SP + "/connect"
                with page.expect_response(
                    lambda response: response.url == connect
                ) as redirect:
                    self.open_hosted_login(page, connect)
                original = redirect.value.headers["location"]
                changed_relay = original.replace(
                    "&RelayState=", "&RelayState=changed-", 1
                )
                assert page.request.get(changed_relay, max_redirects=0).status == 400
                login_cookies = [
                    cookie["name"] for cookie in desktop.cookies(self.origin)
                ]
                assert any(
                    name.startswith(self.http_names["interaction_cookie_prefix"])
                    for name in login_cookies
                )
                assert all(
                    not name.startswith("authguard_flow_") for name in login_cookies
                )
                continuation = parse.parse_qs(parse.urlsplit(page.url).query)[
                    "return_to"
                ][0]
                assert self.http(continuation)[0] == 401
                page.get_by_test_id("login-id").fill("saml-reader")
                page.get_by_test_id("login-password").fill("invalid-password")
                page.get_by_test_id("login-password-submit").click()
                expect(page.get_by_role("alert")).to_be_visible()
                self.sign_in(page)
                assert page.request.get(original, max_redirects=0).status == 400
                assert (
                    page.request.get(self.origin + continuation, max_redirects=0).status
                    == 400
                )

                # A fresh SP transaction reuses the IdP session, and the SP resolves the same binding.
                with page.expect_response(
                    lambda response: response.url == self.acs
                ) as callback:
                    page.goto(connect)
                self.check_sp_login(callback.value)
                passive = page.request.get(
                    self.origin + self.authn_request(IsPassive="true")
                )
                assert passive.ok
                _, assertion = self.response_form(passive.text())
                assert (
                    assertion.findtext(".//saml:NameID", namespaces=NS)
                    == self.principal
                )

                # ForceAuthn sends an already authenticated browser through Hosted Login again.
                page.set_viewport_size({"width": 390, "height": 844})
                self.open_hosted_login(page, connect + "?force=true")
                image = self.evidence_path(
                    self._active_case_id, "saml_hosted_login_390", "png"
                )
                page.screenshot(path=str(image), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "SAML Hosted Login at 390 px",
                    "image/png",
                    image,
                )
                self.sign_in(page)
                # The independently running SP refuses a modified signed assertion.
                page.route(self.acs, self.tamper_assertion)
                with page.expect_response(
                    lambda response: response.url == self.acs
                ) as altered:
                    page.goto(connect)
                assert altered.value.status == 401
                assert "signature" in altered.value.json()["error"].lower()
                page.unroute(self.acs)

                self.idp_cookies = [
                    cookie
                    for cookie in desktop.cookies(self.origin)
                    if cookie["name"] == self.http_names["sso_cookie"]
                ]

    def open_hosted_login(self, page, connect):
        with page.expect_response(
            self.origin + "/.well-known/authn.json", timeout=20_000
        ) as discovery:
            response = page.goto(connect, wait_until="domcontentloaded")
            assert response is not None, "Hosted Login navigation returned no response"
            assert response.ok, f"Hosted Login navigation returned HTTP {response.status}"
            path = parse.urlsplit(response.url).path
            assert path == "/auth/login", f"Expected Hosted Login, got {path}"
        metadata = discovery.value
        assert metadata.ok, f"Hosted Login metadata returned HTTP {metadata.status}"
        assert metadata.json()["standalone"]["password"]["enabled"]
        expect(page.get_by_test_id("login-password-submit")).to_be_visible(timeout=15_000)

    def tamper_assertion(self, route):
        form = dict(parse.parse_qsl(route.request.post_data))
        assertion = base64.b64decode(form["SAMLResponse"])
        altered = assertion.replace(self.principal.encode(), b"changed-subject", 1)
        assert altered != assertion
        form["SAMLResponse"] = base64.b64encode(altered).decode()
        route.continue_(post_data=parse.urlencode(form))

    def sign_in(self, page):
        page.get_by_test_id("login-id").fill("saml-reader")
        page.get_by_test_id("login-password").fill(self.password)
        with page.expect_response(
            lambda response: response.url == self.acs
        ) as callback:
            page.get_by_test_id("login-password-submit").click()
        self.check_sp_login(callback.value)

    def check_sp_login(self, response):
        assert self.sp_subject(response) == self.principal

    def disabled_principal(self):
        with sqlite3.connect(self.database) as database:
            database.execute("UPDATE iam_principal SET status='DISABLED'")
        cookie = self.idp_cookies[0]
        status, body, _ = self.http(
            self.authn_request(),
            headers={"Cookie": f'{cookie["name"]}={cookie["value"]}'},
        )
        assert status == 200
        _, xml = self.response_form(body)
        assert (
            xml.find(".//samlp:StatusCode/samlp:StatusCode", NS).attrib["Value"]
            == SAML + "status:RequestDenied"
        )
        assert xml.find("saml:Assertion", NS) is None
