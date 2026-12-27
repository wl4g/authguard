"""Independent OneLogin service provider used by native and federated SAML E2E."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import ssl
from threading import Thread
from urllib import parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

SAML = "urn:oasis:names:tc:SAML:2.0:"
UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
SSO = "/auth/saml2/sso"
METADATA = "/auth/saml2/metadata"
UNSPECIFIED_AUTHN_CONTEXT = SAML + "ac:classes:unspecified"
SP = "/saml"


class SamlSigningMaterial:
    def __init__(self, name):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        self.certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(self.key, hashes.SHA256())
        )

    def certificate_base64(self):
        return base64.b64encode(
            self.certificate.public_bytes(serialization.Encoding.PEM)
        ).decode()

    @staticmethod
    def private_pem(key):
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @classmethod
    def private_base64(cls, key):
        return base64.b64encode(cls.private_pem(key)).decode()


class SamlSpHandler(BaseHTTPRequestHandler):
    """HTTP and application session adapter for the independent OneLogin SP."""

    def log_message(self, *_):
        pass

    def do_GET(self):
        url = parse.urlsplit(self.path)
        if url.path == SP + "/connect":
            state = secrets.token_urlsafe(24)
            auth = self.saml_auth(url.path, {})
            location = auth.login(
                return_to=state,
                force_authn=parse.parse_qs(url.query).get("force") == ["true"],
            )
            self.server.requests[state] = auth.get_last_request_id()
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header(
                "Set-Cookie",
                f"saml_flow={state}; Path=/saml; Secure; HttpOnly; SameSite=None",
            )
            self.end_headers()
        elif url.path == SP + "/session":
            session = self.server.sessions.get(self.cookie("saml_session"))
            if session:
                self.reply(200, {"nameId": session})
            else:
                self.reply(401, {})
        else:
            self.reply(404, {})

    def do_POST(self):
        if self.path != SP + "/acs":
            self.reply(404, {})
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 131_072:
            self.reply(400, {})
            return
        form = dict(parse.parse_qsl(self.rfile.read(length).decode()))
        state = form.get("RelayState")
        request_id = (
            self.server.requests.pop(state, None)
            if state == self.cookie("saml_flow")
            else None
        )
        if request_id is None:
            self.reply(400, {"error": "SAML request is missing, unbound or consumed"})
            return

        auth = self.saml_auth(self.path, form)
        auth.process_response(request_id=request_id)
        if auth.get_errors() or not auth.is_authenticated():
            self.reply(401, {"error": auth.get_last_error_reason()})
            return

        name_id = auth.get_nameid()
        session = secrets.token_urlsafe(24)
        self.server.sessions[session] = name_id
        self.reply(
            200,
            {"nameId": name_id},
            cookie=f"saml_session={session}; Path=/saml; Secure; HttpOnly; SameSite=Lax",
        )

    def saml_auth(self, path, form):
        request = {
            "https": "on",
            "http_host": self.server.authority,
            "script_name": path,
            "get_data": {},
            "post_data": form,
        }
        return OneLogin_Saml2_Auth(request, self.server.settings)

    def cookie(self, name):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie[name].value if name in cookie else None

    def reply(self, status, value, *, cookie=None):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)


class SamlSpTopology:
    def prepare_saml_server(self):
        self.sp_origin = f"https://127.0.0.1:{self.free_port()}"
        self.sp_entity = self.sp_origin + SP + "/metadata"
        self.acs = self.sp_origin + SP + "/acs"
        self.idp_entity = self.origin + METADATA
        self.idp_keys = SamlSigningMaterial("saml-idp")
        self.sp_keys = SamlSigningMaterial("saml-sp")
        return {
            "enabled": True,
            "entity_id": self.idp_entity,
            "signing": {
                "private_key_base64": "${AG_AUTHN_SAML2_SERVER_PRIVATE_KEY_BASE64}",
                "certificate_base64": "${AG_AUTHN_SAML2_SERVER_CERTIFICATE_BASE64}",
            },
            "clients": {
                "customer-sp": {
                    "entity_id": self.sp_entity,
                    "assertion_consumer_service_url": self.acs,
                    "signing_certificates_base64": [
                        self.idp_keys.certificate_base64(),
                        self.sp_keys.certificate_base64(),
                    ],
                },
                "unsigned-sp": {
                    "entity_id": "urn:customer-growth:test-sp",
                    "assertion_consumer_service_url": self.acs,
                },
            },
        }

    def saml_signing_environment(self):
        return {
            "AG_AUTHN_SAML2_SERVER_PRIVATE_KEY_BASE64": SamlSigningMaterial.private_base64(
                self.idp_keys.key
            ),
            "AG_AUTHN_SAML2_SERVER_CERTIFICATE_BASE64": self.idp_keys.certificate_base64(),
        }

    def start_sp(self, stack, *, requested_authn_context=None):
        status, capabilities, _ = self.http("/.well-known/authn.json")
        assert status == 200
        self.saml_discovery = capabilities["standalone"]["saml2Server"]
        assert self.saml_discovery == {
            "enabled": True,
            "entityId": self.idp_entity,
            "metadataEndpoint": self.origin + METADATA,
            "ssoEndpoint": self.origin + SSO,
        }
        status, xml, _ = self.http(
            parse.urlsplit(self.saml_discovery["metadataEndpoint"]).path
        )
        assert status == 200
        settings = OneLogin_Saml2_IdPMetadataParser.parse(
            xml,
            entity_id=self.idp_entity,
            required_sso_binding=SAML + "bindings:HTTP-Redirect",
        )
        settings.update(
            strict=True,
            sp={
                "entityId": self.sp_entity,
                "assertionConsumerService": {
                    "url": self.acs,
                    "binding": SAML + "bindings:HTTP-POST",
                },
                "NameIDFormat": UNSPECIFIED,
                "x509cert": self.sp_keys.certificate.public_bytes(
                    serialization.Encoding.PEM
                ).decode(),
                "privateKey": SamlSigningMaterial.private_pem(
                    self.sp_keys.key
                ).decode(),
            },
            security={
                "authnRequestsSigned": True,
                "wantMessagesSigned": True,
                "wantAssertionsSigned": True,
                "wantAttributeStatement": False,
                "rejectUnsolicitedResponsesWithInResponseTo": True,
                "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            },
        )
        if requested_authn_context is not None:
            settings["security"]["requestedAuthnContext"] = requested_authn_context
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.directory / "server.pem", self.directory / "tls.key")
        server = stack.enter_context(
            ThreadingHTTPServer(
                ("127.0.0.1", parse.urlsplit(self.sp_origin).port), SamlSpHandler
            )
        )
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.authority = parse.urlsplit(self.sp_origin).netloc
        server.settings = settings
        server.requests = {}
        server.sessions = {}
        Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)

    def sp_subject(self, response):
        assert response.status == 200, response.text()
        subject = response.json()["nameId"]
        client = response.frame.page.request
        session = client.get(self.sp_origin + SP + "/session")
        assert session.status == 200 and session.json()["nameId"] == subject
        replay = client.post(
            self.acs,
            data=response.request.post_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert replay.status == 400
        return subject
