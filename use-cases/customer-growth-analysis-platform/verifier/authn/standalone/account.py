"""Shared account state and independent RFC 6238 authenticator oracle."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import time
import pyotp


@dataclass(frozen=True)
class StandaloneAccount:
    login: str
    password: str
    totp_secret: str
    principal_id: str
    access_token: str
    last_totp_counter: int


class AuthenticatorAppTotpOracle:
    """PyOTP RFC 6238 oracle equivalent to standard authenticator apps."""

    step_seconds = 30
    digits = 6

    @staticmethod
    def assert_rfc6238_compatibility() -> None:
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        generated = pyotp.TOTP(secret, digits=8, interval=30, digest=hashlib.sha1).at(
            59
        )
        if generated != "94287082":
            raise RuntimeError(f"PyOTP failed the RFC 6238 SHA-1 vector: {generated}")

    @classmethod
    def counter(cls) -> int:
        return int(time.time()) // cls.step_seconds

    @classmethod
    def code(cls, secret: str, counter: int | None = None) -> str:
        counter = cls.counter() if counter is None else counter
        return pyotp.TOTP(
            secret, digits=cls.digits, interval=cls.step_seconds, digest=hashlib.sha1
        ).at(counter * cls.step_seconds)

    @classmethod
    def next_code(cls, secret: str, after: int) -> tuple[int, str]:
        candidate = max(after + 1, cls.counter())
        deadline = time.monotonic() + cls.step_seconds + 2
        while candidate > cls.counter() + 1:
            if time.monotonic() >= deadline:
                raise RuntimeError("timed out waiting for the next RFC 6238 counter")
            time.sleep(0.2)
        return (candidate, cls.code(secret, candidate))


class AccountEnrollment:
    """Real management invitation and mandatory AuthN activation; no credential bypass."""

    def __init__(self, case, port):
        self.case, self.port = case, port

    def request(self, path, body, *, admin=False, method="POST", headers=None):
        import json
        from util.constant import E2EOtherDefinitions

        outgoing = dict(headers or {})
        if admin:
            outgoing["Authorization"] = "Bearer " + E2EOtherDefinitions.AUTHGUARD_API_TOKEN
        status, text, response_headers = self.case._http_response(
            self.port, E2EOtherDefinitions.AUTHN_HOST,
            ("/auth/management" if admin else "") + path,
            method=method, headers=outgoing, json_body=body,
        )
        try:
            payload = json.loads(text) if text else {}
        except json.JSONDecodeError:
            payload = {"_raw": text}
        return status, payload, response_headers

    def invite(self, email, display_name, principal_id=None):
        body = {"email": email, "display_name": display_name}
        if principal_id:
            body["principal_id"] = principal_id
        status, invitation, headers = self.request("/api/v1/principal-invitations", body, admin=True)
        assert status == 201, (status, invitation)
        assert headers.get("Cache-Control") == "no-store"
        assert 3590 <= invitation["expires_at"] - int(time.time()) <= 3600
        return invitation

    @staticmethod
    def code(invitation):
        from urllib import parse
        return parse.parse_qs(parse.urlsplit(invitation["invitation_url"]).fragment)["code"][0]

    def challenge(self, code, password, display_name):
        status, challenge, headers = self.request("/auth/password/activation/challenge", {
            "code": code, "password": password, "displayName": display_name,
        })
        assert status == 200, (status, challenge)
        assert headers.get("Cache-Control") == "no-store"
        assert "accessToken" not in challenge and "access_token" not in challenge
        if not challenge["existingTotp"]:
            authenticator = pyotp.parse_uri(challenge["uri"])
            assert isinstance(authenticator, pyotp.TOTP)
            assert authenticator.secret == challenge["secret"]
            assert authenticator.digits == 6 and authenticator.interval == 30
        return challenge

    def activate(self, invitation, password, display_name, *, totp_secret=None, after=None):
        challenge = self.challenge(self.code(invitation), password, display_name)
        secret = totp_secret if challenge["existingTotp"] else challenge["secret"]
        assert secret, "an existing authenticator must be proved, never reset"
        if after is None:
            # The current proof remains valid if verification crosses one time step.
            counter = AuthenticatorAppTotpOracle.counter()
            code = AuthenticatorAppTotpOracle.code(secret, counter)
        else:
            counter, code = AuthenticatorAppTotpOracle.next_code(secret, after)
        status, result, headers = self.request("/auth/password/activation/verify", {
            "challengeId": challenge["challengeId"], "totp": code,
        })
        assert status == 200, (status, result)
        assert result["principal"]["principalId"] == invitation["principal"]["id"]
        assert result["principal"]["amr"] == ["pwd", "otp"]
        assert "accessToken" not in result and "access_token" not in result
        assert "authguard_sso=" in headers.get("Set-Cookie", "")
        return secret, counter, result, headers


    def email_code(self, email):
        import base64
        import json
        import re
        from util.constant import E2EOtherDefinitions
        from urllib import parse

        settings = E2EOtherDefinitions.values(self.case.infrastructure.environment)["mailpit"]
        credential = base64.b64encode((settings["username"] + ":" + settings["password"]).encode()).decode()
        deadline = time.monotonic() + 20
        with self.case._forward_service("mailpit", 8025) as port:
            while time.monotonic() < deadline:
                status, body = self.case._http(port, "mailpit", "/api/v1/messages?limit=500", headers={"Authorization": "Basic " + credential})
                assert status == 200, status
                for message in json.loads(body)["messages"]:
                    if not any(recipient["Address"].lower() == email.lower() for recipient in message["To"]):
                        continue
                    status, content = self.case._http(port, "mailpit", "/api/v1/message/" + message["ID"], headers={"Authorization": "Basic " + credential})
                    assert status == 200
                    link = re.search(r"https://[^\s<>]+/auth/activate#code=([A-Za-z0-9_-]{43})", json.loads(content)["Text"])
                    assert link, "delivered message must contain an opaque fragment proof"
                    parsed = parse.urlsplit(link.group(0))
                    assert parsed.hostname == parse.urlsplit(self.case.authn_issuer).hostname
                    return link.group(1)
                time.sleep(0.2)
        raise RuntimeError("TLS SMTP did not deliver the account verification link")
