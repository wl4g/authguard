"""Shared assertions for protocol-specific AuthN verifier classes."""

from __future__ import annotations
from util.postgres import E2EPostgresChecker
from util.constant import E2EOtherDefinitions
from dataclasses import dataclass
import json
import time
import secrets
import hashlib
import base64
from urllib import parse, request
from http.cookies import SimpleCookie
from typing import Any
from verifier.context import BaseVerifier


@dataclass(frozen=True)
class AuthenticatedLogin:
    access_token: str
    principal_id: str
    claims: dict[str, Any]
    response: dict[str, Any]


class AuthnProtocolVerifier(BaseVerifier):
    """Shared protocol proof, native OIDC completion and business-access assertions."""

    def deploy(self, context) -> None:
        """Reuse the platform deployment owned by scenario 00."""

    def init(self, context) -> None:
        """Protocol scenarios initialize their own identities and grants."""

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

    def post(
        self,
        port: int,
        path: str,
        payload: dict[str, Any],
        *,
        bearer: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
        if bearer and path.startswith("/auth/totp/"):
            headers["Cookie"] = self.context.state.get("authn_sso_cookies", {}).get(
                bearer, ""
            )
        status, body, response_headers = self._http_response(
            port,
            "e2e-authguard-authn.customer-growth.local",
            path,
            method="POST",
            headers=headers,
            json_body=payload,
        )
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"_raw": body}
        if not isinstance(parsed, dict):
            raise RuntimeError(f"{path}: response JSON is not an object")
        if status == 200 and parsed.get("principal", {}).get("kind") == "USER":
            if "accessToken" in parsed or "access_token" in parsed:
                raise RuntimeError("Credential ceremony issued a business token")
            parsed["tokenResponse"] = self.exchange_session(port, response_headers)
        return (status, parsed)

    def exchange_session(self, port: int, response_headers) -> dict:
        cookies = SimpleCookie()
        for value in response_headers.get_all("Set-Cookie", []):
            cookies.load(value)
        if "authguard_sso" not in cookies or "authguard_token" in cookies:
            raise RuntimeError("Credential proof must establish only an AS session")
        cookie = "authguard_sso=" + cookies["authguard_sso"].value
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        redirect = self.authn_issuer + "/auth/oidc/callback"
        query = parse.urlencode(
            {
                "client_id": "customer-growth",
                "response_type": "code",
                "redirect_uri": redirect,
                "scope": "openid profile api",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
                "nonce": nonce,
            }
        )
        status, _, headers = self._http_response(
            port,
            "e2e-authguard-authn.customer-growth.local",
            "/auth/oidc/authorize?" + query,
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        if status != 303:
            raise RuntimeError(f"OIDC authorization failed: {status}")
        values = parse.parse_qs(parse.urlsplit(headers["Location"]).query)
        if values.get("state") != [state] or "code" not in values:
            raise RuntimeError("OIDC state/code mismatch")
        status, body, _ = self._http_response(
            port,
            "e2e-authguard-authn.customer-growth.local",
            "/auth/oidc/token",
            method="POST",
            headers={"Cookie": cookie},
            form_body={
                "grant_type": "authorization_code",
                "client_id": "customer-growth",
                "redirect_uri": redirect,
                "code": values["code"][0],
                "code_verifier": verifier,
            },
        )
        if status != 200:
            raise RuntimeError(f"OIDC code exchange failed: {status}")
        reply = json.loads(body)
        if self._jwt_claims(reply["id_token"]).get("nonce") != nonce:
            raise RuntimeError("OIDC nonce mismatch")
        self.context.state.setdefault("authn_sso_cookies", {})[
            reply["access_token"]
        ] = cookie
        return reply

    def expect_error(
        self,
        status: int,
        payload: dict[str, Any],
        expected_status: int,
        expected_code: str,
    ) -> None:
        if status != expected_status or payload.get("code") != expected_code:
            raise RuntimeError(
                f"expected HTTP {expected_status}/{expected_code}, got HTTP {status}/{payload}"
            )
        self.details.append(
            f"HTTP {expected_status} with error code {expected_code}: PASS"
        )

    def canonical_login(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        expected_amr: list[str],
        expected_acr: str | None = None,
        expected_principal_id: str | None = None,
    ) -> AuthenticatedLogin:
        if status != 200:
            raise RuntimeError(
                f"authentication expected HTTP 200, got {status}: {payload}"
            )
        token = payload.get("tokenResponse", {}).get("access_token", "")
        principal = payload.get("principal") or {}
        principal_id = principal.get("principalId")
        claims = self._jwt_claims(token)
        now = int(time.time())
        required = {
            "iss": self.authn_issuer,
            "sub": principal_id,
            "principal_id": principal_id,
            "principal_kind": "USER",
            "amr": expected_amr,
        }
        mismatch = {
            key: (value, claims.get(key))
            for key, value in required.items()
            if claims.get(key) != value
        }
        audiences = claims.get("aud")
        if isinstance(audiences, str):
            audiences = [audiences]
        if not isinstance(audiences, list) or "customer-growth-analysis-platform" not in audiences:
            mismatch["aud"] = ("customer-growth-analysis-platform", claims.get("aud"))
        if mismatch or not isinstance(principal_id, str) or (not principal_id):
            raise RuntimeError(f"canonical AuthGuard JWT mismatch: {mismatch}")
        if expected_principal_id is not None and principal_id != expected_principal_id:
            raise RuntimeError(
                f"expected Principal {expected_principal_id!r}, got {principal_id!r}"
            )
        if expected_acr is None:
            if "acr" in claims:
                raise RuntimeError(f"unexpected JWT acr: {claims['acr']!r}")
        elif claims.get("acr") != expected_acr:
            raise RuntimeError(
                f"expected JWT acr {expected_acr!r}, got {claims.get('acr')!r}"
            )
        auth_time = claims.get("auth_time")
        issued_at = claims.get("iat")
        expires_at = claims.get("exp")
        if not all(
            (isinstance(value, int) for value in (auth_time, issued_at, expires_at))
        ):
            raise RuntimeError("canonical JWT lacks integer auth_time/iat/exp")
        if (
            abs(now - auth_time) > 30
            or abs(now - issued_at) > 30
            or expires_at <= issued_at
        ):
            raise RuntimeError(
                "canonical JWT timestamps are outside the expected boundary"
            )
        forbidden = {
            "password",
            "totp",
            "email",
            "provider",
            "subject",
            "signature",
            "account_id",
            "caip_account",
            "credential_data",
        }
        leaked = forbidden.intersection(claims)
        if leaked:
            raise RuntimeError(
                f"authentication protocol data leaked into JWT: {sorted(leaked)}"
            )
        acr = expected_acr if expected_acr is not None else "absent"
        self.details.append(
            f"HTTP 200 canonical JWT with amr={expected_amr!r}, acr={acr}: PASS"
        )
        return AuthenticatedLogin(token, principal_id, claims, payload)

    def postgres_scalar(self, sql: str) -> str:
        return self._postgresql_query(self._postgresql_pod(), sql)

    @staticmethod
    def verify_persisted_account_state(query) -> dict[str, int]:
        return E2EPostgresChecker.check_counts(
            query,
            {
                "identity_binding_count": (
                    "(SELECT count(*) FROM authguard.iam_principal_identity)",
                    13,
                    None,
                ),
                "credential_count": (
                    "(SELECT count(*) FROM authguard.iam_credential)",
                    3,
                    None,
                ),
                "social_binding_count": (
                    "(SELECT count(*) FROM authguard.iam_principal_identity WHERE provider IN ('oauth2:github','oauth2:google','oauth2:wechat','oauth2:wecom','oauth2:qq','oauth2:entraid'))",
                    6,
                    6,
                ),
                "active_password_count": (
                    "(SELECT count(*) FROM authguard.iam_credential WHERE kind='password' AND revoked_at IS NULL)",
                    1,
                    None,
                ),
                "active_totp_count": (
                    "(SELECT count(*) FROM authguard.iam_credential WHERE kind='totp' AND revoked_at IS NULL)",
                    1,
                    None,
                ),
                "active_webauthn_count": (
                    "(SELECT count(*) FROM authguard.iam_credential WHERE kind='webauthn' AND revoked_at IS NULL)",
                    1,
                    None,
                ),
                "wallet_namespace_count": (
                    "(SELECT count(DISTINCT split_part(subject, ':', 1)) FROM authguard.iam_principal_identity WHERE provider='wallet' AND subject ~ '^(eip155|solana|bip122):[^:]+:.+$')",
                    3,
                    3,
                ),
                "noncanonical_standalone_subject_count": (
                    "(SELECT count(*) FROM authguard.iam_principal_identity WHERE provider='standalone' AND subject !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')",
                    0,
                    0,
                ),
            },
        )

    def verify_storage_boundary(self):
        tables = self.postgres_scalar(
            "SELECT string_agg(table_name, ',') FROM information_schema.tables WHERE table_schema='authguard' AND (table_name LIKE 'iam_%credential%' OR table_name LIKE 'iam_%wallet%' OR table_name LIKE 'iam_%challenge%' OR table_name LIKE 'iam_%passkey%');"
        )
        assert tables == "iam_credential"
        providers = set(
            self.postgres_scalar(
                "SELECT string_agg(DISTINCT provider, ',') FROM iam_principal_identity;"
            ).split(",")
        )
        required = {
            "oauth2:github",
            "oauth2:google",
            "oauth2:wechat",
            "oauth2:wecom",
            "oauth2:qq",
            "oauth2:entraid",
            "standalone",
            "wallet",
            "oidc",
            "saml2",
            "ldap",
        }
        assert required.issubset(providers), required - providers
        self.details.append(
            f"Unified AuthN storage and canonical identity bindings verified: {self.verify_persisted_account_state(self.infrastructure.postgresql_query)}"
        )

    def prebind_identity(self, provider: str, external: dict) -> str:
        """Seed a trusted fixture binding before proving the external identity."""
        if provider in {flow["provider_id"] for flow in self.authn_scenarios["provider_flows"]}:
            provider = "oauth2:" + provider
        issuer = external["issuer"]
        if provider == "oauth2:entraid":
            issuer = self.infrastructure.service_url(self.mock_idp_service, 8080, "https") + "/entraid/11111111-2222-3333-4444-555555555555"
        issuer, subject = map(self._sql, (issuer, external["subject"]))
        source = self._sql(provider)
        existing = self.postgres_scalar(
            f"SELECT principal_id FROM iam_principal_identity WHERE provider='{source}' AND issuer='{issuer}' AND subject='{subject}';"
        )
        if existing:
            principal_id = existing
        else:
            principal_id = self.postgres_scalar(
                f"WITH principal AS (INSERT INTO iam_principal(id,kind,display_name,status) VALUES (uuidv7(),'USER','{source} login fixture','ACTIVE') RETURNING id), "
                f"binding AS (INSERT INTO iam_principal_identity(id,principal_id,provider,issuer,subject) SELECT uuidv7(),id,'{source}','{issuer}','{subject}' FROM principal RETURNING principal_id) SELECT principal_id FROM binding;"
            )
        self.allow_business_access(principal_id)
        return principal_id

    def allow_business_access(self, principal_id: str) -> None:
        """Use the real management API to publish a read-only fixture grant."""
        with self._forward_service(self.authguard_authz_service, 9090) as port:
            status, body = self._api_http(port, "/api/v1/policy")
            self._expect_status("read active authorization catalog", status, 200)
            policy = json.loads(body)
            name = "e2e-authn-protocol-reader"
            role = next(
                (role for role in policy["roles"] if role["name"] == name), None
            )
            if role is None:
                role = {
                    "id": self.postgres_scalar("SELECT uuidv7();"),
                    "name": name,
                    "action_ids": ["customer-growth.job.read"],
                }
                policy["roles"].append(role)
            if any(
                binding["principal_id"] == principal_id
                and binding["role_id"] == role["id"]
                for binding in policy["role_bindings"]
            ):
                return
            policy["role_bindings"].append(
                {
                    "principal_id": principal_id,
                    "role_id": role["id"],
                    "effect": "ALLOW",
                    "resource_urn": "urn:iam:global:*:customer-growth:example-corp:**",
                }
            )
            status, body = self._api_http(
                port,
                "/api/v1/policy",
                method="PUT",
                headers={"If-Match": str(policy["revision"])},
                json_body=policy,
            )
            self._expect_status("publish protocol reader grant", status, 200)
            assert json.loads(body)["revision"] > policy["revision"]

    def verify_business_access(self, login: AuthenticatedLogin) -> None:
        """Both browser-cookie and service-bearer transports traverse Envoy/PDP/SQL."""
        self.allow_business_access(login.principal_id)
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            for component, host in E2EOtherDefinitions.WORKLOAD_HOSTS.items():
                for transport, headers in (
                    ("bearer", {"Authorization": "Bearer " + login.access_token}),
                    ("cookie", {"Cookie": "authguard_token=" + login.access_token}),
                ):
                    status, body = self._http(
                        port, host, "/customer-growth/jobs", headers=headers
                    )
                    self._expect_status(
                        f"{component}: {transport} login reaches scoped business query",
                        status,
                        200,
                    )
                    rows = json.loads(body)
                    assert isinstance(rows, list) and rows
                    assert all(row["tenant_id"] == "example-corp" for row in rows)
        self.details.append(
            "Five real business stacks enforced the published Principal grant with both cookie and bearer JWTs."
        )

    @staticmethod
    def _sql(value: str) -> str:
        return value.replace("'", "''")
