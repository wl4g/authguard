"""AuthN s11 OAuth2/OAuth2-like protocol verifier."""

from __future__ import annotations
from verifier.context import VerificationContext
from util.constant import E2EOtherDefinitions
import json
import os
from urllib import error, parse, request
from verifier.otel.otel_contract import E2ETrace, AuthnJaegerTraceVerifier
from verifier.authn.authn_protocol import AuthenticatedLogin, AuthnProtocolVerifier


class OAuth2LoginVerifier(AuthnProtocolVerifier):
    """Drive one provider through the deployed adapter and native OIDC issuance."""

    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    provider_id = ""

    def verifier(self, context):
        return self.execute(self._verify)

    def init(self, context):
        self.flow = next(
            flow
            for flow in self.authn_scenarios["provider_flows"]
            if flow["provider_id"] == self.provider_id
        )
        self.prebound_id = self.step(
            "pre-authorize the external identity and data scope",
            lambda: self.prebind_identity(
                self.provider_id, self.flow["external_identity"]
            ),
        )

    def _verify(self):
        with self._forward_service(
            self._envoy_proxy_service(), 8082
        ) as authn_port, self._forward_service(self.mock_idp_service, 8080) as idp_port:
            first = self.step(
                "authorize, callback, native OIDC completion and identity binding",
                lambda: self._social_login(
                    authn_port,
                    idp_port,
                    self.provider_id,
                    self.flow["expected_principal"]["trusted_claims"],
                ),
            )
            repeated = self.step(
                "repeat login reuses the pre-bound Principal",
                lambda: self._social_login(
                    authn_port,
                    idp_port,
                    self.provider_id,
                    self.flow["expected_principal"]["trusted_claims"],
                ),
            )
            assert (
                first["principal"]["principalId"]
                == repeated["principal"]["principalId"]
                == self.prebound_id
            )
            login = self._as_authenticated_login(first)
            self.context.state[self.provider_id + "_login"] = login
            self.step(
                "cookie and bearer access all five business stacks",
                lambda: self.verify_business_access(login),
            )
            self.step(
                "state, cookie, code and upstream failure paths fail closed",
                lambda: self.verify_social_failures(authn_port, idp_port),
            )
        self.step(
            "verify provider authentication traces",
            self._verify_authn_distributed_traces,
        )

    def _as_authenticated_login(self, login: dict) -> AuthenticatedLogin:
        token = login["tokenResponse"]["access_token"]
        principal_id = login["principal"]["principalId"]
        return AuthenticatedLogin(token, principal_id, self._jwt_claims(token), login)

    def fresh_login(self, provider: str) -> AuthenticatedLogin:
        flow = next(
            flow
            for flow in self.authn_scenarios["provider_flows"]
            if flow["provider_id"] == provider
        )
        with (
            self._forward_service(self._envoy_proxy_service(), 8082) as authn_port,
            self._forward_service(self.mock_idp_service, 8080) as idp_port,
        ):
            login = self._social_login(
                authn_port, idp_port, provider, flow["expected_principal"]["trusted_claims"]
            )
        return self._as_authenticated_login(login)

    def _social_login(
        self,
        authn_gateway_port: int,
        mock_idp_port: int,
        provider: str,
        trusted_claims: dict[str, object],
    ) -> dict:
        """Drive browser redirects through Envoy and a real OAuth-like adapter flow."""
        trace = E2ETrace(
            "customer-growth.authentication.e2e",
            request_id=f"e2e-authguard-authn-{provider}-{os.urandom(6).hex()}",
        )

        class NoRedirect(request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = request.build_opener(
            request.ProxyHandler({}),
            NoRedirect,
            request.HTTPSHandler(context=self.tls_context()),
        )
        flow_cookie = ""

        def redirect_location(
            url: str, *, host: str | None = None, headers: dict[str, str] | None = None
        ) -> str:
            nonlocal flow_cookie
            headers = {**({"Host": host} if host else {}), **(headers or {})}
            outgoing = request.Request(url, headers=headers)
            try:
                with opener.open(outgoing, timeout=15):
                    pass
            except error.HTTPError as response:
                if response.code != 302:
                    raise
                with response:
                    if cookie := response.headers.get("Set-Cookie"):
                        flow_cookie = cookie.split(";", 1)[0]
                    location = response.headers.get("Location")
                    if location:
                        return location
            raise RuntimeError(f"expected OAuth redirect from {url}")

        authorize_span = trace.start_client(
            "envoy.authn.authorize",
            **{
                "server.address": E2EOtherDefinitions.AUTHN_HOST,
                "http.request.method": "GET",
            },
        )
        authorize_location = redirect_location(
            f"https://127.0.0.1:{authn_gateway_port}/auth/federation/oauth2/{provider}/connect",
            host=E2EOtherDefinitions.AUTHN_HOST,
            headers={
                "traceparent": authorize_span.traceparent,
                "x-request-id": trace.request_id,
            },
        )
        authorize_span.finish()
        provider_url = parse.urlsplit(authorize_location)
        assert provider_url.scheme == "https", "managed OAuth provider must use TLS"
        callback_location = redirect_location(
            f"https://127.0.0.1:{mock_idp_port}{provider_url.path}"
            + (f"?{provider_url.query}" if provider_url.query else "")
        )
        callback_url = parse.urlsplit(callback_location)
        assert callback_url.scheme == "https", "AuthN callback must remain HTTPS"
        callback_span = trace.start_client(
            "envoy.authn.callback",
            **{
                "server.address": E2EOtherDefinitions.AUTHN_HOST,
                "http.request.method": "GET",
            },
        )
        outgoing = request.Request(
            f"https://127.0.0.1:{authn_gateway_port}{callback_url.path}"
            + (f"?{callback_url.query}" if callback_url.query else ""),
            headers={
                "Host": E2EOtherDefinitions.AUTHN_HOST,
                "Cookie": flow_cookie,
                "traceparent": callback_span.traceparent,
                "x-request-id": trace.request_id,
            },
        )
        with request.urlopen(
            outgoing, timeout=20, context=self.tls_context()
        ) as response:
            if response.status != 200:
                raise RuntimeError(f"AuthN callback returned HTTP {response.status}")
            login = json.loads(response.read())
            login["tokenResponse"] = self.exchange_session(
                authn_gateway_port, response.headers
            )
        callback_span.finish()
        trace.finish()
        self.authn_traces[provider] = trace
        canonical = self.canonical_login(200, login, expected_amr=["oauth2"])
        claims = canonical.claims
        principal = login.get("principal", {})
        identity_or_protocol_claims = {
            "id",
            "openid",
            "unionid",
            "access_token",
            "authorization_code",
            "username",
            "email",
        }
        audiences = claims.get("aud")
        if isinstance(audiences, str):
            audiences = [audiences]
        if (
            claims.get("iss") != self.authn_issuer
            or not isinstance(audiences, list)
            or "customer-growth-analysis-platform" not in audiences
            or claims.get("principal_id") != principal.get("principalId")
            or (claims.get("principal_kind") != "USER")
            or (claims.get("authguard_group_ids") != [])
            or identity_or_protocol_claims.intersection(claims)
        ):
            raise RuntimeError(
                f"{provider}: AuthN emitted an invalid canonical Principal token"
            )
        if any((claims.get(name) != value for name, value in trusted_claims.items())):
            raise RuntimeError(f"{provider}: AuthN emitted invalid trusted claims")
        self.authn_trace_principals[provider] = principal["principalId"]
        self.details.append(
            f"{provider}: Envoy -> AuthN callback -> token exchange -> identity lookup -> ExternalIdentity -> durable identity binding -> canonical Principal succeeded"
        )
        return login

    def _verify_authn_distributed_traces(self) -> None:
        expected_providers = (self.provider_id,)
        missing = set(expected_providers) - self.authn_traces.keys()
        if missing:
            raise RuntimeError(
                f"AuthN trace producers are missing for {sorted(missing)}"
            )
        for provider in expected_providers:
            self._export_verifier_trace(self.authn_traces[provider])
        with self._forward_service(self.jaeger_service, 16686) as query_port:
            jaeger = self._jaeger_query(query_port)
            trace_ids: list[str] = []
            for provider in expected_providers:
                trace = self.authn_traces[provider]
                verifier = AuthnJaegerTraceVerifier(
                    provider=provider,
                    principal_id=self.authn_trace_principals[provider],
                )
                payload = jaeger.wait_for_trace(trace, verifier)
                verifier.verify(payload, trace)
                trace_ids.append(trace.trace_id)
            jaeger.require_services({"authguard-authn"})
        self.details.append(
            "Jaeger Query API verified AuthN authorize/callback server spans and provider child spans for "
            + ", ".join(expected_providers)
        )
        self.details.append("AuthN Jaeger trace IDs: " + ", ".join(trace_ids))

    def social_transaction(self, authn_port: int, idp_port: int):
        status, body, headers = self._http_response(
            authn_port,
            E2EOtherDefinitions.AUTHN_HOST,
            f"/auth/federation/oauth2/{self.provider_id}/connect",
            follow_redirects=False,
        )
        self._expect_status("start bound OAuth authorization", status, 302)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        uri = parse.urlsplit(headers["Location"])
        query = parse.parse_qs(uri.query)
        assert query["code_challenge_method"] == ["S256"] and query["code_challenge"][0]
        status, _, headers = self._http_response(
            idp_port,
            "mock-idp",
            uri.path + "?" + uri.query,
            follow_redirects=False,
        )
        self._expect_status("mock IdP produces the protocol callback", status, 302)
        callback = parse.urlsplit(headers["Location"])
        assert callback.path == f"/auth/federation/oauth2/{self.provider_id}/callback"
        return callback.path + "?" + callback.query, cookie

    def verify_social_failures(self, authn_port: int, idp_port: int):
        path, cookie = self.social_transaction(authn_port, idp_port)
        uri = parse.urlsplit(path)
        query = parse.parse_qs(uri.query)
        query["state"] = ["invalid-state"]
        corrupted = uri.path + "?" + parse.urlencode(query, doseq=True)
        status, _, _ = self._http_response(
            authn_port,
            E2EOtherDefinitions.AUTHN_HOST,
            corrupted,
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        assert status in (400, 401)
        path, _ = self.social_transaction(authn_port, idp_port)
        status, _, _ = self._http_response(
            authn_port, E2EOtherDefinitions.AUTHN_HOST, path, follow_redirects=False
        )
        assert status in (400, 401)
        path, cookie = self.social_transaction(authn_port, idp_port)
        status, _, _ = self._http_response(
            authn_port,
            E2EOtherDefinitions.AUTHN_HOST,
            path,
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        assert status in (200, 303)
        status, _, _ = self._http_response(
            authn_port,
            E2EOtherDefinitions.AUTHN_HOST,
            path,
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        assert status in (400, 401)
        modes = ("http_error", "invalid_json", "missing_subject") + (
            ("api_error",) if self.provider_id == "wecom" else ()
        )
        for mode in modes:
            try:
                status, _ = self._http(
                    idp_port,
                    "mock-idp",
                    f"/__e2e/{self.provider_id}/fault",
                    method="POST",
                    json_body={"mode": mode},
                )
                self._expect_status("inject explicit upstream fault", status, 200)
                path, cookie = self.social_transaction(authn_port, idp_port)
                status, body, _ = self._http_response(
                    authn_port,
                    E2EOtherDefinitions.AUTHN_HOST,
                    path,
                    headers={"Cookie": cookie},
                    follow_redirects=False,
                )
                assert status in (400, 401, 502, 503)
                assert "accessToken" not in json.loads(body)
            finally:
                self._http(
                    idp_port,
                    "mock-idp",
                    f"/__e2e/{self.provider_id}/fault",
                    method="POST",
                    json_body={"mode": "none"},
                )
        status, history = self._http(
            idp_port, "mock-idp", f"/__e2e/{self.provider_id}/calls"
        )
        self._expect_status("inspect provider wire-contract evidence", status, 200)
        calls = json.loads(history)
        assert calls and all(call["provider"] == self.provider_id for call in calls)
        assert any({"code_challenge", "code_challenge_method"}.issubset(call["queryKeys"]) for call in calls)
        if self.provider_id in ("github", "google", "entraid"):
            assert any(
                call["method"] == "POST" and {"code", "code_verifier"}.issubset(call["formKeys"])
                for call in calls
            )
            assert any(call["bearer"] for call in calls)
        elif self.provider_id == "wecom":
            assert any(
                call["path"].endswith("/gettoken")
                and {"corpid", "corpsecret"}.issubset(call["queryKeys"])
                and "code" not in call["queryKeys"]
                for call in calls
            )
            assert any(
                call["path"].endswith("/auth/getuserinfo")
                and {"access_token", "code", "code_verifier"}.issubset(call["queryKeys"])
                for call in calls
            )
        else:
            assert any(
                call["method"] == "GET" and {"code", "code_verifier"}.issubset(call["queryKeys"])
                for call in calls
            )
        self.details.append(
            "State/cookie binding, callback replay, upstream HTTP failure, malformed JSON and missing identity failed closed; provider-specific wire calls were observed."
        )
