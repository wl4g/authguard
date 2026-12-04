"""Real workload private_key_jwt -> Envoy/PDP -> API-only notification flow."""
from __future__ import annotations

import base64
import json
import secrets
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from util.constant import E2EOtherDefinitions
from verifier.authn.authn_protocol import AuthnProtocolVerifier


class E2ES23WorkloadSaLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "23"
    title = (
        "Workload SA: OIDC authentication and analysis-to-notification authorization"
    )
    notification_host = "e2e-authguard-notification.customer-growth.local"
    notification_path = "/notifications/customer-growth"
    notification_action = "customer-growth.notification.send"
    notification_resource = (
        "urn:iam:prod:notification:global:example-corp:channel/customer-growth"
    )
    analysis_action = "customer-growth.analysis.execute"
    analysis_resource = (
        "urn:iam:prod:customer-growth:global:example-corp:analysis/customer-growth"
    )

    def verifier(self, context):
        return self.execute(self._run)

    @staticmethod
    def encode(value):
        return (
            base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode())
            .decode()
            .rstrip("=")
        )

    def assertion(self, identity, **overrides):
        now = int(time.time())
        claims = {
            "iss": identity["clientId"],
            "sub": identity["clientId"],
            "aud": self.authn_issuer + "/auth/oidc/token",
            "iat": now,
            "exp": now + 60,
            "jti": secrets.token_urlsafe(24),
            **overrides,
        }
        value = (
            self.encode({"alg": "RS256", "typ": "JWT", "kid": identity["keyId"]})
            + "."
            + self.encode(claims)
        )
        key = serialization.load_pem_private_key(
            identity["keyFile"].read_bytes(), password=None
        )
        signature = key.sign(value.encode(), padding.PKCS1v15(), hashes.SHA256())
        return value + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")

    def token(self, port, identity, *, scope="api", assertion=None, **parameters):
        form = {
            "grant_type": "client_credentials",
            "client_id": identity["clientId"],
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion or self.assertion(identity),
            "scope": scope,
            **parameters,
        }
        status, body, headers = self._http_response(
            port,
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/oidc/token",
            method="POST",
            form_body=form,
        )
        return status, json.loads(body), headers

    def deliveries(self):
        with self._forward_service("notification", 8080) as port:
            status, body = self._http(port, "notification", "/internal/deliveries")
            self._expect_status("inspect notification arrival ledger", status, 200)
            return json.loads(body)

    def publish_policy(self, user):
        with self._forward_service(self.authguard_authz_service, 9090) as port:
            status, body = self._api_http(port, "/api/v1/policy")
            self._expect_status("read policy before SA grants", status, 200)
            policy = json.loads(body)
            specs = (
                (
                    self.notification_action,
                    self.notification_path,
                    [self.notification_host],
                    self.notification_resource,
                ),
                (
                    self.analysis_action,
                    "/customer-growth/jobs/analysis/execute",
                    list(E2EOtherDefinitions.WORKLOAD_HOSTS.values()),
                    self.analysis_resource,
                ),
            )
            for action, path, hosts, resource in specs:
                policy["actions"].append(
                    {
                        "identifier": action,
                        "route_matchers": [
                            {
                                "id": action,
                                "methods": ["POST"],
                                "hosts": hosts,
                                "path": path,
                                "resource_urn": resource,
                            }
                        ],
                    }
                )
            notify_role = self.postgres_scalar("SELECT uuidv7();")
            analyze_role = self.postgres_scalar("SELECT uuidv7();")
            policy["roles"].extend(
                [
                    {
                        "id": notify_role,
                        "name": "Customer growth notification sender",
                        "action_ids": [self.notification_action],
                    },
                    {
                        "id": analyze_role,
                        "name": "Customer growth analysis executor",
                        "action_ids": [self.analysis_action],
                    },
                ]
            )
            # Also bind the USER to the same role: the typed WORKLOAD condition must reject it.
            principals = [
                identity["principalId"]
                for component, identity in self.workload_credentials().items()
                if component != "unprivileged-probe"
            ] + [user.principal_id]
            for principal in principals:
                required_claims = {"principal_kind": "WORKLOAD"}
                if principal != user.principal_id:
                    required_claims["scope"] = "api"
                policy["role_bindings"].append(
                    {
                        "principal_id": principal,
                        "role_id": notify_role,
                        "effect": "ALLOW",
                        "resource_urn": self.notification_resource,
                        "conditions": {"subject": {"claims": required_claims}},
                    }
                )
            policy["role_bindings"].append(
                {
                    "principal_id": user.principal_id,
                    "role_id": analyze_role,
                    "effect": "ALLOW",
                    "resource_urn": self.analysis_resource,
                }
            )
            status, _ = self._api_http(
                port,
                "/api/v1/policy",
                method="PUT",
                headers={"If-Match": str(policy["revision"])},
                json_body=policy,
            )
            self._expect_status(
                "publish separate API invocation and analysis permissions", status, 200
            )

    def _run(self):
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            self.user = self.canonical_login(
                *self.post(
                    port,
                    "/auth/federation/ldap/verify",
                    {"login": "ldap-retention-analyst", "password": "password123"},
                ),
                expected_amr=["pwd"],
                expected_principal_id=self.postgres_scalar(
                    "SELECT principal_id FROM iam_principal_identity WHERE provider='e2e-authguard-direct-ldap' AND subject='1001';"
                ),
            )
            self.step(
                "publish WORKLOAD/scope API policy separately from user row grants",
                lambda: self.publish_policy(self.user),
            )
            self.step(
                "authenticate all service identities and verify canonical JWT claims",
                lambda: self.verify_authentication(port),
            )
            self.step(
                "authorize an SA notification independently of job execution",
                lambda: self.verify_api_permission(port),
            )
            self.step(
                "execute all five business jobs using their own SDK-managed SA token",
                lambda: self.verify_business_jobs(port),
            )
            self.step(
                "reject invalid, expired, wrong-audience/scope, ungranted and USER tokens before business arrival",
                lambda: self.verify_denials(port),
            )
        self.details.append(
            "Four independent language SDKs and Java JDBC/JPA used separate workload keys over verified HTTPS. Envoy JWT validation and PDP API permissions protect notification without translating API grants into SQL."
        )

    def verify_authentication(self, port):
        self.tokens = {}
        for component, identity in self.workload_credentials().items():
            status, response, headers = self.token(port, identity)
            self._expect_status(component + " private_key_jwt token", status, 200)
            claims = self._jwt_claims(response["access_token"])
            assert (
                response["token_type"] == "Bearer"
                and 1 <= response["expires_in"] <= 180
            )
            assert claims["sub"] == claims["principal_id"] == identity["principalId"]
            assert (
                claims["client_id"] == identity["clientId"]
                and claims["principal_kind"] == "WORKLOAD"
            )
            assert claims["iss"] == self.authn_issuer and claims["scope"] == "api"
            expected_audience = (
                "unrelated-api"
                if component == "audience-probe"
                else "customer-growth-analysis-platform"
            )
            assert claims["aud"] == expected_audience
            assert (
                claims["amr"] == ["private_key_jwt"]
                and claims["authguard_group_ids"] == []
            )
            assert 0 < claims["exp"] - claims["iat"] <= 180
            assert not {
                "password",
                "client_secret",
                "client_assertion",
                "allow_resource_urns",
                "deny_resource_urns",
            }.intersection(claims)
            assert (
                "no-store" in headers.get("Cache-Control", "")
                and "Set-Cookie" not in headers
            )
            self.tokens[component] = response["access_token"]
        identity = self.workload_credentials()["go-sqlx"]
        assertion = self.assertion(identity)
        assert self.token(port, identity, assertion=assertion)[0] == 200
        assert self.token(port, identity, assertion=assertion)[0] == 401
        for overrides in (
            {"sub": "different-service"},
            {"aud": "unrelated-audience"},
            {"exp": int(time.time()) - 1},
            {"iat": int(time.time()) + 300},
        ):
            assert (
                self.token(
                    port, identity, assertion=self.assertion(identity, **overrides)
                )[0]
                == 401
            )
        assert self.token(port, identity, client_secret="untrusted")[0] in (400, 401)
        assert self.token(port, identity, scope="notifications.admin")[0] == 400
        assert self.token(port, identity, grant_type="password")[0] == 400

    def verify_api_permission(self, port):
        before = self.deliveries()
        run_id = self.postgres_scalar("SELECT uuidv7();")
        status, body = self._http(
            port,
            self.notification_host,
            self.notification_path,
            method="POST",
            headers={"Authorization": "Bearer " + self.tokens["go-sqlx"]},
            json_body={
                "jobRunId": run_id,
                "growthRate": 0.25,
                "principalId": self.user.principal_id,
                "action": "forged-action",
            },
        )
        self._expect_status("SA API-only permission through Envoy/PDP", status, 201)
        receipt = json.loads(body)
        assert (
            receipt["principalId"]
            == self.workload_credentials()["go-sqlx"]["principalId"]
        )
        assert (
            receipt["action"] == self.notification_action
            and receipt["deliveryId"] == run_id
        )
        after = self.deliveries()
        assert after["arrivals"] == before["arrivals"] + 1
        assert len(after["deliveries"]) == len(before["deliveries"]) + 1

    def verify_business_jobs(self, port):
        initial = self.deliveries()
        run_ids = []
        for component, host in E2EOtherDefinitions.WORKLOAD_HOSTS.items():
            component_runs = []
            for _ in range(2):
                run_id = self.postgres_scalar("SELECT uuidv7();")
                status, body = self._http(
                    port,
                    host,
                    "/customer-growth/jobs/analysis/execute",
                    method="POST",
                    headers={"Authorization": "Bearer " + self.user.access_token},
                    json_body={"jobRunId": run_id},
                )
                self._expect_status(
                    component + " analysis -> SA notification", status, 200
                )
                receipt = json.loads(body)
                assert (
                    receipt["principalId"]
                    == self.workload_credentials()[component]["principalId"]
                )
                assert (
                    receipt["deliveryId"] == run_id
                    and receipt["component"] == component
                )
                run_ids.append(run_id)
                component_runs.append(run_id)
            logs = self.infrastructure.service_logs(self.workload_service(component))
            assert "customer_growth.analysis.completed" in logs
            assert all(run_id in logs for run_id in component_runs), (
                component + ": missing job completion logs"
            )
        final = self.deliveries()
        assert final["arrivals"] - initial["arrivals"] == 10
        delivered = [
            item for item in final["deliveries"] if item["jobRunId"] in run_ids
        ]
        assert len(delivered) == 10 and all(
            item["growthRate"] == 0.25 for item in delivered
        )
        # Two calls per service exercise the same long-lived SDK cache, rather than creating a client per job.
        self.context.state["workload_deliveries"] = delivered

    def verify_denials(self, port):
        identity = self.workload_credentials()["go-sqlx"]
        status, response, _ = self.token(port, identity, scope="")
        assert status == 200 and "scope" not in self._jwt_claims(
            response["access_token"]
        )
        expired = self.tokens["expiry-probe"]
        # Envoy permits 60 seconds of JWT clock skew by default. Keep its real policy intact.
        deadline = self._jwt_claims(expired)["exp"] + 62
        while time.time() <= deadline:
            time.sleep(0.2)
        valid = self.tokens["go-sqlx"]
        parts = valid.split(".")
        parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        attempts = [
            ("missing", None, 401),
            ("tampered", ".".join(parts), 401),
            ("expired", expired, 401),
            ("audience", self.tokens["audience-probe"], 403),
            ("scope", response["access_token"], 403),
            ("ungranted", self.tokens["unprivileged-probe"], 403),
            ("USER kind despite bound role", self.user.access_token, 403),
        ]
        before = self.deliveries()
        for label, token, expected in attempts:
            headers = {"Authorization": "Bearer " + token} if token else {}
            status, _ = self._http(
                port,
                self.notification_host,
                self.notification_path,
                method="POST",
                headers=headers,
                json_body={"jobRunId": "must-not-arrive", "growthRate": 0.25},
            )
            self._expect_status(label + " notification denial", status, expected)
        principal_id = identity["principalId"]
        with self._forward_service(
            self.authguard_authz_service, 9090
        ) as management_port:
            try:
                status, _ = self._api_http(
                    management_port,
                    "/api/v1/principals/" + principal_id,
                    method="PATCH",
                    json_body={"status": "DISABLED"},
                )
                self._expect_status(
                    "disable SA through the real management API", status, 200
                )
                assert self.token(port, identity)[0] == 400
                status, _ = self._http(
                    port,
                    self.notification_host,
                    self.notification_path,
                    method="POST",
                    headers={"Authorization": "Bearer " + valid},
                    json_body={
                        "jobRunId": "disabled-must-not-arrive",
                        "growthRate": 0.25,
                    },
                )
                self._expect_status("already-issued token of disabled SA", status, 403)
            finally:
                status, _ = self._api_http(
                    management_port,
                    "/api/v1/principals/" + principal_id,
                    method="PATCH",
                    json_body={"status": "ACTIVE"},
                )
                self._expect_status("restore SA after revocation probe", status, 200)
        assert self.token(port, identity)[0] == 200
        assert (
            self.postgres_scalar(
                f"SELECT count(*) FROM iam_credential WHERE principal_id='{principal_id}';"
            )
            == "0"
        )
        after = self.deliveries()
        assert (
            before == after
        ), "Denied requests must never reach the notification handler"
        self.details.append(
            "All token/permission denials and live SA disablement left both business arrivals and delivery ledger unchanged."
        )
        self.verify_api_permission(port)
