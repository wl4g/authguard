"""Real workload private_key_jwt -> Envoy/PDP -> API-only notification flow."""
from __future__ import annotations

import json
import time
from cryptography.hazmat.primitives import serialization
from util.constant import E2EOtherDefinitions
from verifier.authn.authn_protocol import AuthenticatedLogin, AuthnProtocolVerifier
from verifier.authn.standalone.workload_identity import WorkloadIdentityProof


class E2ES24WorkloadSaLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "24"
    title = (
        "Workload SA: OIDC authentication and analysis-to-notification authorization"
    )
    notification_host = "e2e-authguard-notification.customer-growth.local"
    notification_path = "/notifications/customer-growth"
    notification_action = "customer-growth.notification.send"
    project = "workload-sa-contract"
    analysis_action = "customer-growth.analysis.execute"
    analysis_path = "/customer-growth/jobs/analysis/execute"

    def verifier(self, context):
        return self.execute(self._run)

    def assertion(self, identity, **overrides):
        key = serialization.load_pem_private_key(identity["keyFile"].read_bytes(), password=None)
        return WorkloadIdentityProof.assertion(key, identity["clientId"], identity["keyId"],
                                               self.authn_issuer + "/auth/oidc/token", **overrides)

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
        operations = (
            (self.notification_action, self.project, "notification", self.notification_path),
            (
                self.analysis_action,
                "example-corp",
                "customer-growth",
                self.analysis_path,
            ),
        )
        with self._forward_service(self.authguard_authz_service, 9090) as port:
            assert self.postgres_scalar(
                f"SELECT count(*) FROM iam_project WHERE name = '{self.project}'"
            ) == "0"
            status, body = self._api_http(
                port,
                f"/api/v1/projects/{self.project}",
                method="PUT",
                json_body={
                    "display_name": "Workload service-account contract",
                    "boundaries": [{"partition": "global", "service": "notification",
                                    "hosts": [self.notification_host]}],
                },
            )
            self._expect_status("register the workload test boundaries", status, 204)
            self.created_project = True
            policies = [
                {
                    "scope": scope,
                    "method": "POST",
                    "urn": f"urn:iam:global:{service}:global:{project}:{path.lstrip('/')}",
                }
                for scope, project, service, path in operations
            ]
            policies[0]["statements"] = [{
                "effect": "ALLOW",
                "conditions": {"subject": {"claims": {"principal_kind": "WORKLOAD", "scope": "api"}}},
            }]
            status, body = self._api_http(
                port, "/api/v1/policy", method="PUT", json_body={"policies": policies},
            )
            self._expect_status("publish the API-only policies", status, 200)
            status, body = self._api_http(port, "/api/v1/policy?published=true")
            self._expect_status("read pinned policy IDs", status, 200)
            ids = {
                item["scope"]: item["id"]
                for item in json.loads(body)["policies"]
                if item["urn"] in {policy["urn"] for policy in policies}
            }
            workload_principals = [
                identity["principalId"]
                for component, identity in self.workload_credentials().items()
                if component != "unprivileged-probe"
            ]
            # The USER also receives the notification role. Its verified kind must
            # still fail the policy condition at the gateway.
            for scope, project, principals in (
                (self.notification_action, self.project, workload_principals + [user.principal_id]),
                (self.analysis_action, "example-corp", [user.principal_id]),
            ):
                status, body = self._api_http(
                    port, "/api/v1/roles", method="POST",
                    json_body={"name": scope, "project": project, "policy_ids": [ids[scope]]},
                )
                self._expect_status(f"publish role {scope}", status, 201)
                role_id = json.loads(body)["id"]
                for principal in principals:
                    status, body = self._api_http(
                        port, "/api/v1/role-bindings", method="POST",
                        json_body={"principal_id": principal, "project": project, "role_id": role_id},
                    )
                    self._expect_status(f"bind the published role {scope}", status, 201)

    def _run(self):
        self.created_project = False
        try:
            self.verify_workload_login()
        finally:
            if self.created_project:
                project = f"(SELECT id FROM iam_project WHERE name = '{self.project}')"
                roles = (
                    "(SELECT id FROM iam_authz_role WHERE "
                    f"(project_id = {project} AND name = '{self.notification_action}') "
                    f"OR (project_id = (SELECT id FROM iam_project WHERE name = 'example-corp') "
                    f"AND name = '{self.analysis_action}'))"
                )
                self.postgresql_query(
                    "BEGIN; "
                    f"DELETE FROM iam_authz_binding WHERE role_id IN {roles}; "
                    f"DELETE FROM iam_authz_role_policy WHERE role_id IN {roles}; "
                    f"DELETE FROM iam_authz_role WHERE id IN {roles}; "
                    f"DELETE FROM iam_authz_policy WHERE project_id = {project} "
                    f"OR (project_id = (SELECT id FROM iam_project WHERE name = 'example-corp') "
                    f"AND scope = '{self.analysis_action}'); "
                    f"DELETE FROM iam_project WHERE id = {project}; "
                    "COMMIT;"
                )

    def verify_workload_login(self):
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            primary = self.context.state["standalone"]
            self.user = AuthenticatedLogin(
                primary.access_token, primary.principal_id,
                self._jwt_claims(primary.access_token), {},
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
            self.verify_denials,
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
        for overrides in WorkloadIdentityProof.invalid_claims():
            assert self.token(port, identity, assertion=self.assertion(identity, **overrides))[0] == 401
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
                    self.analysis_path,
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

    def verify_denials(self):
        identity = self.workload_credentials()["go-sqlx"]
        gateway = self._envoy_proxy_service()
        with self._forward_service(gateway, 8082) as port:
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
            with self._forward_service(gateway, 8082) as port:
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
                with self._forward_service(gateway, 8082) as port:
                    assert self.token(port, identity)[0] == 400
                with self._forward_service(gateway, 8082) as port:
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
        with self._forward_service(gateway, 8082) as port:
            assert self.token(port, identity)[0] == 200
        assert (
            self.postgres_scalar(
                f"SELECT count(*) FROM iam_authn_credential WHERE principal_id='{principal_id}';"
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
        with self._forward_service(gateway, 8082) as port:
            self.verify_api_permission(port)
