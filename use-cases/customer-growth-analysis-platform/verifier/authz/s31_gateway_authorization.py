"""AuthZ s31: verify user/workload access through Envoy, AuthZ, and Biz."""

from __future__ import annotations
from contextlib import ExitStack, contextmanager
from util.postgres import E2EPostgresChecker
from util.images import E2EImagesDefinitions
from util.constant import E2EOtherDefinitions
import json
import base64
import time
import sqlite3
from urllib import error, parse, request
import httpx
from verifier.context import VerificationContext, VerificationResult, BaseVerifier
from verifier.otel.otel_contract import (
    E2ETrace,
    AuthorizationJaegerTraceVerifier,
    OidcJaegerTraceVerifier,
)

RETENTION = E2EOtherDefinitions.RETENTION_JOBS
FORECAST = E2EOtherDefinitions.FORECAST_JOBS

ROW_ACCESS_ORACLE = {
    "01a23497-772c-7114-aeb7-f240899f2874": frozenset({1, 2, 3, 6}),
    "01a23497-772c-79e7-82d6-88ab824493bb": frozenset({1, 3, 6}),
    "01a23497-772c-7007-8c90-fc7bfb27e3b2": frozenset(),
    "01a23497-772c-7dd0-a2a5-12f6db3daf22": frozenset({1, 2, 6}),
}


class E2ES31GatewayAuthorizationVerifier(BaseVerifier):
    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    scenario_id = "31"
    title = "AuthZ: OIDC user/workload, Envoy, PDP, and business CRUD"

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(
            lambda: self.verify_gateway_authorization(ROW_ACCESS_ORACLE)
        )

    def verify_gateway_authorization(
        self, row_access_oracle: dict[str, frozenset[int]]
    ) -> None:
        """Verify pre-authorized user/workload requests through Envoy and AuthZ."""
        seeded_job_ids = self.step(
            "compare all five deployed PostgreSQL test data with init.sql",
            self._verify_deployed_business_rows,
        )

        def issue_external_tokens() -> tuple[str, str, str]:
            with self._forward_service(self.keycloak_service, 8080) as keycloak_port:
                return (
                    self._password_token(
                        keycloak_port, "direct-reader", "direct-reader-password"
                    ),
                    self._password_token(
                        keycloak_port, "token-editor", "token-editor-password"
                    ),
                    self._password_token(
                        keycloak_port, "no-data-reader", "no-data-reader-password"
                    ),
                )

        (
            direct_external_token,
            editor_external_token,
            no_data_external_token,
        ) = self.step(
            "issue three real Keycloak OIDC user tokens", issue_external_tokens
        )
        envoy_service = self._envoy_proxy_service()

        def canonicalize_tokens() -> tuple[str, str, str, E2ETrace]:
            with self._forward_service(envoy_service, 8082) as authn_gateway_port:
                oidc_trace = E2ETrace("customer-growth.authentication.oidc.e2e")
                oidc_span = oidc_trace.start_client("envoy.authn.oidc")
                direct_token = self._canonicalize_token(
                    authn_gateway_port,
                    direct_external_token,
                    "USER",
                    headers={
                        "traceparent": oidc_span.traceparent,
                        "x-request-id": oidc_trace.request_id,
                    },
                )
                oidc_span.finish()
                oidc_trace.finish()
                return (
                    direct_token,
                    self._canonicalize_token(
                        authn_gateway_port, editor_external_token, "USER"
                    ),
                    self._canonicalize_token(
                        authn_gateway_port, no_data_external_token, "USER"
                    ),
                    oidc_trace,
                )

        direct_token, editor_token, no_data_token, oidc_trace = self.step(
            "normalize external identities into canonical AuthN tokens",
            canonicalize_tokens,
        )

        def verify_oidc_trace() -> None:
            self._export_verifier_trace(oidc_trace)
            with self._forward_service(self.jaeger_service, 16686) as query_port:
                verifier = OidcJaegerTraceVerifier(
                    "01a23497-772c-7114-aeb7-f240899f2874"
                )
                payload = self._jaeger_query(query_port).wait_for_trace(
                    oidc_trace, verifier
                )
            verifier.verify(payload, oidc_trace)
            self.details.append(
                "Jaeger verified Keycloak OIDC token normalization through Envoy/AuthN to canonical 01a23497-772c-7114-aeb7-f240899f2874"
            )

        self.step("query the persisted OIDC normalization trace", verify_oidc_trace)
        for token, principal_id in (
            (direct_token, "01a23497-772c-7114-aeb7-f240899f2874"),
            (editor_token, "01a23497-772c-79e7-82d6-88ab824493bb"),
            (no_data_token, "01a23497-772c-7007-8c90-fc7bfb27e3b2"),
        ):
            if self._jwt_claims(token).get("principal_id") != principal_id:
                raise RuntimeError(
                    f"AuthN canonical token did not contain {principal_id!r}"
                )
        with self._forward_service(envoy_service, 8082) as gateway_port:
            self.step(
                "prove Envoy jwt_authn rejects tampering before ext_authz",
                lambda: self._verify_jwt_gate_precedes_ext_auth(
                    gateway_port,
                    next(iter(E2EOtherDefinitions.WORKLOAD_HOSTS.values())),
                    direct_token,
                ),
            )
        for component, host in E2EOtherDefinitions.WORKLOAD_HOSTS.items():
            with self._forward_service(envoy_service, 8082) as gateway_port:
                self.step(
                    f"{component}: verify CRUD, list scope, and 3×6 user row matrix",
                    lambda component=component, host=host: self._verify_workload_contract(
                        gateway_port,
                        component,
                        host,
                        direct_token,
                        editor_token,
                        no_data_token,
                        seeded_job_ids,
                        row_access_oracle,
                    ),
                )
                self.step(
                    f"{component}: query Envoy/AuthZ/Biz distributed trace",
                    lambda component=component, host=host: self._verify_distributed_trace(
                        gateway_port, component, host, direct_token
                    ),
                )
        self.step(
            "verify create is denied by AuthZ for every Biz service",
            lambda: self._verify_create_denied_by_authz(direct_token),
        )
        with self._forward_service(envoy_service, 8082) as gateway_port:
            self.step(
                "verify workload client_credentials and 1×6 row matrix",
                lambda: self._verify_workload_client_credentials(
                    gateway_port, seeded_job_ids, row_access_oracle
                ),
            )
        with self._forward_service(envoy_service, 8082) as gateway_port:
            self.step(
                "verify Authguard-origin re-signed JWT boundary",
                lambda: self._verify_resign_token_boundary(gateway_port, direct_token),
            )
            self.step(
                "verify route matcher fail-closed denials",
                self._verify_route_matcher_denials,
            )
        self.step(
            "prove CRUD and denied requests left all seed rows unchanged",
            self._verify_deployed_business_rows,
        )
        self.step(
            "verify business schemas, tables and cross-schema isolation",
            self._verify_business_schema_isolation,
        )

    def _verify_workload_contract(
        self,
        gateway_port: int,
        component: str,
        host: str,
        direct_token: str,
        editor_token: str,
        no_data_token: str,
        seeded_job_ids: frozenset[int],
        row_access_oracle: dict[str, frozenset[int]],
    ) -> None:
        label = component
        status, _ = self._http(gateway_port, host, RETENTION)
        self._expect_status(f"{label}: missing JWT", status, 401)
        tokens = {
            "01a23497-772c-7114-aeb7-f240899f2874": direct_token,
            "01a23497-772c-79e7-82d6-88ab824493bb": editor_token,
            "01a23497-772c-7007-8c90-fc7bfb27e3b2": no_data_token,
        }
        self._verify_project_collections(gateway_port, host, tokens, row_access_oracle)
        self._verify_list_filters(host, component, tokens, row_access_oracle)
        self._verify_row_access_matrix(
            gateway_port,
            host,
            label,
            seeded_job_ids,
            row_access_oracle,
            {
                "01a23497-772c-7114-aeb7-f240899f2874": direct_token,
                "01a23497-772c-79e7-82d6-88ab824493bb": editor_token,
                "01a23497-772c-7007-8c90-fc7bfb27e3b2": no_data_token,
            },
        )
        status, _ = self._http(
            gateway_port,
            host,
            RETENTION + "/vip-retention-risk-audit",
            headers={"Authorization": f"Bearer {editor_token}"},
        )
        self._expect_status(f"{label}: explicit URN deny", status, 403)
        status, _ = self._http(
            gateway_port,
            host,
            self.seeded_paths[4],
            headers={
                "Authorization": f"Bearer {direct_token}",
                "x-authguard-context": "forged-client-context",
            },
        )
        self._expect_status(f"{label}: forged context is removed", status, 403)
        with self._job_requests(host) as request_job:
            self._verify_job_writes(request_job, component, direct_token, editor_token)

    @contextmanager
    def _job_requests(self, host):
        gateway = self._envoy_proxy_service()
        with ExitStack() as forwards:
            port = forwards.enter_context(self._forward_service(gateway, 8082))

            def send(path, **options):
                nonlocal port
                try:
                    return self._http(port, host, path, **options)
                except error.URLError as failure:
                    if not isinstance(failure.__cause__, httpx.ConnectError):
                        raise
                # A failed connection did not send the request.
                forwards.close()
                port = forwards.enter_context(self._forward_service(gateway, 8082))
                return self._http(port, host, path, **options)

            yield send

    def _verify_job_writes(self, request_job, component, direct_token, editor_token):
        label = component
        created = {
            "id": 101,
            "region": "global",
            "tenant_id": "example-corp",
            "workspace_id": "customer-insights",
            "project_id": "retention-analytics",
            "job_id": "monthly-retention-review",
            "display_name": "Retention review'); DROP TABLE e2e_authguard_customer_growth_jobs; -- ? % :name",
            "status": "READY",
            "owner_user_id": "owner' OR '1'='1' --",
        }
        other_project = "lifetime-value-forecasting"
        other_path = RETENTION.replace(
            "/project/retention-analytics/", f"/project/{other_project}/"
        )
        other_job = {**created, "project_id": other_project}
        for reason, path, payload in (
            ("other project", other_path, other_job),
            ("mismatched project in body", RETENTION, other_job),
            (
                "mismatched workspace in body",
                RETENTION,
                {**created, "workspace_id": "other-workspace"},
            ),
            ("unscoped create path", "/customer-growth/jobs", created),
        ):
            status, _ = request_job(
                path,
                method="POST",
                headers={"Authorization": f"Bearer {editor_token}"},
                json_body=payload,
            )
            self._expect_status(f"{label}: {reason} denied", status, 403)
        status, _ = request_job(
            RETENTION,
            method="POST",
            headers={"Authorization": f"Bearer {editor_token}"},
            json_body={**created, "job_id": "folder/job"},
        )
        self._expect_status(f"{label}: non-canonical job key denied", status, 400)
        self._verify_persisted_job(component, created["id"], None)
        status, body = request_job(
            RETENTION,
            method="POST",
            headers={"Authorization": f"Bearer {editor_token}"},
            json_body=created,
        )
        self._expect_status(f"{label}: authorized create", status, 200)
        if json.loads(body) != created:
            raise RuntimeError(
                f"{label}: create response does not preserve the snake_case JSON fields"
            )
        self._verify_persisted_job(component, created["id"], created)
        status, body = request_job(
            RETENTION + "/" + created["job_id"],
            method="PUT",
            headers={"Authorization": f"Bearer {editor_token}"},
            json_body={
                "display_name": "Review v2', status='HACKED' WHERE 1=1; -- ? %",
                "status": "PAUSED",
                "owner_user_id": "owner\\' UNION SELECT --",
            },
        )
        self._expect_status(f"{label}: authorized update", status, 200)
        updated = {
            **created,
            "display_name": "Review v2', status='HACKED' WHERE 1=1; -- ? %",
            "status": "PAUSED",
            "owner_user_id": "owner\\' UNION SELECT --",
        }
        if json.loads(body) != updated:
            raise RuntimeError(
                f"{label}: update response does not preserve all JSON fields"
            )
        self._verify_persisted_job(component, created["id"], updated)
        status, body = request_job(
            RETENTION + "?"
            + parse.urlencode({"owner_user_id": updated["owner_user_id"]}),
            headers={"Authorization": f"Bearer {editor_token}"},
        )
        self._expect_status(
            f"{label}: SQL-looking value is queried as literal data", status, 200
        )
        self._expect_job_ids(
            f"{label}: exact bound value round trip", body, [created["id"]]
        )
        status, _ = request_job(
            RETENTION + "/" + created["job_id"],
            method="DELETE",
            headers={"Authorization": f"Bearer {editor_token}"},
        )
        self._expect_status(f"{label}: authorized delete", status, 204)
        self._verify_persisted_job(component, created["id"], None)
        status, _ = request_job(
            RETENTION + "/" + created["job_id"],
            headers={"Authorization": f"Bearer {editor_token}"},
        )
        self._expect_status(f"{label}: deleted row stays absent", status, 404)
        status, _ = request_job(
            RETENTION + "/daily-churn-risk-score",
            method="PATCH",
            headers={"Authorization": f"Bearer {direct_token}"},
        )
        self._expect_status(f"{label}: unmapped method is route-denied", status, 403)
        status, _ = request_job(
            "/customer-growth/not-mapped",
            headers={"Authorization": f"Bearer {direct_token}"},
        )
        self._expect_status(
            f"{label}: unmapped path is gateway route-not-found", status, 404
        )
        status, _ = request_job(
            RETENTION + "/daily-churn-risk-score",
            method="PUT",
            headers={"Authorization": f"Bearer {direct_token}"},
            json_body={
                "display_name": "forbidden update",
                "status": "FAILED",
                "owner_user_id": "direct-reader",
            },
        )
        self._expect_status(f"{label}: read-only update is forbidden", status, 403)
        status, body = request_job(
            RETENTION + "/daily-churn-risk-score",
            headers={"Authorization": f"Bearer {editor_token}"},
        )
        self._expect_status(f"{label}: rejected update preserves row", status, 200)
        if json.loads(body)["status"] != "READY":
            raise RuntimeError(f"{label}: rejected update changed the database")
        status, _ = request_job(
            RETENTION + "/daily-churn-risk-score",
            method="DELETE",
            headers={"Authorization": f"Bearer {direct_token}"},
        )
        self._expect_status(f"{label}: read-only delete is forbidden", status, 403)
        status, _ = request_job(
            RETENTION + "/daily-churn-risk-score",
            headers={"Authorization": f"Bearer {editor_token}"},
        )
        self._expect_status(f"{label}: rejected delete preserves row", status, 200)

    def _verify_project_collections(self, port, host, tokens, oracle):
        projects = {RETENTION: {1, 2, 6}, FORECAST: {3}}
        for principal, token in tokens.items():
            visible = set()
            for path, project_rows in projects.items():
                expected = project_rows & oracle[principal]
                status, body = self._http(
                    port, host, path, headers={"Authorization": f"Bearer {token}"}
                )
                if not expected:
                    self._expect_status("project list requires an active binding", status, 403)
                    continue
                self._expect_status("authorized project list", status, 200)
                self._expect_job_ids("project list rows", body, sorted(expected))
                visible.update(row["id"] for row in json.loads(body))
            assert visible == oracle[principal], (principal, visible)
        campaign = E2EOtherDefinitions.JOB_PROJECT_PATH.format(
            project="campaign-attribution"
        ).replace("/customer-insights/", "/campaign-analytics/")
        for path in (campaign, "/customer-growth/jobs"):
            status, _ = self._http(
                port, host, path,
                headers={"Authorization": f"Bearer {tokens['01a23497-772c-7114-aeb7-f240899f2874']}"},
            )
            self._expect_status("ungranted or unscoped collection is rejected", status, 403)

    def _verify_list_filters(
        self,
        host: str,
        component: str,
        tokens: dict[str, str],
        oracle: dict[str, frozenset[int]],
    ) -> None:
        """Check business query parameters against independent seed-row expectations."""
        criteria = (
            {"workspace_id": "customer-insights"},
            {"project_id": "retention-analytics"},
            {"workspace_id": "campaign-analytics"},
            {"project_id": "lifetime-value-forecasting"},
            {"status": "READY"},
            {"owner_user_id": "growth-analyst"},
            {
                "workspace_id": "customer-insights",
                "project_id": "retention-analytics",
                "status": "PAUSED",
                "owner_user_id": "growth-analyst",
            },
        )
        # Each field remains a bound value within an authorized collection.
        criteria += tuple(
            {field: payload}
            for field in ("workspace_id", "project_id", "status", "owner_user_id")
            for payload in (
                "x' OR '1'='1' --",
                "x'); DROP TABLE e2e_authguard_customer_growth_jobs; --",
                "? % :name \\' \" UNION SELECT --",
            )
        )
        with sqlite3.connect(":memory:") as database:
            database.executescript(
                E2EOtherDefinitions.AUTHGUARD_INIT_SQL_PATH.read_text()
            )
            for principal, token in tokens.items():
                if not oracle[principal]:
                    continue
                with self._forward_service(self._envoy_proxy_service(), 8082) as gateway_port:
                    for filters in criteria:
                        where = " AND ".join(f"{field} = ?" for field in filters)
                        matching = {
                            row[0]
                            for row in database.execute(
                                f"SELECT id FROM e2e_authguard_customer_growth_jobs WHERE {where}",
                                tuple(filters.values()),
                            )
                        }
                        status, body = self._http(
                            gateway_port,
                            host,
                            RETENTION + "?" + parse.urlencode(filters),
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        label = f"{component}: {principal} query {parse.urlencode(filters)}"
                        self._expect_status(label, status, 200)
                        self._expect_job_ids(
                            label, body, sorted(matching & oracle[principal] & {1, 2, 6})
                        )

    def _verify_persisted_job(
        self, component: str, job_id: int, expected: dict | None
    ) -> None:
        """Validate each successful write in its real PostgreSQL schema."""
        if component not in E2EImagesDefinitions.WORKLOADS:
            raise ValueError(f"unknown workload {component}")
        schema = f"e2e_authguard_customer_growth_{component.replace('-', '_')}"
        query = (
            "SELECT COALESCE(json_agg(row_to_json(job)), '[]'::json)::text FROM "
            f"(SELECT * FROM {schema}.e2e_authguard_customer_growth_jobs WHERE id={int(job_id)}) AS job"
        )
        actual = json.loads(self.infrastructure.postgresql_query(query))
        if actual != ([] if expected is None else [expected]):
            raise RuntimeError(
                f"{component}: PostgreSQL row {job_id} does not match the successful HTTP write"
            )

    def _verify_create_denied_by_authz(self, read_token: str) -> None:
        """Prove every forbidden create terminates at AuthZ, before Biz persistence."""
        payload = {
            "id": 102,
            "region": "global",
            "tenant_id": "example-corp",
            "workspace_id": "customer-insights",
            "project_id": "retention-analytics",
            "job_id": "forbidden-create",
            "display_name": "Must not be created",
            "status": "READY",
            "owner_user_id": "direct-reader",
        }
        gateway = self._envoy_proxy_service()
        with self._forward_envoy_admin() as envoy_admin_port:
            before_envoy = self._envoy_auth_counters(envoy_admin_port)
            before_checks = self._authorization_check_count()
            before_denied = sum(self._authorization_denied_reasons().values())
            for component, host in E2EOtherDefinitions.WORKLOAD_HOSTS.items():
                with self._forward_service(gateway, 8082) as port:
                    status, _ = self._http(
                        port,
                        host,
                        RETENTION,
                        method="POST",
                        headers={"Authorization": f"Bearer {read_token}"},
                        json_body=payload,
                    )
                self._expect_status(f"{component}: create denied by AuthZ", status, 403)
            after_envoy = self._envoy_auth_counters(envoy_admin_port)
        if self._authorization_check_count() - before_checks != len(
            E2EOtherDefinitions.WORKLOAD_HOSTS
        ):
            raise RuntimeError(
                "forbidden creates did not map one-to-one to AuthZ Check calls"
            )
        self._expect_counter_delta(
            "forbidden create Envoy ext_authz.denied",
            before_envoy,
            after_envoy,
            "ext_auth_denied",
            len(E2EOtherDefinitions.WORKLOAD_HOSTS),
        )
        if sum(self._authorization_denied_reasons().values()) - before_denied != len(
            E2EOtherDefinitions.WORKLOAD_HOSTS
        ):
            raise RuntimeError(
                "AuthZ denial metrics did not record every forbidden create"
            )
        for component in E2EOtherDefinitions.WORKLOAD_HOSTS:
            self._verify_persisted_job(component, payload["id"], None)

    def _verify_jwt_gate_precedes_ext_auth(
        self, gateway_port: int, host: str, valid_token: str
    ) -> None:
        with self._forward_envoy_admin() as envoy_admin_port:
            before_envoy = self._envoy_auth_counters(envoy_admin_port)
            before_check = self._authorization_check_count()
            status, _ = self._http(
                gateway_port,
                host,
                RETENTION,
                headers={
                    "Authorization": f"Bearer {self._tamper_jwt_signature(valid_token)}"
                },
            )
            self._expect_status("tampered AuthN JWT rejected by Envoy", status, 401)
            after_invalid_envoy = self._envoy_auth_counters(envoy_admin_port)
            after_invalid_check = self._authorization_check_count()
            if after_invalid_check != before_check:
                raise RuntimeError(
                    "tampered JWT reached Authguard Check; Envoy JWT verification did not run first"
                )
            self._expect_counter_delta(
                "tampered JWT Envoy jwt_authn.denied",
                before_envoy,
                after_invalid_envoy,
                "jwt_denied",
                1,
            )
            for counter in ("ext_auth_ok", "ext_auth_denied", "ext_auth_error"):
                self._expect_counter_delta(
                    f"tampered JWT Envoy {counter}",
                    before_envoy,
                    after_invalid_envoy,
                    counter,
                    0,
                )
            status, _ = self._http(
                gateway_port,
                host,
                RETENTION,
                headers={"Authorization": f"Bearer {valid_token}"},
            )
            self._expect_status(
                "valid AuthN JWT passed Envoy and ext_auth", status, 200
            )
            after_valid_envoy = self._envoy_auth_counters(envoy_admin_port)
            after_valid_check = self._authorization_check_count()
            if after_valid_check != after_invalid_check + 1:
                raise RuntimeError(
                    f"valid JWT did not produce exactly one Authguard Authorization/Check call: before={after_invalid_check}, after={after_valid_check}"
                )
            self._expect_counter_delta(
                "valid JWT Envoy jwt_authn.allowed",
                after_invalid_envoy,
                after_valid_envoy,
                "jwt_allowed",
                1,
            )
            self._expect_counter_delta(
                "valid JWT Envoy ext_authz.ok",
                after_invalid_envoy,
                after_valid_envoy,
                "ext_auth_ok",
                1,
            )
            for counter in ("ext_auth_denied", "ext_auth_error"):
                self._expect_counter_delta(
                    f"valid JWT Envoy {counter}",
                    after_invalid_envoy,
                    after_valid_envoy,
                    counter,
                    0,
                )
        self.details.append(
            "tampered JWT caused zero Authguard Check calls; valid AuthN JWT caused exactly one envoy.service.auth.v3.Authorization/Check call"
        )

    def _verify_workload_client_credentials(
        self,
        authn_gateway_port: int,
        seeded_job_ids: frozenset[int],
        row_access_oracle: dict[str, frozenset[int]],
    ) -> None:
        """A pre-provisioned business SA authenticates to the native OIDC token endpoint
        with private_key_jwt; all five stacks consume its canonical WORKLOAD identity.
        """
        workload_token = self._workload_access_token(authn_gateway_port)
        claims = self._jwt_claims(workload_token)
        audience = claims.get("aud")
        audiences = {audience} if isinstance(audience, str) else set(audience or [])
        if "customer-growth-analysis-platform" not in audiences:
            raise RuntimeError(
                f"workload client_credentials token lacks the customer-growth-analysis-platform audience: {audience!r}"
            )
        if claims.get("principal_id") != "01a23497-772c-7dd0-a2a5-12f6db3daf22":
            raise RuntimeError("workload token lacks its canonical principal_id claim")
        if claims.get("principal_kind") != "WORKLOAD":
            raise RuntimeError("workload token lacks the WORKLOAD principal_kind claim")
        if claims.get("tenant_id") != "example-corp":
            raise RuntimeError("workload token lacks its trusted tenant_id claim")
        forbidden = {
            "id": 103,
            "region": "global",
            "tenant_id": "example-corp",
            "workspace_id": "customer-insights",
            "project_id": "retention-analytics",
            "job_id": "workload-forbidden-create",
            "display_name": "Must not be created",
            "status": "READY",
            "owner_user_id": "growth-job-runner",
        }
        for component, host in E2EOtherDefinitions.WORKLOAD_HOSTS.items():
            with self._forward_service(self._envoy_proxy_service(), 8082) as gateway_port:
                status, body = self._http(
                    gateway_port,
                    host,
                    RETENTION,
                    headers={"Authorization": f"Bearer {workload_token}"},
                )
                self._expect_status(f"{component}: workload read action", status, 200)
                self._expect_job_ids(
                    f"{component}: workload data scope",
                    body,
                    list(row_access_oracle["01a23497-772c-7dd0-a2a5-12f6db3daf22"]),
                )
                status, _ = self._http(
                    gateway_port, host, FORECAST,
                    headers={"Authorization": f"Bearer {workload_token}"},
                )
                self._expect_status(f"{component}: workload cannot list the other project", status, 403)
                self._verify_row_access_matrix(
                    gateway_port,
                    host,
                    component,
                    seeded_job_ids,
                    row_access_oracle,
                    {"01a23497-772c-7dd0-a2a5-12f6db3daf22": workload_token},
                )
                status, _ = self._http(
                    gateway_port,
                    host,
                    RETENTION,
                    method="POST",
                    headers={"Authorization": f"Bearer {workload_token}"},
                    json_body=forbidden,
                )
                self._expect_status(
                    f"{component}: workload without create action is rejected by AuthZ",
                    status,
                    403,
                )
            with self._forward_service(self._envoy_proxy_service(), 8082) as gateway_port:
                status, body = self._http(
                    gateway_port, host, RETENTION,
                    headers={"Authorization": f"Bearer {workload_token}"},
                )
                self._expect_status(f"{component}: authorized read after denied write", status, 200)
                self._expect_job_ids(
                    f"{component}: denied write preserved workload scope", body,
                    list(row_access_oracle["01a23497-772c-7dd0-a2a5-12f6db3daf22"]),
                )
        self.details.append(
            "pre-authorized biz SA private_key_jwt entered the native OIDC token endpoint, then all five services enforced its read scope and AuthZ denied create"
        )

    def _canonicalize_token(
        self,
        authn_gateway_port: int,
        external_token: str,
        kind: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> str:
        payload = json.dumps(
            {"subjectToken": external_token, "kind": kind}, separators=(",", ":")
        ).encode()
        exchange = request.Request(
            f"https://127.0.0.1:{authn_gateway_port}/auth/federation/oidc/oidc/token-exchange",
            data=payload,
            method="POST",
            headers={
                "Host": E2EOtherDefinitions.AUTHN_HOST,
                "Content-Type": "application/json",
                **(headers or {}),
            },
        )
        with request.urlopen(
            exchange, timeout=20, context=self.tls_context()
        ) as response:
            from verifier.authn.authn_protocol import AuthnProtocolVerifier

            reply = AuthnProtocolVerifier.exchange_session(
                self, authn_gateway_port, response.headers
            )
        token = reply.get("access_token", "")
        claims = self._jwt_claims(token)
        if (
            claims.get("iss") != self.authn_issuer
            or claims.get("principal_kind") != kind
        ):
            raise RuntimeError(
                "OIDC token exchange did not return a canonical AuthN token"
            )
        return token

    def _workload_access_token(self, port: int) -> str:
        import secrets
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        key = serialization.load_pem_private_key(
            (
                E2EOtherDefinitions.PROJECT_ROOT / "src/sdk/testdata/workload-key.pem"
            ).read_bytes(),
            None,
        )
        now = int(time.time())
        encode = (
            lambda value: base64.urlsafe_b64encode(
                json.dumps(value, separators=(",", ":")).encode()
            )
            .decode()
            .rstrip("=")
        )
        signing_input = (
            encode({"alg": "RS256", "typ": "JWT", "kid": "primary"})
            + "."
            + encode(
                {
                    "iss": "browser",
                    "sub": "browser",
                    "aud": self.authn_issuer + "/auth/oidc/token",
                    "iat": now,
                    "exp": now + 60,
                    "jti": secrets.token_urlsafe(32),
                }
            )
        )
        signature = key.sign(
            signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        assertion = (
            signing_input
            + "."
            + base64.urlsafe_b64encode(signature).decode().rstrip("=")
        )
        status, body, _ = self._http_response(
            port,
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/oidc/token",
            method="POST",
            form_body={
                "grant_type": "client_credentials",
                "client_id": "browser",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion,
            },
        )
        if status != 200:
            raise RuntimeError(f"Workload private_key_jwt failed: {status}")
        return json.loads(body)["access_token"]

    def _verify_resign_token_boundary(
        self, gateway_port: int, direct_token: str
    ) -> None:
        """Exercise real business SDKs using valid signatures and independent receivers.

        Positive gateway calls use the actual AuthN/Envoy/AuthZ path. Direct
        receiver faults are signed with the published E2E fixture keys so an
        invalid audience cannot be rejected merely for having a bad signature.
        """
        import hashlib
        import hmac
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        key = serialization.load_pem_private_key(
            (E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pem").read_bytes(), None
        )
        principal = self._jwt_claims(direct_token)["principal_id"]
        now = int(time.time())

        def encode(value):
            return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).rstrip(b"=").decode()

        def signed_token(audience, **overrides):
            claims = {"iss": "authguard-authz", "sub": principal, "principal_id": principal,
                      "principal_kind": "USER", "aud": audience, "authguardOrigin": True,
                      "iat": now, "exp": now + 30, **overrides}
            value = encode({"alg": "RS256", "typ": "JWT"}) + "." + encode(claims)
            signature = key.sign(value.encode(), padding.PKCS1v15(), hashes.SHA256())
            return value + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()

        scope = E2EOtherDefinitions.JOB_LIST_SCOPE
        collection = E2EOtherDefinitions.CUSTOMER_GROWTH_URN + RETENTION[1:]
        grant = collection + "/**"
        context = encode({
            "version": 5,
            "principal_id": principal,
            "action": scope,
            "resource_urn": collection,
            "allow_resource_urns": [grant],
            "deny_resource_urns": [],
            "policies": [{
                "urn": grant,
                "scope": scope,
                "method": "GET",
                "resource_filter": {
                    "selector": "jobs",
                    "key_map": {"workspace": "workspace_id", "project": "project_id", "jobs": "job_id"},
                },
                "row_constraints": {"tenant_id": "example-corp"},
            }],
            "policy_revision": 1,
            "issued_at_epoch_seconds": now,
            "expires_at_epoch_seconds": now + 30,
        })
        signing_input = "agctx1." + context
        signature = hmac.new(b"e2e-authguard-access-context-hmac-key", signing_input.encode(), hashlib.sha256).digest()
        signed_context = signing_input + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
        for component, host in E2EOtherDefinitions.WORKLOAD_HOSTS.items():
            status, _ = self._http(gateway_port, host, RETENTION,
                                   headers={"Authorization": "Bearer " + direct_token})
            self._expect_status(component + ": actual gateway-issued receiver token", status, 200)
            audience = E2EOtherDefinitions.WORKLOAD_APPLICATION_IDS[component]
            valid = signed_token(audience)
            cases = [("matching_receiver", valid, 200),
                     ("wrong_receiver", signed_token("https://another-backend.example.com"), 401),
                     ("missing_receiver", signed_token(None), 401),
                     ("canonical_login_token", direct_token, 401),
                     ("tampered_signature", self._tamper_jwt_signature(valid), 401),
                     ("expired", signed_token(audience, exp=1), 401),
                     ("missing_origin", signed_token(audience, authguardOrigin=False), 401),
                     ("different_scope_principal", signed_token(audience, principal_id="another-user", sub="another-user"), 401)]
            with self._forward_service(self.workload_service(component), 8080) as workload_port:
                for label, token, expected in cases:
                    status, _ = self._http(workload_port, host, RETENTION,
                                           headers={"Authorization": "Bearer " + token,
                                                    "x-authguard-context": signed_context})
                    self._expect_status(component + ": " + label, status, expected)
        self.details.append("All five real business SDKs accepted their own receiver and rejected wrong/missing audiences, canonical tokens, bad signatures, expired/originless tokens and cross-Principal scopes; positive gateway calls use actual runtime-issued tokens.")

    @staticmethod
    def _tamper_jwt_signature(token: str) -> str:
        parts = token.split(".")
        if len(parts) != 3 or not parts[2]:
            raise RuntimeError("identity issuer returned a malformed signed JWT")
        replacement = "A" if parts[2][0] != "A" else "B"
        parts[2] = replacement + parts[2][1:]
        return ".".join(parts)

    def _authorization_check_count(self) -> int:
        with self._forward_service(
            self.authguard_authz_service, self.management_port
        ) as port:
            with request.urlopen(
                f"https://127.0.0.1:{port}/metrics",
                timeout=15,
                context=self.tls_context(),
            ) as response:
                metrics = response.read().decode()
        total = 0
        for line in metrics.splitlines():
            if not line.startswith("authguard_http_requests_total{"):
                continue
            if 'route="envoy.service.auth.v3.Authorization/Check"' not in line:
                continue
            if 'method="gRPC"' not in line:
                continue
            total += int(float(line.rsplit(maxsplit=1)[1]))
        return total

    @staticmethod
    def _expect_counter_delta(
        label: str,
        before: dict[str, int],
        after: dict[str, int],
        counter: str,
        expected: int,
    ) -> None:
        actual = after[counter] - before[counter]
        if actual != expected:
            raise RuntimeError(f"{label}: expected delta {expected}, got {actual}")

    def _envoy_auth_counters(self, port: int) -> dict[str, int]:
        with request.urlopen(
            self.envoy_admin_url(port, "/stats?filter=(jwt_authn|ext_authz)&format=json"),
            timeout=15,
            context=self.envoy_admin_context(),
        ) as response:
            stats = json.loads(response.read()).get("stats", [])
        suffixes = {
            "jwt_allowed": ".jwt_authn.allowed",
            "jwt_denied": ".jwt_authn.denied",
            "ext_auth_ok": ".ext_authz.ok",
            "ext_auth_denied": ".ext_authz.denied",
            "ext_auth_error": ".ext_authz.error",
        }
        counters = {name: 0 for name in suffixes}
        for stat in stats:
            metric = stat.get("name", "")
            if not metric.startswith("http."):
                continue
            for name, suffix in suffixes.items():
                if metric.endswith(suffix):
                    counters[name] += int(stat.get("value", 0))
        return counters

    def _authorization_denied_reasons(self) -> dict[str, int]:
        """Per-reason denial counts from the Authguard decisions metric."""
        with self._forward_service(
            self.authguard_authz_service, self.management_port
        ) as port:
            with request.urlopen(
                f"https://127.0.0.1:{port}/metrics",
                timeout=15,
                context=self.tls_context(),
            ) as response:
                metrics = response.read().decode()
        reasons: dict[str, int] = {}
        for line in metrics.splitlines():
            metric = 'authguard_authorization_decisions_total{decision="deny"'
            if not line.startswith(metric):
                continue
            label = line[len(metric) :].split("}", 1)[0]
            reasons.setdefault(label, 0)
            reasons[label] += int(line.rsplit(" ", 1)[1])
        return reasons

    def _password_token(
        self,
        port: int,
        username: str,
        password: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> str:
        payload = parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "customer-growth-analysis-platform",
                "username": username,
                "password": password,
                "scope": "openid profile email",
            }
        ).encode()
        token_request = request.Request(
            f"https://127.0.0.1:{port}/realms/example-corp/protocol/openid-connect/token",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                **(headers or {}),
            },
        )
        with request.urlopen(token_request, timeout=45, context=self.tls_context()) as response:
            return json.loads(response.read())["access_token"]

    def _verify_distributed_trace(
        self, gateway_port: int, component: str, host: str, canonical_token: str
    ) -> None:
        trace = E2ETrace(f"customer-growth.authorization.{component}.e2e")
        gateway_span = trace.start_client(
            "envoy.customer_growth_jobs",
            **{
                "server.address": host,
                "http.request.method": "GET",
                "url.path": RETENTION,
            },
        )
        status, _ = self._http(
            gateway_port,
            host,
            RETENTION,
            headers={
                "Authorization": f"Bearer {canonical_token}",
                "traceparent": gateway_span.traceparent,
                "x-request-id": trace.request_id,
            },
        )
        gateway_span.finish()
        self._expect_status("OTel-correlated authorized request", status, 200)
        self._export_verifier_trace(trace)
        with self._forward_service(self.jaeger_service, 16686) as query_port:
            verifier = AuthorizationJaegerTraceVerifier(workload_service=component)
            payload = self._jaeger_query(query_port).wait_for_trace(trace, verifier)
        verifier.verify(payload, trace)
        self.details.extend(
            [
                f"{component}: Jaeger verified verifier -> Envoy -> AuthZ and Envoy -> Biz causal branches",
                f"{component} Jaeger trace ID: {trace.trace_id}",
                f"Jaeger trace retained by the {self.context.deployer} E2E backend: {trace.trace_id}",
            ]
        )

    def _verify_route_matcher_denials(self) -> None:
        """The access-condition step must deny before any scope machinery runs."""
        denied = self._authorization_denied_reasons()
        route_denials = sum(
            (count for label, count in denied.items() if "route_not_mapped" in label)
        )
        if route_denials < len(E2EOtherDefinitions.WORKLOAD_HOSTS):
            raise RuntimeError(
                "route matcher denials are missing: expected one route_not_mapped denial per workload for the unmapped-path probes"
            )
        self.details.append(
            f"{route_denials} route_not_mapped authorization denials observed: the access-condition route matcher rejected unmapped HTTP tuples before any resign/scope delivery"
        )

    def _verify_deployed_business_rows(self) -> frozenset[int]:
        columns = (
            "id",
            "region",
            "tenant_id",
            "workspace_id",
            "project_id",
            "job_id",
            "display_name",
            "status",
            "owner_user_id",
        )
        with sqlite3.connect(":memory:") as database:
            database.row_factory = sqlite3.Row
            database.executescript(
                E2EOtherDefinitions.AUTHGUARD_INIT_SQL_PATH.read_text(encoding="utf-8")
            )
            expected = [
                dict(row)
                for row in database.execute(
                    f"SELECT {', '.join(columns)} FROM e2e_authguard_customer_growth_jobs ORDER BY id"
                )
            ]
        pod = self._postgresql_pod()
        for component in E2EImagesDefinitions.WORKLOADS:
            schema = f"e2e_authguard_customer_growth_{component.replace('-', '_')}"
            query = f"SELECT COALESCE(json_agg(row_to_json(job) ORDER BY job.id), '[]'::json)::text FROM (SELECT {', '.join(columns)} FROM {schema}.e2e_authguard_customer_growth_jobs) AS job"
            actual = json.loads(self._postgresql_query(pod, query))
            if actual != expected:
                raise RuntimeError(
                    f"{component}: deployed PostgreSQL scenario data differs from init.sql"
                )
        self.details.append(
            f"all five PostgreSQL schemas exactly match {len(expected)} init.sql seed rows"
        )
        self.seeded_paths = {
            row["id"]: "/customer-growth/workspace/{workspace_id}/project/{project_id}/jobs/{job_id}".format(**row)
            for row in expected if row["tenant_id"] == "example-corp" and row["region"] == "global"
        }
        return frozenset(self.seeded_paths)

    def _verify_row_access_matrix(
        self,
        gateway_port: int,
        host: str,
        component: str,
        seeded_job_ids: frozenset[int],
        oracle: dict[str, frozenset[int]],
        tokens: dict[str, str],
    ) -> None:
        for principal_id, token in tokens.items():
            expected = oracle.get(principal_id)
            if expected is None or not expected <= seeded_job_ids:
                raise RuntimeError(f"invalid row-access oracle for {principal_id}")
            visible: set[int] = set()
            for job_id in sorted(seeded_job_ids):
                status, body = self._http(
                    gateway_port,
                    host,
                    self.seeded_paths[job_id],
                    headers={"Authorization": f"Bearer {token}"},
                )
                expected_status = 200 if job_id in expected else 403
                if status != expected_status:
                    raise RuntimeError(
                        f"{component}: {principal_id} row {job_id} expected HTTP {expected_status}, got {status}"
                    )
                if status == 200:
                    returned_id = json.loads(body).get("id")
                    if returned_id != job_id or json.loads(body)["tenant_id"] != "example-corp":
                        raise RuntimeError(
                            f"{component}: requested row {job_id}, got {returned_id!r}"
                        )
                    visible.add(job_id)
            if visible != set(expected):
                raise RuntimeError(
                    f"{component}: {principal_id} expected visible rows {sorted(expected)}, got {sorted(visible)}"
                )
        self.details.append(
            f"{component}: row matrix verified {len(tokens)} Principals × {len(seeded_job_ids)} deployed rows"
        )

    def _verify_business_schema_isolation(self) -> None:
        values = E2EPostgresChecker.check_counts(
            self.infrastructure.postgresql_query,
            {
                "business_schema_count": (
                    "(SELECT count(*) FROM information_schema.schemata WHERE schema_name IN ('e2e_authguard_customer_growth_go_sqlx','e2e_authguard_customer_growth_rust_sqlx','e2e_authguard_customer_growth_python_sqlalchemy','e2e_authguard_customer_growth_spring_jdbc','e2e_authguard_customer_growth_spring_jpa'))",
                    5,
                    5,
                ),
                "business_table_count": (
                    "(SELECT count(*) FROM information_schema.tables WHERE table_name='e2e_authguard_customer_growth_jobs' AND table_schema LIKE 'e2e_authguard_%')",
                    5,
                    5,
                ),
                "cross_schema_usage": (
                    "CASE WHEN has_schema_privilege('e2e_authguard_customer_growth_go_sqlx','e2e_authguard_customer_growth_rust_sqlx','USAGE') THEN 1 ELSE 0 END",
                    0,
                    0,
                ),
            },
        )
        self.details.append(f"Persisted scenario state: {values}")
