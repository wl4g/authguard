"""AuthZ s30: federate Principals and apply administrator pre-authorization."""

from __future__ import annotations
from util.postgres import E2EPostgresChecker
from util.constant import E2EOtherDefinitions
import json
from urllib import parse
from verifier.context import VerificationContext, VerificationResult, BaseVerifier
from verifier.otel.otel_contract import E2ETrace, ApiJaegerTraceVerifier

CREATE_SCOPE = "customer-growth.job.create"
LIST_SCOPE = E2EOtherDefinitions.JOB_LIST_SCOPE
URN_PREFIX = E2EOtherDefinitions.CUSTOMER_GROWTH_URN
RETENTION = E2EOtherDefinitions.RETENTION_JOBS
FORECAST = E2EOtherDefinitions.FORECAST_JOBS
CREATE_URN = URN_PREFIX + RETENTION[1:]


class E2ES30PrincipalPreauthorizationVerifier(BaseVerifier):
    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    scenario_id = "30"
    title = "AuthZ: federation and administrator pre-authorization"

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self.verify_principal_preauthorization)

    def verify_principal_preauthorization(self) -> None:
        """Materialize enterprise identities and apply grants before business login."""
        self.step(
            "verify Envoy jwt_authn -> ext_authz -> router",
            self._verify_envoy_runtime_filter_chain,
        )
        self.step(
            "verify API and management listener isolation",
            self._verify_listener_isolation,
        )
        trace = E2ETrace("customer-growth.administrator-preauthorization.e2e")
        span = trace.start_client(
            "authz.administrator.preauthorization",
            **{"server.address": "authguard-api.local"},
        )
        self.api_trace_headers = {
            "traceparent": span.traceparent,
            "x-request-id": trace.request_id,
        }
        try:
            self.step(
                "pull Keycloak/LDAP Principals, apply SCIM push, and persist grants",
                self._bootstrap_authorization_policy,
            )
        finally:
            self.api_trace_headers = {}
            span.finish()
            trace.finish()
        self.step(
            "export administrator pre-authorization trace",
            lambda: self._export_verifier_trace(trace),
        )
        verifier = ApiJaegerTraceVerifier()

        def query_trace() -> dict:
            with self._forward_service(self.jaeger_service, 16686) as query_port:
                return self._jaeger_query(query_port).wait_for_trace(trace, verifier)

        payload = self.step(
            "query and validate the persisted Jaeger trace", query_trace
        )
        verifier.verify(payload, trace)
        self.details.extend(
            [
                "Jaeger Query API verified administrator federation, materialization, and revision-checked policy calls in AuthZ",
                f"administrator Jaeger trace ID: {trace.trace_id}",
            ]
        )
        self.step(
            "verify materialized Principals and persisted authorization grants",
            self._verify_persisted_policy,
        )

    def _verify_listener_isolation(self) -> None:
        with self._forward_service(self.authguard_authz_service, 9090) as api_port:
            status, _ = self._api_http(api_port, "/healthz")
            self._expect_status(
                "management endpoint on product API listener", status, 404
            )
        with self._forward_service(
            self.authguard_authz_service, self.management_port
        ) as mgmt_port:
            status, _ = self._api_http(mgmt_port, "/api/v1/status")
            self._expect_status("product API on management listener", status, 404)
            status, _ = self._http(mgmt_port, "authguard-mgmt.local", "/healthz")
            self._expect_status("management health endpoint", status, 200)
        self.details.append(
            "AuthZ :9090 exposes only product APIs; :9091 exposes only health, metrics, and profiling"
        )

    def _bootstrap_authorization_policy(self) -> None:
        """Apply administrator grants to federated enterprise Principals."""
        with self._forward_service(self.authguard_authz_service, 9090) as port:
            canonical_principals = self._materialize_scenario_principals(port)
            self._verify_direct_ldap_principal_discovery(port)
            self._verify_scim_push_provisioning(port, canonical_principals)
            self._required_group_principal_ids(port)
            self._publish_job_policies(port, canonical_principals["users"])
            self.details.append(
                "administrator pre-authorization bound federated Principals before business login and published project-scoped job policies"
            )

    def _publish_job_policies(self, port: int, users: dict) -> None:
        status, _ = self._api_http(
            port,
            "/api/v1/projects/example-corp",
            method="PUT",
            json_body={
                "display_name": "Customer Growth",
                "boundaries": [{
                    "partition": "global",
                    "service": "customer-growth",
                    "hosts": list(E2EOtherDefinitions.WORKLOAD_HOSTS.values()),
                }],
                "request_config": {"allow_permanent": True},
            },
        )
        self._expect_status("register the Customer Growth project", status, 204)
        item = URN_PREFIX + "customer-growth/workspace/*/project/*/jobs/*"
        collection = item[:-1] + "**"
        mapping = {"table": "jobs", "field_map": {
            "workspace": "workspace_id", "project": "project_id", "jobs": "job_id",
        }}
        policies = [
            {"scope": CREATE_SCOPE, "urn": CREATE_URN, "method": "POST",
             "resource_mapping": {"table": "jobs", "field_map": {
                 "workspace": "workspace_id", "project": "project_id",
             }}},
            {"scope": LIST_SCOPE, "urn": collection, "method": "GET", "resource_mapping": mapping},
            {"scope": LIST_SCOPE, "urn": collection, "method": "GET", "resource_mapping": mapping,
             "version": 2, "statements": [{"effect": "DENY"}]},
            {"scope": "customer-growth.job.update", "urn": item, "method": "PUT", "resource_mapping": mapping},
            {"scope": "customer-growth.job.delete", "urn": item, "method": "DELETE", "resource_mapping": mapping},
        ]
        status, _ = self._api_http(
            port, "/api/v1/policy", method="PUT", json_body={"policies": policies},
        )
        self._expect_status("publish the job policies", status, 200)
        status, body = self._api_http(port, "/api/v1/policy?published=true")
        self._expect_status("resolve the published job policy IDs", status, 200)
        ids = {
            (policy["scope"], policy["version"]): policy["id"]
            for policy in json.loads(body)["policies"]
            if policy["urn"].startswith(URN_PREFIX)
        }
        roles = {}
        for key, name, policies in (
            (CREATE_SCOPE, "Customer Growth Collection Creator", [(CREATE_SCOPE, 1)]),
            (LIST_SCOPE, E2EOtherDefinitions.JOB_LIST_ROLE, [(LIST_SCOPE, 1)]),
            ("list-deny", "Customer Growth Restricted Jobs", [(LIST_SCOPE, 2)]),
            ("editor", "Customer Growth Job Editor",
             [("customer-growth.job.update", 1), ("customer-growth.job.delete", 1)]),
        ):
            status, body = self._api_http(
                port,
                "/api/v1/roles",
                method="POST",
                json_body={
                    "project": "example-corp",
                    "name": name,
                    "policy_ids": [ids[policy] for policy in policies],
                },
            )
            self._expect_status(f"publish the role for {key}", status, 201)
            roles[key] = json.loads(body)["id"]
        editor = users["token-editor"]["id"]
        reader = users["direct-reader"]["id"]
        workload = "01a23497-772c-7dd0-a2a5-12f6db3daf22"
        grants = [
            (editor, CREATE_SCOPE, RETENTION),
            (editor, "editor", RETENTION + "/*"),
            (editor, "list-deny", RETENTION + "/vip-retention-risk-audit"),
            (reader, LIST_SCOPE, RETENTION + "/**"),
            (reader, LIST_SCOPE, FORECAST + "/**"),
            (workload, LIST_SCOPE, RETENTION + "/**"),
            (editor, LIST_SCOPE, FORECAST + "/daily-customer-lifetime-value-forecast"),
            *(
                (editor, LIST_SCOPE, f"{RETENTION}/{job}")
                for job in (
                    "daily-churn-risk-score",
                    "weekly-retention-cohort-report",
                    "monthly-retention-review",
                )
            ),
        ]
        for principal, scope, path in grants:
            status, _ = self._api_http(
                port,
                "/api/v1/role-bindings",
                method="POST",
                json_body={
                    "principal_id": principal,
                    "project": "example-corp",
                    "role_id": roles[scope],
                    "resource_urn": URN_PREFIX + path[1:],
                },
            )
            self._expect_status(f"grant {scope} within the collection resource", status, 201)

    def _materialize_scenario_principals(
        self, api_port: int
    ) -> dict[str, dict[str, dict]]:
        """Federate and materialize enterprise users, groups, and workloads."""
        resolved: dict[str, dict[str, dict]] = {"users": {}, "groups": {}}
        keycloak = self.principal_scenarios["keycloak"]
        provider_id = keycloak["provider_id"]
        for user in keycloak["users"]:
            candidate = self._search_external_principal(
                api_port,
                provider_id=provider_id,
                identity=user,
                expected_issuer=self.issuer,
                expected_external_id=user["external_id"],
            )
            resolved["users"][user["username"]] = self._materialize_idempotently(
                api_port, candidate, user["principal_id"]
            )
            self._bind_oidc_identity(candidate["reference"], user["principal_id"])
        for group in keycloak["groups"]:
            group_name = group["username"]
            group_candidate = self._search_external_principal(
                api_port,
                provider_id=provider_id,
                identity=group,
                expected_issuer=self.issuer,
                expected_external_id=group["external_id"],
            )
            resolved["groups"][group_name] = self._materialize_idempotently(
                api_port, group_candidate, group["principal_id"]
            )
        workload = keycloak["workload"]
        workload_candidate = self._search_external_principal(
            api_port,
            provider_id=provider_id,
            identity=workload,
            expected_issuer=self.issuer,
        )
        self._materialize_idempotently(
            api_port, workload_candidate, workload["principal_id"]
        )
        self.details.append(
            f"the optional Keycloak integration federated and materialized {len(resolved['users'])} users, {len(resolved['groups'])} groups, and one workload before administrator pre-authorization"
        )
        return resolved

    def _bind_oidc_identity(self, reference: dict, principal_id: str) -> None:
        """Seed an explicit administrator-approved OIDC crosswalk for bearer tests."""
        issuer = reference["issuer"].replace("'", "''")
        subject = reference["external_id"].replace("'", "''")
        self.postgresql_query(
            "INSERT INTO iam_authn_principal_link(id,principal_id,provider,issuer,subject) "
            f"VALUES(uuidv7(),'{principal_id}','oidc','{issuer}','{subject}') "
            "ON CONFLICT(provider,issuer,subject) DO NOTHING;"
        )
        bound = E2EPostgresChecker.scalar(
            self.postgresql_query,
            "SELECT principal_id FROM iam_authn_principal_link "
            f"WHERE provider='oidc' AND issuer='{issuer}' AND subject='{subject}';",
        )
        assert bound == principal_id

    def _verify_direct_ldap_principal_discovery(self, port: int) -> None:
        """Prove native LDAP discovery without making Keycloak an LDAP dependency."""
        scenario_data = self.principal_scenarios["ldap"]
        identity = scenario_data["identity"]
        direct = scenario_data["direct"]
        ldap_candidate = self._search_external_principal(
            port,
            provider_id=direct["provider_id"],
            identity=identity,
            expected_issuer=direct["issuer"],
        )
        import uuid

        source_id = ldap_candidate["reference"]["external_id"]
        assert str(uuid.UUID(source_id)) == source_id
        self.context.state["ldap_external_id"] = source_id
        self._materialize_idempotently(port, ldap_candidate, direct["principal_id"])
        self.details.append(
            "Authguard direct LDAP (RFC 4511) discovery resolved a directory identity by directory-assigned immutable entryUUID and materialized it idempotently; Keycloak remains an independent optional IdP integration"
        )

    def _verify_scim_push_provisioning(
        self, port: int, canonical_principals: dict[str, dict[str, dict]]
    ) -> None:
        """Prove SCIM lifecycle and exact external-identity convergence."""
        scenario_data = self.principal_scenarios["scim"]
        user_payload = json.loads(json.dumps(scenario_data["user"]))
        group_payload = json.loads(json.dumps(scenario_data["group"]))
        self._verify_scim_lifecycle(port, payload=user_payload, expected_kind="USER")
        self._verify_scim_lifecycle(port, payload=group_payload, expected_kind="GROUP")
        # Pull the real upstream SCIM resource, then explicitly crosswalk its
        # immutable id to the already approved local Principal.
        for kind, identity, canonical in (
            (
                "USER",
                self.principal_scenarios["keycloak"]["users"][0],
                canonical_principals["users"]["direct-reader"],
            ),
            (
                "GROUP",
                self.principal_scenarios["keycloak"]["groups"][0],
                canonical_principals["groups"]["direct-readers"],
            ),
        ):
            candidate = self._search_external_principal(
                port,
                provider_id="scim",
                identity={"username": identity["username"], "expected_kind": kind},
                expected_issuer=self.issuer + "/scim/v2",
                expected_external_id=identity["external_id"],
            )
            self._materialize_idempotently(port, candidate, canonical["id"])
        canonical_user = canonical_principals["users"]["direct-reader"]
        converged_user = json.loads(json.dumps(user_payload))
        converged_user["resource"].update(
            {
                "externalId": self.principal_scenarios["keycloak"]["users"][0][
                    "external_id"
                ],
                "userName": "direct-reader",
                "displayName": "Direct Reader",
            }
        )
        converged_user["principal_id"] = canonical_user["id"]
        projected = self._scim_event(port, converged_user)
        if projected["id"] != canonical_user["id"]:
            raise RuntimeError(
                "SCIM User did not converge on the canonical OIDC Principal"
            )
        self._get_principal(port, canonical_user["id"])
        canonical_group = canonical_principals["groups"]["direct-readers"]
        converged_group = json.loads(json.dumps(group_payload))
        converged_group["resource"].update(
            {
                "externalId": self.principal_scenarios["keycloak"]["groups"][0][
                    "external_id"
                ],
                "displayName": "Direct Readers",
            }
        )
        converged_group["principal_id"] = canonical_group["id"]
        projected = self._scim_event(port, converged_group)
        if projected["id"] != canonical_group["id"]:
            raise RuntimeError(
                "SCIM Group did not converge on the canonical OIDC Principal"
            )
        self._get_principal(port, canonical_group["id"])
        self.details.extend(
            [
                "SCIM RFC 7643 User and Group resources were idempotent across upsert, disable, and reactivation lifecycle transitions",
                "Keycloak Admin and native SCIM retain distinct source scopes and explicitly map immutable source IDs to the same canonical Principal; later user login uses the configured opt-in verified attribute policy",
            ]
        )

    def _verify_scim_lifecycle(
        self, port: int, *, payload: dict, expected_kind: str
    ) -> None:
        display_name = payload["resource"]["displayName"]
        existing = next(
            (
                principal
                for principal in self._list_principals(port)
                if principal.get("kind") == expected_kind
                and principal.get("display_name") == display_name
            ),
            None,
        )
        if existing is not None:
            payload["principal_id"] = existing["id"]
            first = self._scim_event(port, payload)
        else:
            first = self._scim_event(port, payload, create=True)
        principal_id = first["id"]
        payload["principal_id"] = principal_id
        second = self._scim_event(port, payload)
        if first["id"] != second["id"]:
            raise RuntimeError(f"SCIM {expected_kind} upsert was not idempotent")
        active = self._get_principal(port, principal_id)
        if active.get("kind") != expected_kind or active.get("status") != "ACTIVE":
            raise RuntimeError(f"SCIM {expected_kind} Principal is not active")
        if active["id"] != first["id"]:
            raise RuntimeError(
                f"SCIM {expected_kind} lookup returned a different projection"
            )
        self._scim_delete(port, principal_id, expected_kind)
        disabled = self._get_principal(port, principal_id)
        if (
            disabled.get("kind") != expected_kind
            or disabled.get("status") != "DISABLED"
        ):
            raise RuntimeError(f"SCIM {expected_kind} Principal was not tombstoned")
        if disabled["id"] != first["id"]:
            raise RuntimeError(
                f"SCIM {expected_kind} tombstone changed its local identifier"
            )
        reactivated = self._scim_event(port, payload, create=True)
        if reactivated["id"] != first["id"]:
            raise RuntimeError(
                f"SCIM {expected_kind} upsert did not reactivate its tombstone"
            )
        if expected_kind == "USER" and reactivated.get("active") is not True:
            raise RuntimeError("SCIM USER reactivation did not restore active=true")
        if expected_kind == "GROUP" and "active" in reactivated:
            raise RuntimeError(
                "SCIM GROUP response exposed non-standard active attribute"
            )

    def _search_external_principal(
        self,
        port: int,
        *,
        provider_id: str,
        identity: dict,
        expected_issuer: str,
        expected_external_id: str | None = None,
    ) -> dict:
        query = {
            "text": identity["username"],
            "kinds": [identity["expected_kind"]],
            "provider_ids": [provider_id],
            "per_provider_limit": 20,
            "cursors": {},
        }
        for attempt in range(2):
            status, body = self._api_http(
                port,
                "/api/v1/principal-discovery/search",
                method="POST",
                timeout=45,
                json_body=query,
            )
            transient_transport = "token endpoint unavailable" in body or (
                provider_id == "scim" and "SCIM transport failed" in body
            )
            if attempt != 0 or status != 502 or not transient_transport:
                break
            self.details.append(f"Retried read-only {provider_id} discovery after an upstream transport error")
        self._expect_status(f"federated Principal search via {provider_id}", status, 200)
        candidates = []
        lookup_name = identity["username"]
        for candidate in json.loads(body).get("principals", []):
            reference = candidate.get("reference", {})
            if (
                reference.get("provider_id") == provider_id
                and reference.get("issuer") == expected_issuer
                and (
                    lookup_name
                    in {candidate.get("username"), candidate.get("display_name")}
                )
            ):
                candidates.append(candidate)
        if expected_external_id is not None:
            candidates = [
                candidate
                for candidate in candidates
                if candidate["reference"].get("external_id") == expected_external_id
            ]
        if len(candidates) != 1:
            raise RuntimeError(
                f"{provider_id}: expected exactly one matching federated Principal, found {len(candidates)}"
            )
        candidate = candidates[0]
        if (
            candidate.get("kind") != identity["expected_kind"]
            or candidate.get("enabled") is not True
            or (not candidate["reference"].get("external_id"))
        ):
            raise RuntimeError(
                f"{provider_id}: federated Principal attributes do not match scenario data"
            )
        for field in ("display_name", "email"):
            if field in identity and candidate.get(field) != identity[field]:
                raise RuntimeError(
                    f"{provider_id}: federated Principal {field} does not match scenario data"
                )
        return candidate

    def _materialize_idempotently(
        self, port: int, candidate: dict, principal_id: str
    ) -> dict:
        reference = candidate["reference"]
        persisted: list[dict] = []
        for attempt in (1, 2):
            status, body = self._api_http(
                port,
                "/api/v1/principal-discovery/materialize",
                method="POST",
                timeout=45,
                json_body={"principal_id": principal_id, "reference": reference},
            )
            self._expect_status(
                f"materialize {reference['provider_id']} attempt {attempt}", status, 201
            )
            persisted.append(json.loads(body))
        if persisted[0]["id"] != persisted[1]["id"]:
            raise RuntimeError(
                f"{reference['provider_id']}: repeated materialization changed local identifier"
            )
        local = self._get_principal(port, principal_id)
        if local["id"] != persisted[0]["id"]:
            raise RuntimeError(
                f"{reference['provider_id']}: materialized projection cannot be resolved exactly"
            )
        return local

    def _get_principal(self, port: int, principal_id: str) -> dict:
        encoded_id = parse.quote(principal_id, safe="")
        status, body = self._api_http(port, f"/api/v1/principals/{encoded_id}")
        self._expect_status(f"read canonical Principal {principal_id}", status, 200)
        principal = json.loads(body)
        if principal.get("id") != principal_id:
            raise RuntimeError(
                "Principal lookup returned a different canonical identifier"
            )
        return principal

    def _scim_event(
        self,
        port: int,
        payload: dict,
        *,
        create: bool = False,
    ) -> dict:
        operation = payload["operation"]
        resource_kind = "Users" if operation == "upsert_user" else "Groups"
        resource = dict(payload["resource"])
        schema = (
            "urn:ietf:params:scim:schemas:core:2.0:User"
            if resource_kind == "Users"
            else "urn:ietf:params:scim:schemas:core:2.0:Group"
        )
        resource.setdefault("schemas", [schema])
        resource.pop("id", None)
        path = f"/scim/v2/{resource_kind}"
        method = "POST"
        expected_status = 201
        if not create:
            principal_id = parse.quote(payload["principal_id"], safe="")
            path = f"{path}/{principal_id}"
            method = "PUT"
            expected_status = 200
        status, body = self._api_http(port, path, method=method, json_body=resource)
        self._expect_status(f"SCIM {operation}", status, expected_status)
        projected = json.loads(body)
        if not isinstance(projected, dict) or not projected.get("id"):
            raise RuntimeError(
                "SCIM resource operation did not return a persisted Principal"
            )
        return projected

    def _scim_delete(self, port: int, principal_id: str, kind: str) -> None:
        resource_kind = "Users" if kind == "USER" else "Groups"
        encoded_id = parse.quote(principal_id, safe="")
        status, _ = self._api_http(
            port, f"/scim/v2/{resource_kind}/{encoded_id}", method="DELETE"
        )
        self._expect_status(f"SCIM delete {kind}", status, 204)

    def _list_principals(self, port: int) -> list[dict]:
        status, body = self._api_http(port, "/api/v1/principals?limit=1000")
        self._expect_status("list local Principals", status, 200)
        return json.loads(body).get("items", [])

    def _required_group_principal_ids(self, port: int) -> dict[str, str]:
        for principal_id in E2EOtherDefinitions.GROUP_PRINCIPAL_IDS.values():
            principal = self._get_principal(port, principal_id)
            if principal.get("kind") != "GROUP" or principal.get("status") != "ACTIVE":
                raise RuntimeError(
                    f"canonical group Principal {principal_id!r} is not active"
                )
        return dict(E2EOtherDefinitions.GROUP_PRINCIPAL_IDS)

    def _verify_persisted_policy(self) -> None:
        values = E2EPostgresChecker.check_counts(
            self.infrastructure.postgresql_query,
            {
                "enterprise_principal_count": (
                    "(SELECT count(*) FROM authguard.iam_principal WHERE id IN ('01a23497-772c-7114-aeb7-f240899f2874','01a23497-772c-79e7-82d6-88ab824493bb','01a23497-772c-7007-8c90-fc7bfb27e3b2','01a23497-772c-7d5b-b39d-8bd5c2cd38f5','01a23497-772c-7b84-8e99-c11ed7472e83','01a23497-772c-7dd0-a2a5-12f6db3daf22'))",
                    6,
                    6,
                ),
                "role_count": ("(SELECT count(*) FROM authguard.iam_authz_role)", 4, 4),
                "role_binding_count": (
                    "(SELECT count(*) FROM authguard.iam_authz_binding WHERE role_id IS NOT NULL)",
                    10,
                    10,
                ),
                "create_policy_binding": (
                    "(SELECT count(*) FROM authguard.iam_authz_binding b "
                    "JOIN authguard.iam_authz_role_policy rp ON rp.role_id = b.role_id "
                    "JOIN authguard.iam_authz_policy p ON p.id = rp.policy_id "
                    f"WHERE p.scope = '{CREATE_SCOPE}' AND p.urn = '{CREATE_URN}' "
                    "AND p.method = 'POST' AND b.revoked_at IS NULL)",
                    1,
                    1,
                ),
                "project_list_bindings": (
                    "(SELECT count(*) FROM authguard.iam_authz_binding b "
                    "JOIN authguard.iam_authz_role_policy rp ON rp.role_id = b.role_id "
                    "JOIN authguard.iam_authz_policy p ON p.id = rp.policy_id "
                    f"WHERE p.scope = '{LIST_SCOPE}' AND p.version = 1 AND b.revoked_at IS NULL)",
                    7,
                    7,
                ),
            },
        )
        self.details.append(f"Persisted scenario state: {values}")
