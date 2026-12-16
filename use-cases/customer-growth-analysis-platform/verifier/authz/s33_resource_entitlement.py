"""Real LDAP group, employee Profile, one-step approvals and five-stack data scopes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import copy
import json
from pathlib import Path
import shutil
import tempfile
import time

import yaml

from playwright.sync_api import expect, sync_playwright
from cryptography.hazmat.primitives import serialization
from verifier.authn.standalone.workload_identity import WorkloadIdentityProof

from util.authguard_config import E2EAuthguardConfig
from util.certificates import E2ECertificates
from util.constant import E2EOtherDefinitions
from util.ldap import E2ELdap
from verifier.authn.authn_protocol import AuthnProtocolVerifier


class E2ES33ResourceEntitlementVerifier(AuthnProtocolVerifier):
    scenario_id = "33"
    title = (
        "Enterprise LDAP groups, self-service resource requests and one-step approvals"
    )
    ROOT = "urn:iam:global:*:customer-growth:*:**"
    PROJECT = "urn:iam:global:global:customer-growth:example-corp:workspace/customer-insights/project/retention-analytics/**"
    LEAF = "urn:iam:global:global:customer-growth:example-corp:workspace/customer-insights/project/retention-analytics/job/daily-churn-risk-score"
    SCOPE = "job.one"

    def verifier(self, context):
        return self.execute(self.run)

    def request(self, path, token=None, method="GET", body=None, headers=None):
        credentials = {"Authorization": "Bearer " + token} if token else {}
        status, text, response = self._http_response(
            self.port,
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/management/api/v1/entitlement" + path,
            method=method,
            headers={**credentials, **(headers or {})},
            json_body=body,
        )
        try:
            body = json.loads(text) if text else None
        except json.JSONDecodeError:
            body = text
        return status, body, response

    def admin(self, path, method="GET", body=None, headers=None):
        status, text = self._http(
            self.port,
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/management" + path,
            method=method,
            headers={
                "Authorization": "Bearer " + E2EOtherDefinitions.AUTHGUARD_API_TOKEN,
                **(headers or {}),
            },
            json_body=body,
        )
        return status, json.loads(text) if text else None

    def policy(self, document):
        status, current = self.admin("/api/v1/policy")
        assert status == 200
        replacement = {**document, "revision": current["revision"]}
        status, result = self.admin(
            "/api/v1/policy", "PUT", replacement, {"If-Match": str(current["revision"])}
        )
        assert status == 200, (status, result)

    def login_ldap(self):
        status, response = self.post(
            self.port,
            "/auth/federation/ldap/verify",
            {"login": "ldap-retention-analyst", "password": "ldap-retention-password"},
        )
        return self.canonical_login(status, response, expected_amr=["pwd"])

    def login_oidc(self, username):
        with self._forward_service(self.keycloak_service, 8080) as port:
            external = self._password_token(port, username, username + "-password")
        status, response = self.post(
            self.port,
            "/auth/federation/oidc/oidc/token-exchange",
            {"subjectToken": external, "kind": "USER"},
        )
        return self.canonical_login(status, response, expected_amr=["oidc"])

    def await_api(self):
        if self.employee.claims["exp"] < time.time() + 90:
            self.employee = self.login_ldap()
        if self.approver.claims["exp"] < time.time() + 90:
            self.approver = self.login_oidc("direct-reader")
        deadline = time.monotonic() + 75
        last = None
        while time.monotonic() < deadline:
            try:
                status, body, _ = self.request("/me", self.employee.access_token)
                last = (status, body)
                if status == 200:
                    return
            except OSError as error:
                last = error
            time.sleep(0.3)
        raise RuntimeError(f"Gateway employee API did not recover after the AuthZ roll: {last}")

    def chart_catalog(self):
        root = E2EOtherDefinitions.PROJECT_ROOT
        chart = root / "deploy/helm/authguard"
        base = (root / "etc/authz/entitlement.base.yaml").read_text()
        override = E2EOtherDefinitions.ENTITLEMENT_CATALOG_PATH.read_text()

        def render(source):
            output = self._run(
                ("helm", "template", "entitlement-contract", str(source))
            ).output
            return {
                resource["metadata"]["name"]: resource
                for resource in yaml.safe_load_all(output)
                if resource and resource["kind"] in ("Deployment", "ConfigMap")
            }

        default = render(chart)
        with tempfile.TemporaryDirectory() as directory:
            changed_chart = Path(directory) / "authguard"
            shutil.copytree(chart, changed_chart)
            override_path = changed_chart / "files/entitlement/entitlement-dev.yaml"
            override_path.write_text(override)
            second = render(changed_chart)
        for role in ("authn", "authz"):
            name = next(
                name
                for name, resource in second.items()
                if resource["kind"] == "Deployment"
                and resource["metadata"]
                .get("labels", {})
                .get("app.kubernetes.io/component")
                == role
            )
            before, after = (
                resources[name]["spec"]["template"]["metadata"]["annotations"]
                for resources in (default, second)
            )
            assert before["checksum/config"] == after["checksum/config"]
            if role == "authz":
                assert before["checksum/entitlement"] != after["checksum/entitlement"]
            else:
                assert before == after, "An entitlement catalog change must not roll AuthN"
        def claim(resources):
            return next(
                resource
                for resource in resources.values()
                if resource["kind"] == "ConfigMap"
                and "entitlement.yaml" in resource.get("data", {})
            )

        assert claim(default)["data"]["entitlement.yaml"].strip() == base.strip()
        assert claim(second)["data"]["entitlement.yaml"].strip() == override.strip()
        authz = next(
            resource
            for resource in second.values()
            if resource["kind"] == "Deployment"
            and resource["metadata"]
            .get("labels", {})
            .get("app.kubernetes.io/component")
            == "authz"
        )
        pod = authz["spec"]["template"]["spec"]
        assert any(
            mount["mountPath"] == "/etc/authz/entitlement.yaml"
            and mount["subPath"] == "entitlement.yaml"
            for mount in pod["containers"][0]["volumeMounts"]
        )
        assert any(
            env["name"] == "AUTHGUARD__AUTHZ__ENTITLEMENT__DEFINITIONS_FILE"
            and env["value"] == "/etc/authz/entitlement.yaml"
            for env in pod["containers"][0]["env"]
        )

    def base_catalog(self, config):
        base = yaml.safe_load(
            (E2EOtherDefinitions.PROJECT_ROOT / "etc/authz/entitlement.base.yaml").read_text()
        )
        with E2EAuthguardConfig.temporary(self, config):
            status, catalog, _ = self.request("/catalog", self.employee.access_token)
            assert status == 200 and catalog["service"] == "authguard", (status, catalog)
            assert [
                (record["urn"], record["scope"], record["method"])
                for record in catalog["entitlement"]
            ] == [
                (record["urn"], record["scope"], record["method"])
                for record in base["entitlement"]
            ]

    def run(self):
        self.step(
            "ENT-00A: mount the AuthGuard catalog by default and roll only AuthZ for an environment override",
            self.chart_catalog,
        )
        self.approver_id = next(
            user["principal_id"]
            for user in self.principal_scenarios["keycloak"]["users"]
            if user["username"] == "direct-reader"
        )
        config = {
            "authz": {
                "entitlement": {
                    "enabled": True,
                    "bootstrap_approvers": [self.approver_id],
                    "schema_file": "/etc/authz/schema/entitlement.v1.schema.json",
                    "definitions_file": "/etc/authz/entitlement.yaml",
                }
            }
        }
        self.created_group = False
        gateway = self._envoy_proxy_service()
        if self.context.deployer == "kubernetes" and "tls_spki" not in self.context.state:
            E2ECertificates.load_trust(self.infrastructure)
            self.context.state["gateway_cluster_ip"] = self.infrastructure.kubectl(
                "get", "service", gateway, "-n", self.namespace,
                "-o", "jsonpath={.spec.clusterIP}",
            ).output.strip()
        with self._forward_service(gateway, 8082) as self.port:
            self.original_policy = self.admin("/api/v1/policy")[1]
            self.employee = self.login_ldap()
            self.step(
                "ENT-00B: register and serve the built-in AuthGuard API catalog",
                lambda: self.base_catalog(config),
            )
            self.approver = self.login_oidc("direct-reader")
            self.other = self.login_oidc("no-data-reader")
            try:
                self.step(
                    "ENT-01: materialize immutable LDAP group and assign coarse functional access",
                    self.group,
                )
                definitions = json.loads(
                    E2EOtherDefinitions.ENTITLEMENT_CATALOG_PATH.read_text()
                )
                definitions["entitlement"].append(
                    {
                        "urn": self.LEAF,
                        "scope": self.SCOPE,
                        "method": "GET",
                        "conditions": {"environment": ["dev"]},
                        "resource_filter": {
                            "table": "jobs",
                            "field_map": {
                                "workspace": "workspace_id",
                                "project": "project_id",
                                "job": "job_id",
                            },
                        },
                    }
                )
                with E2EAuthguardConfig.temporary(
                    self,
                    config,
                    entitlement=yaml.safe_dump(definitions, sort_keys=False),
                ):
                    self.await_api()
                    self.step(
                        "ENT-02..07: reject impersonation, missing credentials, CSRF and invalid resource requests",
                        self.security,
                    )
                    self.step(
                        "ENT-08..13: concurrent submissions, private history, cancellation and one-time review",
                        self.lifecycle,
                    )
                    self.step(
                        "ENT-30..34: bootstrap/runtime approver administration and privilege revocation",
                        self.manage_approvers,
                    )
                    self.step(
                        "ENT-14..17: real Profile resource tree, administrator approval and five-stack row access",
                        self.browser,
                    )
                    self.step(
                        "ENT-18..22: entitlement grants never add actions and preserve explicit data denies",
                        self.bounds,
                    )
                    self.step(
                        "ENT-23..25: L0-validated definitions and approval persistence across AuthZ restart",
                        lambda: self.persistence(config, definitions),
                    )
                    self.step(
                        "ENT-26..28: retire definitions and revoke grants without expanding stale tokens",
                        lambda: self.retirement(config, definitions),
                    )
                    self.step(
                        "ENT-29: reject disabled users and retain audit history",
                        self.disabled,
                    )
            finally:
                self.policy(self.original_policy)
                for principal in (
                    self.employee.principal_id,
                    self.approver.principal_id,
                    self.other.principal_id,
                ):
                    self.postgresql_query(
                        f"DELETE FROM iam_entitlement_request WHERE principal_id='{principal}'; DELETE FROM iam_entitlement_grant WHERE principal_id='{principal}'; DELETE FROM iam_entitlement_approver WHERE principal_id='{principal}';"
                    )
                if self.created_group:
                    assert (
                        self.admin("/api/v1/principals/" + self.group_id, "DELETE")[0]
                        == 204
                    )

    def group(self):
        status, page = self.admin(
            "/api/v1/principal-discovery/search",
            "POST",
            {
                "text": "CustomerGrowthAnalysts",
                "kinds": ["GROUP"],
                "provider_ids": ["ldap"],
                "per_provider_limit": 10,
                "cursors": {},
            },
        )
        assert status == 200 and len(page["principals"]) == 1, (status, page)
        candidate = page["principals"][0]["reference"]
        status, group = self.admin(
            "/api/v1/principal-discovery/materialize",
            "POST",
            {"reference": candidate, "principal_id": ""},
        )
        assert status == 201 and group["kind"] == "GROUP", (status, group)
        self.group_id = group["id"]
        self.created_group = not any(
            binding["principal_id"] == self.group_id
            for binding in self.original_policy["role_bindings"]
        )
        self.employee = self.login_ldap()
        assert self.group_id in self.employee.claims["authguard_group_ids"]
        policy = copy.deepcopy(self.original_policy)
        self.role_id = "01a23497-772c-7d61-8df4-1e52bc0b22e0"
        self.binding_id = "01a23497-772c-7d61-8df4-1e52bc0b22e1"
        policy["roles"].append(
            {
                "id": self.role_id,
                "name": "Enterprise LDAP job readers",
                "description": "Coarse group membership, never a data approval",
                "action_ids": ["customer-growth.job.read"],
            }
        )
        policy["role_bindings"] = [
            binding
            for binding in policy["role_bindings"]
            if binding["principal_id"] != self.employee.principal_id
        ]
        policy["role_bindings"].append(
            {
                "id": self.binding_id,
                "principal_id": self.group_id,
                "role_id": self.role_id,
                "effect": "ALLOW",
                "resource_urn": self.ROOT,
                "conditions": {},
            }
        )
        workload = next(iter(self.workload_credentials().values()))
        policy["role_bindings"].append(
            {
                "id": "01a23497-772c-7d61-8df4-1e52bc0b22e3",
                "principal_id": workload["principalId"],
                "role_id": self.role_id,
                "effect": "ALLOW",
                "resource_urn": self.PROJECT,
                "conditions": {},
            }
        )
        self.coarse_policy = policy
        self.policy(policy)
        self.details.append(
            "Real LDAPS user bind reads member DNs and immutable group entryUUIDs; only pre-materialized active GROUP Principals become canonical group IDs."
        )

    def security(self):
        for credential in (None, "tampered", E2EOtherDefinitions.AUTHGUARD_API_TOKEN):
            assert self.request("/me", credential)[0] == 401
        identity = next(iter(self.workload_credentials().values()))
        key = serialization.load_pem_private_key(
            identity["keyFile"].read_bytes(), password=None
        )
        assertion = WorkloadIdentityProof.assertion(
            key,
            identity["clientId"],
            identity["keyId"],
            self.authn_issuer + "/auth/oidc/token",
        )
        status, body, _ = self._http_response(
            self.port,
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/oidc/token",
            method="POST",
            form_body={
                "grant_type": "client_credentials",
                "client_id": identity["clientId"],
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion,
                "scope": "api",
            },
        )
        assert status == 200, (status, body)
        assert self.request("/me", json.loads(body)["access_token"])[0] == 401
        workload_token = json.loads(body)["access_token"]
        for host in E2EOtherDefinitions.WORKLOAD_HOSTS.values():
            status, rows = self._http(
                self.port,
                host,
                "/customer-growth/jobs",
                headers={"Authorization": "Bearer " + workload_token},
            )
            assert status == 200, (host, status, rows)
            self._expect_job_ids("Workload grants remain independent", rows, [1, 2, 6])
        for principal_id in (identity["principalId"], self.group_id):
            assert (
                self.request(
                    "/grants",
                    self.approver.access_token,
                    "POST",
                    {"principal_id": principal_id, "scope": self.SCOPE},
                )[0]
                == 403
            )
        assert (
            self.request("/requests/not-a-uuid", self.employee.access_token)[0] == 400
        )

        assert self.request("/approvals", self.employee.access_token)[0] == 403
        assert self.request("/managed-grants", self.employee.access_token)[0] == 403
        assert (
            self.request(
                "/grants",
                self.employee.access_token,
                "POST",
                {"principal_id": self.employee.principal_id, "scope": self.SCOPE},
            )[0]
            == 403
        )
        assert (
            self.request(
                "/grants",
                self.approver.access_token,
                "POST",
                {"principal_id": self.approver_id.upper(), "scope": self.SCOPE},
            )[0]
            == 403
        )
        for urn, reason in (
            (self.ROOT, "root"),
            (self.LEAF + "/missing", "invalid"),
            (self.LEAF, " "),
            (self.LEAF, "x" * 1025),
        ):
            assert (
                self.request(
                    "/requests",
                    self.employee.access_token,
                    "POST",
                    {"scope": urn, "reason": reason},
                )[0]
                == 400
            )
        body = {
            "scope": self.SCOPE,
            "reason": "spoof",
            "principal_id": self.approver_id,
        }
        assert (
            self.request("/requests", self.employee.access_token, "POST", body)[0]
            == 422
        )
        cookie = {"Cookie": "authguard_token=" + self.employee.access_token}
        assert self.request("/me", headers=cookie)[0] == 200
        assert (
            self.request(
                "/requests",
                method="POST",
                body={"scope": self.SCOPE, "reason": "csrf"},
                headers={**cookie, "Origin": "https://attacker.example"},
            )[0]
            == 403
        )
        for query in ("?limit=0", "?limit=101", "?before_id=bad"):
            assert (
                self.request("/requests" + query, self.employee.access_token)[0] == 400
            )
        self.rows([], status=403)

    def lifecycle(self):
        body = {"scope": self.SCOPE, "reason": "Need daily churn analytics"}
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(
                    lambda _: self.request(
                        "/requests", self.employee.access_token, "POST", body
                    ),
                    range(2),
                )
            )
        assert sorted(result[0] for result in results) == [201, 409], results
        record = next(result[1] for result in results if result[0] == 201)
        path = "/requests/" + record["id"]
        assert self.request(path, self.other.access_token)[0] == 404
        assert self.request("/requests", self.other.access_token)[1]["items"] == []
        assert (
            self.request(
                path + "/decision",
                self.employee.access_token,
                "POST",
                {"approved": True},
            )[0]
            == 403
        )
        assert (
            self.request(
                path + "/decision",
                self.approver.access_token,
                "POST",
                {"approved": False},
            )[0]
            == 400
        )
        assert self.request(path, self.other.access_token, "DELETE")[0] == 409
        assert self.request(path, self.employee.access_token, "DELETE")[0] == 204
        assert (
            self.request(
                path + "/decision",
                self.approver.access_token,
                "POST",
                {"approved": True},
            )[0]
            == 409
        )
        request = self.request("/requests", self.employee.access_token, "POST", body)[1]
        path = "/requests/" + request["id"] + "/decision"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(
                    lambda _: self.request(
                        path,
                        self.approver.access_token,
                        "POST",
                        {"approved": False, "note": "Project membership is required"},
                    ),
                    range(2),
                )
            )
        assert sorted(result[0] for result in results) == [200, 409], results
        history = self.request("/requests?limit=1", self.employee.access_token)[1]
        assert len(history["items"]) == 1 and history["next_cursor"]
        older = self.request(
            "/requests?limit=1&before_id=" + history["next_cursor"],
            self.employee.access_token,
        )[1]
        assert (
            len(older["items"]) == 1
            and older["items"][0]["id"] != history["items"][0]["id"]
        )
        own = self.request("/requests", self.approver.access_token, "POST", body)[1]
        assert (
            self.request(
                "/requests/" + own["id"] + "/decision",
                self.approver.access_token,
                "POST",
                {"approved": True},
            )[0]
            == 403
        )
        assert (
            self.request(
                "/requests/" + own["id"], self.approver.access_token, "DELETE"
            )[0]
            == 204
        )

    def manage_approvers(self):
        assert self.request("/approvers", self.employee.access_token)[0] == 403
        assert (
            self.request(
                "/approvers",
                self.employee.access_token,
                "POST",
                {"principal_id": self.other.principal_id},
            )[0]
            == 403
        )
        status, listed, _ = self.request("/approvers", self.approver.access_token)
        assert status == 200
        assert any(
            approver["principal_id"] == self.approver_id and approver["bootstrap"]
            for approver in listed
        )
        status, added, _ = self.request(
            "/approvers",
            self.approver.access_token,
            "POST",
            {"principal_id": self.other.principal_id},
        )
        assert status == 201 and added["principal_id"] == self.other.principal_id, (status, added)
        assert (
            self.request(
                "/approvers",
                self.approver.access_token,
                "POST",
                {"principal_id": self.other.principal_id},
            )[0]
            == 409
        )
        assert self.request("/approvals", self.other.access_token)[0] == 200
        assert (
            self.request(
                "/approvers/" + self.approver_id,
                self.approver.access_token,
                "DELETE",
            )[0]
            == 400
        )
        assert (
            self.request(
                "/approvers/" + "019c3a51-0000-7000-8000-0000000000ff",
                self.approver.access_token,
                "DELETE",
            )[0]
            == 404
        )
        assert (
            self.request(
                "/approvers/" + self.other.principal_id,
                self.approver.access_token,
                "DELETE",
            )[0]
            == 204
        )
        assert self.request("/approvals", self.other.access_token)[0] == 403
        assert (
            self.request(
                "/approvers/" + self.other.principal_id,
                self.approver.access_token,
                "DELETE",
            )[0]
            == 404
        )
        listed = self.request("/approvers", self.approver.access_token)[1]
        assert all(approver["principal_id"] != self.other.principal_id for approver in listed)
        self.details.append(
            "Deployment-level bootstrap_approvers seed the system authority; runtime approver add/remove APIs require an existing approver, persist beyond restarts, and cannot remove bootstrap entries."
        )

    def screenshot(self, page, title):
        path = self.evidence_path(self._active_case_id, title, "png")
        page.screenshot(path=str(path), full_page=True)
        self.record_evidence(self._active_case_id, title, "image/png", path)

    def browser(self):
        with (
            self._forward_service(self._envoy_proxy_service(), 8082) as browser_port,
            sync_playwright() as playwright,
        ):
            browser = playwright.chromium.launch(
                args=[
                    f"--ignore-certificate-errors-spki-list={self.tls_spki}",
                    "--proxy-server=direct://",
                    "--proxy-bypass-list=*",
                    f"--host-resolver-rules=MAP {E2EOtherDefinitions.AUTHN_HOST}:8082 127.0.0.1:{browser_port}",
                ]
            )
            try:
                sessions = []
                for login in (self.employee, self.approver):
                    context = browser.new_context(
                        viewport={"width": 1440, "height": 1000}, locale="en-US"
                    )
                    context.add_cookies(
                        [
                            {
                                "name": "authguard_token",
                                "value": login.access_token,
                                "url": self.authn_issuer,
                                "httpOnly": True,
                                "secure": True,
                                "sameSite": "Lax",
                            }
                        ]
                    )
                    page = context.new_page()
                    page.goto(self.authn_issuer + "/auth/profile")
                    expect(page.get_by_test_id("profile-page")).to_be_visible()
                    expect(page.get_by_test_id("entitlement-submit")).to_be_visible()
                    sessions.append(page)
                employee, approver = sessions
                assert employee.get_by_test_id("profile-approvals").count() == 0
                employee.locator(
                    'input[data-testid="entitlement-resource"]'
                ).evaluate_all(
                    "(nodes, scope) => nodes.find(node => node.value === scope).click()",
                    self.SCOPE,
                )
                employee.get_by_test_id("entitlement-reason").fill(
                    "Quarterly retention analysis needs daily churn data"
                )
                employee.get_by_test_id("entitlement-submit").click()
                expect(
                    employee.get_by_test_id("entitlement-history").filter(
                        has_text="Pending"
                    )
                ).to_have_count(1)
                self.screenshot(employee, "enterprise-profile-1440-light")
                approver.get_by_role("button", name="Refresh", exact=True).click()
                approver.get_by_test_id("profile-approvals").click()
                card = approver.get_by_test_id("entitlement-approval").filter(
                    has_text="Quarterly retention analysis"
                )
                expect(card).to_be_visible()
                card.get_by_test_id("entitlement-review-note").fill(
                    "Approved for the daily churn project"
                )
                card.get_by_role("button", name="Approve", exact=True).click()
                expect(card).to_have_count(0)
                self.screenshot(approver, "enterprise-approvals-1440-light")
                # A fresh real LDAP/PKCE login picks up current immutable group membership.
                self.employee = self.login_ldap()
                assert self.employee.claims.get("partition") == "global"
                assert self.SCOPE in self.employee.claims.get("authguard_scope", [])
                self.rows([1])
                employee.get_by_role("button", name="Refresh", exact=True).click()
                expect(
                    employee.get_by_test_id("entitlement-history").filter(
                        has_text="Approved"
                    )
                ).to_have_count(1)
                for width in (390, 1920):
                    employee.set_viewport_size({"width": width, "height": 1000})
                    self.screenshot(employee, f"enterprise-profile-{width}")
                    assert employee.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth"
                    ), (
                        width,
                        employee.evaluate(
                            "[...document.querySelectorAll('*')].filter(node => node.getBoundingClientRect().right > innerWidth).slice(0,8).map(node => ({tag:node.tagName,cls:node.className,width:node.getBoundingClientRect().width}))"
                        ),
                    )
                employee.get_by_test_id("authguard-profile-trigger").click()
                employee.get_by_test_id("authguard-menu-profile").click()
                expect(employee.get_by_test_id("profile-page")).to_be_visible()
            finally:
                browser.close()

    def rows(self, expected, status=200):
        for host in E2EOtherDefinitions.WORKLOAD_HOSTS.values():
            actual, body = self._http(
                self.port,
                host,
                "/customer-growth/jobs",
                headers={"Authorization": "Bearer " + self.employee.access_token},
            )
            assert actual == status, (host, actual, body)
            if status == 200:
                self._expect_job_ids(host, body, expected)

    def bounds(self):
        for host in E2EOtherDefinitions.WORKLOAD_HOSTS.values():
            status, _ = self._http(
                self.port,
                host,
                "/customer-growth/jobs",
                method="POST",
                headers={"Authorization": "Bearer " + self.employee.access_token},
                json_body={},
            )
            assert status == 403
        policy = copy.deepcopy(self.coarse_policy)
        policy["role_bindings"].append(
            {
                "id": "01a23497-772c-7d61-8df4-1e52bc0b22e2",
                "principal_id": self.group_id,
                "role_id": self.role_id,
                "effect": "DENY",
                "resource_urn": self.LEAF,
                "conditions": {},
            }
        )
        self.policy(policy)
        try:
            self.rows([])
        finally:
            self.policy(self.coarse_policy)
        self.rows([1])
        group_dn = (
            "CN=CustomerGrowthAnalysts,OU=Groups,"
            + E2EOtherDefinitions.values(self.infrastructure.environment)["ldap"][
                "baseDn"
            ]
        )
        employee_dn = (
            "CN=LdapRetentionAnalyst,OU=People,"
            + E2EOtherDefinitions.values(self.infrastructure.environment)["ldap"][
                "baseDn"
            ]
        )
        service_dn = E2EOtherDefinitions.values(self.infrastructure.environment)[
            "ldap"
        ]["bindDn"]
        E2ELdap.modify(
            self.infrastructure,
            f"dn: {group_dn}\nchangetype: modify\nreplace: member\nmember: {service_dn}\n",
        )
        try:
            removed = self.login_ldap()
            assert self.group_id not in removed.claims.get("authguard_group_ids", [])
            status, _ = self._http(
                self.port,
                next(iter(E2EOtherDefinitions.WORKLOAD_HOSTS.values())),
                "/customer-growth/jobs",
                headers={"Authorization": "Bearer " + removed.access_token},
            )
            assert status == 403
        finally:
            E2ELdap.modify(
                self.infrastructure,
                f"dn: {group_dn}\nchangetype: modify\nreplace: member\nmember: {employee_dn}\n",
            )
        self.details.append(
            "Data approval adds no IAM role/action. LDAP group removal takes effect on re-login; retained canonical tokens remain bounded by their existing lifetime."
        )

    def persistence(self, config, definitions):
        before = self.request("/grants", self.employee.access_token)[1]
        assert len(before) == 1
        with E2EAuthguardConfig.temporary(
            self,
            config,
            entitlement=yaml.safe_dump(definitions, sort_keys=False),
        ):
            self.await_api()
            assert self.request("/grants", self.employee.access_token)[1] == before
            assert len(
                self.request("/catalog", self.employee.access_token)[1]["entitlement"]
            ) == len(definitions["entitlement"])
            self.rows([1])
        self.await_api()

    def retirement(self, config, definitions):
        changed = copy.deepcopy(definitions)
        changed["entitlement"] = [
            definition
            for definition in changed["entitlement"]
            if definition.get("scope") != self.SCOPE
        ]
        with E2EAuthguardConfig.temporary(
            self,
            config,
            entitlement=yaml.safe_dump(changed, sort_keys=False),
        ):
            self.await_api()
            assert self.request("/grants", self.employee.access_token)[1] == []
            assert (
                self.request(
                    "/requests",
                    self.employee.access_token,
                    "POST",
                    {"scope": self.SCOPE, "reason": "disabled"},
                )[0]
                == 400
            )
            self.rows([], status=403)
            # Disabled grants stay visible to administrators for explicit revocation.
            grant = next(
                grant
                for grant in self.request(
                    "/managed-grants", self.approver.access_token
                )[1]
                if grant["principal_id"] == self.employee.principal_id
            )
            assert (
                self.request(
                    "/grants/" + grant["id"], self.employee.access_token, "DELETE"
                )[0]
                == 403
            )
            assert (
                self.request(
                    "/grants/" + grant["id"], self.approver.access_token, "DELETE"
                )[0]
                == 204
            )
        self.await_api()
        self.employee = self.login_ldap()
        self.rows([], status=403)
        grant = self.request(
            "/grants",
            self.approver.access_token,
            "POST",
            {"principal_id": self.employee.principal_id, "scope": self.SCOPE},
        )
        assert grant[0] == 201, grant
        assert (
            self.request(
                "/grants",
                self.approver.access_token,
                "POST",
                {"principal_id": self.employee.principal_id, "scope": self.SCOPE},
            )[0]
            == 409
        )
        self.employee = self.login_ldap()
        assert self.employee.claims.get("partition") == "global"
        assert self.SCOPE in self.employee.claims.get("authguard_scope", [])
        self.rows([1])
        assert (
            self.request(
                "/grants/" + grant[1]["id"], self.approver.access_token, "DELETE"
            )[0]
            == 204
        )
        self.employee = self.login_ldap()
        self.rows([], status=403)

    def disabled(self):
        status, pending, _ = self.request(
            "/requests",
            self.employee.access_token,
            "POST",
            {
                "scope": self.SCOPE,
                "reason": "Pending when employment is suspended",
            },
        )
        assert status == 201
        path = "/api/v1/principals/" + self.employee.principal_id
        assert self.admin(path, "PATCH", {"status": "DISABLED"})[0] == 200
        try:
            assert self.request("/me", self.employee.access_token)[0] == 403
            decision = "/requests/" + pending["id"] + "/decision"
            assert (
                self.request(
                    decision, self.approver.access_token, "POST", {"approved": True}
                )[0]
                == 403
            )
            status, rejected, _ = self.request(
                decision,
                self.approver.access_token,
                "POST",
                {"approved": False, "note": "Employee account is suspended"},
            )
            assert status == 200 and rejected["status"] == "REJECTED"
        finally:
            assert self.admin(path, "PATCH", {"status": "ACTIVE"})[0] == 200
        assert self.request("/requests", self.employee.access_token)[1]["items"]
