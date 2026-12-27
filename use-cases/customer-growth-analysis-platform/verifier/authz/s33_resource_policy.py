"""Real LDAP group, employee Profile, one-step approvals and five-stack data scopes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import tempfile
import time

import httpx
import yaml

from playwright.sync_api import expect, sync_playwright
from cryptography.hazmat.primitives import serialization
from verifier.authn.standalone.workload_identity import WorkloadIdentityProof

from util.authguard_config import E2EAuthguardConfig
from util.certificates import E2ECertificates
from util.constant import E2EOtherDefinitions
from verifier.authn.authn_protocol import AuthnProtocolVerifier


class E2ES33ResourcePolicyVerifier(AuthnProtocolVerifier):
    scenario_id = "33"
    title = (
        "Enterprise LDAP groups, self-service resource requests and one-step approvals"
    )
    ROOT = "urn:iam:default:customer-growth:job:**"
    JOB_ID = 99123
    ITEM = f"/customer-growth/jobs/{JOB_ID}"
    LEAF = "urn:iam:default:customer-growth:job:" + ITEM[1:]
    SCOPE = "customer-growth.job.read"
    SERVICE = "customer-growth"

    def verifier(self, context):
        return self.execute(self.run)

    def gateway_response(self, host, path, **options):
        # A reset on one forwarded connection must not affect later operations.
        options.setdefault("timeout", 45)
        attempts = 2 if options.get("method", "GET") in ("GET", "HEAD") else 1
        for attempt in range(attempts):
            try:
                with self._forward_service(self.gateway, 8082) as port:
                    return self._http_response(port, host, path, **options)
            except (OSError, RuntimeError) as failure:
                cause = failure.__cause__
                while cause is not None and not isinstance(cause, httpx.TransportError):
                    cause = cause.__cause__
                if cause is None or attempt + 1 == attempts:
                    raise
                self.details.append(f"Reopened the gateway tunnel after a read transport error for {path}")

    def request(self, path, token=None, method="GET", body=None, headers=None):
        credentials = {"Authorization": "Bearer " + token} if token else {}
        status, text, response = self.gateway_response(
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/management/api/v1/policy" + path,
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
        status, text, _ = self.gateway_response(
            E2EOtherDefinitions.AUTHN_HOST,
            "/auth/management" + path,
            method=method,
            headers={
                "Authorization": "Bearer " + E2EOtherDefinitions.AUTHGUARD_API_TOKEN,
                **(headers or {}),
            },
            json_body=body,
        )
        if not text or not 200 <= status < 300:
            return status, text or None
        return status, json.loads(text)

    def login_ldap(self):
        with self._forward_service(self.gateway, 8082) as port:
            for attempt in range(2):
                status, response = self.post(
                    port,
                    "/auth/federation/ldap/verify",
                    {"login": "ldap-retention-analyst", "password": "ldap-retention-password"},
                )
                if (
                    attempt != 0
                    or status != 503
                    or response.get("message") != "LDAP authentication timed out"
                ):
                    break
                self.details.append("Retrying LDAP login after an upstream timeout")
                time.sleep(1)
        return self.canonical_login(status, response, expected_amr=["pwd"])

    def login_oidc(self, username):
        with self._forward_service(self.keycloak_service, 8080) as port:
            external = self._password_token(port, username, username + "-password")
        with self._forward_service(self.gateway, 8082) as port:
            status, response = self.post(
                port,
                "/auth/federation/oidc/oidc/token-exchange",
                {"subjectToken": external, "kind": "USER"},
            )
        return self.canonical_login(status, response, expected_amr=["oidc"])

    def await_api(self):
        if self.employee.claims["exp"] < time.time() + 150:
            self.employee = self.login_ldap()
        if self.approver.claims["exp"] < time.time() + 150:
            self.approver = self.login_oidc("direct-reader")
        if self.other and self.other.claims["exp"] < time.time() + 150:
            self.other = self.login_oidc("no-data-reader")
        deadline = time.monotonic() + 75
        last = None
        while time.monotonic() < deadline:
            try:
                status, body, _ = self.request("/me", self.employee.access_token)
                last = (status, body)
                if status == 200:
                    return
            except (OSError, RuntimeError) as error:
                last = error
            time.sleep(0.3)
        raise RuntimeError(f"Gateway employee API did not recover after the AuthZ roll: {last}")

    def chart_catalog(self):
        root = E2EOtherDefinitions.PROJECT_ROOT
        chart = root / "deploy/helm/authguard"
        base = (root / "etc/authz/manifests/authguard-authz.v1.policy.yaml").read_text()
        override = base.replace("authn.metadata.get", "authn.metadata.contract")

        def render(source):
            output = self._run(
                ("helm", "template", "policy-contract", str(source))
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
            override_path = changed_chart / "files/manifests/authguard-authz.v1.policy.yaml"
            override_path.unlink()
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
                assert before["checksum/policy-manifest"] != after["checksum/policy-manifest"]
            else:
                assert before == after, "A Policy manifest change must not roll AuthN"
        def claim(resources):
            return next(
                resource
                for resource in resources.values()
                if resource["kind"] == "ConfigMap"
                and "authguard-authz.v1.policy.yaml" in resource.get("data", {})
            )

        assert claim(default)["data"]["authguard-authz.v1.policy.yaml"].strip() == base.strip()
        assert claim(second)["data"]["authguard-authz.v1.policy.yaml"].strip() == override.strip()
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
            mount["mountPath"] == "/etc/authz/manifests/authguard-authz.v1.policy.yaml"
            and mount["subPath"] == "authguard-authz.v1.policy.yaml"
            for mount in pod["containers"][0]["volumeMounts"]
        )
        assert any(
            env["name"] == "AUTHGUARD__AUTHZ__SYSTEM_MANIFEST"
            and env["value"] == "/etc/authz/manifests/authguard-authz.v1.policy.yaml"
            for env in pod["containers"][0]["env"]
        )

    def base_catalog(self, config):
        base = yaml.safe_load(
            (E2EOtherDefinitions.PROJECT_ROOT / "etc/authz/manifests/authguard-authz.v1.policy.yaml").read_text()
        )
        with E2EAuthguardConfig.temporary(self, config):
            status, published = self.admin("/api/v1/policy?published=true")
            assert status == 200, (status, published)
            system = [
                row
                for row in published["policies"]
                if row["urn"].split(":", 5)[3:5] == ["authguard", "authz"]
            ]
            assert sorted(
                (record["urn"], record["scope"], record["method"])
                for record in system
            ) == sorted(
                (record["urn"], record["scope"], record["method"])
                for record in base["data"]["policies"]
            )
            status, catalog, _ = self.request("/catalog", self.employee.access_token)
            assert status == 200 and any(
                policy["urn"].split(":", 5)[3] == self.SERVICE for policy in catalog["policies"]
            ), (status, catalog)
            assert all(
                record["urn"].split(":", 6)[3] != "authguard"
                for record in catalog["policies"]
            )

    def run(self):
        self.step(
            "POL-00A: mount the trusted System Manifest and roll only AuthZ when it changes",
            self.chart_catalog,
        )
        self.approver_id = next(
            user["principal_id"]
            for user in self.principal_scenarios["keycloak"]["users"]
            if user["username"] == "direct-reader"
        )
        config = {
            "authz": {
                "policy": {
                    "enabled": True,
                }
            }
        }
        self.created_group = False
        self.created_rows = False
        self.created_delegations = []
        self.gateway = self._envoy_proxy_service()
        if self.context.deployer == "kubernetes" and "tls_spki" not in self.context.state:
            E2ECertificates.load_trust(self.infrastructure)
            self.context.state["gateway_cluster_ip"] = self.infrastructure.kubectl(
                "get", "service", self.gateway, "-n", self.namespace,
                "-o", "jsonpath={.spec.clusterIP}",
            ).output.strip()
        self.employee = self.login_ldap()
        self.allow_business_access(self.employee.principal_id)
        self.step(
            "POL-00B: register and serve the built-in AuthGuard API catalog",
            lambda: self.base_catalog(config),
        )
        self.approver = self.login_oidc("direct-reader")
        self.other = self.login_oidc("no-data-reader")
        try:
            self.step(
                "POL-01: materialize and verify the immutable LDAP group",
                self.group,
            )
            self.seed_policy_rows()
            self.definition = {
                "urn": self.LEAF,
                "scope": self.SCOPE,
                "method": "GET",
                "resource_filter": {"selector": "jobs", "key_map": {"jobs": "job_id"}},
            }
            self.fallback = {
                "urn": self.LEAF.rsplit("/", 1)[0] + "/*",
                "scope": "customer-growth.job.item",
                "method": "GET",
                "active": False,
            }
            with E2EAuthguardConfig.temporary(self, config):
                self.publish([self.definition, self.fallback])
                status, approver = self.admin(
                    "/api/v1/policy/approvers",
                    "POST",
                    {"principal_id": self.approver_id},
                )
                assert status == 201, (status, approver)
                self.created_delegations.append(approver["id"])
                self.await_api()
                self.step(
                    "POL-02..07: reject impersonation, missing credentials, CSRF and invalid resource requests",
                    self.security,
                )
                self.step(
                    "POL-08..13: concurrent submissions, private history, cancellation and one-time review",
                    self.lifecycle,
                )
                self.step(
                    "POL-30..34: administrative approval delegation and revocation",
                    self.manage_approvers,
                )
                self.step(
                    "POL-14..17: real Profile resource tree, administrator approval and five-stack row access",
                    self.browser,
                )
                self.step(
                    "POL-18..22: an approved binding permits the selected operation with no fallback to a broader scope",
                    self.bounds,
                )
                self.step(
                    "POL-23..25: registered policies and approval persistence across AuthZ restart",
                    lambda: self.persistence(config),
                )
                self.step(
                    "POL-26..28: retire definitions and revoke grants without expanding stale tokens",
                    self.retirement,
                )
                self.step(
                    "POL-29: reject disabled users and retain audit history",
                    self.disabled,
                )
        finally:
            self.cleanup_policy_fixtures()

    @staticmethod
    def job_tables():
        return [
            f"e2e_authguard_customer_growth_{stack}.e2e_authguard_customer_growth_jobs"
            for stack in ("go_sqlx", "rust_sqlx", "python_sqlalchemy", "spring_jdbc", "spring_jpa")
        ]

    def seed_policy_rows(self):
        statements = [
            f"INSERT INTO {table} "
            "(id, region, tenant_id, workspace_id, project_id, job_id, display_name, status, owner_user_id) "
            f"VALUES ({self.JOB_ID}, 'global', 'example-corp', 'policy-verifier', "
            f"'approval-fixture', '{self.JOB_ID}', 'Policy approval example', 'READY', 'growth-analyst');"
            for table in self.job_tables()
        ]
        self.postgresql_query("BEGIN; " + " ".join(statements) + " COMMIT;")
        self.created_rows = True

    def cleanup_policy_fixtures(self):
        selectors = (
            "(SELECT id FROM iam_authz_policy "
            "WHERE service = 'customer-growth' "
            f"AND (urn = '{self.LEAF}' OR urn = '{self.LEAF.rsplit('/', 1)[0]}/*') "
            "AND service = 'customer-growth' AND scope IN ('customer-growth.job.read', 'customer-growth.job.item'))"
        )
        statements = [
            f"DELETE FROM iam_authz_binding WHERE policy_id IN {selectors};",
            f"DELETE FROM iam_authz_binding_request WHERE policy_id IN {selectors};",
            f"DELETE FROM iam_authz_policy WHERE id IN {selectors};",
        ]
        if self.created_delegations:
            ids = ", ".join(f"'{id}'" for id in self.created_delegations)
            statements.insert(2, f"DELETE FROM iam_authz_approver WHERE id IN ({ids});")
        if self.created_group:
            statements.extend((
                "DELETE FROM iam_authn_principal_link "
                f"WHERE principal_id = '{self.group_id}' AND provider = 'ldap';",
                f"DELETE FROM iam_principal WHERE id = '{self.group_id}' AND kind = 'GROUP';",
            ))
        if self.created_rows:
            statements.extend(
                f"DELETE FROM {table} WHERE id = {self.JOB_ID} AND workspace_id = 'policy-verifier';"
                for table in self.job_tables()
            )
        self.postgresql_query("BEGIN; " + " ".join(statements) + " COMMIT;")

    def publish(self, policies):
        status, response = self.admin("/api/v1/policy", "PUT", self.policy_manifest(policies))
        assert status == 200, (status, response)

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
        status, principals = self.admin("/api/v1/principals?limit=1000")
        assert status == 200, (status, principals)
        existing = {principal["id"] for principal in principals["items"]}
        status, group = self.admin(
            "/api/v1/principal-discovery/materialize",
            "POST",
            {"reference": candidate, "principal_id": ""},
        )
        assert status == 201 and group["kind"] == "GROUP", (status, group)
        self.group_id = group["id"]
        self.created_group = self.group_id not in existing
        self.employee = self.login_ldap()
        assert self.group_id in self.employee.claims["authguard_group_ids"]
        self.details.append(
            "Real LDAPS user bind reads member DNs and immutable group entryUUIDs; only pre-materialized active GROUP Principals become canonical group IDs."
        )

    def security(self):
        for credential in (None, "tampered", E2EOtherDefinitions.AUTHGUARD_API_TOKEN):
            assert self.request("/me", credential)[0] == 401
        # Use the workload pre-authorized by scenario 30.
        key = serialization.load_pem_private_key(
            (E2EOtherDefinitions.PROJECT_ROOT / "src/sdk/testdata/workload-key.pem").read_bytes(),
            password=None,
        )
        assertion = WorkloadIdentityProof.assertion(
            key, "browser", "primary", self.authn_issuer + "/auth/oidc/token",
        )
        status, body, _ = self.gateway_response(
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
        assert status == 200, (status, body)
        assert self.request("/me", json.loads(body)["access_token"])[0] == 401
        workload_token = json.loads(body)["access_token"]
        for host in E2EOtherDefinitions.WORKLOAD_HOSTS.values():
            status, rows, _ = self.gateway_response(
                host,
                E2EOtherDefinitions.RETENTION_JOBS,
                headers={"Authorization": "Bearer " + workload_token},
            )
            assert status == 200, (host, status, rows)
            self._expect_job_ids("Workload grants remain independent", rows, [1, 2, 6])
        for principal_id in (self._jwt_claims(workload_token)["principal_id"], self.group_id):
            assert (
                self.request(
                    "/grants",
                    self.approver.access_token,
                    "POST",
                    {"principal_id": principal_id, "scope": self.SCOPE},
                )[0]
                == 401
            )
        assert (
            self.request("/requests/not-a-uuid", self.employee.access_token)[0] == 400
        )

        assert self.request("/approvals", self.employee.access_token)[0] == 403
        assert self.request("/managed-grants", self.employee.access_token)[0] == 401
        assert (
            self.request(
                "/grants",
                self.employee.access_token,
                "POST",
                {"principal_id": self.employee.principal_id, "scope": self.SCOPE},
            )[0]
            == 401
        )
        assert (
            self.request(
                "/grants",
                self.approver.access_token,
                "POST",
                {"principal_id": self.approver_id.upper(), "scope": self.SCOPE},
            )[0]
            == 401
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
        assert self.request("/me", "tampered", headers=cookie)[0] == 401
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
        path = "/api/v1/policy/approvers"
        body = {"principal_id": self.other.principal_id}
        assert self.request("/approvers", self.employee.access_token)[0] == 401
        assert self.request("/approvers", self.approver.access_token, "POST", body)[0] == 401
        status, listed = self.admin(path)
        assert status == 200
        assert any(
            approver["principal_id"] == self.approver_id and approver["id"] in self.created_delegations
            for approver in listed
        )
        status, added = self.admin(path, "POST", body)
        assert status == 201 and added["principal_id"] == self.other.principal_id, (status, added)
        self.created_delegations.append(added["id"])
        assert self.admin(path, "POST", body)[0] == 409
        assert self.request("/approvals", self.other.access_token)[0] == 200
        revoke = path + "/" + self.other.principal_id
        assert self.admin(revoke, "DELETE")[0] == 204
        assert self.request("/approvals", self.other.access_token)[0] == 403
        assert self.admin(revoke, "DELETE")[0] == 404
        listed = self.admin(path)[1]
        assert all(approver["principal_id"] != self.other.principal_id for approver in listed)

    def screenshot(self, page, title):
        path = self.evidence_path(self._active_case_id, title, "png")
        page.screenshot(path=str(path), full_page=True)
        self.record_evidence(self._active_case_id, title, "image/png", path)

    def browser(self):
        self.await_api()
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
                    expect(page.get_by_test_id("policy-submit")).to_be_visible()
                    sessions.append(page)
                employee, approver = sessions
                assert employee.get_by_test_id("profile-approvals").count() == 0
                employee.locator(
                    'input[data-testid="policy-resource"]'
                ).evaluate_all(
                    "(nodes, scope) => nodes.find(node => node.value === scope).click()",
                    self.SCOPE,
                )
                employee.get_by_test_id("policy-reason").fill(
                    "Quarterly retention analysis needs daily churn data"
                )
                employee.get_by_test_id("policy-submit").click()
                expect(
                    employee.get_by_test_id("policy-history").filter(
                        has_text="Pending"
                    )
                ).to_have_count(1)
                self.screenshot(employee, "enterprise-profile-1440-light")
                approver.get_by_role("button", name="Refresh", exact=True).click()
                approver.get_by_test_id("profile-approvals").click()
                card = approver.get_by_test_id("policy-approval").filter(
                    has_text="Quarterly retention analysis"
                )
                expect(card).to_be_visible()
                expect(card.get_by_text(f"{self.SCOPE} · GET · {self.LEAF}", exact=True)).to_be_visible()
                self.screenshot(approver, "enterprise-approvals-pending-1440-light")
                card.get_by_test_id("policy-review-note").fill(
                    "Approved for the daily churn project"
                )
                card.get_by_role("button", name="Approve", exact=True).click()
                expect(card).to_have_count(0)
                self.screenshot(approver, "enterprise-approvals-1440-light")
                # A fresh real LDAP/PKCE login picks up current immutable group membership.
                self.employee = self.login_ldap()
                assert self.employee.claims.get("partition") == "default"
                self.rows([self.JOB_ID])
                employee.get_by_role("button", name="Refresh", exact=True).click()
                expect(
                    employee.get_by_test_id("policy-history").filter(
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
            actual, body, _ = self.gateway_response(
                host,
                self.ITEM,
                headers={"Authorization": "Bearer " + self.employee.access_token},
            )
            assert actual == status, (host, actual, body)
            if status == 200:
                assert [int(json.loads(body)["id"])] == expected, (host, body)

    def bounds(self):
        for host in E2EOtherDefinitions.WORKLOAD_HOSTS.values():
            for method, path in (
                ("POST", self.ITEM),
                ("GET", self.ITEM.rsplit("/", 1)[0] + "/2"),
            ):
                status, _, _ = self.gateway_response(
                    host,
                    path,
                    method=method,
                    headers={"Authorization": "Bearer " + self.employee.access_token},
                )
                assert status == 403, (host, method, path, status)
        group_path = "/api/v1/principals/" + self.group_id
        assert self.admin(group_path, "PATCH", {"status": "DISABLED"})[0] == 200
        try:
            self.rows([self.JOB_ID])
        finally:
            assert self.admin(group_path, "PATCH", {"status": "ACTIVE"})[0] == 200

    def persistence(self, config):
        status, before, _ = self.request("/grants", self.employee.access_token)
        assert status == 200
        assert len([grant for grant in before if grant["scope"] == self.SCOPE]) == 1
        assert any(grant["scope"] == E2EOtherDefinitions.JOB_LIST_ROLE for grant in before)
        with E2EAuthguardConfig.temporary(self, config):
            self.await_api()
            assert self.request("/grants", self.employee.access_token)[1] == before
            self.rows([self.JOB_ID])
        self.await_api()

    def retirement(self):
        status, active, _ = self.request("/grants", self.employee.access_token)
        assert status == 200
        own = [grant for grant in active if grant["scope"] == self.SCOPE]
        assert len(own) == 1
        original_id = own[0]["id"]
        unrelated_ids = {grant["id"] for grant in active} - {original_id}
        self.publish([self.definition | {"version": 2}])
        self.rows([self.JOB_ID])
        self.publish([self.definition | {"active": False}])
        self.rows([], status=403)
        status, retained, _ = self.request("/grants", self.employee.access_token)
        assert status == 200
        assert {grant["id"] for grant in retained} == unrelated_ids
        base = "/api/v1/policy"
        assert any(grant["id"] == original_id for grant in self.admin(base + "/managed-grants")[1])
        assert self.request("/grants/" + original_id, self.approver.access_token, "DELETE")[0] == 401
        assert self.admin(base + "/grants/" + original_id, "DELETE")[0] == 204
        body = {
            "principal_id": self.employee.principal_id,
            "service": self.SERVICE,
            "scope": self.SCOPE,
        }
        status, granted = self.admin(base + "/grants", "POST", body)
        assert status == 201, (status, granted)
        assert self.admin(base + "/grants", "POST", body)[0] == 409
        self.rows([self.JOB_ID])
        assert self.admin(base + "/grants/" + granted["id"], "DELETE")[0] == 204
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
