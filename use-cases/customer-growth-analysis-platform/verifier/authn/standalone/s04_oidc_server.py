"""Vertical OIDC user/workload cases; execute only through runner.py."""

from __future__ import annotations
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import sys
import tempfile
import uuid
import time
from urllib import parse, request
from cryptography.hazmat.primitives.asymmetric import rsa
from playwright.sync_api import expect, sync_playwright
import pyotp
import re
import yaml
from util.constant import E2EOtherDefinitions
from util.images import E2EImagesDefinitions
from util.process import E2EProcessHelper
from verifier.context import BaseVerifier, VerificationContext, VerificationResult
from verifier.authn.standalone.oidc_topology import OidcTopology
from verifier.authn.standalone.workload_identity import WorkloadIdentityProof


class E2ES04OidcServerVerifier(OidcTopology, BaseVerifier):
    scenario_id = "04"

    title = "AuthN: native OIDC user/workload, four SDKs and real browser over TLS"

    requires_deployer = False

    def deploy(self, context: VerificationContext) -> None:
        """A local real-process topology is owned and cleaned inside execute."""

    def init(self, context: VerificationContext) -> None:
        """Every execution uses a disposable SQLite store and generated TLS CA."""

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self.run)

    def run(self):
        self.root = E2EOtherDefinitions.PROJECT_ROOT

        self.images = E2EImagesDefinitions.E2EImageCatalog.from_environment()
        self.business_hits = 0
        with ExitStack() as stack:
            self.directory = Path(
                stack.enter_context(
                    tempfile.TemporaryDirectory(
                        prefix=".authguard-oidc-e2e-",
                        dir=E2EOtherDefinitions.AUTHGUARD_DEPLOY_DIR,
                    )
                )
            )
            self.step(
                "Build current AuthN, Web and all four native SDK examples", self.build
            )
            self.start_idp(stack)
            for self.backend in ("sqlite", "postgres"):
                with ExitStack() as runtime:
                    if self.backend == "postgres":
                        self.step(
                            "PostgreSQL: start an isolated bounded database",
                            lambda: self.postgres(runtime),
                        )
                    self.tls(runtime)
                    self.start_ldap(runtime)
                    self.configure()
                    self.start_envoy(runtime)
                    self.start(runtime)
                    self.bootstrap_workload()
                    self.start_pdp(runtime)
                    for title, operation in [
                        (
                            "Discovery, OIDC errors and registered WORKLOAD identity",
                            self.protocol,
                        ),
                        (
                            "Authorization Code/PKCE, one-use redemption and UserInfo",
                            self.user_code,
                        ),
                        (
                            "Real LDAP verification, shared TOTP and cross-authority replay rejection",
                            self.verify_totp,
                        ),
                        (
                            "Four SDK entries, reusable workload features and verified TLS",
                            self.sdks,
                        ),
                        (
                            "Real policy API, all table UUID v7 types and references",
                            self.uuid_storage,
                        ),
                        (
                            "Business policy import protects system policies and preserves version IDs",
                            self.business_policy_import,
                        ),
                        (
                            "Policy approval works while AuthN is offline and preserves revocation history",
                            self.policy_approval,
                        ),
                        (
                            "Chromium login/callback/reload/logout and styled layouts",
                            self.browser,
                        ),
                        (
                            "Register live OIDC and SAML IdPs, reject conflicts and invalidate changed flows",
                            self.register_dynamic_federation_providers,
                        ),
                        (
                            "Real Keycloak federation connect/callback and native OIDC completion",
                            self.federated_browser,
                        ),
                        (
                            "Real Keycloak SAML, signed requests/assertions, browser binding and native OIDC completion",
                            self.saml_browser,
                        ),
                        (
                            "Credential rotation, disabled Principal and restart persistence",
                            self.rotation,
                        ),
                        (
                            "Database SSO survives restart and deletion immediately removes discovery",
                            self.delete_dynamic_federation_providers,
                        ),
                        (
                            "Commented reference examples leave authentication features disabled",
                            self.disabled_reference,
                        ),
                    ]:
                        self.step(f"{self.backend}: {title}", operation)
            self.details.append(
                "Real AuthN/AuthZ binaries, SQLite BLOB/PostgreSQL UUID storage, TLS, SPA and four SDKs passed; deployed Envoy/business CRUD remains covered by scenarios 00/31."
            )

    def disabled_reference(self):
        config = yaml.safe_load(self.config_path.read_text())
        reference = yaml.safe_load((self.root / "etc/authguard.yaml").read_text())
        for section in ("standalone", "federation"):
            config["authn"].pop(section, None)
            if section in reference["authn"]:
                config["authn"][section] = reference["authn"][section]
        self.stop()
        self.config_path.write_text(yaml.safe_dump(config))
        self.spawn()
        status, metadata, _ = self.http("/.well-known/authn.json")
        assert status == 200
        for feature in metadata["standalone"].values():
            assert feature["enabled"] is False, feature
        for protocol in ("ldap", "oidc", "saml2", "oauth2"):
            assert metadata["federation"][protocol] == []
        assert "AG_AUTH" not in json.dumps(metadata)
        status, result, headers = self.http(
            "/auth/federation/discover", json_body={"domain": "oidc.example.org"}
        )
        assert status == 404 and result["error"] == "sso_not_enabled"
        assert headers["Cache-Control"] == "no-store"
        for path in (
            "/auth/password/verify",
            "/auth/totp/enroll/challenge",
            "/auth/webauthn/register/challenge",
            "/auth/wallet/challenge",
            "/auth/oidc/token",
            "/auth/federation/ldap/verify",
        ):
            assert self.http(path, json_body={})[0] == 404, path
        for path in (
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/auth/federation/oidc/oidc/connect",
            "/auth/federation/oidc/corporate/connect",
            "/auth/federation/saml2/saml2/connect",
            "/auth/federation/oauth2/github/connect",
        ):
            assert self.http(path)[0] == 404, path

    def business_policy_import(self):
        base = "/auth/management/api/v1"
        headers = {"Authorization": "Bearer " + self.admin_token}
        policy = {
            "urn": "urn:iam:default:customer-growth:job:jobs/*",
            "scope": "job.delete",
            "method": "DELETE",
        }

        def publish(policies, auth=headers):
            return self.http(base + "/policy", method="PUT", json_body=self.policy_manifest(policies), headers=auth)

        assert publish([policy], {})[0] == 401
        status, normalized, _ = publish([policy])
        assert status == 200 and normalized["policies"][0]["statements"][0]["effect"] == "ALLOW"

        binding = {
            "schemaVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "customer-growth-binding-v1", "description": "E2E workload access."},
            "data": {"bindings": [{"policy": policy["scope"], "members": ["account:worker"]}]},
        }
        binding_path = base + "/bindings?service=customer-growth"
        assert self.http(binding_path, method="PUT", json_body=binding)[0] == 401
        missing = binding | {"data": {"bindings": [
            {"policy": policy["scope"], "members": ["account:worker", "account:missing"]}
        ]}}
        assert self.http(binding_path, method="PUT", json_body=missing, headers=headers)[0] == 400

        def bindings():
            query = (
                "SELECT count(*) FROM iam_authz_binding a JOIN iam_authz_policy p ON p.id = a.policy_id "
                "WHERE p.service = 'customer-growth' AND p.scope = 'job.delete'"
            )
            if self.backend == "postgres":
                return int(self.pg_query(query).strip())
            with sqlite3.connect(self.database) as connection:
                return connection.execute(query).fetchone()[0]

        assert bindings() == 0
        for _ in range(2):
            assert self.http(binding_path, method="PUT", json_body=binding, headers=headers)[0] == 204
        assert bindings() == 1

        def versions():
            query = "SELECT version FROM iam_authz_policy WHERE scope = 'job.delete' ORDER BY version"
            if self.backend == "postgres":
                return [int(value) for value in self.pg_query(query).splitlines() if value.strip()]
            with sqlite3.connect(self.database) as connection:
                return [row[0] for row in connection.execute(query)]

        assert publish(normalized["policies"])[0] == 200 and versions() == [1]
        second = policy | {"version": 2, "statements": [{"effect": "DENY"}]}
        reserved = policy | {"urn": "urn:iam:default:authguard:authz:jobs/*"}
        assert publish([second, reserved])[0] == 400 and versions() == [1]
        assert publish([reserved])[0] == 400
        assert publish([second])[0] == 200 and versions() == [1, 2]
        status, document, _ = self.http(base + "/policy?published=true", headers=headers)
        assert status == 200
        assert sorted(p["version"] for p in document["policies"] if p["scope"] == policy["scope"]) == [1, 2]
        assert len([p for p in document["policies"] if ":authguard:authz:" in p["urn"]]) == 104


    def policy_approval(self):
        api = "/auth/management/api/v1"
        approvals = api + "/policy"
        admin = {"Authorization": "Bearer " + self.admin_token}
        employee = {"Authorization": "Bearer " + self.user_token}
        job_path = "/customer-growth/jobs/policy-only"
        business = employee | {"Host": "tenant-a.test"}
        policy = {
            "urn": "urn:iam:default:tenant-api:job:" + job_path.lstrip("/"),
            "method": "GET",
            "scope": "job.policy-read",
        }
        reviewer_id = self.bootstrap_account("policy-reviewer", "Policy reviewer")
        browser = self.new_opener()
        assert self.http(
            "/auth/password/verify",
            json_body={"login": "policy-reviewer", "password": self.password},
            opener=browser,
        )[0] == 200
        status, credentials, _ = self.http(
            "/auth/oidc/token", form=self.authorization(opener=browser), opener=browser,
        )
        assert status == 200, status
        reviewer_auth = {"Authorization": "Bearer " + credentials["access_token"]}
        status, reviewer, _ = self.http(approvals + "/me", headers=reviewer_auth)
        assert status == 200 and reviewer["principal_id"] == reviewer_id, (status, reviewer)

        def publish(version):
            return self.http(api + "/policy", method="PUT", headers=admin, json_body=self.policy_manifest([version]))

        def delegate(target, headers=admin):
            return self.http(
                approvals + "/approvers",
                headers=headers,
                json_body={"principal_id": reviewer_id, **target},
            )

        assert publish(policy)[0] == 200
        assert self.http(job_path, headers=business, opener=self.new_opener())[0] == 403
        policies = self.http(api + "/policy?published=true", headers=admin)[1]["policies"]
        policy_id = next(item["id"] for item in policies if item["scope"] == policy["scope"])
        target = {"policy_id": policy_id}
        assert delegate(target, reviewer_auth)[0] == 401
        restricted = target | {"resource_urn": policy["urn"].replace("policy-only", "another-job")}
        status, delegation, _ = delegate(restricted)
        assert status == 201, (status, delegation)
        application = {"service": "tenant-api", "scope": policy["scope"], "reason": "On-call operations"}
        result = self.http(approvals + "/requests", headers=employee, json_body=application)
        assert result[0] == 400, result
        status, record, _ = self.http(
            approvals + "/requests", headers=employee, json_body=application | {"duration_seconds": 1800},
        )
        assert status == 201 and record["status"] == "PENDING", (status, record)
        decision_path = approvals + "/requests/" + record["id"] + "/decision"
        assert self.http(approvals + "/approvals", headers=reviewer_auth)[1]["items"] == []
        assert self.http(decision_path, headers=reviewer_auth, json_body={"approved": True})[0] == 403
        status, delegation, _ = delegate(target)
        assert status == 201, (status, delegation)
        queue = self.http(approvals + "/approvals", headers=reviewer_auth)[1]
        assert [item["id"] for item in queue["items"]] == [record["id"]]
        self.stop()
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(
                    lambda _: self.http(decision_path, headers=reviewer_auth, json_body={"approved": True}, opener=self.new_opener()),
                    range(2),
                ))
            assert sorted(result[0] for result in results) == [200, 409], results
        finally:
            self.spawn()
        status, grants, _ = self.http(approvals + "/grants", headers=employee)
        grants = [grant for grant in grants if grant["scope"] == policy["scope"]]
        assert status == 200 and len(grants) == 1 and grants[0]["expires_at"], (status, grants)
        assert self.http(job_path, headers=business, opener=self.new_opener())[0] == 200
        assert self.http(
            approvals + "/approvers/" + reviewer_id + "?delegation_id=" + delegation["id"],
            method="DELETE",
            headers=admin,
        )[0] == 204
        assert self.http(job_path, headers=business, opener=self.new_opener())[0] == 200
        next_version = policy | {"version": 2, "statements": [{"effect": "DENY"}]}
        assert publish(next_version)[0] == 200
        assert self.http(job_path, headers=business, opener=self.new_opener())[0] == 200
        assert publish(policy | {"active": False})[0] == 200
        assert self.http(job_path, headers=business, opener=self.new_opener())[0] == 403
        assert self.http(approvals + "/grants/" + grants[0]["id"], method="DELETE", headers=admin)[0] == 204
        self.details.append(f"{self.backend}: scoped delegation, atomic approval, pinned policy revision and revocation verified")
        self.role_policy_approval(reviewer_id, reviewer_auth, employee, admin)
        self.collection_policy(admin, employee)

    def collection_policy(self, admin, employee):
        api = "/auth/management/api/v1"
        path = "/customer-growth/jobs/reports/entries"
        urn = "urn:iam:default:tenant-api:job:" + path.lstrip("/")
        business = employee | {"Host": "tenant-a.test"}
        policy = {
            "urn": urn + "/**",
            "scope": "reports.read",
            "method": "GET",
            "resource_filter": {"selector": "reports", "key_map": {"entries": "report_id"}},
        }
        assert self.http(
            api + "/policy", method="PUT", headers=admin, json_body=self.policy_manifest([policy]),
        )[0] == 200
        principal = self.registration["principal"]["principalId"]
        for report in ("first", "second"):
            status, result, _ = self.http(
                api + "/policy/grants",
                headers=admin,
                json_body={
                    "principal_id": principal,
                    "scope": policy["scope"],
                    "resource_urn": urn + "/" + report,
                },
            )
            assert status == 201, (status, result)
        assert self.http(path, headers=business, opener=self.new_opener())[0] == 200
        assert self.http(path + "/first", headers=business, opener=self.new_opener())[0] == 200
        assert self.http(path + "/third", headers=business, opener=self.new_opener())[0] == 403
        blocked = policy | {"version": 2, "statements": [{"effect": "DENY"}]}
        assert self.http(
            api + "/policy", method="PUT", headers=admin, json_body=self.policy_manifest([blocked]),
        )[0] == 200
        status, result, _ = self.http(
            api + "/policy/grants",
            headers=admin,
            json_body={
                "principal_id": principal,
                "scope": policy["scope"],
                "resource_urn": urn + "/second",
            },
        )
        assert status == 201, (status, result)
        assert self.http(path, headers=business, opener=self.new_opener())[0] == 200
        assert self.http(path + "/first", headers=business, opener=self.new_opener())[0] == 200
        assert self.http(path + "/second", headers=business, opener=self.new_opener())[0] == 403

    def role_policy_approval(self, reviewer, reviewer_auth, employee, admin):
        api = "/auth/management/api/v1"
        access = api + "/policy"
        business = employee | {"Host": "tenant-a.test"}
        role_path = "/customer-growth/jobs/role-test"
        replacement_path = "/customer-growth/jobs/new-role"
        records = [
            {
                "urn": "urn:iam:default:tenant-api:job:" + path.lstrip("/"),
                "scope": scope,
                "method": "GET",
            }
            for path, scope in ((role_path, "role.test"), (replacement_path, "role.new"))
        ]
        assert self.http(api + "/policy", method="PUT", headers=admin, json_body=self.policy_manifest(records))[0] == 200
        policies = self.http(api + "/policy?published=true", headers=admin)[1]["policies"]
        ids = {entry["scope"]: entry["id"] for entry in policies}
        definition = {
            "name": "Scoped test role",
            "policy_ids": [ids["role.test"]],
            "request_config": {"max_duration_seconds": 1800},
        }

        def publish(role):
            return self.http(api + "/roles", headers=admin, json_body=role)

        status, role, _ = publish(definition)
        assert status == 201, (status, role)
        assert publish(definition)[1]["id"] == role["id"]
        assert publish(definition | {"policy_ids": [ids["role.new"]]})[0] == 400
        status, second, _ = publish(definition | {"version": 2, "policy_ids": [ids["role.new"]]})
        assert status == 201 and second["id"] != role["id"], (status, second)
        status, delegation, _ = self.http(
            access + "/approvers", headers=admin,
            json_body={"principal_id": reviewer, "role_id": role["id"]},
        )
        assert status == 201, (status, delegation)
        status, application, _ = self.http(
            access + "/requests", headers=employee,
            json_body={"role_id": role["id"], "duration_seconds": 900, "reason": "Test a role revision"},
        )
        assert status == 201 and application["role_id"] == role["id"], (status, application)
        status, decision, _ = self.http(
            access + "/requests/" + application["id"] + "/decision",
            headers=reviewer_auth, json_body={"approved": True},
        )
        assert status == 200 and decision["status"] == "APPROVED", (status, decision)
        binding_list = self.http(api + "/role-bindings?published=true", headers=admin)[1]["role_bindings"]
        granted = next(binding for binding in binding_list if binding["role_id"] == role["id"])
        assert self.http(role_path, headers=business, opener=self.new_opener())[0] == 200
        assert self.http(replacement_path, headers=business, opener=self.new_opener())[0] == 403
        assert publish(definition | {"active": False})[0] == 201
        assert self.http(role_path, headers=business, opener=self.new_opener())[0] == 403
        assert self.http(api + "/role-bindings/" + granted["id"] + "?published=true", method="DELETE", headers=admin)[0] == 204


    def grant_reader(self, principal_id, headers):
        status, binding, _ = self.http(
            "/auth/management/api/v1/role-bindings",
            headers=headers,
            json_body={
                "principal_id": principal_id,
                "role_id": self.reader_role,
                "resource_urn": self.read_resource,
            },
        )
        assert status == 201, (status, binding)
        return binding

    def uuid_storage(self):
        api = "/auth/management/api/v1"
        headers = {"Authorization": "Bearer " + self.admin_token}

        console_config = yaml.safe_load(self.config_path.read_text())
        console_config["server"]["authz"]["api_http_bind"] = None
        console_config["server"]["authz"]["api_key"] = ""
        console_path = self.config_path.with_name("console.yaml")
        console_path.write_text(yaml.safe_dump(console_config))
        output = self.command(
            (
                self.root / "target/debug/authguard",
                "--config",
                console_path,
                "console",
                "status",
            )
        )
        assert '"policy_revision"' in output, "console must work without a network API or API key"

        base = "urn:iam:default:tenant-api:job:customer-growth/jobs/"
        status, result, _ = self.http(
            api + "/policy",
            method="PUT",
            headers=headers,
            json_body=self.policy_manifest([{"scope": "access.read", "urn": base + "*", "method": "GET"}]),
        )
        assert status == 200, (status, result)
        status, published, _ = self.http(api + "/policy?published=true", headers=headers)
        assert status == 200, (status, published)
        policy_id = next(item["id"] for item in published["policies"] if item["scope"] == "access.read")
        status, role, _ = self.http(
            api + "/roles",
            headers=headers,
            json_body={"name": "Reader", "policy_ids": [policy_id]},
        )
        assert status == 201, (status, role)
        self.reader_role = role["id"]
        self.read_resource = base + "daily"
        workload = "019c3a51-0000-7000-8000-000000000001"
        binding = self.grant_reader(workload, headers)
        assert uuid.UUID(role["id"]).version == uuid.UUID(binding["id"]).version == 7
        status, decision, _ = self.http(
            api + "/authorize",
            json_body={
                "principal_id": workload,
                "action": "access.read",
                "resource_urn": self.read_resource,
                "context": {"requestMethod": "GET"},
            },
            headers=headers,
        )
        assert status == 200 and decision["allowed"], (status, decision)
        before = self.business_hits
        status, job, _ = self.http(
            "/customer-growth/jobs/daily",
            headers={"Authorization": "Bearer " + self.workload_token, "Cookie": "authguard_token=" + self.workload_token + "; business_session=keep"},
            opener=self.new_opener(),
        )
        assert (
            status == 200
            and job["jobId"] == "daily"
            and self.business_hits == before + 1
        )
        forwarded = self.claims(self.forwarded_authorization.removeprefix("Bearer "), issuer="authguard-authz")
        canonical = self.claims(self.workload_token)
        assert self.forwarded_cookie == "business_session=keep"
        assert forwarded["aud"] == "biz-app"
        assert forwarded["authguardOrigin"] is True
        assert forwarded["principal_id"] == canonical["principal_id"]
        assert forwarded["exp"] <= canonical["exp"]
        assert forwarded["exp"] <= int(time.time()) + 60
        assert (
            self.http(
                "/customer-growth/jobs/other",
                headers={"Authorization": "Bearer " + self.workload_token},
                opener=self.new_opener(),
            )[0]
            == 403
        )
        assert (
            self.http(
                "/customer-growth/jobs/daily",
                headers={
                    "Authorization": "Bearer " + self.workload_token[:-4] + "bad!"
                },
                opener=self.new_opener(),
            )[0]
            == 401
        )
        assert (
            self.http(
                "/customer-growth/jobs/daily",
                headers={"Authorization": "Bearer " + self.user_token},
                opener=self.new_opener(),
            )[0]
            == 403
        )
        assert (
            self.business_hits == before + 1
        ), "Denied requests reached the business service"
        self.grant_reader(self.registration["principal"]["principalId"], headers)
        assert (
            self.http(
                "/customer-growth/jobs/daily",
                headers={"Authorization": "Bearer " + self.user_token},
                opener=self.new_opener(),
            )[0]
            == 200
        )

        self.details.append(
            "Real Envoy TLS -> jwt_authn -> gRPC ext_authz -> AuthZ PDP -> business HTTP passed: 401 no/invalid JWT, 403 missing/wrong grant, 200 authorized workload. Denied requests never reached the business service."
        )

        assert (
            self.http(
                "/auth/management/api/v1/roles",
                json_body={"id": "reader", "name": "Invalid"},
                headers=headers,
            )[0]
            == 422
        )
        tables = (
            "iam_principal",
            "iam_authn_principal_link",
            "iam_authn_credential",
            "iam_authz_policy",
            "iam_authz_role",
            "iam_authz_role_policy",
            "iam_authz_binding",
        )
        for table in tables:
            column = "role_id" if table == "iam_authz_role_policy" else "id"
            if self.backend == "sqlite":
                with sqlite3.connect(self.database) as database:
                    rows = database.execute(
                        f"SELECT {column}, typeof({column}), length({column}) FROM {table}"
                    ).fetchall()
                    assert rows and all(
                        type == "blob"
                        and size == 16
                        and uuid.UUID(bytes=id).version == 7
                        for id, type, size in rows
                    )
                    assert not database.execute("PRAGMA foreign_key_check").fetchall()
            else:
                rows = self.pg_query(
                    f"SELECT {column}, pg_typeof({column}), pg_column_size({column}) FROM {table}"
                ).splitlines()
                assert rows and all(
                    uuid.UUID(row.split("|")[0]).version == 7
                    and row.split("|")[1:] == ["uuid", "16"]
                    for row in rows
                )
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            entries = [
                json.loads(line) for line in self.access_log.read_text().splitlines()
            ]
            business = [entry for entry in entries if entry.get("route") == "business"]
            if {str(entry["status"]) for entry in business} >= {"200", "401", "403"}:
                break
            time.sleep(0.01)
        assert any("jwt_authn_access_denied" in entry["detail"] for entry in business)
        assert any("ext_authz_denied" in entry["detail"] for entry in business)
        evidence = self.evidence_path(
            self._active_case_id, f"envoy_{self.backend}_access", "jsonl"
        )
        shutil.copyfile(self.access_log, evidence)
        self.record_evidence(
            self._active_case_id,
            "Real Envoy JWT and PDP decisions",
            "application/jsonl",
            evidence,
        )
        self.details.append(
            f"{self.backend}: all seven IAM tables have native v7 primary keys; real APIs generate role/binding IDs and the PDP permits the registered workload."
        )

    def protocol(self):
        assert (
            self.http("/.well-known/authn.json")[1]["standalone"]["oidcServer"]["clientId"]
            == "biz-app"
        )
        oidc_status, oidc_body, oidc_headers = self.http(
            "/.well-known/openid-configuration", raw=True
        )
        oauth_status, oauth_body, oauth_headers = self.http(
            "/.well-known/oauth-authorization-server", raw=True
        )
        assert oidc_status == oauth_status == 200
        assert oidc_headers.get_content_type() == oauth_headers.get_content_type() == "application/json"
        assert oidc_body == oauth_body
        metadata = json.loads(oidc_body)
        assert metadata["issuer"] == self.origin
        assert metadata["token_endpoint"] == self.origin + "/auth/oidc/token"
        assert set(metadata["grant_types_supported"]) >= {
            "authorization_code", "client_credentials"
        }
        assert metadata["token_endpoint_auth_methods_supported"] == [
            "none",
            "private_key_jwt",
        ]
        assert metadata["token_endpoint_auth_signing_alg_values_supported"] == [
            "RS256", "ES256", "PS256"
        ]
        assert metadata["id_token_signing_alg_values_supported"] == ["RS256"]
        assert metadata["jwks_uri"] == self.origin + "/auth/oidc/jwks"
        assert self.http("/auth/oidc/jwks")[0] == 200
        for overrides in WorkloadIdentityProof.invalid_claims():
            assert self.http("/auth/oidc/token", form=self.workload(**overrides))[0] == 401
        assert self.http("/auth/oidc/token", form=self.workload(kid="unknown"))[0] == 401
        bad_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        assert self.http("/auth/oidc/token", form=self.workload(key=bad_key))[0] == 401
        assert (
            self.http(
                "/auth/oidc/token",
                form=self.workload(),
                headers={"Authorization": "Basic YnJvd3NlcjpvbGQtc2VjcmV0"},
            )[0]
            == 401
        )
        proof = self.workload()
        assert self.http("/auth/oidc/token", form=proof)[0] == 200
        assert self.http("/auth/oidc/token", form=proof)[0] == 401
        for algorithm, key, kid in (
            ("ES256", self.es256_key, "ecdsa"),
            ("PS256", self.ps256_key, "rsa-pss"),
        ):
            status, body, _ = self.http(
                "/auth/oidc/token", form=self.workload(key=key, kid=kid, algorithm=algorithm)
            )
            assert status == 200 and self.claims(body["access_token"])["principal_kind"] == "WORKLOAD"
        downgraded = self.workload()
        _, payload, signature = downgraded["client_assertion"].split(".")
        for algorithm in ("none", "HS256"):
            header = WorkloadIdentityProof.encode({"alg": algorithm, "kid": "primary"})
            form = {**downgraded, "client_assertion": f"{header}.{payload}.{signature}"}
            assert self.http("/auth/oidc/token", form=form)[0] == 401
        mismatched_algorithm = self.workload(algorithm="PS256")
        assert self.http("/auth/oidc/token", form=mismatched_algorithm)[0] == 401
        missing_type = self.workload()
        del missing_type["client_assertion_type"]
        assert self.http("/auth/oidc/token", form=missing_type)[0] == 401
        for form, expected in [
            (self.workload() | {"grant_type": "password"}, 400),
            (self.workload() | {"scope": "admin"}, 400),
            ({"grant_type": "client_credentials", "client_id": "browser"}, 401),
            (self.workload() | {"client_secret": "unsupported"}, 400),
        ]:
            assert self.http("/auth/oidc/token", form=form)[0] == expected
        for origin, allowed in [(self.origin, True), ("https://evil.example", False)]:
            _, _, cors = self.http(
                "/auth/oidc/token",
                method="OPTIONS",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            assert (
                "Access-Control-Allow-Origin" in cors
            ) == allowed and "Access-Control-Allow-Credentials" not in cors
        status, token, headers = self.http(
            "/auth/oidc/token",
            form=self.workload()
            | {"kind": "USER", "sub": "attacker", "tenant_id": "tenant-b"},
        )
        assert status == 400 and token["error"] == "invalid_request"
        status, token, headers = self.http("/auth/oidc/token", form=self.workload())
        assert (
            status == 200
            and "Set-Cookie" not in headers
            and "id_token" not in token
            and "refresh_token" not in token
        )
        self.workload_token = token["access_token"]
        claims = self.claims(self.workload_token)
        assert (claims["principal_kind"], claims["client_id"], claims["tenant_id"]) == (
            "WORKLOAD",
            "browser",
            "tenant-a",
        )
        assert (
            self.http("/customer-growth/jobs/daily", opener=self.new_opener())[0] == 401
        )
        assert (
            self.http(
                "/customer-growth/jobs/daily",
                headers={"Authorization": "Bearer " + self.workload_token},
                opener=self.new_opener(),
            )[0]
            == 403
        )
        self.bootstrap_account("oidc-e2e", "OIDC E2E User")
        status, registration, ceremony_headers = self.http(
            "/auth/password/verify",
            json_body={"login": "oidc-e2e", "password": self.password},
        )
        assert (
            status == 200
            and "accessToken" not in registration
            and "access_token" not in registration
        )
        assert "authguard_sso=" in ceremony_headers.get(
            "Set-Cookie", ""
        ) and "authguard_token=" not in ceremony_headers.get("Set-Cookie", "")
        self.registration = registration
        status, capabilities, _ = self.http("/.well-known/authn.json")
        assert status == 200
        assert (
            capabilities["standalone"]["password"]["registrationEndpoint"]
            == "/auth/password/register"
        )
        assert (
            capabilities["standalone"]["password"]["loginEndpoint"]
            == "/auth/password/verify"
        )
        for path, method, form, body in [
            ("/auth/token", "POST", self.workload(), None),
            ("/auth/authorize", "GET", None, None),
            ("/auth/userinfo", "GET", None, None),
            ("/.well-known/jwks.json", "GET", None, None),
            (
                "/auth/standalone/register",
                "POST",
                None,
                {"login": "reader", "password": self.password},
            ),
            (
                "/auth/standalone/login",
                "POST",
                None,
                {"login": "reader", "password": self.password},
            ),
            (
                "/auth/standalone/webauthn/authenticate/challenge",
                "POST",
                None,
                {"login": "reader"},
            ),
            (
                "/auth/ldap/login",
                "POST",
                None,
                {"login": "reader", "password": "unused"},
            ),
        ]:
            status, reply, _ = self.http(
                path, method=method, form=form, json_body=body, opener=self.new_opener()
            )
            assert (status, reply) == (
                404,
                {},
            ), f"Legacy authentication route remains exposed: {path}"

        rejections = []
        for parameter in (
            "username",
            "refresh_token",
            "audience",
            "resource",
            "kind",
            "sub",
            "tenant_id",
            "code",
            "redirect_uri",
        ):
            status, result, _ = self.http(
                "/auth/oidc/token", form=self.workload() | {parameter: "unsupported"}
            )
            assert status == 400 and result["error"] == "invalid_request"
            rejections.append(
                {"parameter": parameter, "status": status, "error": result["error"]}
            )
        for parameters, code in [
            ({"response_type": "token"}, "unsupported_response_type"),
            ({"response_mode": "form_post"}, "invalid_request"),
            ({"claims": "{}"}, "invalid_request"),
            ({"request_uri": "urn:unsupported"}, "invalid_request"),
            ({"prompt": "consent"}, "invalid_request"),
        ]:
            self.authorization(expected_error=code, **parameters)
        for endpoint in (
            "introspect",
            "revoke",
            "register",
            "device_authorization",
            "logout",
        ):
            status, result, _ = self.http("/auth/oidc/" + endpoint)
            assert status == 404 and result["error"] == "invalid_request"
        warnings = [
            line
            for line in (self.directory / "server.log").read_text().splitlines()
            if "authguard.authn.oidc.rejected" in line
        ]
        assert warnings and all('"level":"WARN"' in line for line in warnings)
        evidence = self.evidence_path(
            self._active_case_id, f"oidc_rejections_{self.backend}", "json"
        )
        evidence.write_text(
            json.dumps(
                {"rejections": rejections, "warningCount": len(warnings)}, indent=2
            )
        )
        self.record_evidence(
            self._active_case_id,
            "Unsupported OIDC features are rejected with warning logs",
            "application/json",
            evidence,
        )

    def authorization(self, expected_error=None, opener=None, **overrides):
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        query = {
            "client_id": "biz-app",
            "redirect_uri": self.redirect,
            "response_type": "code",
            "scope": "openid profile api",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "authguard-state",
            "nonce": "authguard-nonce",
        }
        query.update(overrides)
        status, _, headers = self.http("/auth/oidc/authorize?" + parse.urlencode(query), opener=opener)
        assert status == 303
        result = parse.parse_qs(parse.urlsplit(headers["Location"]).query)
        if expected_error:
            assert result.get("error") == [expected_error] and "code" not in result
            return None
        assert result["state"] == ["authguard-state"] and "code" in result
        return {
            "grant_type": "authorization_code",
            "client_id": "biz-app",
            "redirect_uri": self.redirect,
            "code": result["code"][0],
            "code_verifier": verifier,
        }

    def user_code(self):
        form = self.authorization()
        assert (
            self.http("/auth/oidc/token", form=form, opener=self.new_opener())[0] == 400
        ), "First-party code exchange accepted a different browser session"
        assert (
            self.http("/auth/oidc/token", form=form | {"code_verifier": "z" * 64})[0]
            == 400
        )
        assert (
            self.http(
                "/auth/oidc/token", form=form | {"redirect_uri": self.origin + "/evil"}
            )[0]
            == 400
        )
        status, reply, _ = self.http("/auth/oidc/token", form=form)
        assert status == 200 and self.http("/auth/oidc/token", form=form)[0] == 400
        id = self.claims(reply["id_token"])
        access = self.claims(reply["access_token"])
        self.user_token = reply["access_token"]
        assert (
            id["aud"] == "biz-app"
            and id["nonce"] == "authguard-nonce"
            and "principal_kind" not in id
        )
        assert access["principal_kind"] == "USER"
        assert (
            self.http(
                "/auth/oidc/userinfo",
                headers={"Authorization": "Bearer " + reply["access_token"]},
            )[1]["sub"]
            == id["sub"]
        )
        assert (
            self.http(
                "/auth/oidc/userinfo",
                headers={"Authorization": "Bearer " + reply["id_token"]},
            )[0]
            == 401
        )
        form = self.authorization()
        jar = next(
            handler.cookiejar
            for handler in self.opener.handlers
            if isinstance(handler, request.HTTPCookieProcessor)
        )
        session_cookie = "; ".join(
            cookie.name + "=" + cookie.value
            for cookie in jar
            if cookie.name == "authguard_sso"
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(
                    lambda _: self.http(
                        "/auth/oidc/token",
                        form=form,
                        headers={"Cookie": session_cookie},
                        opener=self.new_opener(),
                    )[0],
                    range(2),
                )
            )
        assert sorted(results) == [200, 400]
        query = parse.urlencode(
            {
                "client_id": "biz-app",
                "redirect_uri": "https://evil.example/callback",
                "response_type": "code",
            }
        )
        status, _, headers = self.http("/auth/oidc/authorize?" + query)
        assert status == 400 and "Location" not in headers

    def verify_totp(self):
        principal = self.registration["principal"]["principalId"]
        if self.backend == "sqlite":
            with sqlite3.connect(self.database) as database:
                database.execute(
                    "INSERT INTO iam_authn_principal_link(id,principal_id,provider,issuer,subject) VALUES (?,?,'ldap','authguard:authn:ldap',?)",
                    (
                        uuid.UUID("019c3a51-0000-7000-8000-000000000003").bytes,
                        uuid.UUID(principal).bytes,
                        self.ldap_uuid,
                    ),
                )
        else:
            self.pg_query(
                f"INSERT INTO iam_authn_principal_link(id,principal_id,provider,issuer,subject) VALUES ('019c3a51-0000-7000-8000-000000000003','{principal}','ldap','authguard:authn:ldap','{self.ldap_uuid}');"
            )
        directory = {"login": "ldap-retention-analyst", "password": self.ldap_user_password}
        assert (
            self.http(
                "/auth/federation/ldap/verify",
                json_body=directory | {"password": self.password},
            )[0]
            == 401
        )
        status, verified, _ = self.http(
            "/auth/federation/ldap/verify", json_body=directory
        )
        assert (
            status == 200
            and verified["principal"]["principalId"] == principal
            and "accessToken" not in verified
        )
        other = self.new_opener()
        self.bootstrap_account("oidc-browser", "Browser E2E User")
        assert self.http(
            "/auth/password/verify",
            json_body={"login": "oidc-browser", "password": self.password},
            opener=other,
        )[0] == 200
        assert (
            self.http(
                "/auth/totp/enroll/challenge", json_body={}, opener=self.new_opener()
            )[0]
            == 401
        )
        status, challenge, _ = self.http("/auth/totp/enroll/challenge", json_body={})
        assert status == 200
        self.totp = pyotp.TOTP(challenge["secret"])
        if time.time() % 30 > 25:
            time.sleep(30 - time.time() % 30 + 0.1)
        previous = self.totp.at(time.time() - 30)
        proof = {"challengeId": challenge["challengeId"], "code": previous}
        assert (
            self.http("/auth/totp/enroll/verify", json_body=proof, opener=other)[0]
            == 400
        )
        assert self.http("/auth/totp/enroll/verify", json_body=proof)[0] == 204
        assert self.http("/auth/totp/enroll/verify", json_body=proof)[0] in (400, 401)
        login = {"login": "oidc-e2e", "password": self.password}
        assert self.http("/auth/password/verify", json_body=login)[0] == 401
        assert (
            self.http(
                "/auth/password/verify", json_body=login | {"totp": proof["code"]}
            )[0]
            == 401
        )
        code = self.totp.now()
        status, reply, _ = self.http(
            "/auth/password/verify", json_body=login | {"totp": code}
        )
        assert (
            status == 200
            and "accessToken" not in reply
            and reply["principal"]["amr"] == ["pwd", "otp"]
        )
        assert (
            self.http("/auth/password/verify", json_body=login | {"totp": code})[0]
            == 401
        )
        assert self.http("/auth/federation/ldap/verify", json_body=directory)[0] == 401
        assert (
            self.http(
                "/auth/federation/ldap/verify", json_body=directory | {"totp": code}
            )[0]
            == 401
        )
        next_code = self.totp.at(time.time() + 30)
        status, verified, _ = self.http(
            "/auth/federation/ldap/verify", json_body=directory | {"totp": next_code}
        )
        assert (
            status == 200
            and verified["principal"]["amr"] == ["pwd", "otp"]
            and verified["principal"]["principalId"] == principal
        )
        assert (
            self.http("/auth/password/verify", json_body=login | {"totp": next_code})[0]
            == 401
        )

    def sdks(self):
        environment = {
            "AUTHGUARD_E2E_SDK_EXAMPLE": "true",
            "AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT": self.origin + "/auth/oidc/token",
            "AUTHGUARD__SDK__AUTHN__CLIENT_ID": "browser",
            "AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE": str(self.key_file),
            "AUTHGUARD__SDK__AUTHN__KEY_ID": "primary",
            "AUTHGUARD__SDK__AUTHN__TLS_CA_FILE": str(self.ca),
            "AUTHGUARD__SDK__AUTHN__SCOPE": "api",
            "NO_PROXY": "localhost,127.0.0.1",
            "no_proxy": "localhost,127.0.0.1",
            "PYTHONPATH": str(self.root / "src/sdk/python"),
        }
        java = (
            "mvn",
            "-B",
            "-q",
            "-f",
            "src/sdk/java/pom.xml",
            "-Dtest=AuthnClientTest#testAuthguardAuthnClientExample",
        )
        probes = [
            (
                "rust",
                (
                    self.sdk_test_binary,
                    "--ignored",
                    "--exact",
                    "authn_client::test_authguard_authn_client_example",
                    "--nocapture",
                ),
            ),
            (
                "go",
                (
                    self.directory / "authguard-go",
                    "-test.run=^TestAuthguardAuthnClientExample$",
                    "-test.v",
                ),
            ),
            (
                "python",
                (
                    sys.executable,
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    self.root / "src/sdk/python/tests",
                    "-p",
                    "test_authn_client.py",
                    "-k",
                    "test_authguard_authn_client_example",
                ),
            ),
            ("java-jdbc", (*java, "-Dauthguard.example.stack=jdbc", "test")),
            ("java-jpa", (*java, "-Dauthguard.example.stack=jpa", "test")),
        ]
        for language, command in probes:
            before = self.token_requests
            output = self.command(command, environment=environment)
            assert "AUTHGUARD_SDK_OK " + language in output
            deadline = time.monotonic() + 2
            while self.token_requests - before < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert (
                self.token_requests - before == 2
            ), f"{language}: expected two requests, observed {self.token_requests-before}"
            before = self.token_requests
            invalid = environment | {"AUTHGUARD__SDK__AUTHN__KEY_ID": ""}
            result = E2EProcessHelper.run_command(
                tuple(map(str, command)),
                cwd=self.root,
                environment=invalid,
                timeout_seconds=self.context.timeout_seconds,
                stream=False,
            )
            self.commands.append(result)
            assert not result.passed and self.token_requests == before
        self.details.append(
            "All SDK total entries loaded sdk.authn.* via fromEnv (language equivalents), then reused their workload features: endpoint, client ID, scope, verified CA, private signing key and key ID; missing signing configuration failed before any token request. All five example stacks retained cache/invalidation behavior."
        )

    def browser(self):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=os.getenv("AUTHGUARD_BROWSER_EXECUTABLE"),
                channel=os.getenv("AUTHGUARD_BROWSER_CHANNEL") or None,
                headless=True,
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"],
            )
            try:
                for width in (1440, 1920):
                    context = browser.new_context(
                        ignore_https_errors=True,
                        viewport={"width": width, "height": 1080},
                    )
                    try:
                        page = context.new_page()
                        errors = []
                        network = []
                        grants = []
                        page.on(
                            "request",
                            lambda outgoing: (
                                grants.append(
                                    parse.parse_qs(outgoing.post_data or "").get(
                                        "grant_type"
                                    )
                                )
                                if parse.urlsplit(outgoing.url).path
                                == "/auth/oidc/token"
                                else None
                            ),
                        )
                        page.on(
                            "pageerror", lambda failure: errors.append(str(failure))
                        )
                        page.on(
                            "requestfailed",
                            lambda request: network.append(
                                {
                                    "path": parse.urlsplit(request.url).path,
                                    "failure": request.failure,
                                }
                            ),
                        )
                        page.goto(
                            self.origin
                            + "/auth/login?return_to="
                            + parse.quote("/auth/account/security", safe="")
                        )
                        page.wait_for_url(
                            lambda url: "interaction_id=" in parse.unquote(url)
                        )
                        expect(page.get_by_test_id("login-id")).to_be_visible()
                        assert "interaction_id=" in parse.unquote(page.url)
                        page.get_by_test_id("login-password-source").select_option(
                            "standalone"
                        )
                        page.get_by_test_id("login-id").fill("oidc-browser")
                        page.get_by_test_id("login-password").fill(self.password)
                        page.get_by_test_id("login-password-submit").click()
                        page.wait_for_url(self.origin + "/auth/account/security")
                        expect(
                            page.get_by_test_id("account-security-page")
                        ).to_be_visible()
                        expect(
                            page.get_by_test_id("account-profile-completion")
                        ).to_have_count(0)
                        assert [
                            "authorization_code"
                        ] in grants, "UI bypassed the standard token endpoint"
                        assert not page.evaluate(
                            'Object.values(sessionStorage).some(value => value.includes("eyJ"))'
                        )
                        assert not page.evaluate(
                            'Object.values(localStorage).some(value => value.includes("eyJ"))'
                        )
                        page.reload()
                        expect(
                            page.get_by_test_id("account-security-page")
                        ).to_be_visible()
                        assert page.evaluate(
                            "document.documentElement.scrollWidth <= innerWidth"
                        )
                        assert page.evaluate(
                            "getComputedStyle(document.querySelector('.authguard-security-card')).borderRadius !== '0px'"
                        ), "Production stylesheet did not load"
                        path = self.evidence_path(
                            self._active_case_id, f"oidc_{self.backend}_{width}", "png"
                        )
                        page.screenshot(path=str(path), full_page=True)
                        self.record_evidence(
                            self._active_case_id,
                            f"OIDC user flow {width}px",
                            "screenshot",
                            path,
                        )
                        page.request.post(self.origin + "/auth/logout", data={})
                        page.goto(self.origin + "/auth/login")
                        expect(page.get_by_test_id("login-id")).to_be_visible()
                        assert not errors, errors
                    except Exception:
                        path = self.evidence_path(
                            self._active_case_id,
                            f"oidc_failure_{self.backend}_{width}",
                            "png",
                        )
                        page.screenshot(path=str(path), full_page=True)
                        self.record_evidence(
                            self._active_case_id,
                            "OIDC browser failure",
                            "screenshot",
                            path,
                        )
                        self.details.append(
                            json.dumps(
                                {
                                    "browserPath": parse.urlsplit(page.url).path,
                                    "errors": errors,
                                    "network": network,
                                    "body": page.locator("body").inner_text()[:1200],
                                }
                            )
                        )
                        raise
                    finally:
                        context.close()
            finally:
                browser.close()

    def federation_management(self, suffix="", body=None, method="GET", authorized=True):
        headers = {"Authorization": f"Bearer {self.federation_admin_key}"} if authorized else {}
        return self.http(
            "/api/federation/providers" + suffix,
            json_body=body,
            headers=headers,
            method=method,
            origin=f"https://localhost:{self.federation_management_port}",
        )

    def register_dynamic_federation_providers(self):
        runtime = yaml.safe_load(self.config_path.read_text())["authn"]["federation"]
        static_oidc = runtime["oidc"]["static_providers"][0]
        static_saml = runtime["saml2"]["static_providers"][0]
        oidc = {
            "id": "customer-oidc",
            "tenant_id": "customer",
            "protocol": "oidc",
            "enabled": True,
            "display_name": "Customer OIDC",
            "email_domain": "Customer.Example.Org",
            **{key: static_oidc[key] for key in ("issuer", "tls", "client_id", "secret_ref", "scopes", "identity")},
        }
        saml = {
            **static_saml,
            "id": "customer-saml",
            "tenant_id": "customer",
            "protocol": "saml2",
            "display_name": "Customer SAML",
            "email_domain": "customer-saml.example.org",
            "entity_id": "urn:authguard:e2e:customer-saml",
            "callback_url": self.origin + "/auth/federation/saml2/customer-saml/callback",
        }
        assert self.http("/api/federation/providers", origin=f"https://localhost:{self.port}")[0] == 404
        assert self.federation_management(authorized=False)[0] == 401
        assert self.federation_management(body=oidc, method="POST", authorized=False)[0] == 401
        assert self.federation_management(body={**oidc, "id": "corporate"}, method="POST")[0] == 400
        assert self.federation_management(body={**oidc, "client_secret": "invalid-field"}, method="POST")[0] == 400
        assert self.federation_management(body={**oidc, "issuer": oidc["issuer"] + "/missing"}, method="POST")[0] == 400
        assert self.federation_management()[1] == []
        status, created, _ = self.federation_management(body=oidc, method="POST")
        assert status == 201 and created["issuer"] == oidc["issuer"], created
        assert created["email_domain"] == "customer.example.org"
        assert created["config_json"]["jwks_uri"] == static_oidc["jwks_uri"]
        assert created["config_json"]["secret_ref"] == static_oidc["secret_ref"]
        assert "client_secret" not in created["config_json"]
        assert self.federation_management("/customer-oidc")[1] == created
        status, created_saml, _ = self.federation_management(body=saml, method="POST")
        assert status == 201 and created_saml["config_json"]["sso_url"], created_saml
        oauth = {
            "id": "customer-oauth",
            "tenant_id": "customer",
            "protocol": "oauth2",
            "enabled": True,
            "display_name": "Customer OAuth",
            "email_domain": "customer-oauth.example.org",
            "client_id": "authguard",
            "authorize_url": "https://idp.example.invalid/authorize",
            "token_url": "https://idp.example.invalid/token",
            "identity": {"endpoint": "https://idp.example.invalid/userinfo", "subject": "$.sub"},
        }
        status, _, _ = self.federation_management(body=oauth, method="POST")
        assert status == 201
        status, route, _ = self.http("/auth/federation/discover", json_body={"domain": oauth["email_domain"]})
        assert status == 200 and route == {
            "protocol": "oauth2",
            "provider": oauth["id"],
            "endpoint": "/auth/federation/oauth2/customer-oauth/connect",
        }
        status, _, headers = self.http(route["endpoint"])
        assert status == 302 and headers["Location"].startswith(oauth["authorize_url"] + "?")
        assert self.federation_management("/customer-oauth", method="DELETE")[0] == 204
        status, registered, _ = self.federation_management()
        assert status == 200 and {entry["id"] for entry in registered} == {"customer-oidc", "customer-saml"}
        statement = "SELECT CAST(config_json AS TEXT) FROM iam_authn_federation_provider WHERE name = 'customer-oidc'"
        if self.backend == "sqlite":
            with sqlite3.connect(self.database) as database:
                row = database.execute(statement).fetchone()[0]
        else:
            row = self.pg_query(statement).strip()
        assert json.loads(row)["secret_ref"] == oidc["secret_ref"] and self.idp_secret not in row

        conflict = {**oidc, "email_domain": "customer-saml.example.org"}
        assert self.federation_management("/customer-oidc", conflict, "PUT")[0] == 409
        assert self.federation_management()[1] == registered

        provider = "/customer-oidc"
        status, disabled, _ = self.federation_management(provider, {**oidc, "enabled": False}, "PUT")
        assert status == 200 and disabled["enabled"] is False
        assert self.http("/auth/federation/discover", json_body={"domain": "customer.example.org"})[0] == 404
        assert self.http("/auth/federation/oidc/customer-oidc/connect")[0] == 404
        assert self.federation_management(provider, {**oidc, "pkce_enabled": False}, "PUT")[0] == 200
        status, _, headers = self.http("/auth/federation/oidc/customer-oidc/connect", opener=self.new_opener())
        assert status == 302 and "code_challenge" not in parse.parse_qs(parse.urlsplit(headers["Location"]).query)
        assert self.federation_management(provider, oidc, "PUT")[0] == 200

        connect = "/auth/federation/oidc/customer-oidc"
        status, _, headers = self.http(connect + "/connect", opener=self.new_opener())
        assert status == 302
        query = parse.parse_qs(parse.urlsplit(headers["Location"]).query)
        assert query["code_challenge_method"] == ["S256"]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        assert self.federation_management("/customer-oidc/refresh", method="POST")[0] == 200
        callback = connect + "/callback?" + parse.urlencode({"state": query["state"][0], "code": "unused"})
        status, detail, _ = self.http(callback, headers={"Cookie": cookie}, opener=self.new_opener())
        assert status == 400 and "provider changed" in detail["message"]

    def delete_dynamic_federation_providers(self):
        discovery = "/auth/federation/discover"
        assert self.federation_management("/customer-oidc", method="DELETE", authorized=False)[0] == 401
        for provider, domain in (
            ("customer-oidc", "customer.example.org"),
            ("customer-saml", "customer-saml.example.org"),
        ):
            status, found, _ = self.http(discovery, json_body={"domain": domain})
            assert status == 200 and found["provider"] == provider
            assert self.federation_management("/" + provider, method="DELETE")[0] == 204
            assert self.federation_management("/" + provider)[0] == 404
            assert self.federation_management("/" + provider, method="DELETE")[0] == 404
            assert self.http(discovery, json_body={"domain": domain})[0] == 404
            assert self.http(found["endpoint"])[0] == 404
        assert self.federation_management()[1] == []

    def federated_browser(self):
        discovery = "/auth/federation/discover"
        for protocol, provider, email in (
            ("oidc", "customer-oidc", "reader@CUSTOMER.Example.Org"),
            ("saml2", "customer-saml", "reader@customer-saml.example.org"),
        ):
            status, result, headers = self.http(discovery, json_body={"email": email})
            assert status == 200 and result == {
                "protocol": protocol,
                "provider": provider,
                "endpoint": f"/auth/federation/{protocol}/{provider}/connect",
            }
            assert headers["Cache-Control"] == "no-store"
        for domain in ("oidc.example.org", "saml.example.org", "sub.customer.example.org"):
            status, result, headers = self.http(discovery, json_body={"domain": domain})
            assert status == 404 and result["error"] == "sso_not_enabled"
            assert headers["Cache-Control"] == "no-store"
        status, result, headers = self.http(discovery, json_body={"email": "invalid"})
        assert status == 400 and result["error"] == "invalid_email"
        assert headers["Cache-Control"] == "no-store"
        status, result, headers = self.http(discovery, json_body={"domain": "a" * 1024})
        assert status == 413 and result["error"] == "payload_too_large"
        assert headers["Cache-Control"] == "no-store"
        status, _, headers = self.http(
            "/auth/federation/oidc/corporate/connect", opener=self.new_opener()
        )
        assert status == 302 and headers["Location"].startswith(self.idp_origin)
        assert "authguard_federation_" in headers.get("Set-Cookie", "")
        assert (
            self.http(
                "/auth/federation/oauth2/corporate/connect", opener=self.new_opener()
            )[0]
            == 404
        )
        state = parse.parse_qs(parse.urlsplit(headers["Location"]).query)[
            "state"
        ][0]
        assert (
            self.http(
                "/auth/federation/oidc/corporate/callback?"
                + parse.urlencode({"state": state, "code": "not-used"}),
                opener=self.new_opener(),
            )[0]
            == 400
        )
        callback = "/auth/federation/oidc/corporate/callback?" + parse.urlencode(
            {"state": state, "code": "not-used"}
        )
        binding = headers.get("Set-Cookie", "").split(";", 1)[0]
        assert (
            self.http(callback, headers={"Cookie": binding}, opener=self.new_opener())[
                0
            ]
            == 503
        )
        assert (
            self.http(callback, headers={"Cookie": binding}, opener=self.new_opener())[
                0
            ]
            == 400
        )
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"],
            )
            try:
                context = browser.new_context(
                    ignore_https_errors=True, viewport={"width": 1440, "height": 1080}, locale="en-US"
                )
                page = context.new_page()
                page.goto(
                    self.origin + "/auth/login?return_to=%2Fauth%2Faccount%2Fsecurity"
                )
                sso = page.get_by_test_id("login-sso")
                expect(sso).to_have_count(1)
                sso.click()
                email = page.get_by_test_id("login-sso-email")
                submit = page.get_by_test_id("login-sso-continue")
                expect(page.get_by_test_id("login-password")).to_have_count(0)
                expect(page.get_by_test_id("login-provider-oidc")).to_have_count(0)
                expect(page.get_by_test_id("login-provider-saml2")).to_have_count(0)
                page.get_by_role("button", name="Cancel", exact=True).click()
                expect(page.get_by_test_id("login-password")).to_be_visible()
                sso.click()
                email.fill("invalid-email")
                submit.click()
                expect(page.locator("input:invalid")).to_have_count(1)
                email.fill("employee@unknown.example")
                submit.click()
                expect(page.get_by_role("alert")).to_have_text("SSO is not enabled for this account.")
                expect(page.get_by_test_id("login-password-source")).to_have_value("standalone")
                expect(page.get_by_test_id("login-totp")).to_be_visible()
                fallback = self.evidence_path(self._active_case_id, f"sso_fallback_{self.backend}", "png")
                page.screenshot(path=str(fallback), full_page=True)
                self.record_evidence(self._active_case_id, "Unknown SSO domain and password/TOTP fallback", "image/png", fallback)
                sso.click()
                email.clear()
                expect(email).to_have_attribute("placeholder", "Enter your business email")
                screen = self.evidence_path(self._active_case_id, f"sso_email_{self.backend}", "png")
                page.screenshot(path=str(screen), full_page=True)
                self.record_evidence(self._active_case_id, "Enterprise SSO email form", "image/png", screen)
                email.fill("employee@Customer.Example.Org")
                with page.expect_request("**/auth/federation/discover") as request:
                    submit.click()
                assert request.value.post_data_json == {"domain": "Customer.Example.Org"}
                page.locator("input[name=username]").fill("reader")
                page.locator("input[name=password]").fill("corporate-test-password")
                page.locator("#kc-login").click()
                page.wait_for_url(self.origin + "/auth/account/security", timeout=30000)
                expect(page.get_by_test_id("account-security-page")).to_be_visible()
                expect(
                    page.get_by_test_id("account-profile-completion")
                ).to_be_visible()
                session = page.request.get(self.origin + "/auth/session").json()
                assert (
                    session["principal"]["kind"] == "USER"
                    and session["principal"]["amr"]
                )
                evidence = self.evidence_path(
                    self._active_case_id, f"keycloak_{self.backend}", "png"
                )
                page.screenshot(path=str(evidence), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "Real external OIDC IdP -> Authguard AS -> RP callback",
                    "screenshot",
                    evidence,
                )
                context.close()
            except Exception:
                evidence = self.evidence_path(
                    self._active_case_id, f"keycloak_failure_{self.backend}", "png"
                )
                page.screenshot(path=str(evidence), full_page=True)
                self.record_evidence(
                    self._active_case_id,
                    "Federation browser failure",
                    "screenshot",
                    evidence,
                )
                self.details.append(
                    json.dumps(
                        {
                            "path": parse.urlsplit(page.url).path,
                            "body": page.locator("body").inner_text()[:1200],
                        }
                    )
                )
                raise
            finally:
                browser.close()

    def saml_browser(self):
        endpoint = "/auth/federation/saml2/customer-saml"
        status, metadata, _ = self.http("/.well-known/authn.json")
        assert status == 200 and metadata["federation"]["saml2"] == [
            {"id": "saml2", "endpoint": "/auth/federation/saml2/saml2/connect"}
        ]
        assert "methods" not in metadata and "oauth2" not in metadata
        status, document, _ = self.http(endpoint + "/metadata")
        assert (
            status == 200
            and 'AuthnRequestsSigned="true"' in document
            and 'WantAssertionsSigned="true"' in document
        )
        assert self.http(endpoint + "/callback")[0] == 405
        assert self.http("/auth/federation/saml2/unknown/metadata")[0] == 404
        callbacks = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                args=["--proxy-server=direct://", "--proxy-bypass-list=*"]
            )
            try:
                for intercept in (True, False):
                    context = browser.new_context(
                        ignore_https_errors=True,
                        viewport={"width": 1440, "height": 1000} if intercept else {"width": 390, "height": 844},
                        locale="en-US",
                    )
                    page = context.new_page()
                    tokens = []

                    def capture_token(route):
                        # Read the real response before the RP navigates; forward it unchanged.
                        response = route.fetch()
                        if response.status == 200:
                            tokens.append(response.json())
                        route.fulfill(response=response)

                    page.route(self.origin + "/auth/oidc/token", capture_token)
                    if intercept:

                        def stop_callback(route):
                            callbacks.append(parse.parse_qs(route.request.post_data))
                            route.abort()

                        page.route(
                            "**" + endpoint + "/callback",
                            stop_callback,
                        )
                    try:
                        page.goto(
                            self.origin
                            + "/auth/login?return_to=/auth/account/security",
                            wait_until="domcontentloaded",
                        )
                        page.get_by_test_id("login-sso").click()
                        page.get_by_test_id("login-sso-email").fill("employee@customer-saml.example.org")
                        if not intercept:
                            image = self.evidence_path(
                                self._active_case_id, f"sso_email_{self.backend}_390", "png"
                            )
                            page.screenshot(path=str(image), full_page=True)
                            self.record_evidence(
                                self._active_case_id, "Enterprise SSO on mobile", "image/png", image
                            )
                        page.get_by_test_id("login-sso-continue").click()
                        page.locator("#username").fill("reader")
                        page.locator("#password").fill("corporate-test-password")
                        page.locator("#kc-login").click()
                        if intercept:
                            page.wait_for_timeout(100)
                            deadline = time.monotonic() + 15
                            while not callbacks and time.monotonic() < deadline:
                                page.wait_for_timeout(50)
                            assert (
                                callbacks
                            ), "real SAML IdP did not POST a signed response"
                            form = {
                                key: value[0] for key, value in callbacks[-1].items()
                            }
                            cookies = [
                                cookie
                                for cookie in context.cookies(self.origin)
                                if cookie["name"].startswith("authguard_federation_")
                            ]
                            assert cookies and all(
                                cookie["secure"]
                                and cookie["httpOnly"]
                                and cookie["sameSite"] == "None"
                                for cookie in cookies
                            )
                            binding = "; ".join(
                                cookie["name"] + "=" + cookie["value"]
                                for cookie in cookies
                            )
                            assert (
                                self.http(
                                    endpoint + "/callback",
                                    form=form,
                                    opener=self.new_opener(),
                                )[0]
                                == 400
                            )
                            xml = base64.b64decode(form["SAMLResponse"]).decode()
                            tampered, count = re.subn(
                                r"(<(?:[\w-]+:)?SignatureValue>\s*)([A-Za-z0-9+/])",
                                lambda match: match[1]
                                + ("A" if match[2] != "A" else "B"),
                                xml,
                                count=1,
                            )
                            assert count == 1
                            assert (
                                self.http(
                                    endpoint + "/callback",
                                    form=form
                                    | {
                                        "SAMLResponse": base64.b64encode(
                                            tampered.encode()
                                        ).decode()
                                    },
                                    headers={"Cookie": binding},
                                    opener=self.new_opener(),
                                )[0]
                                == 401
                            )
                            assert (
                                self.http(
                                    endpoint + "/callback",
                                    form=form,
                                    headers={"Cookie": binding},
                                    opener=self.new_opener(),
                                )[0]
                                == 400
                            )
                        else:
                            page.wait_for_url(
                                self.origin + "/auth/account/security", timeout=30_000
                            )
                            expect(
                                page.get_by_test_id("account-security-page")
                            ).to_be_visible()
                            expect(
                                page.get_by_test_id("account-profile-completion")
                            ).to_be_visible()
                            assert tokens and tokens[-1].get("id_token")
                            claims = self.claims(tokens[-1]["access_token"])
                            assert claims["principal_kind"] == "USER" and claims[
                                "amr"
                            ] == ["saml"]
                            assert uuid.UUID(claims["sub"]).version == 7
                            headers = {"Authorization": "Bearer " + self.admin_token}
                            self.grant_reader(claims["sub"], headers)
                            assert (
                                self.http(
                                    "/customer-growth/jobs/daily",
                                    headers={
                                        "Authorization": "Bearer "
                                        + tokens[-1]["access_token"]
                                    },
                                    opener=self.new_opener(),
                                )[0]
                                == 200
                            )
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                            image = self.evidence_path(
                                self._active_case_id, f"saml_{self.backend}_390", "png"
                            )
                            page.screenshot(path=str(image), full_page=True)
                            self.record_evidence(
                                self._active_case_id,
                                "Real SAML login and native OIDC completion",
                                "image/png",
                                image,
                            )
                    except Exception as failure:
                        image = self.evidence_path(
                            self._active_case_id, "saml_failure", "png"
                        )
                        page.screenshot(path=str(image), full_page=True)
                        self.record_evidence(
                            self._active_case_id,
                            "SAML failure page",
                            "image/png",
                            image,
                        )
                        diagnostics = {
                            "url": page.url,
                            "body": page.locator("body").inner_text()[:1200],
                            "warnings": [
                                line
                                for line in (self.directory / "server.log")
                                .read_text()
                                .splitlines()
                                if "SAML" in line
                            ][-15:],
                        }
                        raise AssertionError(json.dumps(diagnostics)) from failure
                    context.close()
            finally:
                browser.close()
        self.details.append(
            f"{self.backend}: real Keycloak verified signed SP requests; signed SAML assertions established the AS session, native OIDC issued the business token, and Envoy/PDP admitted the granted principal. Missing browser binding, signature tampering and replay were denied."
        )

    def rotation(self):
        old = self.signing_key
        next_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        config = yaml.safe_load(self.config_path.read_text())
        config["authn"]["standalone"]["oidc_server"]["clients"]["browser"]["jwks"][
            "keys"
        ].append(self.jwk(next_key, "next"))
        self.config_path.write_text(yaml.safe_dump(config))
        self.stop()
        self.spawn()
        assert (
            self.http(
                "/auth/password/verify",
                json_body={"login": "oidc-e2e", "password": self.password},
            )[0]
            == 401
        )
        assert self.http("/auth/oidc/token", form=self.workload())[0] == 200
        assert (
            self.http("/auth/oidc/token", form=self.workload(key=next_key, kid="next"))[
                0
            ]
            == 200
        )
        config["authn"]["standalone"]["oidc_server"]["clients"]["browser"]["jwks"]["keys"] = [
            self.jwk(next_key, "next")
        ]
        self.config_path.write_text(yaml.safe_dump(config))
        self.stop()
        self.spawn()
        assert self.http("/auth/oidc/token", form=self.workload(key=old))[0] == 401
        self.signing_key = next_key
        self.write_key(next_key)
        assert self.http("/auth/oidc/token", form=self.workload(kid="next"))[0] == 200
        if self.backend == "postgres":
            self.pg_query(
                "UPDATE iam_principal SET status='DISABLED' WHERE id='019c3a51-0000-7000-8000-000000000001'"
            )
        else:
            with sqlite3.connect(self.database) as database:
                database.execute(
                    "UPDATE iam_principal SET status='DISABLED' WHERE id=?",
                    (uuid.UUID("019c3a51-0000-7000-8000-000000000001").bytes,),
                )
        assert self.http("/auth/oidc/token", form=self.workload(kid="next"))[0] == 400

        before = self.business_hits
        assert (
            self.http(
                "/customer-growth/jobs/daily",
                headers={"Authorization": "Bearer " + self.workload_token},
                opener=self.new_opener(),
            )[0]
            == 403
        )
        assert (
            self.business_hits == before
        ), "Disabled workload reached the business service with an old access token"
