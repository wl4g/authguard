"""Real directory APIs, immutable identities and explicit Principal crosswalks."""

from __future__ import annotations

from contextlib import ExitStack
import json
import time
import uuid

from util.constant import E2EOtherDefinitions
from verifier.context import BaseVerifier


class E2ES32IdentityBindingsVerifier(BaseVerifier):
    scenario_id = "32"
    title = "Stable LDAP, Keycloak, native SCIM and custom directory identities"
    DISCOVERY_TIMEOUT = 45

    def deploy(self, context):
        """Reuse the real directories and AuthZ deployed by scenario 00."""

    def init(self, context):
        """Create and clean lifecycle subjects through their owning APIs."""

    def verifier(self, context):
        return self.execute(self.run)

    def run(self):
        with ExitStack() as stack:
            self.authz_port = stack.enter_context(
                self._forward_service(self.authguard_authz_service, 9090)
            )
            self.directory_keys = E2EOtherDefinitions.values(
                self.infrastructure.environment
            )["mockIdp"]
            self.step(
                "separate Keycloak Admin and native SCIM identities with explicit crosswalk",
                self.keycloak_scim,
            )
            self.step(
                "materialize a directory-assigned LDAP UUID independently of employee number",
                self.ldap,
            )
            self.step("preserve LDAP group identity across a CN rename", self.ldap_group)
            with self._forward_service(self.mock_idp_service, 8080) as self.directory_port:
                self.step(
                    "custom directory CRUD, authorization, ETags and immutable references",
                    self.custom,
                )
                self.step(
                    "same-email USER/GROUP/WORKLOAD remain separate typed principals",
                    self.custom_other_kinds,
                )

    def custom_other_kinds(self):
        user = self.search("custom", "corporate-analyst")["principals"][0]
        principal = self.materialize(user["reference"])
        try:
            for kind in ("group", "workload"):
                name = "typed-" + uuid.uuid4().hex
                status, created, _ = self.directory(
                    kind,
                    method="POST",
                    body={
                        "username": name,
                        "displayName": name,
                        "email": user["email"],
                        "active": True,
                    },
                    credential="admin",
                )
                assert status == 201
                reference = self.search("custom", name, kind.upper())["principals"][0][
                    "reference"
                ]
                assert reference["external_id"] == kind + ":" + created["id"]
                canonical = None
                try:
                    canonical = self.materialize(reference)
                    assert (
                        canonical["id"] != principal["id"]
                        and canonical["kind"] == kind.upper()
                    )
                    assert self.materialize(reference)["id"] == canonical["id"]
                finally:
                    self.directory(
                        kind + "/" + created["id"],
                        method="DELETE",
                        revision=created["revision"],
                        credential="admin",
                    )
                    if canonical:
                        self.retire_projection(canonical["id"])
        finally:
            status, body = self._api_http(
                self.authz_port,
                "/api/v1/principals/" + principal["id"],
            )
            assert status == 200 and json.loads(body)["status"] == principal["status"]

    def retire_projection(self, principal_id):
        path = "/api/v1/principals/" + principal_id
        status, body = self._api_http(self.authz_port, path, method="DELETE")
        assert status == 409, (status, body)
        assert json.loads(body)["code"] == "principal_still_referenced"
        status, body = self._api_http(
            self.authz_port, path, method="PATCH", json_body={"status": "DISABLED"}
        )
        assert status == 200, (status, body)
        status, body = self._api_http(self.authz_port, path)
        assert status == 200 and json.loads(body)["status"] == "DISABLED"

    def search(self, provider, text, kind="USER", *, limit=20, cursors=None):
        status, body = self._api_http(
            self.authz_port,
            "/api/v1/principal-discovery/search",
            method="POST",
            timeout=self.DISCOVERY_TIMEOUT,
            json_body={
                "text": text,
                "kinds": [kind],
                "provider_ids": [provider],
                "per_provider_limit": limit,
                "cursors": cursors or {},
            },
        )
        assert status == 200, (provider, status, body)
        return json.loads(body)

    def materialize(self, reference, principal_id=""):
        status, body = self._api_http(
            self.authz_port,
            "/api/v1/principal-discovery/materialize",
            method="POST",
            timeout=self.DISCOVERY_TIMEOUT,
            json_body={"reference": reference, "principal_id": principal_id},
        )
        assert status == 201, (status, body)
        return json.loads(body)

    def keycloak_scim(self):
        admin = self.search("keycloak", "direct-reader")["principals"]
        native = self.search("scim", "direct-reader")["principals"]
        assert len(admin) == len(native) == 1, (admin, native)
        left, right = admin[0]["reference"], native[0]["reference"]
        assert left["provider_id"] == "keycloak" and right["provider_id"] == "scim"
        assert left["external_id"] == right["external_id"]
        assert left["issuer"] != right["issuer"]
        principal_id = self.principal_scenarios["keycloak"]["users"][0]["principal_id"]
        for reference in (left, right):
            assert self.materialize(reference, principal_id)["id"] == principal_id
            assert self.materialize(reference)["id"] == principal_id
        # The SCIM resource id is immutable; externalId/email are not identity keys.
        assert uuid.UUID(right["external_id"]).version is not None
        for attempt in range(2):
            status, body = self._api_http(
                self.authz_port,
                "/api/v1/principal-discovery/materialize",
                method="POST",
                timeout=self.DISCOVERY_TIMEOUT,
                json_body={"reference": {**right, "external_id": admin[0]["email"]}},
            )
            if attempt != 0 or status != 502 or "SCIM transport failed" not in body:
                break
            self.details.append("Retrying the missing SCIM resource lookup after a transport error")
            time.sleep(1)
        assert status == 404, (status, body)
        self.details.append(
            "Real Keycloak Admin and its native SCIM API resolve distinct source keys; only an explicit principal_id crosswalk joins them."
        )

    def ldap(self):
        from util.ldap import E2ELdap

        identity = self.principal_scenarios["ldap"]["identity"]
        page = self.search("ldap", identity["username"])
        assert len(page["principals"]) == 1
        reference = page["principals"][0]["reference"]
        source_id = reference["external_id"]
        assert str(uuid.UUID(source_id)) == source_id
        assert source_id not in ("1001", "STAFF-1001", identity["email"])
        expected = self.principal_scenarios["ldap"]["direct"]["principal_id"]
        assert self.materialize(reference, expected)["id"] == expected
        assert self.materialize(reference)["id"] == expected
        assert expected != source_id and uuid.UUID(expected).version == 7
        old_name, new_name = identity["username"], identity["username"] + "-renamed"
        suffix = (
            "OU=People,"
            + E2EOtherDefinitions.values(self.infrastructure.environment)["ldap"][
                "baseDn"
            ]
        )
        old_cn, new_cn = "LdapRetentionAnalyst", "LdapRetentionAnalystRenamed"
        renamed = False
        try:
            E2ELdap.modify(
                self.infrastructure,
                f"dn: CN={old_cn},{suffix}\nchangetype: modrdn\nnewrdn: CN={new_cn}\ndeleteoldrdn: 1\n",
            )
            renamed = True
            E2ELdap.modify(
                self.infrastructure,
                f"dn: CN={new_cn},{suffix}\nchangetype: modify\nreplace: uid\nuid: {new_name}\n-\nreplace: employeeNumber\nemployeeNumber: STAFF-CHANGED\n-\nreplace: uidNumber\nuidNumber: 41001\n-\nreplace: mail\nmail: renamed-ldap@example-corp.example\n",
            )
            modified = self.search("ldap", new_name)["principals"][0]
            assert modified["reference"] == reference
            assert modified["email"] == "renamed-ldap@example-corp.example"
            assert self.materialize(reference)["id"] == expected
            E2ELdap.restart(self.infrastructure)
            restarted = self.search("ldap", new_name)["principals"][0]
            assert restarted["reference"] == reference
            assert self.materialize(reference)["id"] == expected
            with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                status, body = self._http(
                    port,
                    E2EOtherDefinitions.AUTHN_HOST,
                    "/auth/federation/ldap/verify",
                    method="POST",
                    json_body={
                        "login": new_name,
                        "password": "ldap-retention-password",
                    },
                )
            assert status == 200, (status, body)
            assert json.loads(body)["principal"]["principalId"] == expected
        finally:
            if renamed:
                E2ELdap.modify(
                    self.infrastructure,
                    f"dn: CN={new_cn},{suffix}\nchangetype: modify\nreplace: uid\nuid: {old_name}\n-\nreplace: employeeNumber\nemployeeNumber: STAFF-1001\n-\nreplace: uidNumber\nuidNumber: 1001\n-\nreplace: mail\nmail: {identity['email']}\n",
                )
                E2ELdap.modify(
                    self.infrastructure,
                    f"dn: CN={new_cn},{suffix}\nchangetype: modrdn\nnewrdn: CN={old_cn}\ndeleteoldrdn: 1\n",
                )
                assert self.materialize(reference)["id"] == expected
        self.context.state["ldap_external_id"] = source_id
        self.details.append(
            "The real LDAP entryUUID and canonical Principal survive DN, email, employee-number and POSIX-number changes plus a persistent directory restart; the original directory state is restored."
        )

    def ldap_group(self):
        from util.ldap import E2ELdap

        old_cn, new_cn = "CustomerGrowthAnalysts", "CustomerGrowthAnalystsRenamed"
        candidate = self.search("ldap", old_cn, "GROUP")["principals"][0]
        reference = candidate["reference"]
        source_id = reference["external_id"].removeprefix("group:")
        assert str(uuid.UUID(source_id)) == source_id
        principal = self.materialize(reference)
        suffix = "OU=Groups," + E2EOtherDefinitions.values(
            self.infrastructure.environment
        )["ldap"]["baseDn"]
        E2ELdap.modify(
            self.infrastructure,
            f"dn: CN={old_cn},{suffix}\nchangetype: modrdn\nnewrdn: CN={new_cn}\ndeleteoldrdn: 1\n",
        )
        try:
            renamed = self.search("ldap", new_cn, "GROUP")["principals"][0]
            assert renamed["reference"] == reference
            assert renamed["display_name"] == new_cn
            assert self.materialize(reference)["id"] == principal["id"]
        finally:
            E2ELdap.modify(
                self.infrastructure,
                f"dn: CN={new_cn},{suffix}\nchangetype: modrdn\nnewrdn: CN={old_cn}\ndeleteoldrdn: 1\n",
            )
            assert self.materialize(reference)["id"] == principal["id"]

    def directory(
        self, path, *, method="GET", body=None, revision=None, credential="read"
    ):
        key = {
            "read": self.directory_keys["directoryApiKey"],
            "admin": self.directory_keys["directoryAdminKey"],
            "none": "",
            "invalid": "incorrect-test-key",
        }[credential]
        headers = {"Authorization": "Bearer " + key} if key else {}
        if revision is not None:
            headers["If-Match"] = str(revision)
        status, response, reply = self._http_response(
            self.directory_port,
            "mock-idp",
            "/directory/v1/" + path,
            method=method,
            headers=headers,
            json_body=body,
        )
        payload = (
            json.loads(response)
            if response and "json" in reply.get("Content-Type", "")
            else response
        )
        return status, payload, reply

    def custom(self):
        for credential, expected in (("none", 401), ("invalid", 403)):
            assert self.directory("user/search", credential=credential)[0] == expected
        assert self.directory("user/search?limit=101")[0] == 400
        name = "binding-" + uuid.uuid4().hex
        objects, projections = [], []
        try:
            for number in (1, 2):
                body = {
                    "username": name + str(number),
                    "displayName": "Corporate Analyst",
                    "email": name + str(number) + "@example.test",
                    "active": True,
                    "employeeNumber": "STAFF-" + str(number),
                }
                assert self.directory("user", method="POST", body=body)[0] == 403
                status, created, headers = self.directory(
                    "user", method="POST", body=body, credential="admin"
                )
                assert status == 201
                objects.append(created["id"])
                assert uuid.UUID(created["id"]).version == 4
            first = self.search("custom", name, limit=1)
            assert len(first["principals"]) == 1 and first["next_cursors"]
            second = self.search("custom", name, limit=1, cursors=first["next_cursors"])
            assert len(second["principals"]) == 1
            assert (
                first["principals"][0]["reference"]
                != second["principals"][0]["reference"]
            )
            for identifier in objects:
                status, record, _ = self.directory("user/" + identifier)
                assert status == 200
                candidate = self.search("custom", record["username"])["principals"][0]
                reference = candidate["reference"]
                assert reference["external_id"] == identifier
                projection = self.materialize(reference)
                projections.append(projection["id"])
                assert uuid.UUID(projection["id"]).version == 7
                assert projection["id"] != identifier
                assert self.materialize(reference)["id"] == projection["id"]
                path = "user/" + identifier
                assert (
                    self.directory(
                        path,
                        method="PATCH",
                        body={"employeeNumber": "CHANGED"},
                        credential="admin",
                    )[0]
                    == 428
                )
                assert (
                    self.directory(
                        path,
                        method="PATCH",
                        body={"id": str(uuid.uuid4())},
                        revision=record["revision"],
                        credential="admin",
                    )[0]
                    == 422
                )
                status, modified, _ = self.directory(
                    path,
                    method="PATCH",
                    body={
                        "employeeNumber": "STAFF-CHANGED",
                        "email": "changed-" + record["email"],
                        "username": record["username"] + "-renamed",
                    },
                    revision=record["revision"],
                    credential="admin",
                )
                assert status == 200 and modified["id"] == identifier
                assert (
                    self.directory(
                        path,
                        method="PATCH",
                        body={"active": False},
                        revision=record["revision"],
                        credential="admin",
                    )[0]
                    == 412
                )
                assert self.materialize(reference)["id"] == projection["id"]
                status, disabled, _ = self.directory(
                    path,
                    method="PATCH",
                    body={"active": False},
                    revision=modified["revision"],
                    credential="admin",
                )
                assert status == 200
                assert self.materialize(reference)["status"] == "DISABLED"
                status, _, _ = self.directory(
                    path,
                    method="PATCH",
                    body={"active": True},
                    revision=disabled["revision"],
                    credential="admin",
                )
                assert (
                    status == 200 and self.materialize(reference)["status"] == "ACTIVE"
                )
            assert not self.search("custom", name + "' OR 1=1 --")["principals"]
        finally:
            for identifier in objects:
                status, record, _ = self.directory("user/" + identifier)
                if status == 200:
                    assert (
                        self.directory(
                            "user/" + identifier,
                            method="DELETE",
                            revision=record["revision"],
                            credential="admin",
                        )[0]
                        == 204
                    )
                assert self.directory("user/" + identifier)[0] == 404
            for principal in projections:
                self.retire_projection(principal)
        self.details.append(
            "Custom IdP APIs enforce read/write credentials, immutable IDs, ETags and stable canonical mappings across directory changes. External test subjects are removed through their owning APIs. Their canonical Principals are disabled and retained for audit."
        )
