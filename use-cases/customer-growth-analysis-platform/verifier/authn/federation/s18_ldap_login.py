"""Corporate LDAP verification converges into the same OIDC issuance path."""
from verifier.authn.authn_protocol import AuthnProtocolVerifier


class E2ES18LdapLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "18"
    title = "AuthN: LDAP password login and business access"

    def verifier(self, context):
        return self.execute(self._run)

    def _run(self):
        login = {"login": "ldap-retention-analyst", "password": "ldap-retention-password"}
        source_id = self.context.state["ldap_external_id"]
        principal = self.postgres_scalar(
            f"SELECT principal_id FROM iam_principal_identity WHERE provider='ldap' AND subject='{source_id}';"
        )
        assert (
            principal
        ), "Administrator discovery must prebind the corporate LDAP identity"
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            for credentials in (
                login | {"password": "wrong-password"},
                login | {"login": "unknown-person"},
                login | {"login": "*)(cn=*)"},
            ):
                status, payload = self.post(
                    port, "/auth/federation/ldap/verify", credentials
                )
                assert status in (400, 401) and "accessToken" not in payload
            first = self.canonical_login(
                *self.post(port, "/auth/federation/ldap/verify", login),
                expected_amr=["pwd"],
                expected_principal_id=principal,
            )
            repeated = self.canonical_login(
                *self.post(port, "/auth/federation/ldap/verify", login),
                expected_amr=["pwd"],
                expected_principal_id=principal,
            )
            assert first.principal_id == repeated.principal_id
            status, _ = self.post(
                port,
                "/auth/federation/ldap/verify",
                login | {"principalKind": "WORKLOAD"},
            )
            assert status == 422
        assert (
            self.postgres_scalar(
                f"SELECT count(*) FROM iam_credential WHERE principal_id='{principal}' AND kind='password';"
            )
            == "0"
        )
        self.step(
            "LDAP canonical cookie and bearer reach all business stacks",
            lambda: self.verify_business_access(repeated),
        )
        self.context.state["ldap_login"] = repeated
        self.details.append(
            "LDAP search/user-bind rejects invalid and injected identities, stores no local password, and issues tokens through the common native OIDC session/code flow; shared LDAP/TOTP replay isolation is additionally covered by scenario 04."
        )
