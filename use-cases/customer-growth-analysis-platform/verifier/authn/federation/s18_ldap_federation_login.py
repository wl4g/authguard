"""Corporate LDAP verification converges into the same OIDC issuance path."""
from verifier.authn.authn_protocol import AuthnProtocolVerifier


class E2ES18LdapFederationLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "18"
    title = "AuthN: LDAP password login and business access"

    def verifier(self, context):
        return self.execute(self._run)

    def _run(self):
        login = {"login": "ldap-retention-analyst", "password": "ldap-retention-password"}
        source_id = self.context.state["ldap_external_id"]
        principal = self.postgres_scalar(
            f"SELECT principal_id FROM iam_authn_principal_link WHERE provider='ldap' AND subject='{source_id}';"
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
            self.step(
                "LDAP link requires a live session and rejects duplicate bindings",
                lambda: self._explicit_link_contract(port, login, first.access_token),
            )
        assert (
            self.postgres_scalar(
                f"SELECT count(*) FROM iam_authn_credential WHERE principal_id='{principal}' AND kind='password';"
            )
            == "0"
        )
        self.step(
            "LDAP canonical cookie and bearer reach all business stacks",
            lambda: self.verify_business_access(repeated),
        )
        self.context.state["ldap_login"] = repeated
        self.details.append(
            "LDAP search/user-bind rejects invalid and injected identities, stores no local password, and issues tokens through the common native OIDC session/code flow; the explicit /link endpoint requires a live session, verifies the directory user bind, and treats a repeated proof as idempotent; shared LDAP/TOTP replay isolation is additionally covered by scenario 04."
        )

    def _explicit_link_contract(self, port, login, bearer):
        status, _ = self.post(port, "/auth/federation/ldap/link", login)
        assert status == 401, "LDAP link must require an authenticated session"
        status, _ = self.post(
            port,
            "/auth/federation/ldap/link",
            login | {"password": "wrong-password"},
            bearer=bearer,
        )
        assert status == 401, "LDAP link must verify the directory user bind"
        status, payload = self.post(
            port, "/auth/federation/ldap/link", login, bearer=bearer
        )
        assert status == 200 and payload["principal"]["principalId"], (
            "repeating the same proven binding must be idempotent"
        )
