"""AuthN s19 standalone password and RFC 6238 TOTP verifier."""
from __future__ import annotations
from verifier.context import VerificationContext
from concurrent.futures import ThreadPoolExecutor
import os
from uuid import UUID
from verifier.authn.authn_protocol import AuthenticatedLogin, AuthnProtocolVerifier
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier
from verifier.authn.standalone.account import StandaloneAccount, AuthenticatorAppTotpOracle, AccountEnrollment


class E2ES19PasswordLoginVerifier(AuthnProtocolVerifier):
    scenario_id = "19"
    title = "AuthN: Standalone password and TOTP login"

    """Exercise credential lifecycle, replay resistance, and account linking."""

    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    def _verify_protocol(self, github: AuthenticatedLogin) -> StandaloneAccount:
        unique = f"r{self.context.round_number}-{os.urandom(5).hex()}"
        login, password = f"standalone-{unique}@example.net", "correct horse battery staple"
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            enrollment = AccountEnrollment(self, port)
            registered = self.step(
                "Password ST-01..03: invite, verify a primary email and atomically store Argon2id plus MFA",
                lambda: self._register_and_inspect(enrollment, login, password),
            )
            self.step(
                "Password ST-04..07: normalized email login and indistinguishable credential failures",
                lambda: self._password_contract(port, login, password, registered.principal_id),
            )
            self.step(
                "Password ST-08: concurrent one-use activation is atomic and orphan-free",
                lambda: self._concurrent_registration(enrollment, unique),
            )
            self.step(
                "Password ST-09..10: equal display names never merge primary accounts",
                lambda: self._no_identifier_merge(enrollment, unique, registered.principal_id),
            )
            self.step(
                "Password ST-11: explicit identity linking requires canonical proof and TLS email delivery",
                lambda: self._explicit_link(enrollment, unique, github),
            )
            self.step(
                "TOTP ST-12..14: activation persists encrypted authenticator state and forbids replacement",
                lambda: self._enrollment_contract(port, registered.principal_id),
            )
            last_counter, mfa_login = self.step(
                "TOTP ST-15..17: enforce MFA and atomically reject replay/concurrent reuse",
                lambda: self._verify_totp_login(port, login, password, self.secret, self.counter, registered.principal_id),
            )
            self.step(
                "Password ST-18: revoked credentials fail closed",
                lambda: self._revocation_contract(port, unique, password),
            )
        return StandaloneAccount(login, password, self.secret, registered.principal_id, mfa_login.access_token, last_counter)

    def _register_and_inspect(self, enrollment, login, password):
        invitation = enrollment.invite(login, "Standalone E2E")
        assert self.postgres_scalar(f"SELECT count(*) FROM iam_authn_credential WHERE principal_id='{invitation['principal']['id']}';") == "0"
        self.secret, self.counter, result, headers = enrollment.activate(invitation, password, "Standalone E2E")
        result["tokenResponse"] = self.exchange_session(enrollment.port, headers)
        registered = self.canonical_login(200, result, expected_amr=["pwd", "otp"], expected_acr="urn:authguard:acr:mfa")
        row = self.postgres_scalar(
            f"SELECT i.provider || '|' || i.issuer || '|' || i.subject || '|' || c.kind || '|' || c.credential_key || '|' || c.secret_data FROM iam_authn_credential c JOIN iam_authn_principal_link i ON (i.provider, i.issuer, i.subject) = (c.identity_provider, c.identity_issuer, c.identity_subject) WHERE c.kind='password' AND c.credential_key='{self._sql(login)}';"
        )
        provider, issuer, subject, kind, key, password_hash = row.split("|", 5)
        assert provider == "standalone" and issuer == "authguard:standalone"
        assert UUID(subject).version == 7 and subject != login
        assert (kind, key) == ("password", login)
        assert password_hash.startswith("$argon2id$v=19$") and password not in password_hash
        return registered

    def _password_contract(self, port, login, password, principal_id):
        self.counter, code = AuthenticatorAppTotpOracle.next_code(self.secret, self.counter)
        self.canonical_login(*self.post(port, "/auth/password/verify", {
            "login": f"  {login.upper()}  ", "password": password, "totp": code,
        }), expected_amr=["pwd", "otp"], expected_acr="urn:authguard:acr:mfa", expected_principal_id=principal_id)
        failures = []
        for candidate in [login, f"missing-{login}"]:
            status, result = self.post(port, "/auth/password/verify", {"login": candidate, "password": "definitely-wrong-password"})
            failures.append((status, result.get("code"), result.get("message")))
        assert failures[0] == failures[1] and failures[0][:2] == (401, "authentication_failed")
        assert self.post(port, "/auth/password/register", {"login": login, "password": password, "displayName": "legacy bypass"})[0] == 422
        assert self.post(port, "/auth/password/activation/challenge", {"code": "invalid", "password": password, "displayName": "invalid", "signatureValid": True})[0] == 422

    def _concurrent_registration(self, enrollment, unique):
        marker = f"Concurrent {unique}"
        invitation = enrollment.invite(f"concurrent-{unique}@example.net", marker)
        challenge = enrollment.challenge(enrollment.code(invitation), "concurrent-registration-password", marker)
        body = {"challengeId": challenge["challengeId"], "totp": AuthenticatorAppTotpOracle.code(challenge["secret"])}
        with ThreadPoolExecutor(max_workers=4) as executor:
            responses = list(executor.map(lambda _: enrollment.request("/auth/password/activation/verify", body)[0], range(4)))
        assert sorted(responses) == [200, 400, 400, 400], responses
        counts = self.postgres_scalar(f"SELECT count(*) || '|' || (SELECT count(*) FROM iam_authn_credential WHERE principal_id='{invitation['principal']['id']}') FROM iam_authn_principal_link WHERE principal_id='{invitation['principal']['id']}';")
        assert counts == "1|2", counts

    def _no_identifier_merge(self, enrollment, unique, first_principal):
        invitation = enrollment.invite(f"separate-{unique}@example.net", "Standalone E2E")
        _, _, result, _ = enrollment.activate(invitation, "separate-account-password", "Standalone E2E")
        assert result["principal"]["principalId"] != first_principal

    def _explicit_link(self, enrollment, unique, github):
        email = f"linked-{unique}@example.net"
        status, _, _ = enrollment.request("/auth/password/link", {"email": email})
        assert status == 401
        renewed = OAuth2LoginVerifier(self.context).fresh_login("github")
        assert renewed.principal_id == github.principal_id
        status, result, _ = enrollment.request("/auth/password/link", {"email": email}, headers={"Authorization": "Bearer " + renewed.access_token})
        assert status == 202, (status, result)
        code = enrollment.email_code(email)
        invitation = {"principal": {"id": github.principal_id}, "invitation_url": self.authn_issuer + "/auth/activate#code=" + code}
        enrollment.activate(invitation, "explicitly-linked-password", "Explicit standalone link")

    def _enrollment_contract(self, port, principal_id):
        AuthenticatorAppTotpOracle.assert_rfc6238_compatibility()
        row = self.postgres_scalar(f"SELECT secret_data || '|' || (credential_data->>'lastCounter') FROM iam_authn_credential WHERE kind='totp' AND principal_id='{principal_id}';")
        encrypted, stored_counter = row.split("|", 1)
        assert encrypted.startswith("v1:") and self.secret not in encrypted
        assert int(stored_counter) == self.counter
        self.expect_error(*self.post(port, "/auth/totp/enroll/challenge", {}), 401, "authentication_failed")

    def _verify_totp_login(
        self,
        port: int,
        login: str,
        password: str,
        secret: str,
        previous_counter: int,
        principal_id: str,
    ) -> tuple[int, AuthenticatedLogin]:
        status, payload = self.post(
            port, "/auth/password/verify", {"login": login, "password": password}
        )
        self.expect_error(status, payload, 401, "authentication_failed")
        counter, code = AuthenticatorAppTotpOracle.next_code(secret, previous_counter)
        wrong_code = code[:-1] + str((int(code[-1]) + 1) % 10)
        status, payload = self.post(
            port,
            "/auth/password/verify",
            {"login": login, "password": password, "totp": wrong_code},
        )
        self.expect_error(status, payload, 401, "authentication_failed")
        body = {"login": login, "password": password, "totp": code}
        with ThreadPoolExecutor(max_workers=2) as executor:
            responses = list(
                executor.map(
                    lambda _: self.post(port, "/auth/password/verify", body), range(2)
                )
            )
        successes = [
            (status, payload) for status, payload in responses if status == 200
        ]
        failures = [(status, payload) for status, payload in responses if status != 200]
        if len(successes) != 1 or len(failures) != 1:
            raise RuntimeError(f"TOTP counter was not consumed atomically: {responses}")
        self.expect_error(failures[0][0], failures[0][1], 401, "authentication_failed")
        authenticated = self.canonical_login(
            successes[0][0],
            successes[0][1],
            expected_amr=["pwd", "otp"],
            expected_acr="urn:authguard:acr:mfa",
            expected_principal_id=principal_id,
        )
        status, replay = self.post(port, "/auth/password/verify", body)
        self.expect_error(status, replay, 401, "authentication_failed")
        return (counter, authenticated)

    def _revocation_contract(self, port: int, unique: str, password: str) -> None:
        login = f"revoked-{unique}@example.net"
        enrollment = AccountEnrollment(self, port)
        invitation = enrollment.invite(login, "Revoked credential")
        secret, counter, _, _ = enrollment.activate(invitation, password, "Revoked credential")
        changed = self.postgres_scalar(
            f"WITH changed AS (UPDATE iam_authn_credential SET revoked_at=(floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) WHERE kind='password' AND credential_key='{self._sql(login)}' RETURNING 1) SELECT COUNT(*) FROM changed;"
        )
        if changed != "1":
            raise RuntimeError("password revocation scenario data update failed")
        _, code = AuthenticatorAppTotpOracle.next_code(secret, counter)
        status, payload = self.post(
            port, "/auth/password/verify", {"login": login, "password": password, "totp": code}
        )
        self.expect_error(status, payload, 401, "authentication_failed")

    @staticmethod
    def _sql(value: str) -> str:
        return value.replace("'", "''")

    def verifier(self, context):
        def verify():
            result = self._verify_protocol(context.state["github_login"])
            self.context.state["standalone"] = result
            login = AuthenticatedLogin(
                result.access_token,
                result.principal_id,
                self._jwt_claims(result.access_token),
                {},
            )
            self.step(
                "cookie and bearer business access",
                lambda: self.verify_business_access(login),
            )

        return self.execute(verify)
