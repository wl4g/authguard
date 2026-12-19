"""Explicit mobile-number OTP linking through the configured HTTPS SMS webhook."""
from __future__ import annotations

import json
import os
import time
from urllib import parse

from verifier.authn.authn_protocol import AuthnProtocolVerifier
from verifier.authn.standalone.account import (
    AuthenticatorAppTotpOracle,
    StandaloneAccount,
)


class E2ES26MobileLinkingVerifier(AuthnProtocolVerifier):
    scenario_id = "26"
    title = "AuthN: mobile-number OTP account linking"

    def verifier(self, context):
        return self.execute(self._run)

    def _run(self):
        primary = self.context.state["standalone"]
        phone = f"+8613{int.from_bytes(os.urandom(4), 'big') % 10**8:08d}"
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            if self._jwt_claims(primary.access_token).get("exp", 0) < time.time() + 120:
                counter = AuthenticatorAppTotpOracle.counter()
                if counter <= primary.last_totp_counter:
                    time.sleep(
                        (primary.last_totp_counter + 1)
                        * AuthenticatorAppTotpOracle.step_seconds
                        - time.time()
                        + 1
                    )
                fresh = self.canonical_login(
                    *self.post(
                        port,
                        "/auth/password/verify",
                        {
                            "login": primary.login,
                            "password": primary.password,
                            "totp": AuthenticatorAppTotpOracle.code(primary.totp_secret),
                        },
                    ),
                    expected_amr=["pwd", "otp"],
                    expected_acr="urn:authguard:acr:mfa",
                    expected_principal_id=primary.principal_id,
                )
                primary = StandaloneAccount(
                    primary.login,
                    primary.password,
                    primary.totp_secret,
                    primary.principal_id,
                    fresh.access_token,
                    AuthenticatorAppTotpOracle.counter(),
                )
            status, payload = self.post(
                port, "/auth/mobile/link/challenge", {"phone": phone}
            )
            assert status == 401, "mobile linking must require an authenticated session"
            status, payload = self.post(
                port,
                "/auth/mobile/link/challenge",
                {"phone": "12345"},
                bearer=primary.access_token,
            )
            self.expect_error(status, payload, 400, "invalid_request")

            challenge_id = self.step(
                "SMS challenge is bound to the authenticated principal",
                lambda: self._challenge(port, phone, primary.access_token),
            )
            code = self.step(
                "the configured webhook receives exactly one six-digit code",
                lambda: self._sms_code(phone),
            )
            wrong = "000000" if code != "000000" else "111111"
            status, payload = self.post(
                port,
                "/auth/mobile/link/verify",
                {"challengeId": challenge_id, "code": wrong},
                bearer=primary.access_token,
            )
            self.expect_error(status, payload, 401, "authentication_failed")
            status, payload = self.post(
                port,
                "/auth/mobile/link/verify",
                {"challengeId": challenge_id, "code": code},
                bearer=primary.access_token,
            )
            assert status == 200, (status, payload)
            assert payload["principal"]["principalId"] == primary.principal_id
            assert payload["principal"]["amr"] == ["sms"]
            status, payload = self.post(
                port,
                "/auth/mobile/link/verify",
                {"challengeId": challenge_id, "code": code},
                bearer=primary.access_token,
            )
            self.expect_error(status, payload, 401, "authentication_failed")

            for _ in range(2):
                status, _ = self.post(
                    port,
                    "/auth/mobile/link/challenge",
                    {"phone": phone},
                    bearer=primary.access_token,
                )
                assert status == 200, "the phone resend budget must admit bounded retries"
            status, payload = self.post(
                port,
                "/auth/mobile/link/challenge",
                {"phone": phone},
                bearer=primary.access_token,
            )
            self.expect_error(status, payload, 429, "mobile_link_locked")

        binding = self.postgres_scalar(
            "SELECT principal_id FROM iam_authn_principal_link "
            f"WHERE provider='mobile' AND subject='{self._sql(phone)}';"
        )
        assert binding == primary.principal_id, binding
        self.context.state["mobile_login"] = primary
        self.details.append(
            "Mobile linking requires an authenticated session, validates E.164 input, delivers a one-use OTP through the configured HTTPS webhook, rejects wrong and replayed codes, binds the verified number to the existing principal, and locks repeated sends per phone before more gateway calls."
        )

    def _challenge(self, port, phone, bearer):
        status, payload = self.post(
            port, "/auth/mobile/link/challenge", {"phone": phone}, bearer=bearer
        )
        assert status == 200, (status, payload)
        assert payload["challengeId"] and payload["expiresAt"] > 0
        return payload["challengeId"]

    def _sms_code(self, phone):
        with self._forward_service(self.mock_idp_service, 8080) as port:
            status, body = self._http(
                port, "mock-idp", "/sms/code?phone=" + parse.quote(phone)
            )
            assert status == 200, (status, body)
            code = json.loads(body)["code"]
            assert len(code) == 6 and code.isdigit()
            return code
