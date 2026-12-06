"""Protocol-specific wallet login through Envoy, AuthN, AuthZ and business SQL."""
from verifier.authn.authn_protocol import AuthenticatedLogin
from verifier.authn.standalone.wallet import WalletProtocolVerifier, BitcoinWallet


class E2ES21WalletBitcoinLoginVerifier(WalletProtocolVerifier):
    scenario_id = "21"
    title = "AuthN: BITCOIN wallet login and business access"

    def verifier(self, context):
        return self.execute(self._verify_protocol)

    def _verify_protocol(self):
        wallet = BitcoinWallet()
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            login = self.step(
                "BIP-322 simple/full possession, replay and invalid proofs",
                lambda: self._bitcoin(port, wallet),
            )
            self.context.state["bitcoin_login"] = login
            self.step(
                "Bitcoin cookie/bearer business access",
                lambda: self.verify_business_access(login),
            )

    def _bitcoin(self, port: int, wallet: BitcoinWallet) -> AuthenticatedLogin:
        simple = self._authenticate(
            port,
            wallet.account_id,
            lambda message: wallet.sign(message, full=False),
            ["wallet", "siwx", "bitcoin"],
        )
        full = self._authenticate(
            port,
            wallet.account_id,
            lambda message: wallet.sign(message, full=True),
            ["wallet", "siwx", "bitcoin"],
            expected_principal=simple.principal_id,
        )
        challenge = self._challenge(port, wallet.account_id)
        status, payload = self.post(
            port,
            "/auth/wallet/verify",
            {"challengeId": challenge["challengeId"], "signature": "pof-not-a-psbt"},
        )
        self.expect_error(status, payload, 401, "authentication_failed")
        return full
