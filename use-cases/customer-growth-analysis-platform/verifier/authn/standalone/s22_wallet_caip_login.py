"""Protocol-specific wallet login through Envoy, AuthN, AuthZ and business SQL."""
from util.constant import E2EOtherDefinitions
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from verifier.authn.authn_protocol import AuthenticatedLogin
from verifier.authn.standalone.wallet import (
    WalletProtocolVerifier,
    ANVIL_ACCOUNT_0_ADDRESS,
    ANVIL_ACCOUNT_1_PRIVATE_KEY,
    EVM_OFFLINE_EOA_CHAIN_REFERENCE,
    EvmWallet,
    SolanaWallet,
    WALLET_ACR,
)


class E2ES22WalletCaipLoginVerifier(WalletProtocolVerifier):
    scenario_id = "22"
    title = "AuthN: CAIP wallet login and business access"

    def verifier(self, context):
        return self.execute(self._verify_protocol)

    def _verify_protocol(self):
        evm = EvmWallet()
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            self.step(
                "CAIP-10/SIWX challenge, domain, URI, namespace and chain validation",
                lambda: self._challenge_contract(port, evm.account_id),
            )
            with self._forward_service(self.solana_service, 8899) as rpc:
                reference = self._solana_reference(rpc)
                wallet = SolanaWallet.create(reference)
                login = self.step(
                    "real Solana-validator reference and Ed25519 possession",
                    lambda: self._solana(port, rpc, wallet),
                )
            evm_login = self._authenticate(
                port, evm.account_id, evm.sign, ["wallet", "siwx", "eoa"]
            )
            self.context.state.update(
                solana_login=login,
                solana_account=wallet.account_id,
                solana_reference=reference,
            )
            self.step(
                "invalid and concurrently replayed SIWX proofs fail closed",
                lambda: self._replay_contract(port, evm, evm_login.principal_id),
            )
            self.step(
                "CAIP cookie/bearer business access",
                lambda: self.verify_business_access(login),
            )

    def _challenge_contract(self, port: int, account_id: str) -> None:
        challenge = self._challenge(port, account_id)
        message = challenge["message"]
        expires_at = datetime.fromisoformat(
            challenge["expiresAt"].replace("Z", "+00:00")
        )
        remaining = (expires_at - datetime.now(timezone.utc)).total_seconds()
        markers = (
            f"{E2EOtherDefinitions.AUTHN_HOST}:8082",
            ANVIL_ACCOUNT_0_ADDRESS,
            "URI: https://e2e-authguard-authn.customer-growth.local:8082",
            "Version: 1",
            f"Chain ID: {EVM_OFFLINE_EOA_CHAIN_REFERENCE}",
            "Nonce:",
            "Issued At:",
            "Expiration Time:",
            f"Request ID: {challenge['challengeId']}",
        )
        if (
            challenge.get("accountId") != account_id
            or challenge.get("signatureEncoding") != "hex"
            or challenge.get("verificationMethods") != ["eoa"]
            or (not 60 <= remaining <= 125)
            or any((marker not in message for marker in markers))
        ):
            raise RuntimeError("wallet challenge lacks canonical SIWX authority fields")
        invalid_accounts = (
            "0xdeadbeef",
            f"cosmos:cosmoshub-4:{ANVIL_ACCOUNT_0_ADDRESS}",
            f"eip155:1:{ANVIL_ACCOUNT_0_ADDRESS}",
        )
        for invalid in invalid_accounts:
            status, payload = self.post(
                port, "/auth/wallet/challenge", {"accountId": invalid}
            )
            self.expect_error(status, payload, 400, "invalid_request")
        status, _ = self.post(
            port,
            "/auth/wallet/challenge",
            {
                "accountId": account_id,
                "rpcUrl": "https://attacker.invalid",
                "signatureValid": True,
            },
        )
        if status != 422:
            raise RuntimeError("client RPC/signatureValid injection was not rejected")

    def _solana(
        self, authn_port: int, solana_rpc_port: int, wallet: SolanaWallet
    ) -> AuthenticatedLogin:
        if self._json_rpc(solana_rpc_port, "getHealth") != "ok":
            raise RuntimeError("local Solana validator is not healthy")
        airdrop = self._json_rpc(
            solana_rpc_port, "requestAirdrop", [wallet.address, 1000000]
        )
        if not isinstance(airdrop, str) or not airdrop:
            raise RuntimeError("local Solana validator rejected the test airdrop")
        deadline = time.monotonic() + 20
        balance = 0
        while time.monotonic() < deadline:
            response = self._json_rpc(
                solana_rpc_port,
                "getBalance",
                [wallet.address, {"commitment": "processed"}],
            )
            balance = response.get("value", 0) if isinstance(response, dict) else 0
            if isinstance(balance, int) and balance > 0:
                break
            time.sleep(0.25)
        if not isinstance(balance, int) or balance <= 0:
            raise RuntimeError("local Solana validator did not fund the test account")
        return self._authenticate(
            authn_port, wallet.account_id, wallet.sign, ["wallet", "siwx", "solana"]
        )

    def _replay_contract(self, port: int, wallet: EvmWallet, principal_id: str) -> None:
        invalid = self._challenge(port, wallet.account_id)
        wrong_signature = wallet.sign(invalid["message"], ANVIL_ACCOUNT_1_PRIVATE_KEY)
        status, payload = self._verify(port, invalid, wrong_signature)
        self.expect_error(status, payload, 401, "authentication_failed")
        status, payload = self._verify(port, invalid, wallet.sign(invalid["message"]))
        self.expect_error(status, payload, 400, "invalid_request")
        concurrent = self._challenge(port, wallet.account_id)
        signature = wallet.sign(concurrent["message"])
        with ThreadPoolExecutor(max_workers=2) as executor:
            responses = list(
                executor.map(
                    lambda _: self._verify(port, concurrent, signature), range(2)
                )
            )
        successes = [(status, body) for status, body in responses if status == 200]
        failures = [(status, body) for status, body in responses if status != 200]
        if len(successes) != 1 or len(failures) != 1:
            raise RuntimeError(
                f"wallet challenge was not atomically consumed: {responses}"
            )
        self.canonical_login(
            *successes[0],
            expected_amr=["wallet", "siwx", "eoa"],
            expected_acr=WALLET_ACR,
            expected_principal_id=principal_id,
        )
        self.expect_error(failures[0][0], failures[0][1], 400, "invalid_request")
        malformed = self._challenge(port, wallet.account_id)
        status, payload = self._verify(port, malformed, "0xnot-hex")
        self.expect_error(status, payload, 400, "invalid_request")
        oversized = self._challenge(port, wallet.account_id)
        status, payload = self._verify(port, oversized, "0" * 262145)
        self.expect_error(status, payload, 400, "invalid_request")
