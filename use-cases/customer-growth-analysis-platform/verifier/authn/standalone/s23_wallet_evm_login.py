"""Protocol-specific wallet login through Envoy, AuthN, AuthZ and business SQL."""
import time
from verifier.authn.authn_protocol import AuthenticatedLogin
from verifier.authn.federation.oauth2_base_login import OAuth2LoginVerifier
from verifier.authn.standalone.account import StandaloneAccount
from verifier.authn.standalone.wallet import (
    WalletProtocolVerifier,
    ANVIL_ACCOUNT_0_ADDRESS,
    BitcoinWallet,
    ERC1271_EMPTY_ACCOUNT_ADDRESS,
    ERC1271_VALIDATOR_CONTRACT_ADDRESS,
    ERC6492_COUNTERFACTUAL_ACCOUNT_ADDRESS,
    EVM_ANVIL_CONTRACT_CHAIN_REFERENCE,
    EVM_OFFLINE_EOA_CHAIN_REFERENCE,
    EVM_TIMEOUT_FAULT_CHAIN_REFERENCE,
    EvmWallet,
    SolanaWallet,
    WALLET_ACR,
)


class E2ES23WalletEvmLoginVerifier(WalletProtocolVerifier):
    scenario_id = "23"
    title = "AuthN: EVM wallet login and business access"

    def verifier(self, context):
        return self.execute(self._verify_protocol)

    def _verify_protocol(self):
        wallet = EvmWallet()
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            login = self.step(
                "EVM EOA signature and unsupported proof contracts",
                lambda: self._evm_eoa(port, wallet),
            )
            with self._forward_service(self.anvil_service, 8545) as rpc:
                self.step(
                    "real Anvil ERC-1271/6492 and trusted-RPC failure paths",
                    lambda: self._contract_wallets(port, rpc),
                )
            self.step(
                "explicit account link requires the same canonical User and fresh possession",
                lambda: self._link_contract(
                    port,
                    self.context.state["standalone"],
                    wallet,
                    self.context.state["solana_reference"],
                ),
            )
            self.step(
                "canonical wallet identity and credential-store persistence boundaries",
                lambda: self._persistence_boundaries(
                    login,
                    self.context.state["solana_login"],
                    self.context.state["bitcoin_login"],
                    self.context.state["solana_account"],
                ),
            )
            self.context.state["evm_login"] = login
            self.step(
                "EVM cookie/bearer business access",
                lambda: self.verify_business_access(login),
            )

        self.step(
            "verify unified credential storage and every canonical protocol binding",
            self.verify_storage_boundary,
        )

    def _evm_eoa(self, port: int, wallet: EvmWallet) -> AuthenticatedLogin:
        first = self._authenticate(
            port, wallet.account_id, wallet.sign, ["wallet", "siwx", "eoa"]
        )
        repeated = self._authenticate(
            port,
            wallet.account_id,
            wallet.sign,
            ["wallet", "siwx", "eoa"],
            expected_principal=first.principal_id,
        )
        if repeated.principal_id != first.principal_id:
            raise RuntimeError(
                "repeated EVM possession proof created a second Principal"
            )
        offline_contract = self._challenge(
            port,
            f"eip155:{EVM_OFFLINE_EOA_CHAIN_REFERENCE}:{ERC1271_VALIDATOR_CONTRACT_ADDRESS}",
        )
        status, payload = self._verify(
            port, offline_contract, "0x01", verification_method="erc1271"
        )
        self.expect_error(status, payload, 501, "contract_wallet_not_supported")
        replay_status, replay = self._verify(
            port, offline_contract, "0x01", verification_method="erc1271"
        )
        self.expect_error(replay_status, replay, 400, "invalid_request")
        counterfactual = self._challenge(
            port,
            f"eip155:{EVM_OFFLINE_EOA_CHAIN_REFERENCE}:{ERC6492_COUNTERFACTUAL_ACCOUNT_ADDRESS}",
        )
        status, payload = self._verify(port, counterfactual, "0x00" + "6492" * 16)
        self.expect_error(status, payload, 501, "contract_wallet_not_supported")
        ambiguous = self._challenge(
            port,
            f"eip155:{EVM_OFFLINE_EOA_CHAIN_REFERENCE}:{ERC1271_EMPTY_ACCOUNT_ADDRESS}",
        )
        status, payload = self._verify(port, ambiguous, "0x01")
        self.expect_error(status, payload, 401, "authentication_failed")
        rpc_configured_wallet = EvmWallet(
            f"eip155:{EVM_TIMEOUT_FAULT_CHAIN_REFERENCE}:{ANVIL_ACCOUNT_0_ADDRESS}"
        )
        self._bind_wallet(port, rpc_configured_wallet.account_id,
                          rpc_configured_wallet.sign, ["wallet", "siwx", "eoa"])
        challenge = self._challenge(port, rpc_configured_wallet.account_id)
        signature = rpc_configured_wallet.sign(challenge["message"])
        started = time.monotonic()
        status, payload = self._verify(port, challenge, signature)
        elapsed = time.monotonic() - started
        self.canonical_login(
            status,
            payload,
            expected_amr=["wallet", "siwx", "eoa"],
            expected_acr=WALLET_ACR,
        )
        if elapsed >= 1.5:
            raise RuntimeError(
                f"valid EOA verification appears to have called contract RPC ({elapsed:.2f}s)"
            )
        return first

    def _contract_wallets(self, authn_port: int, anvil_rpc_port: int) -> None:
        chain_id = self._json_rpc(anvil_rpc_port, "eth_chainId")
        if chain_id != hex(int(EVM_ANVIL_CONTRACT_CHAIN_REFERENCE)):
            raise RuntimeError(f"unexpected Anvil chain id: {chain_id!r}")
        erc1271 = f"eip155:{EVM_ANVIL_CONTRACT_CHAIN_REFERENCE}:{ERC1271_VALIDATOR_CONTRACT_ADDRESS}"
        challenge = self._challenge(authn_port, erc1271)
        if challenge["verificationMethods"] != ["eoa", "erc1271", "erc6492"]:
            raise RuntimeError(
                "RPC-backed chain did not advertise contract verification"
            )
        self._install_erc1271_validator(
            anvil_rpc_port, EvmWallet.message_hash(challenge["message"])
        )
        code = self._json_rpc(
            anvil_rpc_port,
            "eth_getCode",
            [ERC1271_VALIDATOR_CONTRACT_ADDRESS, "latest"],
        )
        if not isinstance(code, str) or code == "0x":
            raise RuntimeError(
                "real ERC-1271 validator bytecode was not installed on Anvil"
            )
        status, payload = self._verify(
            authn_port, challenge, "0x01", verification_method="erc1271",
            link=True, bearer=self.context.state["standalone"].access_token,
        )
        contract_login = self.canonical_login(
            status,
            payload,
            expected_amr=["wallet", "siwx", "erc1271"],
            expected_acr=WALLET_ACR,
        )
        replay_status, replay = self._verify(authn_port, challenge, "0x01")
        self.expect_error(replay_status, replay, 400, "invalid_request")
        tampered = self._challenge(authn_port, erc1271)
        self._install_erc1271_validator(
            anvil_rpc_port, EvmWallet.message_hash(tampered["message"] + "tampered")
        )
        status, payload = self._verify(authn_port, tampered, "0x01")
        self.expect_error(status, payload, 401, "authentication_failed")
        rejected = self._challenge(
            authn_port,
            f"eip155:{EVM_ANVIL_CONTRACT_CHAIN_REFERENCE}:{ERC1271_EMPTY_ACCOUNT_ADDRESS}",
        )
        status, payload = self._verify(authn_port, rejected, "0x01")
        self.expect_error(status, payload, 401, "authentication_failed")
        counterfactual = self._challenge(
            authn_port,
            f"eip155:{EVM_ANVIL_CONTRACT_CHAIN_REFERENCE}:{ERC6492_COUNTERFACTUAL_ACCOUNT_ADDRESS}",
        )
        status, payload = self._verify(authn_port, counterfactual, "0x00" + "6492" * 16)
        self.expect_error(status, payload, 401, "authentication_failed")
        timeout = self._challenge(
            authn_port,
            f"eip155:{EVM_TIMEOUT_FAULT_CHAIN_REFERENCE}:{ERC1271_VALIDATOR_CONTRACT_ADDRESS}",
        )
        status, payload = self._verify(authn_port, timeout, "0x01")
        self.expect_error(status, payload, 503, "service_unavailable")
        if not contract_login.principal_id:
            raise RuntimeError("ERC-1271 login did not resolve a canonical Principal")

    def _install_erc1271_validator(self, rpc_port: int, message_hash: str) -> None:
        digest = message_hash.removeprefix("0x")
        if len(digest) != 64:
            raise RuntimeError(f"invalid EIP-191 digest: {message_hash!r}")
        runtime = (
            "0x6004357f"
            + digest
            + "1460643560f81c60011416604257"
            + "63ffffffff60e01b60005260206000f3"
            + "5b631626ba7e60e01b60005260206000f3"
        )
        result = self._json_rpc(
            rpc_port, "anvil_setCode", [ERC1271_VALIDATOR_CONTRACT_ADDRESS, runtime]
        )
        if result is not None and result is not True:
            raise RuntimeError(
                f"Anvil rejected ERC-1271 scenario data bytecode: {result!r}"
            )

    def _link_contract(
        self,
        port: int,
        standalone: StandaloneAccount,
        evm: EvmWallet,
        solana_reference: str,
    ) -> None:
        candidate = SolanaWallet.create(solana_reference)
        challenge = self._challenge(port, candidate.account_id)
        proof = candidate.sign(challenge["message"])
        status, payload = self._verify(port, challenge, proof, link=True)
        self.expect_error(status, payload, 401, "authentication_failed")
        challenge = self._challenge(port, candidate.account_id)
        proof = candidate.sign(challenge["message"])
        status, payload = self._verify(
            port, challenge, proof, link=True, bearer=standalone.access_token
        )
        linked = self.canonical_login(
            status,
            payload,
            expected_amr=["wallet", "siwx", "solana"],
            expected_acr=WALLET_ACR,
            expected_principal_id=standalone.principal_id,
        )
        login = self._authenticate(
            port,
            candidate.account_id,
            candidate.sign,
            ["wallet", "siwx", "solana"],
            expected_principal=linked.principal_id,
        )
        if login.principal_id != standalone.principal_id:
            raise RuntimeError(
                "linked wallet did not resolve to the canonical Principal"
            )
        github = OAuth2LoginVerifier(self.context).fresh_login("github")
        assert github.principal_id == self.context.state["github_login"].principal_id
        conflicting = self._challenge(port, evm.account_id)
        status, payload = self._verify(
            port,
            conflicting,
            evm.sign(conflicting["message"]),
            link=True,
            bearer=github.access_token,
        )
        self.expect_error(status, payload, 409, "conflict")

    def _persistence_boundaries(
        self,
        evm: AuthenticatedLogin,
        solana: AuthenticatedLogin,
        bitcoin: AuthenticatedLogin,
        solana_account_id: str,
    ) -> None:
        if {evm.principal_id, solana.principal_id, bitcoin.principal_id} != {
            self.context.state["standalone"].principal_id
        }:
            raise RuntimeError(
                "explicitly linked CAIP identities did not retain their primary account"
            )
        rows = self.postgres_scalar(
            "SELECT provider || '|' || issuer || '|' || subject || '|' || claims::text FROM iam_authn_principal_link WHERE provider='wallet' ORDER BY subject;"
        ).splitlines()
        if not rows or any((not row.startswith("wallet|caip-122|") for row in rows)):
            raise RuntimeError(
                f"wallet ExternalIdentity persistence is non-canonical: {rows}"
            )
        subjects = [row.split("|", 3)[2] for row in rows]
        if (
            EvmWallet().account_id not in subjects
            or BitcoinWallet.account_id not in subjects
        ):
            raise RuntimeError("CAIP-10 EVM/Bitcoin subjects were not stored verbatim")
        if solana_account_id not in subjects:
            raise RuntimeError("CAIP-10 Solana subject was not stored verbatim")
        if any((row.rsplit("|", 1)[-1] != "{}" for row in rows)):
            raise RuntimeError(
                "wallet signature or transport metadata leaked into identity claims"
            )
        if (
            self.postgres_scalar(
                "SELECT COUNT(*) FROM iam_authn_credential c JOIN iam_authn_principal_link i ON (i.provider,i.issuer,i.subject)=(c.identity_provider,c.identity_issuer,c.identity_subject) WHERE i.provider='wallet';"
            )
            != "0"
        ):
            raise RuntimeError(
                "wallet possession was incorrectly persisted as a credential"
            )
        if (
            self.postgres_scalar(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='authguard' AND (table_name LIKE '%wallet%' OR table_name LIKE '%challenge%');"
            )
            != "0"
        ):
            raise RuntimeError(
                "wallet/challenge state created a forbidden long-lived table"
            )
