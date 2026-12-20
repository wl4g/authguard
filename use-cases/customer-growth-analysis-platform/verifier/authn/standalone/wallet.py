"""CAIP/SIWX proof signers and shared wallet protocol assertions."""
from __future__ import annotations
import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any
from urllib import request
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from eth_account import Account
from eth_account.messages import encode_defunct
from verifier.authn.authn_protocol import AuthenticatedLogin, AuthnProtocolVerifier

WALLET_ACR = "urn:authguard:acr:wallet-possession"
ANVIL_ACCOUNT_0_PRIVATE_KEY = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
ANVIL_ACCOUNT_1_PRIVATE_KEY = (
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
)
ANVIL_ACCOUNT_0_ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
EVM_OFFLINE_EOA_CHAIN_REFERENCE = "31336"
EVM_ANVIL_CONTRACT_CHAIN_REFERENCE = "31337"
EVM_TIMEOUT_FAULT_CHAIN_REFERENCE = "31338"
ERC1271_VALIDATOR_CONTRACT_ADDRESS = "0x0000000000000000000000000000000000001271"
ERC1271_EMPTY_ACCOUNT_ADDRESS = "0x0000000000000000000000000000000000001272"
ERC6492_COUNTERFACTUAL_ACCOUNT_ADDRESS = "0x0000000000000000000000000000000000006492"
BITCOIN_MAINNET_CAIP2_REFERENCE = "000000000019d6689c085ae165831e93"
BITCOIN_BIP322_P2WPKH_ADDRESS = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l"
BITCOIN_BIP322_TEST_WIF = "L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


@dataclass(frozen=True)
class EvmWallet:
    """EIP-191 signer equivalent to a browser wallet personal_sign action."""

    account_id: str = (
        f"eip155:{EVM_OFFLINE_EOA_CHAIN_REFERENCE}:{ANVIL_ACCOUNT_0_ADDRESS}"
    )

    @staticmethod
    def sign(message: str, private_key: str = ANVIL_ACCOUNT_0_PRIVATE_KEY) -> str:
        signature = bytes(
            Account.sign_message(
                encode_defunct(text=message), private_key=private_key
            ).signature
        ).hex()
        signature = f"0x{signature}"
        if len(signature) != 132 or not signature.startswith("0x"):
            raise RuntimeError("eth-account returned a malformed EIP-191 signature")
        return signature

    @staticmethod
    def message_hash(message: str) -> str:
        digest = bytes(
            Account.sign_message(
                encode_defunct(text=message), private_key=ANVIL_ACCOUNT_0_PRIVATE_KEY
            ).message_hash
        ).hex()
        digest = f"0x{digest}"
        if len(digest) != 66 or not digest.startswith("0x"):
            raise RuntimeError("eth-account returned a malformed EIP-191 message hash")
        return digest


@dataclass(frozen=True)
class SolanaWallet:
    """Ed25519 SIWX signer representing a Solana wallet keypair."""

    private_key: ed25519.Ed25519PrivateKey
    chain_reference: str

    @classmethod
    def create(cls, chain_reference: str) -> "SolanaWallet":
        return cls(ed25519.Ed25519PrivateKey.generate(), chain_reference)

    @property
    def address(self) -> str:
        return WalletProtocolVerifier._base58_encode(
            self.private_key.public_key().public_bytes_raw()
        )

    @property
    def account_id(self) -> str:
        return f"solana:{self.chain_reference}:{self.address}"

    def sign(self, message: str) -> str:
        return WalletProtocolVerifier._base58_encode(
            self.private_key.sign(message.encode())
        )


class BitcoinWallet:
    """P2WPKH BIP-322 signer used as an independent protocol oracle."""

    account_id = (
        f"bip122:{BITCOIN_MAINNET_CAIP2_REFERENCE}:{BITCOIN_BIP322_P2WPKH_ADDRESS}"
    )

    def __init__(self) -> None:
        decoded = WalletProtocolVerifier._base58_decode(BITCOIN_BIP322_TEST_WIF)
        if len(decoded) != 38 or decoded[0] != 128 or decoded[33] != 1:
            raise RuntimeError("invalid BIP-322 scenario data WIF")
        if WalletProtocolVerifier._double_sha256(decoded[:-4])[:4] != decoded[-4:]:
            raise RuntimeError("BIP-322 scenario data WIF checksum mismatch")
        self.private_key = ec.derive_private_key(
            int.from_bytes(decoded[1:33], "big"), ec.SECP256K1()
        )
        numbers = self.private_key.public_key().public_numbers()
        self.public_key = bytes([2 + (numbers.y & 1)]) + numbers.x.to_bytes(32, "big")
        self.public_key_hash = hashlib.new(
            "ripemd160", hashlib.sha256(self.public_key).digest()
        ).digest()

    def sign(self, message: str, *, full: bool) -> str:
        tagged = hashlib.sha256(b"BIP0322-signed-message").digest()
        message_hash = hashlib.sha256(tagged + tagged + message.encode()).digest()
        challenge_script = b"\x00\x14" + self.public_key_hash
        script_sig = b"\x00 " + message_hash
        to_spend = self._transaction(
            previous_txid=bytes(32),
            previous_index=4294967295,
            script_sig=script_sig,
            output_script=challenge_script,
            witness=None,
        )
        previous_txid = WalletProtocolVerifier._double_sha256(to_spend)
        outpoint = previous_txid + bytes(4)
        sequence = bytes(4)
        output = bytes(8) + b"\x01j"
        script_code = b"\x19v\xa9\x14" + self.public_key_hash + b"\x88\xac"
        preimage = (
            bytes(4)
            + WalletProtocolVerifier._double_sha256(outpoint)
            + WalletProtocolVerifier._double_sha256(sequence)
            + outpoint
            + script_code
            + bytes(8)
            + sequence
            + WalletProtocolVerifier._double_sha256(output)
            + bytes(4)
            + (1).to_bytes(4, "little")
        )
        digest = WalletProtocolVerifier._double_sha256(preimage)
        der = self.private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der)
        curve_order = int(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16
        )
        der = utils.encode_dss_signature(r, min(s, curve_order - s))
        witness = self._witness((der + b"\x01", self.public_key))
        if not full:
            return "smp" + base64.b64encode(witness).decode()
        to_sign = self._transaction(
            previous_txid=previous_txid,
            previous_index=0,
            script_sig=b"",
            output_script=b"j",
            witness=witness,
        )
        return "ful" + base64.b64encode(to_sign).decode()

    @staticmethod
    def _witness(items: tuple[bytes, ...]) -> bytes:
        return WalletProtocolVerifier._compact_size(len(items)) + b"".join(
            (WalletProtocolVerifier._compact_size(len(item)) + item for item in items)
        )

    @staticmethod
    def _transaction(
        *,
        previous_txid: bytes,
        previous_index: int,
        script_sig: bytes,
        output_script: bytes,
        witness: bytes | None,
    ) -> bytes:
        return b"".join(
            (
                bytes(4),
                b"\x00\x01" if witness is not None else b"",
                b"\x01",
                previous_txid,
                previous_index.to_bytes(4, "little"),
                WalletProtocolVerifier._compact_size(len(script_sig)),
                script_sig,
                bytes(4),
                b"\x01",
                bytes(8),
                WalletProtocolVerifier._compact_size(len(output_script)),
                output_script,
                witness or b"",
                bytes(4),
            )
        )


class WalletProtocolVerifier(AuthnProtocolVerifier):
    def _bind_wallet(self, port, account_id, signer, expected_amr):
        """First login JIT-provisions a wallet account, then explicit linking merges it."""
        primary = self.context.state["standalone"]
        existing = self.postgres_scalar(
            "SELECT COALESCE(MAX(principal_id::text),'') FROM iam_authn_principal_link "
            f"WHERE provider='wallet' AND issuer='caip-122' AND subject='{self._sql(account_id)}';"
        )
        if existing == primary.principal_id:
            return
        if not existing:
            challenge = self._challenge(port, account_id)
            status, payload = self._verify(port, challenge, signer(challenge["message"]))
            jit = self.canonical_login(
                status, payload, expected_amr=expected_amr, expected_acr=WALLET_ACR
            )
            assert (
                jit.principal_id != primary.principal_id
            ), "a first wallet login must provision an independent local account"
        challenge = self._challenge(port, account_id)
        status, payload = self._verify(
            port, challenge, signer(challenge["message"]),
            link=True, bearer=primary.access_token,
        )
        self.canonical_login(
            status, payload, expected_amr=expected_amr,
            expected_acr=WALLET_ACR, expected_principal_id=primary.principal_id,
        )
        bound = self.postgres_scalar(
            "SELECT COALESCE(MAX(principal_id::text),'') FROM iam_authn_principal_link "
            f"WHERE provider='wallet' AND issuer='caip-122' AND subject='{self._sql(account_id)}';"
        )
        assert bound == primary.principal_id, "explicit linking must merge the JIT wallet account"

    def _challenge(self, port: int, account_id: str) -> dict[str, Any]:
        status, challenge = self.post(
            port, "/auth/wallet/challenge", {"accountId": account_id}
        )
        if status != 200:
            raise RuntimeError(f"wallet challenge failed: HTTP {status}/{challenge}")
        required = {
            "challengeId",
            "accountId",
            "message",
            "expiresAt",
            "signatureEncoding",
            "verificationMethods",
        }
        if set(challenge) != required or challenge["accountId"] != account_id:
            raise RuntimeError(f"wallet challenge schema mismatch: {challenge}")
        return challenge

    def _authenticate(
        self,
        port: int,
        account_id: str,
        signer,
        expected_amr: list[str],
        *,
        expected_principal: str | None = None,
    ) -> AuthenticatedLogin:
        self._bind_wallet(port, account_id, signer, expected_amr)
        challenge = self._challenge(port, account_id)
        status, payload = self._verify(port, challenge, signer(challenge["message"]))
        authenticated = self.canonical_login(
            status,
            payload,
            expected_amr=expected_amr,
            expected_acr=WALLET_ACR,
            expected_principal_id=expected_principal,
        )
        replay_status, replay = self._verify(
            port, challenge, signer(challenge["message"])
        )
        self.expect_error(replay_status, replay, 400, "invalid_request")
        return authenticated

    def _verify(
        self,
        port: int,
        challenge: dict[str, Any],
        signature: str,
        *,
        link: bool = False,
        bearer: str | None = None,
        verification_method: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        body = {"challengeId": challenge["challengeId"], "signature": signature}
        if verification_method is not None:
            body["verificationMethod"] = verification_method
        return self.post(
            port,
            "/auth/wallet/link" if link else "/auth/wallet/verify",
            body,
            bearer=bearer,
        )

    def _solana_reference(self, rpc_port: int) -> str:
        genesis_hash = self._json_rpc(rpc_port, "getGenesisHash")
        if not isinstance(genesis_hash, str) or len(genesis_hash) < 32:
            raise RuntimeError(f"invalid local Solana genesis hash: {genesis_hash!r}")
        return genesis_hash[:32]

    def _json_rpc(self, port: int, method: str, params: list[Any] | None = None) -> Any:
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}
        ).encode()
        outgoing = request.Request(
            f"https://127.0.0.1:{port}",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with request.urlopen(outgoing, timeout=15, context=self.tls_context()) as response:
            body = json.loads(response.read())
        if not isinstance(body, dict) or "error" in body or "result" not in body:
            raise RuntimeError(f"JSON-RPC {method} failed: {body}")
        return body["result"]

    @staticmethod
    def _base58_encode(value: bytes) -> str:
        leading = len(value) - len(value.lstrip(b"\x00"))
        number = int.from_bytes(value, "big")
        encoded = ""
        while number:
            number, remainder = divmod(number, 58)
            encoded = BASE58_ALPHABET[remainder] + encoded
        return "1" * leading + encoded

    @staticmethod
    def _base58_decode(value: str) -> bytes:
        number = 0
        for char in value:
            number = number * 58 + BASE58_ALPHABET.index(char)
        decoded = (
            number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
        )
        return b"\x00" * (len(value) - len(value.lstrip("1"))) + decoded

    @staticmethod
    def _compact_size(value: int) -> bytes:
        if value < 253:
            return bytes([value])
        if value <= 65535:
            return b"\xfd" + value.to_bytes(2, "little")
        return b"\xfe" + value.to_bytes(4, "little")

    @staticmethod
    def _double_sha256(value: bytes) -> bytes:
        return hashlib.sha256(hashlib.sha256(value).digest()).digest()
