from __future__ import annotations

import base64
import json
from pathlib import Path
import unittest

from cryptography.hazmat.primitives import serialization

from sdk.authz.filter.gateway_token import GatewayTokenVerifier


class GatewayTokenVerifierTest(unittest.TestCase):
    def test_receiver_signature_and_identity_vectors(self):
        vectors = json.loads(
            (
                Path(__file__).resolve().parents[4]
                / "testdata/gateway-token-cases.json"
            ).read_text()
        )
        verifier = GatewayTokenVerifier(
            serialization.load_pem_public_key(
                base64.b64decode(vectors["public_key_base64"])
            ),
            vectors["audience"],
        )
        for sample in vectors["cases"]:
            with self.subTest(sample["name"]):
                if sample["principal_id"] is None:
                    with self.assertRaises(PermissionError):
                        verifier.verify(sample["authorization"])
                else:
                    self.assertEqual(
                        sample["principal_id"], verifier.verify(sample["authorization"])
                    )
