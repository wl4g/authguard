"""Shared RFC 7523 workload assertion proof and negative protocol vectors."""

from __future__ import annotations

import base64
import json
import secrets
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


class WorkloadIdentityProof:
    @staticmethod
    def encode(value):
        return (
            base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode())
            .decode()
            .rstrip("=")
        )

    @classmethod
    def assertion(cls, key, client_id, key_id, token_endpoint, **overrides):
        now = int(time.time())
        claims = {
            "iss": client_id,
            "sub": client_id,
            "aud": token_endpoint,
            "iat": now,
            "exp": now + 60,
            "jti": secrets.token_urlsafe(32),
            **overrides,
        }
        value = (
            cls.encode({"alg": "RS256", "typ": "JWT", "kid": key_id})
            + "."
            + cls.encode(claims)
        )
        signature = key.sign(value.encode(), padding.PKCS1v15(), hashes.SHA256())
        return value + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")

    @staticmethod
    def invalid_claims():
        return (
            {"aud": "https://unrelated.example.com"},
            {"sub": "different-service"},
            {"iss": "unregistered-service"},
            {"exp": 1},
            {"jti": ""},
            {"exp": int(time.time()) + 300},
            {"iat": int(time.time()) + 300},
        )
