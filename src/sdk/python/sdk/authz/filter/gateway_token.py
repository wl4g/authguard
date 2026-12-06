"""Verify the gateway's request token before accepting its signed scope."""

from __future__ import annotations

import base64
import json
import os
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class GatewayTokenVerifier:
    def __init__(self, public_key: rsa.RSAPublicKey, audience: str):
        self._key, self._audience = public_key, audience

    @classmethod
    def from_env(cls, audience: str) -> GatewayTokenVerifier:
        key = os.getenv("AUTHGUARD__SDK__AUTHZ__TOKEN_PUBLIC_KEY_BASE64", "")
        public = serialization.load_pem_public_key(base64.b64decode(key, validate=True))
        if not audience or not isinstance(public, rsa.RSAPublicKey):
            raise ValueError("invalid gateway verification configuration")
        return cls(public, audience)

    def verify(self, authorization: str | None) -> str:
        try:
            if not authorization or not authorization.startswith("Bearer "):
                raise ValueError()
            header, payload, signature = authorization[7:].split(".")
            decode = lambda value: base64.urlsafe_b64decode(
                value + "=" * (-len(value) % 4)
            )
            header_claims = json.loads(decode(header))
            if (
                not isinstance(header_claims, dict)
                or header_claims.get("alg") != "RS256"
            ):
                raise ValueError()
            self._key.verify(
                decode(signature),
                (header + "." + payload).encode(),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            claims = json.loads(decode(payload))
            if not isinstance(claims, dict):
                raise ValueError()
            audiences = claims.get("aud")
            audience_ok = (
                audiences == self._audience
                or isinstance(audiences, list)
                and self._audience in audiences
            )
            principal = claims.get("principal_id")
            if (
                not audience_ok
                or claims.get("iss") != "authguard-authz"
                or claims.get("authguardOrigin") is not True
                or not isinstance(principal, str)
                or not principal
                or claims.get("sub") != principal
                or type(claims.get("exp")) is not int
                or claims["exp"] <= time.time()
            ):
                raise ValueError()
            return principal
        except (InvalidSignature, ValueError, TypeError, KeyError) as failure:
            raise PermissionError(
                "invalid gateway token or backend audience"
            ) from failure
