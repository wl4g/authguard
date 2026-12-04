"""OIDC server workload token client. Tokens never enter access-context caches."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import os
import math
import ssl
import threading
import time
import urllib.error as http_error
import urllib.parse as url
import urllib.request as http
from pathlib import Path
import secrets
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class AuthguardWorkloadSAError(Exception):
    """Bounded failure details; credentials and endpoint response bodies are excluded."""

    def __init__(self, code: str, status: int = 0):
        self.code = code
        self.status = status
        super().__init__(f"Authguard token request failed: {code} (HTTP {status})")


TOKEN_ERRORS = frozenset(
    (
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        "server_error",
        "temporarily_unavailable",
        "invalid_target",
    )
)


class _NoRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AuthguardWorkloadSAClient:
    """One immutable workload identity, one in-memory single-flight token cache.

    Construct once per workload identity. Refresh happens on demand before expiry;
    a failed refresh never returns the previous token. Secret files are read again
    for each refresh, allowing mounted credentials to rotate without rebuilding.
    """

    def __init__(
        self,
        *,
        token_endpoint: str,
        client_id: str,
        key_id: str,
        private_key_file: str,
        scope: str = "",
        max_cache_ttl: float = 600,
        timeout: float = 10,
        tls_ca_file: str | None = None,
        allow_insecure_loopback: bool = False,
    ):
        try:
            endpoint = url.urlsplit(token_endpoint)
            host = endpoint.hostname or ""
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = host == "localhost"
            if (
                (
                    endpoint.scheme != "https"
                    and not (
                        allow_insecure_loopback
                        and endpoint.scheme == "http"
                        and loopback
                    )
                )
                or not host
                or endpoint.username is not None
                or endpoint.fragment
            ):
                raise ValueError()
            if not endpoint.port and endpoint.port is not None:
                raise ValueError()
        except ValueError:
            raise ValueError(
                "Authguard token endpoint must be HTTPS; only explicit loopback development HTTP is allowed"
            ) from None
        if (
            not client_id
            or client_id.strip() != client_id
            or any(ord(char) < 32 for char in client_id)
        ):
            raise ValueError("Authguard client_id must be nonempty and canonical")
        if not key_id or len(key_id) > 128 or not private_key_file:
            raise ValueError("Configure Authguard key ID and private key file")
        if (
            not math.isfinite(max_cache_ttl)
            or not math.isfinite(timeout)
            or max_cache_ttl <= 0
            or timeout <= 0
        ):
            raise ValueError("Authguard cache TTL and HTTP timeout must be positive")
        self._endpoint = token_endpoint
        self._client_id = client_id
        self._key_id = key_id
        self._private_key_file = private_key_file
        self._scope = scope
        self._max_ttl = max_cache_ttl
        self._timeout = timeout
        self._lock = threading.Lock()
        self._token: str | None = None
        self._refresh_at = 0.0
        self._failure: tuple[float, str, int] | None = None
        context = ssl.create_default_context()
        if tls_ca_file:
            context.load_verify_locations(cafile=tls_ca_file)
        self._opener = http.build_opener(
            _NoRedirect(),
            http.HTTPSHandler(context=context),
        )

    @classmethod
    def from_env(cls) -> AuthguardWorkloadSAClient:
        """Read the common AUTHGUARD__SDK__AUTHN__* SDK configuration contract."""
        return cls(
            token_endpoint=os.environ.get("AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT", ""),
            client_id=os.environ.get("AUTHGUARD__SDK__AUTHN__CLIENT_ID", ""),
            key_id=os.environ.get("AUTHGUARD__SDK__AUTHN__KEY_ID", ""),
            private_key_file=os.environ.get(
                "AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE", ""
            ),
            scope=os.environ.get("AUTHGUARD__SDK__AUTHN__SCOPE", ""),
            tls_ca_file=os.environ.get("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE"),
        )

    def get_access_token(self) -> str:
        with self._lock:
            now = time.monotonic()
            if self._token is not None and now < self._refresh_at:
                return self._token
            if self._failure is not None and now < self._failure[0]:
                raise AuthguardWorkloadSAError(self._failure[1], self._failure[2])
            self._token = None
            self._failure = None
            try:
                token, ttl = self._request()
                expiry = now + min(ttl, self._max_ttl)
                if time.monotonic() >= expiry:
                    raise AuthguardWorkloadSAError("expired_response")
                self._token = token
                self._refresh_at = expiry - min(60, (expiry - now) / 10)
                logging.getLogger(__name__).debug(
                    "event=authguard.authn.token.succeeded outcome=success duration_ms=%s",
                    int((time.monotonic() - now) * 1000),
                )
                return token
            except AuthguardWorkloadSAError as error:
                self._failure = (time.monotonic() + 1, error.code, error.status)
                logging.getLogger(__name__).warning(
                    "event=authguard.authn.token.failed outcome=failure duration_ms=%s",
                    int((time.monotonic() - now) * 1000),
                )
                raise

    async def async_get_access_token(self) -> str:
        """Use the same client/cache from async frameworks without blocking their loop."""
        return await asyncio.to_thread(self.get_access_token)

    def invalidate_access_token(self, access_token_used: str | None = None) -> None:
        """Invalidate after a 401; an older request cannot evict a newer token."""
        with self._lock:
            if access_token_used is None or access_token_used == self._token:
                self._token = None
                self._refresh_at = 0
                self._failure = None

    def _request(self) -> tuple[str, int]:
        try:
            with Path(self._private_key_file).open("rb") as file:
                pem = file.read(65_537)
            if len(pem) > 65_536:
                raise AuthguardWorkloadSAError("invalid_credential_source")
            key = serialization.load_pem_private_key(pem, password=None)
            if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
                raise AuthguardWorkloadSAError("invalid_credential_source")
            encode = lambda value: base64.urlsafe_b64encode(value).decode().rstrip("=")
            now = int(time.time())
            header = {"alg": "RS256", "typ": "JWT", "kid": self._key_id}
            claims = {
                "iss": self._client_id,
                "sub": self._client_id,
                "aud": self._endpoint,
                "iat": now,
                "exp": now + 60,
                "jti": secrets.token_urlsafe(32),
            }
            signing_input = (
                encode(json.dumps(header).encode())
                + "."
                + encode(json.dumps(claims).encode())
            )
            assertion = (
                signing_input
                + "."
                + encode(
                    key.sign(
                        signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
                    )
                )
            )
            fields = {
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion,
            }
            if self._scope:
                fields["scope"] = self._scope
            request = http.Request(
                self._endpoint,
                data=url.urlencode(fields).encode(),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                method="POST",
            )
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except http_error.HTTPError as response:
                with response:
                    body = response.read(1_048_577)
                    try:
                        code = json.loads(body).get("error", "token_endpoint_error")
                    except (ValueError, AttributeError):
                        code = "token_endpoint_error"
                    if not isinstance(code, str) or code not in TOKEN_ERRORS:
                        code = "token_endpoint_error"
                    raise AuthguardWorkloadSAError(code, response.code) from None
            with response:
                if response.status != 200:
                    raise AuthguardWorkloadSAError(
                        "token_endpoint_error", response.status
                    )
                body = response.read(1_048_577)
                if len(body) > 1_048_576:
                    raise AuthguardWorkloadSAError("invalid_response")
                data = json.loads(body)
                token = data.get("access_token")
                ttl = data.get("expires_in")
                if (
                    not isinstance(token, str)
                    or not token
                    or len(token) > 262_144
                    or any(ord(char) < 33 or ord(char) > 126 for char in token)
                    or str(data.get("token_type", "")).lower() != "bearer"
                    or type(ttl) is not int
                    or ttl <= 0
                ):
                    raise AuthguardWorkloadSAError("invalid_response")
                return token, ttl
        except AuthguardWorkloadSAError:
            raise
        except (OSError, ValueError, AttributeError, TypeError):
            raise AuthguardWorkloadSAError(
                "token_transport_or_response_error"
            ) from None
