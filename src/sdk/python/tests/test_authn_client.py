"""Workload token client unit tests against a loopback protocol fixture."""

import asyncio
import base64
import concurrent.futures
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
from threading import Thread
import time
import unittest
from urllib.parse import parse_qs, unquote_plus

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

from sdk.authn import AuthguardAuthnClient
from sdk.authn.workloadidentity import WorkloadIdentityClient, WorkloadIdentityError


class WorkloadIdentityClientTest(unittest.TestCase):
    def setUp(self):
        self.key_file = (
            Path(__file__).resolve().parents[2] / "testdata/workload-key.pem"
        )
        self.requests = []
        self.status = 200
        self.reply = {
            "access_token": "authguard-token-1",
            "token_type": "Bearer",
            "expires_in": 600,
        }
        self.delay = 0
        case = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                fields = parse_qs(
                    self.rfile.read(int(self.headers["Content-Length"])).decode()
                )
                assertion = fields["client_assertion"][0]
                header, payload, signature = assertion.split(".")
                key = serialization.load_pem_private_key(
                    case.key_file.read_bytes(), None
                )
                key.public_key().verify(
                    base64.urlsafe_b64decode(signature + "=="),
                    f"{header}.{payload}".encode(),
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
                claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
                case.requests.append((claims, fields))
                time.sleep(case.delay)
                self.send_response(case.status)
                self.send_header("Location", case.endpoint)
                self.end_headers()
                try:
                    self.wfile.write(json.dumps(case.reply).encode())
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}/auth/oidc/token"
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def client(self, **options):
        return WorkloadIdentityClient(
            token_endpoint=self.endpoint,
            client_id="workload:中",
            key_id="primary",
            allow_insecure_loopback=True,
            **({"private_key_file": str(self.key_file)} | options),
        )

    def test_entry_reuses_feature_and_its_cache(self):
        identity = self.client()
        authn_client = AuthguardAuthnClient(identity)
        self.assertIs(identity, authn_client.for_workload_identity())
        self.assertIs(identity, authn_client.for_workload_identity())
        authn_client.for_workload_identity().get_access_token()
        authn_client.for_workload_identity().get_access_token()
        self.assertEqual(len(self.requests), 1)

    def test_basic_encoding_cache_singleflight_and_conditional_invalidation(self):
        client = self.client()
        self.delay = 0.03
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(
                set(pool.map(lambda _: client.get_access_token(), range(32))),
                {"authguard-token-1"},
            )
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0][0]["iss"], "workload:中")
        self.assertEqual(self.requests[0][0]["sub"], "workload:中")
        self.assertEqual(self.requests[0][0]["aud"], self.endpoint)
        client.invalidate_access_token("authguard-token-1")
        self.reply["access_token"] = "authguard-token-2"
        self.assertEqual(
            asyncio.run(client.async_get_access_token()), "authguard-token-2"
        )
        client.invalidate_access_token("authguard-token-1")
        self.assertEqual(client.get_access_token(), "authguard-token-2")
        self.assertEqual(len(self.requests), 2)

    def test_early_refresh_failure_coalesces_and_never_serves_old_token(self):
        client = self.client(max_cache_ttl=0.5)
        client.get_access_token()
        time.sleep(0.55)
        self.status = 401
        self.reply = {
            "error": "invalid_client",
            "error_description": "secret:+ 中 authguard-token-1",
        }
        for _ in range(5):
            with self.assertRaises(WorkloadIdentityError) as error:
                client.get_access_token()
            self.assertEqual(error.exception.code, "invalid_client")
            self.assertNotIn("secret", str(error.exception))
        self.assertEqual(len(self.requests), 2)

    def test_file_rotation_and_missing_source_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="authguard-sdk-") as directory:
            path = Path(directory) / "secret"
            key = self.key_file.read_bytes()
            path.write_bytes(key)
            client = self.client(private_key_file=str(path))
            client.get_access_token()
            path.write_text("invalid private key")
            client.invalidate_access_token()
            with self.assertRaises(WorkloadIdentityError):
                client.get_access_token()
            self.assertEqual(len(self.requests), 1)
            path.write_bytes(key)
            client.invalidate_access_token()
            client.get_access_token()
            path.unlink()
            client.invalidate_access_token()
            with self.assertRaises(WorkloadIdentityError):
                client.get_access_token()

    def test_invalid_responses_redirects_and_timeout(self):
        for value in [
            None,
            [],
            {},
            {"access_token": "x", "token_type": "Bearer", "expires_in": True},
            {"access_token": "x", "token_type": "Bearer", "expires_in": 0},
            {"access_token": "x\nsecret", "token_type": "Bearer", "expires_in": 600},
            {"access_token": "x", "token_type": "other", "expires_in": 600},
        ]:
            self.reply = value
            with self.assertRaises(WorkloadIdentityError):
                self.client().get_access_token()
        self.status = 302
        with self.assertRaises(WorkloadIdentityError):
            self.client().get_access_token()
        self.status = 200
        self.delay = 0.2
        with self.assertRaises(WorkloadIdentityError):
            self.client(timeout=0.02).get_access_token()

    def test_rejects_unsafe_or_ambiguous_configuration(self):
        for endpoint in (
            "http://example.com/auth/oidc/token",
            "https://user:secret@example.com/auth/oidc/token",
            "https://example.com/auth/oidc/token#fragment",
        ):
            with self.assertRaises(ValueError):
                WorkloadIdentityClient(
                    token_endpoint=endpoint,
                    client_id="x",
                    key_id="primary",
                    private_key_file=str(self.key_file),
                    allow_insecure_loopback=True,
                )
        with self.assertRaises(ValueError):
            WorkloadIdentityClient(
                token_endpoint=self.endpoint,
                client_id="workload",
                key_id="",
                private_key_file=str(self.key_file),
                allow_insecure_loopback=True,
            )


class AuthnClientExampleTest(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("AUTHGUARD_E2E_SDK_EXAMPLE") == "true",
        "Invoked by the platform E2E runner",
    )
    def test_authguard_authn_client_example(self):
        authn_client = AuthguardAuthnClient.from_env()
        self.assertIsInstance(authn_client, AuthguardAuthnClient)
        client = authn_client.for_workload_identity()
        self.assertIs(client, authn_client.for_workload_identity())
        first = client.get_access_token()
        assert client.get_access_token() == first
        client.invalidate_access_token(first)
        next_token = client.get_access_token()
        assert first != next_token
        client.invalidate_access_token(first)
        assert client.get_access_token() == next_token
        print("AUTHGUARD_SDK_OK python")
