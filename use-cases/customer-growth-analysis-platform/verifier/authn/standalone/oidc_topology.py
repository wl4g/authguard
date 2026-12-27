"""Envoy TLS, AuthN/AuthZ, LDAP and Keycloak fixtures for native OIDC scenarios."""

from __future__ import annotations
import base64
import hashlib
import http.client
import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
import re
import shlex
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import uuid
from threading import Thread
import time
from urllib import error, parse, request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
import yaml
from util.constant import E2EOtherDefinitions
from util.tls import E2ETls
from util.images import E2EImagesDefinitions
from util.process import E2EProcessHelper
from verifier.authn.standalone.workload_identity import WorkloadIdentityProof


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class WebHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
            # Chromium may probe trust before retrying in its test context;
            # canceled navigation/preconnect sockets carry no HTTP response.
            pass

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def do_OPTIONS(self):
        self.dispatch()

    def dispatch(self):
        case = self.server.case
        path = parse.urlsplit(self.path).path
        if self.command == "GET" and (
            path
            in ("/", "/auth/login", "/auth/oidc/callback", "/auth/account/security", "/auth/profile")
            or path.startswith("/auth/assets/")
        ):
            file = (
                case.root
                / "web/dist"
                / (
                    "assets/" + path.removeprefix("/auth/assets/")
                    if path.startswith("/auth/assets/")
                    else "index.html"
                )
            )
            if not file.is_file():
                self.send_error(404)
                return
            body = file.read_bytes()
            self.send_response(200)
            self.send_header(
                "Content-Type",
                mimetypes.guess_type(file)[0] or "application/octet-stream",
            )
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Cache-Control",
                (
                    "public, max-age=604800, immutable"
                    if path.startswith("/auth/assets/")
                    and not path.endswith("authguard-remoteEntry.js")
                    else "no-store"
                ),
            )
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/customer-growth/jobs/"):
            self.server.case.forwarded_authorization = self.headers.get("Authorization", "")
            self.server.case.forwarded_cookie = self.headers.get("Cookie", "")
            self.server.case.business_hits += 1
            payload = json.dumps(
                {"jobId": path.rsplit("/", 1)[-1], "tenantId": "tenant-a"}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_error(404)


class OidcTopology:
    """Disposable real product/IdP topology; lifecycle and evidence belong to BaseVerifier."""

    def command(self, command, cwd=None, environment=None):
        result = E2EProcessHelper.run_command(
            tuple(map(str, command)),
            cwd=cwd or self.root,
            environment=environment,
            timeout_seconds=self.context.timeout_seconds,
            stream=False,
        )
        self.commands.append(result)
        if not result.passed:
            raise RuntimeError(result.output[-6000:])
        return result.output

    def build_authn(self):
        size = (
            int(self.command(("du", "-sk", "target")).split()[0])
            if (self.root / "target").exists()
            else 0
        )
        if size > 20 * 1024 * 1024:
            self.command(("cargo", "clean"))
        self.command(
            ("cargo", "build", "-p", "authguard-cmd", "--features", "web3"),
            environment={"CARGO_BUILD_JOBS": "2"},
        )
    def build_web(self):
        if not (self.root / "web/node_modules").exists():
            self.command(("npm", "ci"), self.root / "web")
        self.command(("npm", "run", "build"), self.root / "web")

    def build(self):
        self.build_authn()
        manifest = self.root / "src/sdk/rust/Cargo.toml"
        metadata = json.loads(
            self.command(
                (
                    "cargo",
                    "metadata",
                    "--manifest-path",
                    manifest,
                    "--locked",
                    "--no-deps",
                    "--format-version",
                    "1",
                )
            )
        )
        assert Path(metadata["workspace_root"]) == manifest.parent
        assert len(metadata["workspace_members"]) == 1
        self.sdk_target = Path(metadata["target_directory"])
        if (
            self.sdk_target.exists()
            and int(self.command(("du", "-sk", self.sdk_target)).split()[0])
            > 20 * 1024 * 1024
        ):
            self.command(("cargo", "clean", "--manifest-path", manifest))
            if not (self.root / "target/debug/authguard").is_file():
                self.command(
                    ("cargo", "build", "-p", "authguard-cmd", "--features", "web3"),
                    environment={"CARGO_BUILD_JOBS": "2"},
                )
        artifacts = self.command(
            (
                "cargo",
                "test",
                "--manifest-path",
                manifest,
                "--locked",
                "--test",
                "authn",
                "--no-run",
                "--message-format=json",
            ),
            environment={"CARGO_BUILD_JOBS": "2"},
        )
        binaries = [
            json.loads(line)["executable"]
            for line in artifacts.splitlines()
            if line.startswith("{")
            and json.loads(line).get("reason") == "compiler-artifact"
            and json.loads(line).get("target", {}).get("name") == "authn"
            and json.loads(line).get("executable")
        ]
        assert len(binaries) == 1
        self.sdk_test_binary = Path(binaries[0])
        self.command(
            (
                "go",
                "test",
                "-c",
                "-o",
                self.directory / "authguard-go",
                "./tests/authn",
            ),
            self.root / "src/sdk/golang",
        )
        self.command(
            (
                "mvn",
                "-B",
                "-q",
                "-f",
                "src/sdk/java/pom.xml",
                "-DskipTests",
                "test-compile",
            )
        )
        self.build_web()

    def postgres(self, stack):
        self.pg_name = "authguard-oidc-e2e-" + secrets.token_hex(6)
        self.pg_password = secrets.token_urlsafe(24)
        self.pg_tls = E2ETls(self.directory / "postgres-tls", ["localhost"], self.pki)
        (self.directory / "postgres-tls/pg_hba.conf").write_text(
            "local all all trust\nhostssl all all 0.0.0.0/0 scram-sha-256\nhostssl all all ::0/0 scram-sha-256\nhostnossl all all 0.0.0.0/0 reject\nhostnossl all all ::0/0 reject\n"
        )
        self.command(
            (
                "docker",
                "run",
                "--platform",
                E2EImagesDefinitions.image_platform("oidc_postgres"),
                "--detach",
                "--rm",
                "--name",
                self.pg_name,
                "--cpus",
                "0.5",
                "--memory",
                "256m",
                "--pids-limit",
                "128",
                "--publish",
                "127.0.0.1::5432",
                "--env",
                "POSTGRES_PASSWORD",
                "--env",
                "POSTGRES_DB",
                "--volume",
                f"{self.directory / 'postgres-tls'}:/run/tls:ro",
                "--entrypoint", "sh",
                self.images.oidc_postgres,
                "-ec", "cp /run/tls/tls.key /tmp/server.key; chmod 600 /tmp/server.key; chown postgres:postgres /tmp/server.key; exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/tls/server.pem -c ssl_key_file=/tmp/server.key -c hba_file=/run/tls/pg_hba.conf",
            ),
            environment={
                "POSTGRES_PASSWORD": self.pg_password,
                "POSTGRES_DB": "authguard_oidc",
            },
        )
        stack.callback(lambda: self.command(("docker", "rm", "--force", self.pg_name)))
        self.pg_port = int(
            self.command(("docker", "port", self.pg_name, "5432/tcp"))
            .strip()
            .rsplit(":", 1)[1]
        )
        deadline = time.monotonic() + min(self.context.timeout_seconds, 90)
        while time.monotonic() < deadline:
            ready = E2EProcessHelper.run_command(
                (
                    "docker",
                    "exec",
                    self.pg_name,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "postgres",
                    "-d",
                    "authguard_oidc",
                ),
                cwd=self.root,
                stream=False,
            )
            if ready.passed:
                return
            time.sleep(0.2)
        logs = self.command(("docker", "logs", "--tail", "20", self.pg_name))
        raise RuntimeError("PostgreSQL did not become ready: " + logs)

    @staticmethod
    def free_port():
        with socket.socket() as connection_socket:
            connection_socket.bind(("127.0.0.1", 0))
            return connection_socket.getsockname()[1]

    def pg_query(self, sql):
        return self.command(
            (
                "docker",
                "exec",
                self.pg_name,
                "psql",
                "-U",
                "postgres",
                "-d",
                "authguard_oidc",
                "-At",
                "-c",
                sql,
            )
        )

    def bootstrap_account(self, login, display_name):
        """Seed an existing primary credential for OIDC/TOTP migration conformance.

        New-account activation is covered by the deployed SMTP/invitation scenario.
        This legacy-account fixture deliberately has no enrolled second factor yet.
        """
        from argon2 import PasswordHasher

        def new_id():
            raw = bytearray(int(time.time() * 1000).to_bytes(6, "big") + secrets.token_bytes(10))
            raw[6] = (raw[6] & 15) | 112
            raw[8] = (raw[8] & 63) | 128
            return uuid.UUID(bytes=bytes(raw))

        principal, identity, subject, credential = [new_id() for _ in range(4)]
        password_hash = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1).hash(self.password)
        statements = [
            ("INSERT INTO iam_principal(id,kind,display_name) VALUES (?,'USER',?)", [principal, display_name]),
            ("INSERT INTO iam_authn_principal_link(id,principal_id,provider,issuer,subject) VALUES (?,?,'standalone','authguard:standalone',?)", [identity, principal, str(subject)]),
            ("INSERT INTO iam_authn_credential(id,principal_id,identity_provider,identity_issuer,identity_subject,kind,credential_key,secret_data) VALUES (?,?,'standalone','authguard:standalone',?,'password',?,?)", [credential, principal, str(subject), login, password_hash]),
        ]
        if self.backend == "sqlite":
            with sqlite3.connect(self.database) as database:
                for sql, values in statements:
                    database.execute(sql, [value.bytes if isinstance(value, uuid.UUID) else value for value in values])
        else:
            transaction = ["BEGIN;"]
            for sql, values in statements:
                for value in values:
                    sql = sql.replace("?", "'" + str(value).replace("'", "''") + "'", 1)
                transaction.append(sql + ";")
            self.pg_query("\n".join(transaction + ["COMMIT;"]))
        return str(principal)

    def bootstrap_workload(self):
        principal = "019c3a51-0000-7000-8000-000000000001"
        identity = "019c3a51-0000-7000-8000-000000000002"
        if self.backend == "sqlite":
            with sqlite3.connect(self.database) as database:
                database.execute(
                    "INSERT INTO iam_principal(id,kind,display_name) VALUES (?,'WORKLOAD','worker')",
                    (uuid.UUID(principal).bytes,),
                )
                database.execute(
                    "INSERT INTO iam_authn_principal_link(id,principal_id,provider,issuer,subject) VALUES (?,?,'workload','e2e','worker')",
                    (uuid.UUID(identity).bytes, uuid.UUID(principal).bytes),
                )
        else:
            self.pg_query(
                f"INSERT INTO iam_principal(id,kind,display_name) VALUES ('{principal}','WORKLOAD','worker'); INSERT INTO iam_authn_principal_link(id,principal_id,provider,issuer,subject) VALUES ('{identity}','{principal}','workload','e2e','worker');"
            )

    def prepare_reader_policy(self, headers):
        api = "/auth/management/api/v1"
        base = "urn:iam:default:tenant-api:job:customer-growth/jobs/"
        status, result, _ = self.http(
            api + "/policy",
            method="PUT",
            headers=headers,
            json_body=self.policy_manifest([{"scope": "access.read", "urn": base + "*", "method": "GET"}]),
        )
        assert status == 200, (status, result)
        status, published, _ = self.http(api + "/policy?published=true", headers=headers)
        assert status == 200, (status, published)
        policy_id = next(item["id"] for item in published["policies"] if item["scope"] == "access.read")
        status, role, _ = self.http(
            api + "/roles",
            headers=headers,
            json_body={"name": "Reader", "policy_ids": [policy_id]},
        )
        assert status == 201, (status, role)
        self.reader_role = role["id"]
        self.read_resource = base + "daily"
        return role

    def grant_reader(self, principal_id, headers):
        status, binding, _ = self.http(
            "/auth/management/api/v1/role-bindings",
            headers=headers,
            json_body={
                "principal_id": principal_id,
                "role_id": self.reader_role,
                "resource_urn": self.read_resource,
            },
        )
        assert status == 201, (status, binding)
        return binding

    def start_pdp(self, stack):
        log = stack.enter_context((self.directory / "pdp.log").open("w"))
        process = subprocess.Popen(
            [
                str(self.root / "target/debug/authguard"),
                "--config",
                str(self.config_path),
                "authz",
            ],
            cwd=self.root,
            env={**os.environ, "AUTHGUARD__MGMT__ENABLED": "false"},
            stdout=log,
            stderr=subprocess.STDOUT,
        )

        def stop():
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

        stack.callback(stop)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    "AuthZ stopped: " + (self.directory / "pdp.log").read_text()[-2000:]
                )
            try:
                if (
                    self.http(
                        "/auth/management/api/v1/policy",
                        headers={"Authorization": "Bearer " + self.admin_token},
                    )[0]
                    == 200
                ):
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        raise RuntimeError("AuthZ did not become ready")

    def tls(self, stack):
        material = E2ETls(self.directory, ["localhost", "authn", "authz", "web"], self.pki)
        self.ca = material.ca_file
        server = ThreadingHTTPServer(("0.0.0.0", 0), WebHandler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(material.certificate_file, material.private_key_file)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        self.web_port = server.server_port
        self.edge_port = self.edge_ports[self.backend]
        server.case = self
        self.origin = f"https://localhost:{self.edge_port}"
        Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.server_close)
        stack.callback(server.shutdown)
        self.opener = self.new_opener()

    def new_opener(self):
        return request.build_opener(
            request.ProxyHandler({}),
            NoRedirect(),
            request.HTTPSHandler(
                context=ssl.create_default_context(cafile=str(self.ca))
            ),
            request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def prepare_edge(self, stack):
        self.pki = E2ETls(self.directory / "pki", ["localhost"])
        self.edge_sockets = {}
        self.edge_ports = {}
        for backend in ("sqlite", "postgres"):
            binding = socket.socket()
            # Keep reserved Gateway ports outside Docker's ephemeral publishing range.
            for port in E2EOtherDefinitions.LOCAL_PORT_RANGE:
                try:
                    binding.bind(("127.0.0.1", port))
                    break
                except OSError:
                    continue
            else:
                binding.close()
                raise RuntimeError("no free port remains for the native OIDC Gateway")
            self.edge_sockets[backend] = binding
            self.edge_ports[backend] = binding.getsockname()[1]
            stack.callback(binding.close)
    def start_idp(self, stack):
        self.prepare_edge(stack)
        idp_tls = E2ETls(self.directory / "idp-tls", ["localhost"], self.pki)
        self.idp_secret = secrets.token_urlsafe(32)
        realm = {
            "realm": "authguard-e2e",
            "enabled": True,
            "sslRequired": "all",
            "clients": [
                {
                    "clientId": "authguard",
                    "protocol": "openid-connect",
                    "publicClient": False,
                    "secret": self.idp_secret,
                    "standardFlowEnabled": True,
                    "redirectUris": [
                        f"https://localhost:{port}/auth/federation/oidc/{provider}/callback"
                        for port in self.edge_ports.values()
                        for provider in ("corporate", "customer-oidc")
                    ],
                }
            ],
            "users": [
                {
                    "username": "reader",
                    "enabled": True,
                    "emailVerified": True,
                    "firstName": "Directory",
                    "lastName": "Reader",
                    "email": "reader@example.test",
                    "credentials": [
                        {
                            "type": "password",
                            "value": "corporate-test-password",
                            "temporary": False,
                        }
                    ],
                }
            ],
        }
        keys = E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR
        self.saml_key = (keys / "realm-signing-key.pem").read_bytes()
        self.saml_certificate = (keys / "realm-signing-cert.pem").read_bytes()
        certificate = "".join(
            line
            for line in self.saml_certificate.decode().splitlines()
            if not line.startswith("-----")
        )
        realm["clients"].append(
            {
                "clientId": "urn:authguard:e2e:saml",
                "protocol": "saml",
                "enabled": True,
                "redirectUris": [
                    f"https://localhost:{port}/auth/federation/saml2/saml2/callback"
                    for port in self.edge_ports.values()
                ],
                "attributes": {
                    "saml.client.signature": "true",
                    "saml.signing.certificate": certificate,
                    "saml.authnstatement": "true",
                    "saml.server.signature": "true",
                    "saml.assertion.signature": "true",
                    "saml.signature.algorithm": "RSA_SHA256",
                    "saml.force.post.binding": "true",
                    "saml_force_name_id_format": "true",
                    "saml_name_id_format": "persistent",
                },
            }
        )
        realm["clients"].append({
            **realm["clients"][-1],
            "clientId": "urn:authguard:e2e:customer-saml",
            "redirectUris": [
                f"https://localhost:{port}/auth/federation/saml2/customer-saml/callback"
                for port in self.edge_ports.values()
            ],
        })
        file = self.directory / "realm.json"
        file.write_text(json.dumps(realm))
        name = "authguard-oidc-idp-" + secrets.token_hex(6)
        self.command(
            (
                "docker",
                "run",
                "--platform",
                E2EImagesDefinitions.image_platform("keycloak"),
                "--detach",
                "--name",
                name,
                "--cpus",
                "2",
                "--memory",
                "1g",
                "--pids-limit",
                "256",
                "--env",
                "JAVA_OPTS_APPEND=-Xms64m -Xmx256m",
                "--volume",
                f"{file}:/opt/keycloak/data/import/realm.json:ro",
                "--volume",
                f"{idp_tls.certificate_file}:/run/tls/server.pem:ro",
                "--volume",
                f"{idp_tls.private_key_file}:/run/tls/tls.key:ro",
                "--publish",
                "127.0.0.1::8443",
                self.images.keycloak,
                "start",
                "--db=dev-file",
                "--cache=local",
                "--import-realm",
                "--hostname-strict=false",
                "--http-enabled=false",
                "--https-certificate-file=/run/tls/server.pem",
                "--https-certificate-key-file=/run/tls/tls.key",
            )
        )
        stack.callback(lambda: self.command(("docker", "rm", "--force", name)))
        port = int(
            self.command(("docker", "port", name, "8443/tcp")).strip().rsplit(":", 1)[1]
        )
        self.idp_origin = f"https://localhost:{port}"
        opener = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=ssl.create_default_context(cafile=str(self.pki.ca_file))))
        deadline = time.monotonic() + min(self.context.timeout_seconds, 600)
        while time.monotonic() < deadline:
            try:
                with opener.open(
                    self.idp_origin
                    + "/realms/authguard-e2e/.well-known/openid-configuration",
                    timeout=2,
                ) as response:
                    if response.status == 200:
                        self.command(("docker", "exec", name, "/bin/bash", "-ec", "if (: >/dev/tcp/127.0.0.1/8080) 2>/dev/null; then exit 1; fi"))
                        return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.25)
        raise RuntimeError(
            "Keycloak did not become ready: "
            + self.command(("docker", "logs", "--tail", "30", name))
        )

    def start_ldap(self, stack):
        from util.ldap import E2ELdap
        self.ldap_settings = E2EOtherDefinitions.values()["ldap"]
        self.ldap_bind_secret = secrets.token_urlsafe(24)
        self.ldap_user_password = "ldap-retention-password"
        root = E2EOtherDefinitions.DEPLOY_DIR / "ldap/source"
        name = "authguard-oidc-ldap-" + secrets.token_hex(6)
        volumes = (name + "-data", name + "-config")
        for volume in volumes:
            self.command(("docker", "volume", "create", volume))
        stack.callback(lambda: self.command(("docker", "volume", "rm", *volumes)))
        stack.callback(lambda: self.command(("docker", "rm", "--force", name)))
        environment = {
            "LDAP_INIT_ORG_DN": self.ldap_settings["baseDn"],
            "LDAP_INIT_ROOT_USER_DN": self.ldap_settings["adminDn"],
            "LDAP_INIT_ROOT_USER_PW": secrets.token_urlsafe(24),
            "LDAP_BIND_PASSWORD_HASH": E2ELdap.password_hash(self.ldap_bind_secret),
            "LDAP_USER_PASSWORD_HASH": E2ELdap.password_hash(self.ldap_user_password),
            "LDAP_INIT_RFC2307BIS_SCHEMA": "1",
            "LDAP_INIT_ALLOW_ANONYMOUS_ROOT_DSE": "false",
            "LDAP_TLS_ENABLED": "true",
            "LDAP_LDAPS_ENABLED": "true",
            "LDAP_TLS_CERT_FILE": "/run/secrets/ldap/server.crt",
            "LDAP_TLS_KEY_FILE": "/run/secrets/ldap/server.key",
            "LDAP_TLS_CA_FILE": "/run/secrets/ldap/ca.crt",
            "LDAP_TLS_VERIFY_CLIENT": "never",
            "LDAP_BACKUP_TIME": "",
        }
        command = ["docker", "run", "--platform", E2EImagesDefinitions.image_platform("ldap"),
                   "--detach", "--name", name, "--cpus", "1", "--memory", "192m", "--pids-limit", "128"]
        for variable in environment:
            command.extend(("--env", variable))
        for source, target in (
            (root / "tree.ldif", "/opt/ldifs/init_org_tree.ldif"),
            (root / "entries.ldif", "/opt/ldifs/init_org_entries.ldif"),
            (root / "security.ldif", "/opt/ldifs/custom-schema/10-security.ldif"),
            (self.directory / "server.pem", "/run/secrets/ldap/server.crt"),
            (self.directory / "tls.key", "/run/secrets/ldap/server.key"),
            (self.ca, "/run/secrets/ldap/ca.crt"),
        ):
            command.extend(("--volume", f"{source}:{target}:ro"))
        command.extend(("--volume", volumes[0] + ":/var/lib/ldap", "--volume", volumes[1] + ":/etc/ldap/slapd.d",
                        "--publish", "127.0.0.1::636", self.images.ldap))
        self.command(command, environment=environment)
        self.ldap_port = int(self.command(("docker", "port", name, "636/tcp")).strip().rsplit(":", 1)[1])
        query = (
            "docker", "exec", "--env", "LDAP_BIND_SECRET", "--env", "LDAPTLS_CACERT=/run/secrets/ldap/ca.crt",
            "--env", "LDAPTLS_REQCERT=demand", name, "sh", "-ec",
            'printf "%s" "$LDAP_BIND_SECRET" | ldapsearch -LLL -x -H ldaps://127.0.0.1:636 '
            f'-D {shlex.quote(self.ldap_settings["bindDn"])} -y /dev/stdin '
            f'-b {shlex.quote(self.ldap_settings["baseDn"])} "(uid=ldap-retention-analyst)" entryUUID',
        )
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            result = E2EProcessHelper.run_command(query, cwd=self.root,
                environment={"LDAP_BIND_SECRET": self.ldap_bind_secret}, timeout_seconds=5, stream=False)
            self.commands.append(result)
            if result.passed:
                match = re.search(r"entryUUID: ([0-9a-fA-F-]+)", result.output)
                if match:
                    self.ldap_uuid = str(uuid.UUID(match.group(1)))
                    return
            time.sleep(1)
        logs = self.command(("docker", "logs", "--tail", "100", name))
        evidence = self.evidence_path("04.00", "ldap-startup", "log")
        evidence.write_text(logs)
        self.record_evidence("04.00", "LDAP initialization", "log", evidence)
        raise RuntimeError("verified LDAPS and directory-assigned entryUUID did not become ready: " + result.output[-1000:])

    def configure(self, *, federation_idp=False):
        with socket.socket() as connection_socket:
            connection_socket.bind(("127.0.0.1", 0))
            self.port = connection_socket.getsockname()[1]
        self.database = self.directory / "authguard.db"
        self.signing_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.es256_key = ec.generate_private_key(ec.SECP256R1())
        self.ps256_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.key_file = self.directory / "workload.pem"
        self.write_key(self.signing_key)
        self.totp_key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.password = secrets.token_urlsafe(24)
        self.redirect = self.origin + "/auth/oidc/callback"
        base_config = self.root / "etc/authguard.yaml"
        config = yaml.safe_load(base_config.read_text())
        config["extends"] = str(base_config)
        config.pop("logging", None)  # Exercise inherited runtime settings in both roles.
        # Build only this topology's runtime settings; never expand commented examples.
        config["authn"]["canonical"].setdefault("token", {})
        standalone = config["authn"]["standalone"]
        standalone.setdefault("oidc_server", {})
        for feature in ("wallet", "webauthn"):
            if feature in standalone:
                standalone[feature]["enabled"] = False
        federation = config["authn"].setdefault("federation", {})
        federation.setdefault("ldap", {})
        federation["oauth2"] = {"static_providers": []}
        for provider in config["authz"].get("principal_discovery", {}).values():
            provider["enabled"] = False
        config["storage"].update(
            provider="SQLite",
            sqlite={
                "url": f"sqlite://{self.database}",
                "max_connections": 2,
                "connect_timeout": "5s",
            },
        )
        if self.backend == "postgres":
            config["storage"].update(
                provider="Postgres",
                postgres={
                    "url": f"postgres://127.0.0.1:{self.pg_port}/authguard_oidc?" + parse.urlencode({"sslmode": "verify-full", "sslrootcert": str(self.pg_tls.ca_file)}),
                    "username": "postgres",
                    "password": self.pg_password,
                    "max_connections": 3,
                    "min_connections": 0,
                    "connect_timeout": "5s",
                    "idle_timeout": "1m",
                    "validate_on_acquire": True,
                },
            )
        self.pdp_port = self.free_port()
        self.admin_token = secrets.token_urlsafe(32)
        config["server"]["authn"]["api_http_bind"] = f"0.0.0.0:{self.port}"
        config["server"]["authz"].update(
            api_http_bind=f"0.0.0.0:{self.pdp_port}",
            ext_auth_grpc_bind=f"0.0.0.0:{self.free_port()}",
            scope_grpc_bind=f"0.0.0.0:{self.free_port()}",
            api_key=self.admin_token,
        )
        config["server"]["tls"] = dict(
            certificate_base64=base64.b64encode((self.directory / "server.pem").read_bytes()).decode(),
            private_key_base64=base64.b64encode((self.directory / "tls.key").read_bytes()).decode(),
        )
        config["authz"]["scope_delivery"][
            "direct_context_hmac_key"
        ] = secrets.token_urlsafe(32)
        config["authz"]["policy"].update(
            enabled=True,
            request_config={"max_duration_seconds": 3600},
            public_key_base64=base64.b64encode(
                (E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pub.pem").read_bytes()
            ).decode(),
        )
        config["cache"]["provider"] = "Memory"
        self.federation_management_port = self.free_port()
        config["mgmt"]["enabled"] = True
        config["mgmt"]["host"] = "127.0.0.1"
        config["mgmt"]["port"] = self.federation_management_port
        config["mgmt"]["metrics"]["path"] = "/metrics"
        config["mgmt"]["otel"]["enabled"] = False
        self.http_names = config["authn"]["canonical"]["http_params"]
        if self.backend == "postgres":
            self.http_names.update(
                access_cookie="growth_access",
                sso_cookie="growth_sso",
                interaction_cookie_prefix="growth_flow_",
                federation_cookie_prefix="growth_link_",
                bearer_realm="Customer Growth",
                api_realm="Growth Administration",
                policy_realm="Growth Policies",
            )
        config["authn"]["canonical"]["token"].update(
            issuer=self.origin,
            audience="authguard",
            private_key_base64=base64.b64encode((E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pem").read_bytes()).decode(),
        )
        config["authn"]["resign"].update(
            enabled=True,
            private_key_base64=config["authn"]["canonical"]["token"]["private_key_base64"],
        )
        config["authn"]["standalone"]["password"]["enabled"] = True
        registration = config["authn"]["standalone"]["password"]["registration"]
        registration["public"]["enabled"] = False
        registration["invitation"]["enabled"] = False
        registration["smtp"] = {"enabled": False}

        if federation_idp:
            self.configure_federation(config)
        config["authn"]["federation"]["ldap"].update(
            enabled=True,

            url=f"ldaps://127.0.0.1:{self.ldap_port}",
            base_dn=self.ldap_settings["baseDn"],
            bind_dn=self.ldap_settings["bindDn"],
            bind_password=self.ldap_bind_secret,
            user_filter="(&(objectClass=posixAccount)(uid={login}))",
            subject_attribute="entryUUID",
            display_name_attribute="displayName",
            allow_insecure=False,
            tls={"enabled": True, "trust_ca_cert_base64": base64.b64encode(self.ca.read_bytes()).decode()},
        )
        config["authn"]["standalone"]["password"]["totp"]["enabled"] = True
        config["authn"]["standalone"]["password"]["totp"][
            "credential_encryption_key_base64"
        ] = self.totp_key
        config["authn"]["standalone"]["oidc_server"].update(
            enabled=True,
            clients={
                "biz-app": {
                    "grant_types": ["authorization_code"],
                    "token_endpoint_auth_method": "none",
                    "redirect_uris": [self.redirect],
                    "scopes": ["openid", "profile", "api"],
                    "browser_session": True,
                },
                "browser": {
                    "grant_types": ["client_credentials"],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": {
                        "keys": [
                            self.jwk(self.signing_key, "primary"),
                            self.jwk(self.es256_key, "ecdsa", "ES256"),
                            self.jwk(self.ps256_key, "rsa-pss", "PS256"),
                        ]
                    },
                    "principal_id": "019c3a51-0000-7000-8000-000000000001",
                    "audience": "authguard",
                    "token_ttl": "90s",
                    "scopes": ["api"],
                    "claims": {
                        "tenant_id": "tenant-a",
                        "env": "e2e",
                        "component": "worker",
                    },
                },
            },
        )
        config["backend-apps"] = {
            "biz-app": {
                "hosts": ["localhost", "tenant-a.test"],
                "display_name": "Authguard OIDC E2E",
                "policy_service": "tenant-api",
                "return_uris": [self.origin + "/**"],
            }
        }
        self.config_path = self.directory / "authguard.yaml"
        self.config_path.write_text(yaml.safe_dump(config))
        self.authn_env_file = self.directory / "authn.env"
        self.authn_env_file.touch(mode=0o600)
        if federation_idp:
            self.authn_env_file.write_text(
                f"AG_AUTHN_FEDERATION_ADMIN_KEY={self.federation_admin_key}\n"
                f"AG_AUTHN_OIDC_CLIENT_SECRET={self.idp_secret}\n"
                f"AG_AUTHN_SAML2_PRIVATE_KEY_BASE64={base64.b64encode(self.saml_key).decode()}\n"
            )

    def configure_federation(self, config):
        federation = config["authn"]["federation"]
        self.federation_admin_key = secrets.token_urlsafe(32)
        config["server"]["authn"]["federation_admin_secret_ref"] = "AG_AUTHN_FEDERATION_ADMIN_KEY"
        issuer = self.idp_origin + "/realms/authguard-e2e"
        oidc_endpoints = issuer + "/protocol/openid-connect"
        identity_tls = {
            "enabled": True,
            "trust_ca_cert_base64": base64.b64encode(self.ca.read_bytes()).decode(),
        }
        federation["oidc"] = {"static_providers": [{
            "id": "corporate",
            "display_name": "Corporate OIDC",
            "enabled": True,
            "issuer": issuer,
            "authorization_endpoint": oidc_endpoints + "/auth",
            "token_endpoint": oidc_endpoints + "/token",
            "jwks_uri": oidc_endpoints + "/certs",
            "userinfo_endpoint": oidc_endpoints + "/userinfo",
            "tls": identity_tls,
            "client_id": "authguard",
            "secret_ref": "AG_AUTHN_OIDC_CLIENT_SECRET",
            "callback_url": self.origin + "/auth/federation/oidc/corporate/callback",
            "scopes": ["openid", "profile"],
            "identity": {"subject": "$.sub", "username": "$.preferred_username", "email": "$.email"},
        }]}
        federation["saml2"] = {"static_providers": [{
            "id": "saml2",
            "display_name": "Corporate SAML",
            "enabled": True,
            "tls": identity_tls,
            "entity_id": "urn:authguard:e2e:saml",
            "idp_metadata_url": issuer + "/protocol/saml/descriptor",
            "callback_url": self.origin + "/auth/federation/saml2/saml2/callback",
            "signing": {
                "secret_ref": "AG_AUTHN_SAML2_PRIVATE_KEY_BASE64",
                "certificate_base64": base64.b64encode(self.saml_certificate).decode(),
            },
        }]}

    def start(self, stack):
        self.log = stack.enter_context((self.directory / "server.log").open("a"))
        stack.callback(lambda: self.stop())
        self.spawn()

    def spawn(self):
        self.process = subprocess.Popen(
            [
                str(self.root / "target/debug/authguard"),
                "--config",
                str(self.config_path),
                "-E",
                str(self.authn_env_file),
                "authn",
            ],
            cwd=self.root,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        last = "no response"
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    "AuthN stopped at startup: "
                    + (self.directory / "server.log").read_text()[-3000:]
                )
            try:
                status, body, _ = self.http("/.well-known/authn.json")
                if status == 200:
                    return
                last = f"HTTP {status}: {str(body)[:512]}"
            except (OSError, http.client.HTTPException) as failure:
                last = str(failure)
            time.sleep(0.1)
        logs = self.command(("docker", "logs", "--tail", "40", self.envoy_name))
        raise RuntimeError(
            "AuthN did not become ready: "
            + last
            + " Envoy: "
            + logs
            + " Access: "
            + self.access_log.read_text()[-1500:]
        )

    def stop(self):
        self.stop_process(self.process)

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def http(
        self, path, json_body=None, form=None, headers=None, opener=None, method=None,
        origin=None, *, raw=False,
    ):
        headers = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        if form is not None:
            body = parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        origin = origin or self.origin
        outgoing = request.Request(
            origin + path, data=body, headers=headers, method=method
        )
        try:
            response = (opener or self.opener).open(outgoing, timeout=10)
        except error.HTTPError as failure:
            response = failure
        with response:
            body = response.read()
            if self._active_case_id is not None:
                parsed = parse.urlsplit(path)
                self._active_exchanges.append(
                    {
                        "method": outgoing.get_method(),
                        "host": parse.urlsplit(origin).netloc,
                        "path": parsed.path,
                        "queryKeys": sorted(parse.parse_qs(parsed.query)),
                        "status": response.status,
                        "requestBodyBytes": len(outgoing.data or b""),
                        "requestBodySha256": hashlib.sha256(
                            outgoing.data or b""
                        ).hexdigest(),
                        "responseBodyBytes": len(body),
                        "responseBodySha256": hashlib.sha256(body).hexdigest(),
                    }
                )
            if raw:
                return response.status, body, response.headers
            return (
                response.status,
                (
                    json.loads(body)
                    if body
                    and "application/json" in response.headers.get("Content-Type", "")
                    else body.decode("utf-8", "replace")
                    if body
                    else {}
                ),
                response.headers,
            )

    def write_key(self, key):
        self.key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.key_file.chmod(0o600)

    @staticmethod
    def jwk(key, kid, algorithm="RS256"):
        numbers = key.public_key().public_numbers()

        def encode(number, size):
            return base64.urlsafe_b64encode(number.to_bytes(size, "big")).decode().rstrip("=")

        common = {"kid": kid, "alg": algorithm, "use": "sig"}
        if isinstance(numbers, ec.EllipticCurvePublicNumbers):
            return {
                **common, "kty": "EC", "crv": "P-256",
                "x": encode(numbers.x, 32), "y": encode(numbers.y, 32),
            }
        return {
            **common,
            "kty": "RSA",
            "n": encode(numbers.n, (numbers.n.bit_length() + 7) // 8),
            "e": encode(numbers.e, (numbers.e.bit_length() + 7) // 8),
        }

    def assertion(self, key=None, kid="primary", **overrides):
        return WorkloadIdentityProof.assertion(key or self.signing_key, "browser", kid,
                                               self.origin + "/auth/oidc/token", **overrides)

    def workload(self, **overrides):
        return {
            "grant_type": "client_credentials",
            "client_id": "browser",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self.assertion(**overrides),
        }

    @property
    def token_requests(self):
        return (
            sum(
                json.loads(line).get("route") == "oidc_token"
                for line in self.access_log.read_text().splitlines()
            )
            if self.access_log.exists()
            else 0
        )

    def start_envoy(self, stack):
        config = yaml.safe_load(
            (self.root / "deploy/docker/config/envoy.yaml").read_text()
        )
        listener = config["static_resources"]["listeners"][0]
        manager = listener["filter_chains"][0]["filters"][0]["typed_config"]
        listener["address"]["socket_address"]["port_value"] = 8443
        listener["filter_chains"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {
                    "tls_certificates": [
                        {
                            "certificate_chain": {"filename": "/work/server.pem"},
                            "private_key": {"filename": "/work/tls.key"},
                        }
                    ]
                },
            },
        }
        routes = manager["route_config"]["virtual_hosts"][0]["routes"]
        public = routes[0]["typed_per_filter_config"]
        routes.insert(
            0,
            {
                "name": "oidc_token",
                "match": {"path": "/auth/oidc/token"},
                "route": {"cluster": "authn_http"},
                "typed_per_filter_config": public,
            },
        )
        routes.insert(
            0,
            {
                "name": "management",
                "match": {"prefix": "/auth/management/"},
                "route": {"cluster": "authz_api", "prefix_rewrite": "/"},
                "typed_per_filter_config": public,
            },
        )
        routes.insert(
            0,
            {
                "name": "business",
                "match": {"prefix": "/customer-growth/jobs/"},
                "route": {"cluster": "web"},
            },
        )
        jwt = manager["http_filters"][0]["typed_config"]["providers"]["authguard_authn"]
        runtime = yaml.safe_load(self.config_path.read_text())
        jwt["issuer"] = self.origin
        jwt["from_cookies"] = [runtime["authn"]["canonical"]["http_params"]["access_cookie"]]
        jwt["remote_jwks"]["http_uri"]["uri"] = "https://authn/auth/oidc/jwks"
        edge = self.directory / "edge"
        edge.mkdir(exist_ok=True)
        shutil.copy2(self.directory / "server.pem", edge / "server.pem")
        shutil.copy2(self.directory / "tls.key", edge / "tls.key")
        shutil.copy2(self.ca, edge / "ca.crt")
        self.access_log = edge / "envoy-access.jsonl"
        manager["access_log"] = [
            {
                "name": "envoy.access_loggers.file",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog",
                    "path": "/work/envoy-access.jsonl",
                    "log_format": {
                        "json_format": {
                            "route": "%ROUTE_NAME%",
                            "status": "%RESPONSE_CODE%",
                            "detail": "%RESPONSE_CODE_DETAILS%",
                            "upstream": "%UPSTREAM_CLUSTER%",
                        }
                    },
                },
            }
        ]
        context = self.command(("docker", "context", "show")).strip()
        gateway = os.getenv("AUTHGUARD_E2E_HOST_GATEWAY") or (
            "host.lima.internal" if "colima" in context else "host.docker.internal"
        )
        self.grpc_port = int(runtime["server"]["authz"]["ext_auth_grpc_bind"].rsplit(":", 1)[1])
        ports = {
            "authn_http": self.port,
            "authz_api": self.pdp_port,
            "authz_grpc": self.grpc_port,
            "web": self.web_port,
        }
        for cluster in config["static_resources"]["clusters"]:
            address = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0][
                "endpoint"
            ]["address"]["socket_address"]
            cluster["transport_socket"]["typed_config"]["common_tls_context"][
                "validation_context"
            ]["trusted_ca"]["filename"] = "/work/ca.crt"
            address.update(address=gateway, port_value=ports[cluster["name"]])
        (edge / "envoy.yaml").write_text(yaml.safe_dump(config))
        name = f"authguard-s{self.scenario_id}-envoy-" + secrets.token_hex(6)
        self.envoy_name = name
        self.edge_sockets[self.backend].close()
        stack.callback(lambda: self.command(("docker", "rm", "--force", name)))
        self.command(
            (
                "docker",
                "run",
                "--platform",
                E2EImagesDefinitions.image_platform("envoy"),
                "--detach",
                "--name",
                name,
                "--cpus",
                "0.5",
                "--memory",
                "256m",
                "--pids-limit",
                "128",
                "--user",
                "0",
                "--add-host",
                "host.docker.internal:host-gateway",
                "--publish",
                f"127.0.0.1:{self.edge_port}:8443",
                "--volume",
                f"{edge}:/work",
                self.images.envoy,
                "-c",
                "/work/envoy.yaml",
                "--concurrency",
                "2",
                "--file-flush-interval-msec",
                "1",
                "--log-level",
                "warning",
            )
        )
        self.details.append(
            "Real Envoy terminates TLS and routes public AuthN and Hosted Login requests using the production route configuration."
        )

    def claims(self, token, *, issuer=None):
        header, payload, signature = token.split(".")
        key = serialization.load_pem_private_key(
            (
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pem"
            ).read_bytes(),
            password=None,
        ).public_key()
        key.verify(
            base64.urlsafe_b64decode(signature + "=="),
            f"{header}.{payload}".encode(),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        assert claims["iss"] == (issuer or self.origin) and claims["exp"] > time.time()
        return claims
