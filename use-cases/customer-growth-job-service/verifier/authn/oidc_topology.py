"""Envoy TLS, AuthN/AuthZ, LDAP and Keycloak fixtures for native OIDC scenarios."""

from __future__ import annotations
import base64
import datetime
import hashlib
import http.client
import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import mimetypes
import os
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
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
import yaml
from util.constant import E2EOtherDefinitions
from util.images import E2EImagesDefinitions
from util.process import E2EProcessHelper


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
            in ("/", "/auth/login", "/auth/oidc/callback", "/auth/account/security")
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

    def build(self):
        size = (
            int(self.command(("du", "-sk", "target")).split()[0])
            if (self.root / "target").exists()
            else 0
        )
        if size > 20 * 1024 * 1024:
            self.command(("cargo", "clean"))
        self.command(
            ("cargo", "build", "-p", "authguard-cmd"),
            environment={"CARGO_BUILD_JOBS": "2"},
        )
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
                    ("cargo", "build", "-p", "authguard-cmd"),
                    environment={"CARGO_BUILD_JOBS": "2"},
                )
        self.command(
            (
                "cargo",
                "build",
                "--manifest-path",
                manifest,
                "--locked",
                "--example",
                "authguard_workload_token",
            ),
            environment={"CARGO_BUILD_JOBS": "2"},
        )
        self.command(
            (
                "go",
                "build",
                "-o",
                self.directory / "authguard-go",
                "./examples/authguard_workload_token",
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
                "package",
                "dependency:build-classpath",
                f'-Dmdep.outputFile={self.directory / "java.classpath"}',
            )
        )
        self.classpath = (
            str(self.root / "src/sdk/java/target/classes")
            + os.pathsep
            + (self.directory / "java.classpath").read_text().strip()
        )
        self.command(
            (
                "javac",
                "-cp",
                self.classpath,
                "-d",
                self.directory,
                self.root / "src/sdk/java/examples/AuthguardWorkloadToken.java",
            )
        )
        self.classpath = str(self.directory) + os.pathsep + self.classpath
        if not (self.root / "web/node_modules").exists():
            self.command(("npm", "ci"), self.root / "web")
        self.command(("npm", "run", "build"), self.root / "web")

    def postgres(self, stack):
        self.pg_name = "authguard-oidc-e2e-" + secrets.token_hex(6)
        self.pg_password = secrets.token_urlsafe(24)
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
                self.images.oidc_postgres,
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
        deadline = time.monotonic() + 30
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
        raise RuntimeError("PostgreSQL did not become ready")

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
                    "INSERT INTO iam_principal_identity(id,principal_id,provider,issuer,subject) VALUES (?,?,'workload','e2e','worker')",
                    (uuid.UUID(identity).bytes, uuid.UUID(principal).bytes),
                )
        else:
            self.pg_query(
                f"INSERT INTO iam_principal(id,kind,display_name) VALUES ('{principal}','WORKLOAD','worker'); INSERT INTO iam_principal_identity(id,principal_id,provider,issuer,subject) VALUES ('{identity}','{principal}','workload','e2e','worker');"
            )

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
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Authguard E2E CA")])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        self.ca = self.directory / "ca.pem"
        self.ca.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
            )
            .issuer_name(name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        cert_path = self.directory / "server.pem"
        cert_path.write_bytes(
            leaf.public_bytes(serialization.Encoding.PEM) + self.ca.read_bytes()
        )
        key_path = self.directory / "tls.key"
        key_path.write_bytes(
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        server = ThreadingHTTPServer(("0.0.0.0", 0), WebHandler)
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

    def start_idp(self, stack):
        self.edge_sockets = {}
        self.edge_ports = {}
        for backend in ("sqlite", "postgres"):
            binding = socket.socket()
            binding.bind(("127.0.0.1", 0))
            self.edge_sockets[backend] = binding
            self.edge_ports[backend] = binding.getsockname()[1]
            stack.callback(binding.close)
        self.idp_secret = secrets.token_urlsafe(32)
        realm = {
            "realm": "authguard-e2e",
            "enabled": True,
            "sslRequired": "none",
            "clients": [
                {
                    "clientId": "authguard",
                    "protocol": "openid-connect",
                    "publicClient": False,
                    "secret": self.idp_secret,
                    "standardFlowEnabled": True,
                    "redirectUris": [
                        f"https://localhost:{port}/auth/federation/oidc/corporate/callback"
                        for port in self.edge_ports.values()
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
                    f"https://localhost:{port}/auth/federation/saml/corporate-saml/callback"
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
                "--publish",
                "127.0.0.1::8080",
                self.images.keycloak,
                "start-dev",
                "--import-realm",
                "--hostname-strict=false",
            )
        )
        stack.callback(lambda: self.command(("docker", "rm", "--force", name)))
        port = int(
            self.command(("docker", "port", name, "8080/tcp")).strip().rsplit(":", 1)[1]
        )
        self.idp_origin = f"http://localhost:{port}"
        opener = request.build_opener(request.ProxyHandler({}))
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            try:
                with opener.open(
                    self.idp_origin
                    + "/realms/authguard-e2e/.well-known/openid-configuration",
                    timeout=2,
                ) as response:
                    if response.status == 200:
                        return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.25)
        raise RuntimeError(
            "Keycloak did not become ready: "
            + self.command(("docker", "logs", "--tail", "30", name))
        )

    def start_ldap(self, stack):
        self.ldap_bind_secret = secrets.token_urlsafe(24)
        config = (
            self.root
            / "use-cases/customer-growth-job-service/deploy/ldap/source/config.cfg"
        ).read_text()
        config = config.replace(
            "@LDAP_BIND_PASSWORD_SHA256@",
            json.dumps(hashlib.sha256(self.ldap_bind_secret.encode()).hexdigest()),
        )
        file = self.directory / "ldap.cfg"
        file.write_text(config)
        name = "authguard-oidc-ldap-" + secrets.token_hex(6)
        self.command(
            (
                "docker",
                "run",
                "--platform",
                E2EImagesDefinitions.image_platform("ldap"),
                "--detach",
                "--name",
                name,
                "--cpus",
                "0.5",
                "--memory",
                "128m",
                "--pids-limit",
                "128",
                "--volume",
                f"{file}:/app/config/config.cfg:ro",
                "--publish",
                "127.0.0.1::389",
                self.images.ldap,
            )
        )
        stack.callback(lambda: self.command(("docker", "rm", "--force", name)))
        self.ldap_port = int(
            self.command(("docker", "port", name, "389/tcp")).strip().rsplit(":", 1)[1]
        )

    def configure(self):
        with socket.socket() as connection_socket:
            connection_socket.bind(("127.0.0.1", 0))
            self.port = connection_socket.getsockname()[1]
        self.database = self.directory / "authguard.db"
        self.signing_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.key_file = self.directory / "workload.pem"
        self.write_key(self.signing_key)
        self.totp_key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.password = secrets.token_urlsafe(24)
        self.redirect = self.origin + "/auth/oidc/callback"
        config = yaml.safe_load((self.root / "etc/authguard.yaml").read_text())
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
                    "url": f"postgres://127.0.0.1:{self.pg_port}/authguard_oidc?sslmode=disable",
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
        config["server"].update(
            host="0.0.0.0", port=self.free_port(), scope_port=self.free_port()
        )
        config["authz"]["api"].update(
            host="0.0.0.0", port=self.pdp_port, token=self.admin_token
        )
        config["authz"]["scope_delivery"]["direct_context_hmac_key"] = (
            secrets.token_urlsafe(32)
        )
        config["cache"]["provider"] = "Memory"
        config["mgmt"]["enabled"] = False
        config["authn"]["token"].update(
            issuer=self.origin,
            audience="authguard",
            privateKeyFile=str(
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pem"
            ),
        )
        config["authn"]["standalone"]["enabled"] = True
        config["authn"]["providers"]["corporate"] = {
            "type": "oidc",
            "issuer": self.idp_origin + "/realms/authguard-e2e",
            "clientId": "authguard",
            "clientSecret": self.idp_secret,
            "callbackUrl": self.origin + "/auth/federation/oidc/corporate/callback",
            "scopes": ["openid", "profile"],
            "userinfo": True,
            "identity": {"subject": "$.sub", "username": "$.preferred_username"},
        }
        config["authn"]["providers"]["corporate-saml"] = {
            "type": "saml",
            "issuer": self.idp_origin + "/realms/authguard-e2e",
            "entityId": "urn:authguard:e2e:saml",
            "metadataUrl": self.idp_origin
            + "/realms/authguard-e2e/protocol/saml/descriptor",
            "callbackUrl": self.origin
            + "/auth/federation/saml/corporate-saml/callback",
            "privateKeyB64": base64.b64encode(self.saml_key).decode(),
            "certificateB64": base64.b64encode(self.saml_certificate).decode(),
            "allowInsecureHttp": True,
        }
        config["authn"]["ldap"].update(
            enabled=True,
            providerId="corporate-ldap",
            issuer="urn:authguard:e2e:ldap",
            url=f"ldap://127.0.0.1:{self.ldap_port}",
            baseDn="dc=example,dc=org",
            bindDn="cn=svc-authguard,ou=Users,dc=example,dc=org",
            bindPassword=self.ldap_bind_secret,
            userFilter="(cn={login})",
            subjectAttribute="uidNumber",
            displayNameAttribute="displayName",
            allowInsecure=True,
        )
        config["authn"]["accountLinking"]["strategy"] = "first-login"
        config["authn"]["totp"]["enabled"] = True
        config["authn"]["totp"]["credentialEncryptionKey"] = self.totp_key
        config["authn"]["oidc"].update(
            enabled=True,
            clients={
                "biz-app": {
                    "grantTypes": ["authorization_code"],
                    "tokenEndpointAuthMethod": "none",
                    "redirectUris": [self.redirect],
                    "scopes": ["openid", "profile", "api"],
                    "browserSession": True,
                },
                "browser": {
                    "grantTypes": ["client_credentials"],
                    "tokenEndpointAuthMethod": "private_key_jwt",
                    "jwks": {"keys": [self.jwk(self.signing_key, "primary")]},
                    "principalId": "019c3a51-0000-7000-8000-000000000001",
                    "audience": "authguard",
                    "tokenTtl": "90s",
                    "scopes": ["api"],
                    "claims": {
                        "tenant_id": "tenant-a",
                        "env": "e2e",
                        "component": "worker",
                    },
                },
            },
        )
        config["authn"]["applications"] = {
            "biz-app": {
                "hosts": ["localhost"],
                "displayName": "Authguard OIDC E2E",
                "returnUris": [self.origin + "/**"],
            }
        }
        config["server"]["authn_port"] = self.port
        self.config_path = self.directory / "authguard.yaml"
        self.config_path.write_text(yaml.safe_dump(config))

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
                status = self.http("/.well-known/openid-configuration")[0]
                if status == 200:
                    return
                last = f"HTTP {status}"
            except (OSError, http.client.HTTPException) as failure:
                last = str(failure)
            time.sleep(0.1)
        logs = self.command(("docker", "logs", "--tail", "40", self.envoy_name))
        raise RuntimeError("AuthN did not become ready: " + last + " Envoy: " + logs)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def http(
        self, path, json_body=None, form=None, headers=None, opener=None, method=None
    ):
        headers = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        if form is not None:
            body = parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        outgoing = request.Request(
            self.origin + path, data=body, headers=headers, method=method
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
                        "host": parse.urlsplit(self.origin).netloc,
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
            return (
                response.status,
                (
                    json.loads(body)
                    if body
                    and "application/json" in response.headers.get("Content-Type", "")
                    else body.decode("utf-8", "replace") if body else {}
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
    def jwk(key, kid):
        numbers = key.public_key().public_numbers()
        encode = (
            lambda number: base64.urlsafe_b64encode(
                number.to_bytes((number.bit_length() + 7) // 8, "big")
            )
            .decode()
            .rstrip("=")
        )
        return {
            "kid": kid,
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "n": encode(numbers.n),
            "e": encode(numbers.e),
        }

    def assertion(self, key=None, kid="primary", **overrides):
        now = int(time.time())
        claims = {
            "iss": "browser",
            "sub": "browser",
            "aud": self.origin + "/auth/oidc/token",
            "iat": now,
            "exp": now + 60,
            "jti": secrets.token_urlsafe(32),
        } | overrides
        encode = (
            lambda value: base64.urlsafe_b64encode(
                json.dumps(value, separators=(",", ":")).encode()
            )
            .decode()
            .rstrip("=")
        )
        signing_input = (
            encode({"alg": "RS256", "typ": "JWT", "kid": kid}) + "." + encode(claims)
        )
        signature = (key or self.signing_key).sign(
            signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return (
            signing_input
            + "."
            + base64.urlsafe_b64encode(signature).decode().rstrip("=")
        )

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
        jwt["issuer"] = self.origin
        jwt["remote_jwks"]["http_uri"]["uri"] = "http://authn/auth/oidc/jwks"
        edge = self.directory / "edge"
        edge.mkdir(exist_ok=True)
        shutil.copy2(self.directory / "server.pem", edge / "server.pem")
        shutil.copy2(self.directory / "tls.key", edge / "tls.key")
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
        self.grpc_port = yaml.safe_load(self.config_path.read_text())["server"]["port"]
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
            address.update(address=gateway, port_value=ports[cluster["name"]])
        (edge / "envoy.yaml").write_text(yaml.safe_dump(config))
        name = "authguard-oidc-envoy-" + secrets.token_hex(6)
        self.envoy_name = name
        self.edge_sockets[self.backend].close()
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
        stack.callback(lambda: self.command(("docker", "rm", "--force", name)))
        self.details.append(
            "TLS terminates in real Envoy; public AuthN/RP routes and protected business requests reuse production jwt_authn -> ext_authz filters, real AuthN JWKS and real PDP. No Python authentication proxy."
        )

    def claims(self, token):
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
        assert claims["iss"] == self.origin and claims["exp"] > time.time()
        return claims
