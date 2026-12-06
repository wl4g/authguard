"""Real downstream/upstream TLS, hostname/CA rejection, and fail-closed recovery."""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import json
import ssl
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib import request

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from util.certificates import E2ECertificates
from util.constant import E2EOtherDefinitions
from util.tls import E2ETls

from verifier.context import BaseVerifier, VerificationContext, VerificationResult
from verifier.infra.tls_protocol import (
    https_response,
    plaintext_response,
    postgres_plaintext_rejection,
    tls_connection,
)


class E2ES05TransportTlsVerifier(BaseVerifier):
    scenario_id = "05"
    title = "Verified TLS for application and middleware APIs with shared private PKI"

    def deploy(self, context: VerificationContext) -> None:
        """Reuse scenario 00's real application topology."""

    def init(self, context: VerificationContext) -> None:
        """A distinct test CA makes wrong-trust rejection independent of OS roots."""
        if context.deployer == "kubernetes":
            E2ECertificates.load_ca(self.infrastructure)
        with tempfile.TemporaryDirectory(prefix="authguard-wrong-trust-") as directory:
            other = E2ETls(Path(directory), ["untrusted.invalid"])
            self.wrong_ca_pem = other.ca_file.read_text()
        self.public_keys = set()

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self.verify)

    def verify(self):
        self.step(
            "verify shared CA and chart-owned independent server identities",
            self.certificates,
        )
        self.step(
            "redirect every HTTP API to HTTPS without reaching a backend",
            self.redirects,
        )
        self.step(
            "verify TLS-only application HTTP and gRPC listeners",
            self.listeners,
        )
        self.step(
            "verify native PostgreSQL, Redis and LDAP TLS protocols",
            self.native_protocols,
        )
        self.step("verify middleware HTTPS, OTLP and RPC endpoints", self.middleware)
        self.step(
            "isolate raw RPC listeners from peer networks behind TLS",
            self.rpc_isolation,
        )
        self.step(
            "keep management ports off public Gateway, NodePort and LoadBalancer APIs",
            self.management_isolation,
        )
        self.step(
            "verify Envoy upstream TLS configuration including ext_authz",
            self.upstreams,
        )
        self.step(
            "reject wrong upstream CA and restore service",
            lambda: self.reject_upstream("ca"),
        )
        self.step(
            "reject wrong upstream hostname and restore service",
            lambda: self.reject_upstream("hostname"),
        )

    def _kubectl(self, *arguments):
        return self.infrastructure.kubectl("-n", self.namespace, *arguments).output

    @staticmethod
    def key_fingerprint(certificate):
        public = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return hashlib.sha256(public).hexdigest()

    def certificates(self):
        self.authority = x509.load_pem_x509_certificate(
            self.infrastructure.tls_ca_file.read_bytes()
        )
        assert self.authority.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca
        self.identities = {}
        if self.context.deployer == "kubernetes":
            resources = json.loads(self._kubectl("get", "certificates", "-o", "json"))[
                "items"
            ]
            roots = [item for item in resources if item["spec"].get("isCA")]
            assert len(roots) == 1, [item["metadata"]["name"] for item in roots]
            assert roots[0]["spec"]["secretName"] == "authguard-ca"
            for item in resources:
                assert any(
                    condition["type"] == "Ready" and condition["status"] == "True"
                    for condition in item.get("status", {}).get("conditions", [])
                ), item["metadata"]["name"]
                if item["spec"].get("isCA"):
                    continue
                assert item["spec"]["issuerRef"]["name"] == "authguard-ca", item[
                    "metadata"
                ]["name"]
                name = item["spec"]["secretName"]
                encoded = self._kubectl(
                    "get", "secret", name, "-o", "jsonpath={.data.tls\\.crt}"
                )
                self.identities[name] = x509.load_pem_x509_certificate(
                    base64.b64decode(encoded)
                )
        else:
            for path in sorted(
                (self.infrastructure.runtime_dir / "tls").glob("*/tls.crt")
            ):
                self.identities[path.parent.name] = x509.load_pem_x509_certificate(
                    path.read_bytes()
                )
        assert self.identities, "no service certificates were issued"
        required_dns = {
            self.authguard_authn_service,
            self.authguard_authz_service,
            self.authguard_web_service,
            self.postgresql_service,
            self.redis_service,
            self.jaeger_service,
            self.keycloak_service,
            self.ldap_service,
            self.mock_idp_service,
            self.anvil_service,
            self.solana_service,
            "notification",
            "mailpit",
            *[self.workload_service(name) for name in self.workload_images],
        }
        covered = {
            dns
            for certificate in self.identities.values()
            for dns in certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        }
        assert (
            required_dns <= covered
        ), "deployed services lack an issued identity: " + ", ".join(
            sorted(required_dns - covered)
        )
        for name, certificate in self.identities.items():
            certificate.verify_directly_issued_by(self.authority)
            assert certificate.not_valid_after_utc > datetime.datetime.now(
                datetime.timezone.utc
            ), name
            assert not certificate.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value.ca, name
            usage = certificate.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            peer_identity = name in {
                "envoy-gateway",
                "envoy",
                "envoy-rate-limit",
                self.redis_service,
                self.redis_service + "-tls",
            }
            assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in usage, name
            assert (
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in usage
            ) == peer_identity, name
            if self.context.deployer == "kubernetes":
                key_usage = certificate.extensions.get_extension_for_class(
                    x509.KeyUsage
                ).value
                assert key_usage.digital_signature and not key_usage.key_cert_sign, name
            fingerprint = self.key_fingerprint(certificate)
            assert fingerprint not in self.public_keys, (
                "services reused a private key: " + name
            )
            self.public_keys.add(fingerprint)
        self.details.append(
            f"{len(self.identities)} distinct cert-manager identities"
            if self.context.deployer == "kubernetes"
            else f"{len(self.identities)} distinct Docker PKI fixture identities"
        )
        self.details.append(
            "All server certificates verify against the same private Root CA; client-auth EKUs are confined to Envoy control identities and the native Redis peer bus."
        )

    def attest(self, certificate, service):
        leaf = x509.load_der_x509_certificate(certificate)
        leaf.verify_directly_issued_by(self.authority)
        assert self.key_fingerprint(leaf) in self.public_keys, (
            service + " serves a certificate outside the issued inventory"
        )

    def trust_rejection(self, port, hostname, *, postgres=False, alpn=()):
        for context, peer in (
            (ssl.create_default_context(cadata=self.wrong_ca_pem), hostname),
            (self.tls_context(), "untrusted.invalid"),
        ):
            if alpn:
                context.set_alpn_protocols(list(alpn))
            try:
                with tls_connection(port, peer, context, postgres=postgres):
                    raise AssertionError(hostname + " accepted invalid CA or SAN")
            except ssl.SSLCertVerificationError:
                pass

    def redirects(self):
        with self._forward_service(self._envoy_proxy_service(), 8080) as port:
            for host in (
                "customer-growth.local",
                "e2e-authguard-authn.customer-growth.local",
                "e2e-authguard-notification.customer-growth.local",
            ):
                for path in (
                    "/auth/oidc/token",
                    "/auth/password/verify",
                    "/auth/management/api/v1/principals",
                    "/api/jobs",
                    "/customer-growth/jobs/7",
                    "/notifications/customer-growth",
                    "/auth/login",
                ):
                    target = path + "?next=%2Fworkspace&lang=zh"
                    for method in ("GET", "POST"):
                        status, _, headers = self._http_response(
                            port, host, target, method=method, follow_redirects=False
                        )
                        assert status == 308, (host, path, method, status)
                        assert (
                            headers.get("Location") == f"https://{host}:8082{target}"
                        ), headers.get("Location")
            self.details.append(
                "All public, management and business paths preserve host/path/query and use method-preserving 308 redirects"
            )

    def http_listener(
        self,
        service,
        remote,
        path,
        statuses,
        *,
        method="GET",
        body=None,
        hostname=None,
        pod=False,
        host_header=None,
    ):
        peer = hostname or service
        forward = (
            self.infrastructure._forward_resource("deployment/" + service, remote)
            if pod and self.context.deployer == "kubernetes"
            else self._forward_service(service, remote)
        )
        with forward as port:
            status, _, payload, certificate = https_response(
                port,
                peer,
                path,
                self.tls_context(),
                method=method,
                body=body,
                host_header=host_header,
            )
            assert status in statuses, (service, remote, status)
            self.attest(certificate, service)
            self.trust_rejection(port, peer)
            plain = plaintext_response(
                port,
                b"GET / HTTP/1.1\r\nHost: "
                + peer.encode()
                + b"\r\nConnection: close\r\n\r\n",
            )
            if plain:
                assert plain.startswith(
                    (b"HTTP/1.1 400", b"HTTP/1.0 400", b"\x15\x03")
                ), (service, remote, plain[:80])
            self.details.append(
                f"{service}:{remote}: CA/SAN-verified HTTPS, no client certificate; rejects plaintext and invalid trust"
            )
            return payload

    def grpc_listener(self, service, remote, *, pod=False):
        forward = (
            self.infrastructure._forward_resource("deployment/" + service, remote)
            if pod and self.context.deployer == "kubernetes"
            else self._forward_service(service, remote)
        )
        with forward as port:
            context = self.tls_context()
            context.set_alpn_protocols(["h2"])
            with tls_connection(port, service, context) as connection:
                assert connection.selected_alpn_protocol() == "h2", (service, remote)
                self.attest(connection.getpeercert(binary_form=True), service)
            self.trust_rejection(port, service, alpn=("h2",))
            plain = plaintext_response(port, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            assert not plain or plain.startswith(
                (b"HTTP/1.1 400", b"HTTP/1.0 400", b"\x15\x03")
            ), (service, remote, plain[:32])
            self.details.append(
                f"{service}:{remote}: verified TLS/h2 without client certificate; wrong CA/SAN rejected"
            )

    def listeners(self):
        endpoints = [
            (
                self.authguard_authn_service,
                8082,
                "/.well-known/openid-configuration",
                {200},
            ),
            (self.authguard_authz_service, 9090, "/api/v1/policy", {401}),
            (self.authguard_web_service, 8080, "/auth/login", {200}),
            ("notification", 8080, "/healthz", {200}),
            (self.authguard_authn_service, self.management_port, "/healthz", {200}),
            (self.authguard_authz_service, self.management_port, "/healthz", {200}),
            *[
                (self.workload_service(component), 8080, "/healthz", {200})
                for component in self.workload_images
            ],
        ]
        for service, remote, path, statuses in endpoints:
            self.http_listener(
                service, remote, path, statuses, host_header="customer-growth.local"
            )
        self.http_listener(
            self._envoy_proxy_service(),
            8082,
            "/.well-known/openid-configuration",
            {200},
            hostname=E2EOtherDefinitions.AUTHN_HOST,
        )
        for port in (8080, 8081):
            self.grpc_listener(self.authguard_authz_service, port)
        if self.context.deployer == "docker":
            self.http_listener(
                self._envoy_proxy_service(),
                19000,
                "/server_info",
                {200},
                hostname=E2EOtherDefinitions.AUTHN_HOST,
            )

    def native_protocols(self):
        with self._forward_service(self.postgresql_service, 5432) as port:
            with tls_connection(
                port, self.postgresql_service, self.tls_context(), postgres=True
            ) as connection:
                self.attest(
                    connection.getpeercert(binary_form=True), self.postgresql_service
                )
            self.trust_rejection(port, self.postgresql_service, postgres=True)
            postgres_plaintext_rejection(port)
        count = self.postgresql_query(
            "SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE a.client_addr IS NOT NULL AND a.usename IS NOT NULL AND NOT s.ssl"
        )
        assert (
            int(count) == 0
        ), "PostgreSQL has an authenticated plaintext TCP connection"
        self.details.append(
            "PostgreSQL SSLRequest uses verified TLS; HBA rejects plaintext before authentication; authenticated TCP sessions all use SSL"
        )
        with self._forward_service(self.redis_service, 6379) as port:
            with tls_connection(
                port, self.redis_service, self.tls_context()
            ) as connection:
                self.attest(
                    connection.getpeercert(binary_form=True), self.redis_service
                )
            self.trust_rejection(port, self.redis_service)
            plain = plaintext_response(port, b"*1\r\n$4\r\nPING\r\n")
            assert not plain.startswith(
                (b"+", b"-", b"*", b"$", b":")
            ), "Redis accepted plaintext RESP"
        command = (
            "bash",
            "-ec",
            'REDISCLI_AUTH="$REDIS_PASSWORD" /opt/bitnami/redis/bin/redis-cli --tls --cacert "$REDIS_TLS_CA_FILE" --sni "$1" -h "$1" -p 6379 PING',
            "tls-redis-probe",
            self.redis_service,
        )
        if self.context.deployer == "kubernetes":
            pods = json.loads(
                self._kubectl(
                    "get",
                    "pods",
                    "-l",
                    f"app.kubernetes.io/instance={self.authguard_release},app.kubernetes.io/name=redis-cluster",
                    "-o",
                    "json",
                )
            )["items"]
            assert pods, "no Redis Cluster pod is deployed"
            output = self._kubectl("exec", pods[0]["metadata"]["name"], "--", *command)
        else:
            output = self.infrastructure._compose(
                "exec", "-T", self.redis_service, *command
            ).output
        assert "PONG" in output.splitlines(), output
        self.details.append(
            "Redis authenticates PING over TLS without revealing its password; plain RESP and invalid CA/SAN are rejected"
        )
        with self._forward_service(self.ldap_service, 636) as port:
            with tls_connection(
                port, self.ldap_service, self.tls_context()
            ) as connection:
                self.attest(connection.getpeercert(binary_form=True), self.ldap_service)
            self.trust_rejection(port, self.ldap_service)
            plain = plaintext_response(
                port, b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
            )
            assert not plain.startswith(
                b"\x30"
            ), "LDAP accepted an unencrypted BindRequest"
        self.details.append(
            "LDAPS validates the shared CA and LDAP service SAN; plaintext binds cannot reach the directory"
        )

    def middleware(self):
        self.http_listener("mailpit", 8025, "/api/v1/messages", {401})
        self.http_listener(
            self.keycloak_service,
            8080,
            "/realms/example-corp/.well-known/openid-configuration",
            {200},
        )
        self.http_listener(self.mock_idp_service, 8080, "/healthz", {200})
        for remote, path, statuses, method, body in (
            (4318, "/v1/traces", {200, 202}, "POST", b'{"resourceSpans":[]}'),
            (16686, "/api/services", {200}, "GET", None),
            (14269, "/", {200}, "GET", None),
            (14268, "/api/traces", {400, 405}, "GET", None),
        ):
            self.http_listener(
                self.jaeger_service,
                remote,
                path,
                statuses,
                method=method,
                body=body,
                pod=True,
            )
        for remote in (4317, 14250, 16685):
            self.grpc_listener(self.jaeger_service, remote, pod=True)
        for service, remote, method in (
            (self.anvil_service, 8545, "eth_chainId"),
            (self.solana_service, 8899, "getGenesisHash"),
        ):
            payload = self.http_listener(
                service,
                remote,
                "/",
                {200},
                method="POST",
                body=json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": method, "params": []}
                ).encode(),
            )
            response = json.loads(payload)
            assert "result" in response and "error" not in response, (service, response)
        with self._forward_service(self.solana_service, 8900) as port:
            with tls_connection(
                port, self.solana_service, self.tls_context()
            ) as connection:
                self.attest(
                    connection.getpeercert(binary_form=True), self.solana_service
                )
            self.trust_rejection(port, self.solana_service)
            plain = plaintext_response(port, b"\x00" * 64)
            assert not plain or plain.startswith(
                b"\x15\x03"
            ), "Solana faucet returned a plaintext protocol response"
        self.details.append(
            "Anvil/Solana JSON-RPC and faucet TLS endpoints are verified without exposing raw RPC listeners"
        )

    def rpc_isolation(self):
        targets = []
        for service, private_ports in (
            (self.anvil_service, (18545,)),
            (self.solana_service, (18899, 18900, 18901)),
        ):
            if self.context.deployer == "kubernetes":
                deployment = json.loads(
                    self._kubectl("get", "deployment", service, "-o", "json")
                )
                containers = deployment["spec"]["template"]["spec"]["containers"]
                assert any(item["name"] == "tls-proxy" for item in containers), service
                raw = next(item for item in containers if item["name"] != "tls-proxy")
                if service == self.anvil_service:
                    assert "127.0.0.1" in " ".join(
                        raw.get("command", []) + raw.get("args", [])
                    ), service
                else:
                    policy = json.loads(
                        self._kubectl(
                            "get", "networkpolicy", service + "-tls-only", "-o", "json"
                        )
                    )["spec"]
                    assert (
                        policy["podSelector"]["matchLabels"]
                        == deployment["spec"]["selector"]["matchLabels"]
                    )
                    assert policy["policyTypes"] == ["Ingress"]
                    assert policy["ingress"] == [
                        {
                            "ports": [
                                {"protocol": "TCP", "port": 8899},
                                {"protocol": "TCP", "port": 8900},
                            ]
                        }
                    ]
                selector = ",".join(
                    key + "=" + value
                    for key, value in deployment["spec"]["selector"][
                        "matchLabels"
                    ].items()
                )
                pods = json.loads(
                    self._kubectl("get", "pods", "-l", selector, "-o", "json")
                )["items"]
                assert pods, service
                address = pods[0]["status"]["podIP"]
                exposed = json.loads(
                    self._kubectl("get", "service", service, "-o", "json")
                )["spec"]["ports"]
                assert not set(private_ports).intersection(
                    item["port"] for item in exposed
                )
            else:
                identifier = self.infrastructure._compose(
                    "ps", "-q", service
                ).output.strip()
                command_line = json.loads(
                    self._run(
                        (
                            "docker",
                            "inspect",
                            identifier,
                            "--format",
                            "{{json .Config.Cmd}}",
                        )
                    ).output
                )
                if service == self.anvil_service:
                    assert "127.0.0.1" in " ".join(command_line or []), service
                else:
                    initializer = self.infrastructure._compose(
                        "ps", "--all", "-q", "solana-network-init"
                    ).output.strip()
                    metadata = json.loads(
                        self._run(
                            (
                                "docker",
                                "inspect",
                                initializer,
                                "--format",
                                '{"status":{{json .State.Status}},"exit_code":{{json .State.ExitCode}},"network":{{json .HostConfig.NetworkMode}},"cap_add":{{json .HostConfig.CapAdd}},"cap_drop":{{json .HostConfig.CapDrop}}}',
                            )
                        ).output
                    )
                    assert (
                        metadata["status"] == "exited" and metadata["exit_code"] == 0
                    ), metadata
                    assert metadata["network"] == "container:" + identifier, metadata
                    assert {
                        name.removeprefix("CAP_") for name in metadata["cap_add"]
                    } == {"NET_ADMIN"}, metadata
                    assert metadata["cap_drop"] == ["ALL"], metadata
                networks = json.loads(
                    self._run(
                        (
                            "docker",
                            "inspect",
                            identifier,
                            "--format",
                            "{{json .NetworkSettings.Networks}}",
                        )
                    ).output
                )
                address = next(iter(networks.values()))["IPAddress"]
            targets.extend((address, port) for port in private_ports)
        script = "import json,socket,sys\nfor host,port in json.loads(sys.argv[1]):\n try:\n  connection=socket.create_connection((host,port),timeout=2)\n except OSError:\n  continue\n connection.close()\n raise AssertionError('raw RPC port is reachable outside its private network boundary')\nprint('raw RPC peer isolation verified')"
        command = ("python", "-c", script, json.dumps(targets))
        peer = self.workload_service("python-sqlalchemy")
        if self.context.deployer == "kubernetes":
            self._kubectl("exec", "deployment/" + peer, "--", *command)
        else:
            self.infrastructure._compose("exec", "-T", peer, *command)
        self.details.append(
            "Independent peer Pod/container cannot reach raw Anvil/Solana RPC, PubSub or faucet ports; only verified TLS entry points are reachable"
        )

    def management_isolation(self):
        private_ports = {self.management_port, 9000, 14269, 19000, 19001, 19002, 19003}
        private_names = {
            "mgmt",
            "management",
            "admin",
            "metrics",
            "prometheus",
            "health",
            "readiness",
            "ready",
            "shutdown",
        }

        def is_private(port):
            return any(
                value in private_ports
                if isinstance(value, int)
                else str(value).lower().split("-")[0] in private_names
                for value in (
                    port.get("port"),
                    port.get("targetPort"),
                    port.get("name"),
                )
            )

        if self.context.deployer == "kubernetes":
            resources = json.loads(
                self._kubectl(
                    "get", "services,gateways,httproutes,grpcroutes", "-o", "json"
                )
            )["items"]
            services = {
                item["metadata"]["name"]: item
                for item in resources
                if item["kind"] == "Service"
            }
            gateways = [item for item in resources if item["kind"] == "Gateway"]
            assert gateways, "no deployed Gateway was found"
            for gateway in gateways:
                for listener in gateway["spec"]["listeners"]:
                    assert not is_private(listener), (
                        gateway["metadata"]["name"],
                        listener,
                    )
            for name, service in services.items():
                specification = service["spec"]
                public = specification.get("type") in {
                    "NodePort",
                    "LoadBalancer",
                } or specification.get("externalIPs")
                if public:
                    for port in specification.get("ports", []):
                        assert not is_private(port), (name, port)
            for route in resources:
                if route["kind"] not in {"HTTPRoute", "GRPCRoute"}:
                    continue
                for rule in route["spec"]["rules"]:
                    for reference in rule.get("backendRefs", []):
                        assert reference.get("kind", "Service") == "Service", reference
                        assert (
                            reference.get("namespace", self.namespace) == self.namespace
                        ), reference
                        target = services[reference["name"]]
                        ports = [
                            port
                            for port in target["spec"]["ports"]
                            if port["port"] == reference["port"]
                        ]
                        assert len(ports) == 1, reference
                        assert not is_private(ports[0]), (
                            route["metadata"]["name"],
                            reference,
                        )
            gateway_service = services[self._envoy_proxy_service()]
            gateway = next(
                item
                for item in gateways
                if item["metadata"]["name"] == self.gateway_name
            )
            assert {port["port"] for port in gateway_service["spec"]["ports"]} == {
                listener["port"] for listener in gateway["spec"]["listeners"]
            }, "public Envoy Service exposes ports outside its Gateway listeners"
        else:
            services = self.infrastructure._compose(
                "ps", "--services", "--status", "running"
            ).output.splitlines()
            assert services
            for service in services:
                identifier = self.infrastructure._compose(
                    "ps", "-q", service
                ).output.strip()
                bindings = json.loads(
                    self._run(
                        (
                            "docker",
                            "inspect",
                            identifier,
                            "--format",
                            "{{json .NetworkSettings.Ports}}",
                        )
                    ).output
                )
                for target, published in bindings.items():
                    if int(target.partition("/")[0]) in private_ports:
                        for binding in published or []:
                            assert binding["HostIp"] in {"127.0.0.1", "::1"}, (
                                service,
                                target,
                                binding,
                            )
            config = yaml.safe_load(
                (self.infrastructure.runtime_dir / "envoy.yaml").read_text()
            )
            private_clusters = {
                cluster["name"]
                for cluster in config["static_resources"]["clusters"]
                for address in self._json_objects(cluster.get("load_assignment", {}))
                if "port_value" in address and address["port_value"] in private_ports
            }
            for listener in config["static_resources"]["listeners"]:
                if listener["name"] == "admin_tls":
                    continue
                for candidate in self._json_objects(listener):
                    assert (
                        candidate.get("route", {}).get("cluster")
                        not in private_clusters
                    ), listener["name"]
        self.details.append(
            "Management endpoints remain internal/loopback: public Gateway routes and externally published Service ports cannot reach admin, metrics, readiness or shutdown listeners"
        )

    def upstreams(self):
        with self._forward_envoy_admin() as port:
            with request.urlopen(
                self.envoy_admin_url(port, "/config_dump?include_eds"),
                timeout=10,
                context=self.envoy_admin_context(),
            ) as response:
                config = json.load(response)
        bootstraps = [
            section["bootstrap"]
            for section in config["configs"]
            if "bootstrap" in section
        ]
        assert len(bootstraps) == 1, "Envoy bootstrap is missing from config_dump"
        admin = bootstraps[0]["admin"]["address"]["socket_address"]
        assert admin["address"] in {"127.0.0.1", "::1"}, admin
        assert admin["port_value"] == (
            19001 if self.context.deployer == "docker" else 19000
        ), admin
        self.details.append(
            "Native Envoy admin is loopback-only; Docker exposes a verified TLS facade, Kubernetes uses the encrypted API-server port-forward tunnel"
        )
        clusters = []
        for section in config["configs"]:
            for field in ("static_clusters", "dynamic_active_clusters"):
                clusters.extend(entry["cluster"] for entry in section.get(field, []))
        assignments = {
            entry["endpoint_config"]["cluster_name"]: entry["endpoint_config"]
            for section in config["configs"]
            for field in ("static_endpoint_configs", "dynamic_endpoint_configs")
            for entry in section.get(field, [])
        }
        grpc_clusters = {
            item["envoy_grpc"]["cluster_name"]
            for item in self._json_objects(config)
            if isinstance(item.get("envoy_grpc"), dict)
            and "cluster_name" in item["envoy_grpc"]
        }
        application = [
            cluster
            for cluster in clusters
            if cluster["name"] not in ("xds_cluster", "sds_cluster", "envoy_admin")
            and (
                self.context.deployer == "docker"
                or cluster["name"] in grpc_clusters
                or any(
                    name in cluster["name"].lower()
                    for name in ("httproute", "extauth", "tracing", "otel", "jaeger")
                )
            )
        ]
        if self.context.deployer == "docker":
            admin_clusters = [
                cluster for cluster in clusters if cluster["name"] == "envoy_admin"
            ]
            assert len(admin_clusters) == 1
            endpoints = admin_clusters[0]["load_assignment"]["endpoints"]
            addresses = [
                item["endpoint"]["address"]["socket_address"]
                for endpoint in endpoints
                for item in endpoint["lb_endpoints"]
            ]
            assert addresses == [
                {"address": "127.0.0.1", "port_value": 19001}
            ], addresses
        assert len(application) >= 9, [cluster["name"] for cluster in clusters]
        assert grpc_clusters - {"xds_cluster", "sds_cluster"} <= {
            cluster["name"] for cluster in application
        }, "an ext_authz or telemetry gRPC cluster was omitted from TLS verification"
        for cluster in application:
            matches = cluster.get("transport_socket_matches", [])
            sockets = [cluster.get("transport_socket", {})]
            if matches:
                # Envoy Gateway installs a dummy root socket; actual EDS endpoint
                # metadata selects a socket match before considering that fallback.
                assignment = cluster.get("load_assignment") or assignments.get(
                    cluster.get("eds_cluster_config", {}).get("service_name")
                    or cluster["name"]
                )
                assert assignment, (cluster["name"], "no active endpoint assignment")
                endpoints = [
                    endpoint
                    for locality in assignment.get("endpoints", [])
                    for endpoint in locality.get("lb_endpoints", [])
                ]
                assert endpoints, (cluster["name"], "no active upstream endpoints")
                sockets = []
                for endpoint in endpoints:
                    metadata = (
                        endpoint.get("metadata", {})
                        .get("filter_metadata", {})
                        .get("envoy.transport_socket_match", {})
                    )
                    selected = next(
                        (
                            match["transport_socket"]
                            for match in matches
                            if all(
                                metadata.get(key) == value
                                for key, value in match.get("match", {}).items()
                            )
                        ),
                        cluster.get("transport_socket", {}),
                    )
                    sockets.append(selected)
            for socket in sockets:
                transport = socket.get("typed_config", {})
                assert transport.get("@type", "").endswith(
                    "UpstreamTlsContext"
                ), cluster["name"]
                context = transport.get("common_tls_context", {})
                assert any(
                    value
                    for key, value in context.items()
                    if "validation_context" in key
                ), (
                    cluster["name"],
                    "effective endpoint socket lacks certificate validation",
                )
            self.details.append(
                f"{cluster['name']}: {len(sockets)} effective endpoint TLS socket(s) require certificate validation"
            )
        self.details.append(
            "All application, gRPC ext_authz and tracing upstream clusters use validated TLS: "
            + ", ".join(cluster["name"] for cluster in application)
        )

    @contextmanager
    def invalid_trust(self, kind):
        if self.context.deployer == "docker":
            path = self.infrastructure.runtime_dir / "envoy.yaml"
            original = path.read_text()
            config = yaml.safe_load(original)
            cluster = next(
                cluster
                for cluster in config["static_resources"]["clusters"]
                if cluster["name"] == "authn_http"
            )
            validation = cluster["transport_socket"]["typed_config"][
                "common_tls_context"
            ]["validation_context"]
            if kind == "hostname":
                validation["match_typed_subject_alt_names"][0]["matcher"][
                    "exact"
                ] = "untrusted.invalid"
            else:
                material = E2ETls(
                    self.infrastructure.runtime_dir / "wrong-ca", ["localhost"]
                )
                (
                    self.infrastructure.runtime_dir / "tls/gateway/wrong-ca.crt"
                ).write_bytes(material.ca_file.read_bytes())
                validation["trusted_ca"]["filename"] = "/etc/envoy/tls/wrong-ca.crt"
            try:
                path.write_text(yaml.safe_dump(config, sort_keys=False))
                self.infrastructure._compose("restart", "envoy")
                yield
            finally:
                path.write_text(original)
                self.infrastructure._compose("restart", "envoy")
        else:
            name = self.authguard_authn_service
            original = json.loads(
                self._kubectl("get", "backendtlspolicy", name, "-o", "json")
            )["spec"]["validation"]
            validation = dict(original)
            if kind == "hostname":
                validation["hostname"] = "untrusted.invalid"
            else:
                with tempfile.TemporaryDirectory(
                    prefix="authguard-wrong-ca-"
                ) as directory:
                    material = E2ETls(Path(directory), ["localhost"])
                    self._kubectl(
                        "create",
                        "configmap",
                        "authguard-wrong-ca",
                        "--from-file=ca.crt=" + str(material.ca_file),
                    )
                validation["caCertificateRefs"] = [
                    {"group": "", "kind": "ConfigMap", "name": "authguard-wrong-ca"}
                ]
            try:
                self._kubectl(
                    "patch",
                    "backendtlspolicy",
                    name,
                    "--type=merge",
                    "-p",
                    json.dumps({"spec": {"validation": validation}}),
                )
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    policy = json.loads(
                        self._kubectl("get", "backendtlspolicy", name, "-o", "json")
                    )
                    conditions = [
                        condition
                        for ancestor in policy.get("status", {}).get("ancestors", [])
                        for condition in ancestor.get("conditions", [])
                    ]
                    if any(
                        condition["type"] == "Accepted"
                        and condition["status"] == "True"
                        and condition.get("observedGeneration")
                        == policy["metadata"]["generation"]
                        for condition in conditions
                    ):
                        break
                    time.sleep(1)
                else:
                    raise AssertionError(
                        "BackendTLSPolicy trust update was not reconciled"
                    )
                # Trust is checked at handshake; discard existing authenticated pools.
                self._kubectl(
                    "delete",
                    "pods",
                    "-l",
                    "gateway.envoyproxy.io/owning-gateway-name=" + self.gateway_name,
                    "--wait=true",
                )
                self._kubectl(
                    "rollout",
                    "status",
                    "deployment/" + self.envoy_proxy_deployment,
                    "--timeout=90s",
                )
                yield
            finally:
                self._kubectl(
                    "patch",
                    "backendtlspolicy",
                    name,
                    "--type=merge",
                    "-p",
                    json.dumps({"spec": {"validation": original}}),
                )
                if kind == "ca":
                    self._kubectl(
                        "delete",
                        "configmap",
                        "authguard-wrong-ca",
                        "--ignore-not-found",
                    )

    def wait_gateway(self, status):
        deadline = time.monotonic() + 60
        last = None
        while time.monotonic() < deadline:
            try:
                with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                    last, _ = self._http(
                        port,
                        "e2e-authguard-authn.customer-growth.local",
                        "/.well-known/openid-configuration",
                    )
                    if last == status:
                        return
            except (OSError, RuntimeError, http.client.HTTPException) as failure:
                last = str(failure)
            time.sleep(1)
        raise AssertionError(f"Gateway status {last}, expected {status}")

    def reject_upstream(self, kind):
        try:
            with self.invalid_trust(kind):
                deadline = time.monotonic() + 60
                failures = {}
                while time.monotonic() < deadline:
                    self.wait_gateway(503)
                    with self._forward_envoy_admin() as port:
                        with request.urlopen(
                            self.envoy_admin_url(port, "/stats?format=json"),
                            timeout=10,
                            context=self.envoy_admin_context(),
                        ) as response:
                            stats = json.load(response)["stats"]
                    failures = {
                        item["name"]: item["value"]
                        for item in stats
                        if ".ssl.fail_verify" in item.get("name", "")
                        and isinstance(item.get("value"), (int, float))
                        and item["value"]
                    }
                    if failures:
                        break
                    # A newly started Envoy can return 503 while DNS warms up;
                    # require a completed TLS validation attempt before asserting rejection.
                    time.sleep(0.5)
                assert failures, "expected a real Envoy certificate validation failure"
                self.details.append(json.dumps(failures, sort_keys=True))
        finally:
            self.wait_gateway(200)
        self.details.append(
            f"Gateway rejects wrong upstream {kind} with 503; restores verified routing without any plaintext fallback"
        )
