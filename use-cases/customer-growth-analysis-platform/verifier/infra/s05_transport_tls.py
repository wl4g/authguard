"""Real downstream/upstream TLS, hostname/CA rejection, and fail-closed recovery."""
from __future__ import annotations

import http.client
import importlib.util
import base64
import hashlib
import json
import socket
import ssl
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib import error, request

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from util.tls import E2ETls
from util.images import E2EImagesDefinitions
from util.constant import E2EOtherDefinitions
from verifier.context import BaseVerifier, VerificationContext, VerificationResult


class E2ES05TransportTlsVerifier(BaseVerifier):
    scenario_id = "05"
    title = "Verified TLS from clients through Envoy to every application backend"

    def deploy(self, context: VerificationContext) -> None:
        """Reuse scenario 00's real application topology."""

    def init(self, context: VerificationContext) -> None:
        """No identity fixtures are needed to validate transport trust."""

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self.verify)

    def verify(self):
        self.step(
            "validate managed and enterprise certificate render contracts",
            self.templates,
        )
        self.step(
            "verify one CA and ten independent server identities", self.certificates
        )
        self.step(
            "redirect every HTTP API to HTTPS without reaching a backend",
            self.redirects,
        )
        self.step(
            "verify TLS-only product listeners without client certificates",
            self.listeners,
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

    def templates(self):
        base = {
            "support": {"enabled": False},
            "authguard-middleware": {
                "enabled": True,
                "envoy_gateway": {"enabled": False},
                "postgresql": {"enabled": False},
                "redis_cluster": {"enabled": False},
                "certs": {
                    "enabled": True,
                    "createIssuer": True,
                    "certificates": {
                        "gateway": {"dnsNames": ["customer-growth.local"]},
                        "notification": {"serviceName": "notification"},
                    },
                },
            },
        }

        def render(overrides):
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as values:
                json.dump(base, values)
                values.flush()
                return self._run(
                    (
                        "helm",
                        "template",
                        "pki-contract",
                        str(E2EOtherDefinitions.chart("authguard")),
                        "-n",
                        "e2e-authguard-system",
                        "-f",
                        values.name,
                        *overrides,
                    ),
                    allowed_codes={0, 1},
                )

        managed = render(())
        assert managed.passed, managed.output[-1000:]
        spec = importlib.util.spec_from_file_location(
            "authguard_chart_validation",
            E2EOtherDefinitions.PROJECT_ROOT
            / ".agents/skills/authguard-chart-integrator/scripts/validate.py",
        )
        validation = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(validation)
        validation.validate_tls_routes(managed.output)
        try:
            validation.validate_tls_routes(
                managed.output.replace("sectionName: https", "sectionName: http", 1)
            )
            raise AssertionError(
                "integration validation accepted a plaintext API route"
            )
        except validation.ValidationError:
            pass
        resources = [item for item in yaml.safe_load_all(managed.output) if item]
        certificates = [item for item in resources if item["kind"] == "Certificate"]
        assert len(certificates) == 6
        assert sum(bool(item["spec"].get("isCA")) for item in certificates) == 1
        assert len([item for item in resources if item["kind"] == "Issuer"]) == 2
        notification = next(
            item
            for item in certificates
            if item["spec"]["secretName"] == "notification-tls"
        )
        assert notification["spec"]["dnsNames"] == [
            "notification",
            "notification.e2e-authguard-system.svc",
            "notification.e2e-authguard-system.svc.cluster.local",
        ]
        enterprise = render(
            (
                "--set",
                "authguard-middleware.certs.createIssuer=false",
                "--set",
                "authguard-middleware.certs.issuerRef.kind=ClusterIssuer",
                "--set",
                "authguard-middleware.certs.issuerRef.name=corporate",
            )
        )
        assert enterprise.passed
        resources = [item for item in yaml.safe_load_all(enterprise.output) if item]
        assert not any(item["kind"] == "Issuer" for item in resources)
        assert all(
            item["spec"]["issuerRef"]["name"] == "corporate"
            for item in resources
            if item["kind"] == "Certificate"
        )
        disabled = render(("--set", "authguard-middleware.certs.enabled=false"))
        assert disabled.passed
        assert not any(
            item and item["kind"] in {"Issuer", "Certificate"}
            for item in yaml.safe_load_all(disabled.output)
        )
        invalid = render(
            ("--set", "authguard-middleware.certs.issuerRef.kind=ClusterIssuer")
        )
        assert not invalid.passed and "requires a namespaced Issuer" in invalid.output
        for source in ("aliyun", "global"):
            image_values = E2EImagesDefinitions.helm_values(
                {"AUTHGUARD_E2E_IMAGE_SOURCE": source}
            )
            flags = [
                "--set",
                "authguard-middleware.certmanager.enabled=true",
                "--set",
                "authguard-middleware.certs.enabled=false",
            ]
            for key, value in image_values.items():
                if key.startswith("authguard-middleware.certmanager."):
                    flags.extend(("--set-string", key + "=" + value))
            bootstrap = render(tuple(flags))
            assert bootstrap.passed, bootstrap.output[-1000:]
            resources = [item for item in yaml.safe_load_all(bootstrap.output) if item]
            assert not any(
                item["kind"] in {"Issuer", "Certificate"} for item in resources
            )
            deployments = [item for item in resources if item["kind"] == "Deployment"]
            images = [
                container["image"]
                for item in deployments
                for container in item["spec"]["template"]["spec"]["containers"]
            ]
            expected = E2EImagesDefinitions.references(
                {"AUTHGUARD_E2E_IMAGE_SOURCE": source}
            )
            for component in ("controller", "webhook", "cainjector"):
                assert expected["cert_manager_" + component] in images, (source, images)
        self.details.append(
            "Managed CA bootstrap, existing enterprise ClusterIssuer, generic business certificate and disabled/invalid issuer cases are rendered by the real production Chart"
        )

    def certificates(self):
        authority = x509.load_pem_x509_certificate(
            self.infrastructure.tls_ca_file.read_bytes()
        )
        components = (
            "gateway",
            "authn",
            "authz",
            "web",
            *self.workload_images,
            "notification",
        )
        identities = []
        if self.context.deployer == "kubernetes":
            resources = json.loads(
                self.kubectl(
                    "get",
                    "certificates",
                    "-l",
                    "app.kubernetes.io/instance=" + self.authguard_release,
                    "-o",
                    "json",
                )
            )["items"]
            assert len(resources) == 11, len(resources)
            assert sum(bool(item["spec"].get("isCA")) for item in resources) == 1
            for item in resources:
                assert any(
                    condition["type"] == "Ready" and condition["status"] == "True"
                    for condition in item["status"]["conditions"]
                ), item["metadata"]["name"]
                if item["spec"].get("isCA"):
                    continue
                assert item["spec"]["issuerRef"]["name"] == "authguard-ca"
                encoded = self.kubectl(
                    "get",
                    "secret",
                    item["spec"]["secretName"],
                    "-o",
                    "jsonpath={.data.tls\\.crt}",
                )
                identities.append(
                    x509.load_pem_x509_certificate(base64.b64decode(encoded))
                )
        else:
            for component in components:
                identities.append(
                    x509.load_pem_x509_certificate(
                        (
                            self.infrastructure.runtime_dir
                            / "tls"
                            / component
                            / "tls.crt"
                        ).read_bytes()
                    )
                )
        assert len(identities) == 10
        public_keys = set()
        for certificate in identities:
            certificate.verify_directly_issued_by(authority)
            usage = certificate.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in usage
            assert x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in usage
            public = certificate.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            public_keys.add(hashlib.sha256(public).hexdigest())
        assert len(public_keys) == 10, "each endpoint must own its private key"
        self.details.append(
            "One shared CA validates ten distinct server-auth identities: "
            + ", ".join(components)
        )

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

    def listeners(self):
        services = [
            (self.authguard_authn_service, 8082, "/.well-known/openid-configuration"),
            (self.authguard_authz_service, 9090, "/api/v1/policy"),
            (self.authguard_web_service, 8080, "/auth/login"),
            ("notification", 8080, "/healthz"),
            (self.authguard_authn_service, self.management_port, "/healthz"),
            (self.authguard_authz_service, self.management_port, "/healthz"),
            *[
                (self.workload_service(component), 8080, "/healthz")
                for component in self.workload_images
            ],
            (self._envoy_proxy_service(), 8082, "/.well-known/openid-configuration"),
        ]
        for service, remote, path in services:
            with self._forward_service(service, remote) as port:
                status, _ = self._http(port, "customer-growth.local", path)
                assert status in (200, 401), (service, status)
                # A real TLS handshake fails with the OS trust store or a wrong peer name.
                for context, hostname in (
                    (ssl.create_default_context(), "localhost"),
                    (self.tls_context(), "untrusted.invalid"),
                ):
                    try:
                        with socket.create_connection(
                            ("127.0.0.1", port), timeout=5
                        ) as connection:
                            with context.wrap_socket(
                                connection, server_hostname=hostname
                            ):
                                raise AssertionError(
                                    f"{service} accepted invalid server trust"
                                )
                    except ssl.SSLCertVerificationError:
                        pass
                try:
                    with request.urlopen(
                        f"http://127.0.0.1:{port}{path}", timeout=5
                    ) as response:
                        raise AssertionError(
                            f"{service} accepted plaintext: {response.status}"
                        )
                except error.HTTPError as failure:
                    # Nginx sends a transport error without running an application route.
                    assert failure.code == 400
                except (OSError, http.client.HTTPException):
                    pass
                self.details.append(
                    f"{service}:{remote}: verified HTTPS, no client certificate, rejects plaintext/untrusted CA/wrong SAN"
                )

        for remote in (8080, 8081):
            with self._forward_service(self.authguard_authz_service, remote) as port:
                context = self.tls_context()
                context.set_alpn_protocols(["h2"])
                with socket.create_connection(
                    ("127.0.0.1", port), timeout=5
                ) as connection:
                    with context.wrap_socket(
                        connection, server_hostname=self.authguard_authz_service
                    ) as tls:
                        assert tls.selected_alpn_protocol() == "h2"
                self.details.append(
                    f"AuthZ:{remote}: validated TLS/h2 without a client certificate"
                )

    def upstreams(self):
        with self._forward_service(self._envoy_proxy_service(), 19000) as port:
            with request.urlopen(
                f"http://127.0.0.1:{port}/config_dump", timeout=10
            ) as response:
                config = json.load(response)
        clusters = []
        for section in config["configs"]:
            for field in ("static_clusters", "dynamic_active_clusters"):
                clusters.extend(entry["cluster"] for entry in section.get(field, []))
        application = [
            cluster
            for cluster in clusters
            if cluster["name"] not in ("jaeger_otlp", "xds_cluster", "sds_cluster")
            and (
                self.context.deployer == "docker"
                or "httproute" in cluster["name"].lower()
                or "extauth" in cluster["name"].lower()
            )
        ]
        assert len(application) >= 9, [cluster["name"] for cluster in clusters]
        for cluster in application:
            transport = cluster.get("transport_socket", {}).get("typed_config", {})
            assert transport.get("@type", "").endswith("UpstreamTlsContext"), cluster[
                "name"
            ]
            context = transport["common_tls_context"]
            assert any("validation_context" in key for key in context), cluster["name"]
        self.details.append(
            "All application and gRPC ext_authz upstream clusters use validated TLS: "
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
                self.kubectl("get", "backendtlspolicy", name, "-o", "json")
            )["spec"]["validation"]
            validation = dict(original)
            if kind == "hostname":
                validation["hostname"] = "untrusted.invalid"
            else:
                with tempfile.TemporaryDirectory(
                    prefix="authguard-wrong-ca-"
                ) as directory:
                    material = E2ETls(Path(directory), ["localhost"])
                    self.kubectl(
                        "create",
                        "configmap",
                        "authguard-wrong-ca",
                        "--from-file=ca.crt=" + str(material.ca_file),
                    )
                validation["caCertificateRefs"] = [
                    {"group": "", "kind": "ConfigMap", "name": "authguard-wrong-ca"}
                ]
            try:
                self.kubectl(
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
                        self.kubectl("get", "backendtlspolicy", name, "-o", "json")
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
                self.kubectl(
                    "delete",
                    "pods",
                    "-l",
                    "gateway.envoyproxy.io/owning-gateway-name=" + self.gateway_name,
                    "--wait=true",
                )
                self.kubectl(
                    "rollout",
                    "status",
                    "deployment/" + self.envoy_proxy_deployment,
                    "--timeout=90s",
                )
                yield
            finally:
                self.kubectl(
                    "patch",
                    "backendtlspolicy",
                    name,
                    "--type=merge",
                    "-p",
                    json.dumps({"spec": {"validation": original}}),
                )
                if kind == "ca":
                    self.kubectl(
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
                self.wait_gateway(503)
                with self._forward_service(self._envoy_proxy_service(), 19000) as port:
                    with request.urlopen(
                        f"http://127.0.0.1:{port}/stats?format=json", timeout=10
                    ) as response:
                        stats = json.load(response)["stats"]
                failures = {
                    item["name"]: item["value"]
                    for item in stats
                    if ".ssl.fail_verify" in item["name"] and item["value"]
                }
                assert failures, "expected a real Envoy certificate validation failure"
                self.details.append(json.dumps(failures, sort_keys=True))
        finally:
            self.wait_gateway(200)
        self.details.append(
            f"Gateway rejects wrong upstream {kind} with 503; restores verified routing without any plaintext fallback"
        )
