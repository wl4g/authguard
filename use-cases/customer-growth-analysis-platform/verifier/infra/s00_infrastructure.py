"""Phase 00: deploy and validate the complete real E2E topology."""

from __future__ import annotations
import yaml
import ssl
import time
import re
import os
import json
import tempfile
import hashlib
import base64
import secrets
from util.postgres import E2EPostgresChecker
from string import Template
from util.docker import E2EDockerDeployer
from util.kubernetes import E2EKubernetesDeployer
from urllib import request, parse
from urllib.error import URLError
from typing import Iterator
from pathlib import Path
from contextlib import contextmanager
from util.images import E2EImagesDefinitions
from util.constant import E2EOtherDefinitions
from util.tls import E2ETls
from util.certificates import E2ECertificates
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from verifier.context import VerificationContext, VerificationResult, BaseVerifier


class E2ES00InfrastructureVerifier(BaseVerifier):
    def deploy(self, context: VerificationContext) -> None:
        self.step(
            f"verify {self.context.deployer} deployment prerequisites",
            self.infrastructure.verify_prerequisites,
        )
        self.step(
            "clean and deploy Envoy, middleware, AuthN/AuthZ, and five Biz services",
            self.infrastructure.redeploy,
        )

    class Deployment:
        project_root = E2EOtherDefinitions.PROJECT_ROOT
        port_range = E2EOtherDefinitions.LOCAL_PORT_RANGE

        def solana_chain_reference(self) -> str:
            """Derive the CAIP-2 reference from the live local validator genesis."""
            deadline = time.monotonic() + 600
            while True:
                try:
                    genesis_hash = self.json_rpc(
                        self.solana_service, 8899, "getGenesisHash"
                    )
                    break
                except (OSError, URLError, ValueError):
                    # The TLS proxy is ready before the validator finishes
                    # genesis initialization; retry instead of racing startup.
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(1)
            if not isinstance(genesis_hash, str) or len(genesis_hash) < 32:
                raise RuntimeError(
                    f"local Solana validator returned invalid genesis: {genesis_hash!r}"
                )
            return genesis_hash[:32]

        def _transport_tls(self):
            if "platform_tls" not in self.context.state:
                directory = Path(tempfile.mkdtemp(prefix="authguard-platform-tls-"))
                self.context.state["platform_tls"] = E2ETls(
                    directory,
                    [
                        "localhost",
                        "customer-growth.local",
                        "customer-growth-default.local",
                        "*.customer-growth.local",
                    ],
                )
            return self.context.state["platform_tls"]

        def backend_tls(self, service):
            identities = self.context.state.setdefault("backend_tls", {})
            if service not in identities:
                issuer = self._transport_tls()
                identities[service] = E2ETls(
                    issuer.ca_file.parent / service,
                    ["localhost", service],
                    issuer=issuer,
                    client_auth=service == self.redis_service,
                )
            return identities[service]

        def tls_service(self, service, port):
            applications = {
                self.authguard_authn_service,
                self.authguard_authz_service,
                self.authguard_web_service,
                "notification",
                "mailpit",
                *self.workload_images,
            }
            middleware = {
                self.keycloak_service,
                self.mock_idp_service,
                self.ldap_service,
                self.jaeger_service,
                self.anvil_service,
                self.solana_service,
                self.postgresql_service,
                self.redis_service,
            }
            return (
                (
                    service in applications
                    and port in {8025, 8080, 8081, 8082, 9090, self.management_port}
                )
                or (
                    service in middleware
                    and port
                    in {
                        636,
                        5432,
                        6379,
                        8080,
                        8545,
                        8899,
                        8900,
                        4317,
                        4318,
                        16686,
                        14269,
                        14268,
                        14250,
                        16685,
                    }
                )
                or port == 8082
            )

        @property
        def tls_ca_file(self):
            return (
                self.context.state.get("tls_ca_file") or self._transport_tls().ca_file
            )

        @property
        def tls_spki(self):
            return self.context.state.get("tls_spki") or ",".join(
                [
                    self._transport_tls().spki,
                    self.backend_tls("keycloak").spki,
                    self.backend_tls("mock-idp").spki,
                ]
            )

        def workload_credentials(self):
            if "workload_keys" not in self.context.state:
                identities = json.loads(E2EOtherDefinitions.SCENARIOS_PATH.read_text())[
                    "authn"
                ]["workloads"]
                keys = {}
                directory = self.tls_ca_file.parent
                for component, identity in identities.items():
                    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                    path = directory / (component + "-workload.pem")
                    path.write_bytes(
                        key.private_bytes(
                            serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption(),
                        )
                    )
                    numbers = key.public_key().public_numbers()
                    encode = (
                        lambda number: base64.urlsafe_b64encode(
                            number.to_bytes((number.bit_length() + 7) // 8, "big")
                        )
                        .decode()
                        .rstrip("=")
                    )
                    kid = component + "-key"
                    keys[component] = {
                        **identity,
                        "keyId": kid,
                        "keyFile": path,
                        "jwks": {
                            "keys": [
                                {
                                    "kty": "RSA",
                                    "alg": "RS256",
                                    "use": "sig",
                                    "kid": kid,
                                    "n": encode(numbers.n),
                                    "e": encode(numbers.e),
                                }
                            ]
                        },
                    }
                self.context.state["workload_keys"] = keys
            return self.context.state["workload_keys"]

        def outbound_proxy(self):
            proxy = os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or ""
            endpoint = parse.urlsplit(proxy)
            if endpoint.hostname in {"localhost", "127.0.0.1"}:
                host = os.getenv("AUTHGUARD_E2E_HOST_GATEWAY") or self.container_proxy_host
                return parse.urlunsplit(endpoint._replace(netloc=f"{host}:{endpoint.port}"))
            return proxy

        def _authguard_runtime_config(self) -> str:
            management = E2EOtherDefinitions.management()
            values = {
                "KEYCLOAK_URL": self.service_url(self.keycloak_service, 8080, "https"),
                "JAEGER_URL": self.service_url(self.jaeger_service, 4317, "https"),
                "LDAP_URL": self.service_url(self.ldap_service, 636, "ldaps"),
                "LDAP_BASE_DN": E2EOtherDefinitions.values(self.environment)["ldap"]["baseDn"],
                "LDAP_BIND_DN": E2EOtherDefinitions.values(self.environment)["ldap"]["bindDn"],
                "SMTP_HOST": self.internal_hostname("mailpit"),
                "MOCK_IDP_URL": self.service_url(self.mock_idp_service, 8080, "https"),
                "ANVIL_URL": self.service_url(self.anvil_service, 8545, "https"),
                "SOLANA_REFERENCE": self.solana_chain_reference(),
                "REDIS_NODE": self.redis_node,
                "IAM_POSTGRES_URL": self.iam_postgres_url,
                "AUTHN_ISSUER": self.authn_issuer,
                "AUTHN_BROWSER_HOST": E2EOtherDefinitions.AUTHN_BROWSER_HOST,
                "AUTHN_HOST": E2EOtherDefinitions.AUTHN_HOST,
                "CUSTOMER_GROWTH_HOST": E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
                "CUSTOMER_GROWTH_FALLBACK_HOST": E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST,
                "MGMT_PORT": management["port"],
                "METRICS_PATH": management["metrics"]["path"],
            }
            path = E2EOtherDefinitions.AUTHGUARD_CONFIG_DIR / "authguard.yaml"
            config = yaml.safe_load(Template(path.read_text()).safe_substitute(values))
            if self.context.deployer == "docker":
                peers = config["server"]["request"].setdefault("trusted_proxies", [])
                if "envoy" not in peers:
                    peers.append("envoy")
            config["server"]["tls"] = {
                "certificate_base64": "${AG_RUNTIME_TLS_CERTIFICATE_BASE64}",
                "private_key_base64": "${AG_RUNTIME_TLS_PRIVATE_KEY_BASE64}",
            }
            clients = config["authn"]["standalone"]["oidc_server"]["clients"]
            for component, identity in self.workload_credentials().items():
                clients[identity["clientId"]] = {
                    "grant_types": ["client_credentials"],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "principal_id": identity["principalId"],
                    "jwks": identity["jwks"],
                    "scopes": ["api"],
                    "token_ttl": identity["tokenTtl"],
                    "claims": {
                        "env": "prod",
                        "tenant_id": "example-corp",
                        "component": component,
                    },
                }
                if component == "audience-probe":
                    clients[identity["clientId"]]["audience"] = "unrelated-api"
            self.context.state["authguard_config"] = config
            # JSON is YAML-compatible and preserves JWK keys such as `n` across
            # Helm's YAML 1.1 parser, which otherwise treats that key as false.
            return json.dumps(config, indent=2)

        def _build_images(self) -> None:
            proxy = os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY")
            build_args: tuple[str, ...] = ()
            if proxy:
                parsed_proxy = parse.urlparse(proxy)
                if not parsed_proxy.hostname or not parsed_proxy.port:
                    raise ValueError(
                        "HTTPS_PROXY/HTTP_PROXY must include a host and port"
                    )
                proxy_host = parsed_proxy.hostname
                container_proxy = proxy
                if proxy_host in {"127.0.0.1", "localhost", "::1"}:
                    proxy_host = (
                        os.getenv("AUTHGUARD_E2E_HOST_GATEWAY")
                        or self.container_proxy_host
                    )
                    container_proxy = parse.urlunparse(
                        parsed_proxy._replace(
                            netloc=f"{proxy_host}:{parsed_proxy.port}"
                        )
                    )
                build_args = (
                    "--build-arg",
                    f"HTTPS_PROXY={container_proxy}",
                    "--build-arg",
                    f"HTTP_PROXY={container_proxy}",
                    "--build-arg",
                    f"https_proxy={container_proxy}",
                    "--build-arg",
                    f"http_proxy={container_proxy}",
                    "--build-arg",
                    f"MAVEN_PROXY_HOST={proxy_host}",
                    "--build-arg",
                    f"MAVEN_PROXY_PORT={parsed_proxy.port}",
                )
            if self.images.source == "aliyun":
                build_args += (
                    "--build-arg",
                    "DEBIAN_MIRROR=http://mirrors.aliyun.com",
                    "--build-arg",
                    "CARGO_MIRROR=" + os.getenv(
                        "CARGO_MIRROR", "sparse+https://mirrors.aliyun.com/crates.io-index/"
                    ),
                    "--build-arg",
                    "GOPROXY=https://goproxy.cn,direct",
                    "--build-arg",
                    "MAVEN_MIRROR_URL=https://maven.aliyun.com/repository/central",
                    "--build-arg",
                    "PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple",
                    "--build-arg",
                    "NO_PROXY=mirrors.aliyun.com,mirrors.cloud.aliyuncs.com,goproxy.cn",
                    "--build-arg",
                    "no_proxy=mirrors.aliyun.com,mirrors.cloud.aliyuncs.com,goproxy.cn",
                )
            build_args += (
                "--label",
                E2EImagesDefinitions.OWNER_LABEL,
                "--build-arg",
                "CARGO_BUILD_JOBS=" + os.getenv("CARGO_BUILD_JOBS", "2"),
            )
            use_prebuilt_images = os.getenv(
                "AUTHGUARD_E2E_USE_PREBUILT_IMAGES", "false"
            ).lower() in {"1", "true", "yes"}
            if use_prebuilt_images:
                if not os.getenv("AUTHGUARD_E2E_AUTHGUARD_IMAGE") or not os.getenv(
                    "AUTHGUARD_E2E_WEB_IMAGE"
                ):
                    raise ValueError(
                        "prebuilt E2E mode requires AUTHGUARD_E2E_AUTHGUARD_IMAGE and AUTHGUARD_E2E_WEB_IMAGE"
                    )
                self._ensure_local_image(self.image_references["authguard"])
                self._ensure_local_image(self.image_references["web"])
            else:
                self._run(
                    (
                        "docker",
                        "build",
                        "--network=host",
                        "--pull=false",
                        *build_args,
                        "-f",
                        str(E2EOtherDefinitions.AUTHGUARD_DOCKERFILE.resolve()),
                        *E2EImagesDefinitions.build_arguments(
                            E2EOtherDefinitions.AUTHGUARD_DOCKERFILE,
                            self.environment,
                        ),
                        "--build-arg",
                        "AUTHGUARD_CARGO_FEATURES=web3",
                        "-t",
                        self.image_references["authguard"],
                        ".",
                    ),
                    cwd=E2EOtherDefinitions.PROJECT_ROOT,
                )
                ui_dir = E2EOtherDefinitions.PROJECT_ROOT / "web"
                self._run(
                    (
                        "docker",
                        "build",
                        "--network=host",
                        "--pull=false",
                        *build_args,
                        "-f",
                        str(E2EOtherDefinitions.AUTHGUARD_WEB_DOCKERFILE.resolve()),
                        "--build-arg",
                        f"NODE_IMAGE={self.environment['NODE_IMAGE']}",
                        "--build-arg",
                        f"WEB_IMAGE={self.environment['WEB_IMAGE']}",
                        "--build-arg",
                        f"VITE_REOWN_PROJECT_ID={os.getenv('VITE_REOWN_PROJECT_ID', '')}",
                        "-t",
                        self.image_references["web"],
                        str(ui_dir),
                    ),
                    cwd=E2EOtherDefinitions.PROJECT_ROOT,
                )
            built_workload_images = set()
            for component, image in {
                **self.workload_images,
                "notification": self.image_references["notification"],
            }.items():
                if image in built_workload_images:
                    continue
                built_workload_images.add(image)
                service_dir = (
                    self.deploy_dir / E2EOtherDefinitions.COMPONENTS[component]
                )
                image_build_args = E2EImagesDefinitions.build_arguments(
                    service_dir / "Dockerfile", self.environment
                )
                self._run(
                    (
                        "docker",
                        "build",
                        "--network=host",
                        "--pull=false",
                        *build_args,
                        *image_build_args,
                        "-f",
                        str(service_dir / "Dockerfile"),
                        "-t",
                        image,
                        ".",
                    ),
                    cwd=E2EOtherDefinitions.PROJECT_ROOT,
                )
            self._run(
                (
                    "docker",
                    "build",
                    "--network=host",
                    "--pull=false",
                    *build_args,
                    "--build-arg",
                    f"PYTHON_IMAGE={self.environment['PYTHON_IMAGE']}",
                    "-f",
                    str(self.deploy_dir / "mock-external-idp-service" / "Dockerfile"),
                    "-t",
                    self.image_references["mock-idp"],
                    ".",
                ),
                cwd=E2EOtherDefinitions.PROJECT_ROOT,
            )

            if self.context.deployer == "docker":
                dockerfile = self.deploy_dir / "solana/network/Dockerfile"
                self._run(
                    (
                        "docker",
                        "build",
                        "--network=host",
                        "--pull=false",
                        *build_args,
                        *E2EImagesDefinitions.build_arguments(
                            dockerfile, self.environment
                        ),
                        "-f",
                        str(dockerfile),
                        "-t",
                        self.image_references["solana-network-init"],
                        ".",
                    ),
                    cwd=E2EOtherDefinitions.PROJECT_ROOT,
                )

        @property
        def management_port(self) -> int:
            return int(E2EOtherDefinitions.management()["port"])

        keycloak_service = "keycloak"
        postgresql_service = "postgresql"
        jaeger_service = "jaeger"
        ldap_service = "ldap"
        mock_idp_service = "mock-idp"
        anvil_service = "anvil"
        solana_service = "solana"
        authn_issuer = "https://e2e-authguard-authn.customer-growth.local:8082"

    class KubernetesDeployment(Deployment, E2EKubernetesDeployer):
        IMAGE_LOADER_ENV = "AUTHGUARD_E2E_KUBERNETES_IMAGE_LOADER"
        CLUSTER_ENV = "AUTHGUARD_E2E_KUBERNETES_CLUSTER"

        @property
        def tls_ca_file(self):
            if not self.context.clean and "tls_ca_file" not in self.context.state:
                E2ECertificates.load_ca(self)
            return super().tls_ca_file

        @property
        def tls_spki(self):
            if not self.context.clean and "tls_spki" not in self.context.state:
                E2ECertificates.load_trust(self)
            return super().tls_spki

        def __init__(self, context: VerificationContext) -> None:
            super().__init__(context)
            self.namespace = os.getenv(
                "AUTHGUARD_E2E_NAMESPACE", "e2e-authguard-system"
            )
            self.release = os.getenv("AUTHGUARD_E2E_RELEASE", "authguard")
            if not self.namespace.startswith("e2e-authguard-"):
                raise ValueError(
                    "AUTHGUARD_E2E_NAMESPACE must start with e2e-authguard-"
                )
            if not self.release:
                raise ValueError("AUTHGUARD_E2E_RELEASE must not be empty")
            self.support_release = "customer-growth"
            self.authguard_release = self.release
            self.authguard_authz_service = self.authguard_release
            self.authguard_authn_service = f"{self.authguard_release}-authn"
            self.authn_route_name = "authn"
            self.gateway_name = "gateway"
            self.gateway_class_name = f"{self.namespace}-gateway"
            self.envoy_gateway_deployment = "envoy-gateway"
            self.envoy_proxy_deployment = "envoygateway"
            self.redis_service = f"{self.release}-redis"
            self.environment.update(
                {
                    "KUBECONFIG": self._resolve_kubeconfig(),
                    "AUTHGUARD_E2E_CLUSTER_RESOURCE_PREFIX": self.namespace,
                }
            )
            self.helm_chart = (
                E2EOtherDefinitions.PROJECT_ROOT / "deploy" / "helm" / "authguard"
            )
            self.support_chart = E2EOtherDefinitions.chart("authguard")
            self.post_renderer = self.support_chart / "post_renderer.py"
            self._image_loader: E2EKubernetesDeployer._LocalImageLoader | None = None
            self.deploy_dir = E2EOtherDefinitions.DEPLOY_DIR
            self.cert_manager_release = self.namespace + "-cert-manager"
            self.pki_release = self.namespace + "-pki"
            self.releases = (
                "grafana",
                "prometheus",
                self.authguard_release,
                self.support_release,
                self.pki_release,
                self.cert_manager_release,
            )

        def verify_prerequisites(self) -> None:
            super().verify_prerequisites()
            if not self.post_renderer.is_file() or not os.access(
                self.post_renderer, os.X_OK
            ):
                raise RuntimeError(
                    f"gateway Helm post-renderer is missing or not executable: {self.post_renderer}"
                )

        @property
        def authz_secret_name(self) -> str:
            return "authguard-authz-secrets"

        @property
        def authguard_web_service(self) -> str:
            return f"{self.authguard_release}-web"

        @property
        def authguard_web_route(self) -> str:
            return "web"

        @property
        def gateway_controller_name(self) -> str:
            """Controller identity dedicated to this isolated E2E GatewayClass."""
            return f"e2e.authguard.io/{self.gateway_class_name}"

        def workload_service(self, component: str) -> str:
            return component

        @property
        def issuer(self) -> str:
            return f"https://{self.keycloak_service}.{self.namespace}.svc.cluster.local:8080/realms/example-corp"

        @property
        def redis_node(self) -> str:
            return (
                f"rediss://{self.redis_service}.{self.namespace}.svc.cluster.local:6379"
            )

        @property
        def iam_postgres_url(self) -> str:
            return f"postgresql://{self.internal_hostname(self.postgresql_service)}:5432/e2e_authguard_customer_growth?sslmode=verify-full&sslrootcert=/tmp/authguard-ca.crt&options=-csearch_path%3Dauthguard"

        def redeploy(self) -> None:
            self._run(("helm", "dependency", "list", str(self.helm_chart)))
            self._run(("helm", "dependency", "list", str(self.support_chart)))
            if self.context.clean:
                self.cleanup()
            self._run(
                ("kubectl", "create", "namespace", self.namespace), allowed_codes={0, 1}
            )
            if self.context.build_images:
                self._build_images()
            self._prepare_external_images()
            self._remove_mutable_cluster_images()
            self._prepare_workload_images()
            E2ECertificates.install(self)
            self._install_support_services()
            self._wait_for_support_services()
            self._import_image(self.image_references["authguard"])
            self._import_image(self.image_references["web"])
            self._import_image(self.images.redis)
            self._install_authguard()
            E2ECertificates.load_trust(self)
            self._install_business_services()
            self._wait_for_resources()

        def _prepare_external_images(self) -> None:
            loader = self._local_image_loader()
            cluster_images = loader.cached_images()
            for image in self.images.pullable_images:
                if (
                    E2EImagesDefinitions.canonical_reference(image) in cluster_images
                    and loader.kind != "docker"
                ):
                    self.details.append(f"reuse {loader.description} image: {image}")
                    continue
                self._ensure_local_image(image)
                self._import_image(image)

        def _prepare_workload_images(self) -> None:
            for image in (
                *self.workload_images.values(),
                self.image_references["notification"],
                self.image_references["mock-idp"],
                self.image_references["web"],
            ):
                self._import_image(image)

        def _remove_mutable_cluster_images(self) -> None:
            """Prevent a recreated Pod from starting an obsolete mutable E2E image tag."""
            loader = self._local_image_loader()
            for image in (
                *self.workload_images.values(),
                self.image_references["notification"],
                self.image_references["mock-idp"],
                self.image_references["web"],
            ):
                loader.remove_image(image)

        def _install_component(
            self, component: str, release: str, values: dict, *options: str
        ) -> None:
            chart = E2EOtherDefinitions.chart(component)
            selected = E2EOtherDefinitions.select(values, component)
            E2ECertificates.prepare(self, release, chart, selected)
            self.helm_install(release, chart, selected, *options)

        def _install_platform(self, *, business_enabled: bool) -> None:
            """Render mock sources and business services in the gateway's shared Helm scope."""
            values = E2EOtherDefinitions.values(self.environment)
            values["authguard"][
                "grpcTarget"
            ] = f"{self.authguard_release}.{self.namespace}.svc.cluster.local:8081"
            values["authguard"]["grpcTLS"] = True
            values["gateway"]["name"] = self.gateway_name
            values["mockSources"]["enabled"] = True
            values["mockBusiness"]["enabled"] = business_enabled
            if business_enabled:
                for component, identity in self.workload_credentials().items():
                    if component not in values["workloads"]:
                        continue
                    values["workloads"][component]["authn"] = {
                        "clientId": identity["clientId"],
                        "keyId": identity["keyId"],
                        "tokenEndpoint": self.authn_issuer + "/auth/oidc/token",
                        "secretName": "workload-" + component,
                        "notificationUrl": "https://e2e-authguard-notification.customer-growth.local:8082/notifications/customer-growth",
                        "gatewayAddress": self.context.state["gateway_cluster_ip"],
                    }
            self._install_component("authguard", self.support_release, values)

        def _install_support_services(self) -> None:
            self._install_platform(business_enabled=False)

        def _install_business_services(self) -> None:
            """Enable business HTTPRoutes after the canonical Gateway installs its CRDs."""
            self.kubectl(
                "wait",
                "gateway",
                self.gateway_name,
                "-n",
                self.namespace,
                "--for=condition=Programmed",
                f"--timeout={self.context.timeout_seconds}s",
            )
            service = self._envoy_proxy_service()
            address = self.kubectl(
                "get",
                "service",
                service,
                "-n",
                self.namespace,
                "-o",
                "jsonpath={.spec.clusterIP}",
            ).output.strip()
            self.context.state["gateway_cluster_ip"] = address
            self._install_workload_secrets()
            self._install_platform(business_enabled=True)

        def _wait_for_support_services(self) -> None:
            """Wait for external test sources before generating AuthGuard configuration."""
            for deployment in (
                self.keycloak_service,
                self.ldap_service,
                self.mock_idp_service,
                self.anvil_service,
                self.solana_service,
                "mailpit",
            ):
                self.wait_for_deployment(deployment)

        def _install_workload_secrets(self):
            for component, identity in self.workload_credentials().items():
                if component not in self.workload_images:
                    continue
                resource = {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": "workload-" + component,
                        "namespace": self.namespace,
                    },
                    "type": "Opaque",
                    "data": {
                        "private-key.pem": base64.b64encode(
                            identity["keyFile"].read_bytes()
                        ).decode(),
                        "ca.pem": base64.b64encode(
                            self.tls_ca_file.read_bytes()
                        ).decode(),
                    },
                }
                with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as file:
                    json.dump(resource, file)
                    file.flush()
                    self.kubectl("apply", "-f", file.name)

        def _install_authguard(self) -> None:
            authguard_values = self._authguard_values()
            authguard_values["enabled"] = True
            globals_values = {
                "pki": E2EOtherDefinitions.values(self.environment)["global"]["pki"],
                "authguard": {
                    "themeRevision": "v1",
                    "themeConfigMap": "{{ .Release.Name }}-authguard-theme-{{ .Values.global.authguard.themeRevision }}",
                },
            }

            def install(authguard_values: dict) -> None:
                self._install_component(
                    "authguard",
                    self.authguard_release,
                    {
                        "support": {"enabled": False},
                        "authguard-middleware": authguard_values,
                        "global": globals_values,
                    },
                    "--post-renderer",
                    str(self.post_renderer),
                    "--wait",
                    f"--timeout={self.context.timeout_seconds}s",
                )

            application = authguard_values["authguard"]
            # The initial Helm install supplies the Gateway API CRDs.
            # Wait for PostgreSQL and Redis before starting AuthGuard workloads.
            install(
                {
                    **authguard_values,
                    "envoy_gateway": {
                        **authguard_values["envoy_gateway"],
                        "ext_authz": {"enabled": False},
                    },
                    "authguard": {
                        **application,
                        **{
                            role: {**application[role], "enabled": False}
                            for role in ("authn", "authz", "web")
                        },
                    },
                }
            )
            install(authguard_values)

        def _authguard_values(self) -> dict:
            authguard_config = self._authguard_runtime_config()
            redis_registry, redis_repository, redis_tag = self.images.helm_image_parts(
                self.images.redis
            )
            values = E2EOtherDefinitions.values(self.environment)
            postgres = values["postgresql"]
            pg_image = values["authguard-middleware"]["postgresql"]["image"]
            return {
                "theme": {"files": "files/authguard-theme/*"},
                "envoy_gateway": {
                    "enabled": True,
                    "deployment": {"replicas": 1},
                    "config": {
                        "envoyGateway": {
                            "gateway": {"controllerName": self.gateway_controller_name}
                        }
                    },
                    "fullnameOverride": self.envoy_gateway_deployment,
                    "global": {
                        "images": {
                            "envoyGateway": {
                                "image": self.images.envoy_gateway,
                                "pullPolicy": "Never",
                            },
                            "envoyProxy": {
                                "image": self.images.envoy,
                                "pullPolicy": "Never",
                            },
                        }
                    },
                    "ext_authz": {
                        "enabled": True,
                        "gateway": {
                            "create": True,
                            "className": self.gateway_class_name,
                            "name": self.gateway_name,
                            "httpPort": 8080,
                            "tls": {"port": 8082},
                            "certs": {
                                "dnsNames": [
                                    "localhost",
                                    "customer-growth.local",
                                    "customer-growth-default.local",
                                    "*.customer-growth.local",
                                ],
                                "ipAddresses": ["127.0.0.1"],
                            },
                            "envoyDeploymentName": self.envoy_proxy_deployment,
                            "controllerName": self.gateway_controller_name,
                        },
                        "authguardRoute": {"enabled": False},
                        "authnRoute": {
                            "enabled": True,
                            "name": self.authn_route_name,
                            "hostnames": [
                                E2EOtherDefinitions.AUTHN_HOST,
                                E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
                                E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST,
                            ],
                        },
                        "tracing": {
                            "enabled": True,
                            "backendRef": {"name": self.jaeger_service, "port": 4317},
                            "serviceName": "envoygateway",
                        },
                    },
                },
                "redis_cluster": {
                    "enabled": True,
                    "fullnameOverride": self.redis_service,
                    "image": {
                        "registry": redis_registry,
                        "repository": redis_repository,
                        "tag": redis_tag,
                        "pullPolicy": "IfNotPresent",
                    },
                    "existingSecret": "",
                    "password": secrets.token_urlsafe(32),
                    "cluster": {"nodes": 6, "replicas": 1},
                    "persistence": {"enabled": False},
                    "redis": {
                        "resources": {
                            "requests": {"cpu": "50m", "memory": "32Mi"},
                            "limits": {"cpu": "500m", "memory": "256Mi"},
                        },
                        "startupProbe": {
                            "enabled": True,
                            "initialDelaySeconds": 10,
                            "periodSeconds": 5,
                            "timeoutSeconds": 10,
                            "failureThreshold": 60,
                        },
                        "customLivenessProbe": {
                            "tcpSocket": {"port": "tcp-redis"},
                            "periodSeconds": 10,
                            "timeoutSeconds": 5,
                            "failureThreshold": 6,
                        },
                        "readinessProbe": {"periodSeconds": 10, "timeoutSeconds": 15},
                    },
                },
                "postgresql": {
                    "enabled": True,
                    "certs": {"ipAddresses": ["127.0.0.1"]},
                    "fullnameOverride": self.postgresql_service,
                    "image": pg_image,
                    "auth": {
                        "enablePostgresUser": True,
                        "username": postgres["adminUsername"],
                        "database": postgres["database"],
                        "existingSecret": f"{self.postgresql_service}-credentials",
                        "secretKeys": {
                            "adminPasswordKey": "superuser-password",
                            "userPasswordKey": "admin-password",
                        },
                        "usePasswordFiles": False,
                    },
                    "primary": {
                        "persistence": {"enabled": False},
                        "initdb": {
                            "scriptsSecret": f"{self.postgresql_service}-credentials"
                        },
                        "extraVolumes": [
                            {
                                "name": "seed-data",
                                "configMap": {
                                    "name": f"{self.postgresql_service}-seed-data"
                                },
                            },
                            {
                                "name": "client-ca",
                                "secret": {
                                    "secretName": f"{self.postgresql_service}-tls",
                                    "items": [{"key": "ca.crt", "path": "ca.crt"}],
                                },
                            }
                        ],
                        "extraVolumeMounts": [
                            {
                                "name": "seed-data",
                                "mountPath": "/e2e-seed",
                                "readOnly": True,
                            },
                            {
                                "name": "client-ca",
                                "mountPath": "/etc/postgresql/trust",
                                "readOnly": True,
                            }
                        ],
                        "startupProbe": {"enabled": False},
                        "customStartupProbe": {
                            "tcpSocket": {"port": "tcp-postgresql"},
                            "periodSeconds": 3,
                            "failureThreshold": 100,
                        },
                        "customLivenessProbe": {
                            "tcpSocket": {"port": "tcp-postgresql"},
                            "periodSeconds": 10,
                            "timeoutSeconds": 5,
                            "failureThreshold": 6,
                        },
                        "readinessProbe": {"periodSeconds": 10, "timeoutSeconds": 15},
                    },
                },
                "jaeger": {
                    "enabled": True,
                    "certs": {"ipAddresses": ["127.0.0.1"]},
                    "fullnameOverride": self.jaeger_service,
                    "image": {
                        "repository": self.images.jaeger.rsplit(":", 1)[0],
                        "tag": self.images.jaeger.rsplit(":", 1)[1],
                    },
                },
                "fullnameOverride": self.authguard_release,
                "secrets": {
                    "provider": "kubernetes",
                    "kubernetes": {
                        "authnSecretName": "authguard-authn-secrets",
                        "authzSecretName": "authguard-authz-secrets",
                    },
                },
                "authguard": {
                    "authn": {
                        "extraEnvVars": [
                            {"name": "HTTPS_PROXY", "value": self.outbound_proxy()},
                            {"name": "NO_PROXY", "value": "localhost,127.0.0.1,.svc,.cluster.local,.customer-growth.local,keycloak,mock-idp,ldap,redis,postgresql,mailpit,jaeger,anvil,solana"},
                        ] if self.outbound_proxy() else [],
                        "enabled": True,
                        "replicaCount": 1,
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "128Mi"},
                            "limits": {"cpu": "1000m", "memory": "768Mi"},
                        },
                        "image": {
                            "repository": self.image_references["authguard"].rsplit(
                                ":", 1
                            )[0],
                            "tag": self.image_references["authguard"].rsplit(":", 1)[1],
                            "pullPolicy": "Never",
                        },
                        "disruptionBudget": {"enabled": False},
                        "canonical_jwt": {
                            "local_jwks": {
                                "existing_config_map": f"{self.keycloak_service}-realm-jwks",
                                "inline": "",
                            },
                            "remote_jwks": {"uri": "", "backend_refs": []},
                        },
                    },
                    "web": {
                        "enabled": True,
                        "replicaCount": 1,
                        "image": {
                            "repository": self.image_references["web"].rsplit(":", 1)[
                                0
                            ],
                            "tag": self.image_references["web"].rsplit(":", 1)[1],
                            "pullPolicy": "Never",
                        },
                        "route": {
                            "enabled": True,
                            "name": self.authguard_web_route,
                            "hostnames": [
                                E2EOtherDefinitions.AUTHN_HOST,
                                E2EOtherDefinitions.CUSTOMER_GROWTH_HOST,
                                E2EOtherDefinitions.CUSTOMER_GROWTH_FALLBACK_HOST,
                            ],
                            "dashboard": {
                                "enabled": True,
                                "name": f"{self.authguard_web_route}-dashboard",
                                "hostnames": [
                                    E2EOtherDefinitions.AUTHN_HOST,
                                ],
                            },
                        },
                    },
                    "authz": {
                        "replicaCount": 1,
                        "image": {
                            "repository": self.image_references["authguard"].rsplit(
                                ":", 1
                            )[0],
                            "tag": self.image_references["authguard"].rsplit(":", 1)[1],
                            "pullPolicy": "Never",
                        },
                        "disruptionBudget": {"enabled": False},
                    },
                    "mgmt": {
                        "enabled": True,
                        "port": self.management_port,
                        "otelEnabled": True,
                        "otelEndpoint": f"https://{self.jaeger_service}.{self.namespace}.svc.cluster.local:4317",
                    },
                    "authguard-config": authguard_config,
                },
            }

        def _wait_for_resources(self) -> None:
            self._run(
                (
                    "kubectl",
                    "rollout",
                    "status",
                    f"statefulset/{self.postgresql_service}",
                    "-n",
                    self.namespace,
                    f"--timeout={self.context.timeout_seconds}s",
                )
            )
            for deployment in (
                self.envoy_gateway_deployment,
                self.keycloak_service,
                self.ldap_service,
                self.jaeger_service,
                self.mock_idp_service,
                self.anvil_service,
                self.solana_service,
                *[
                    self.workload_service(component)
                    for component in self.workload_images
                ],
                self.authguard_release,
                f"{self.authguard_release}-authn",
                self.authguard_web_service,
                "notification",
                "mailpit",
            ):
                self.wait_for_deployment(deployment)
            self._run(
                (
                    "kubectl",
                    "wait",
                    "deployment",
                    "-n",
                    self.namespace,
                    "-l",
                    f"gateway.envoyproxy.io/owning-gateway-name={self.gateway_name}",
                    "--for=condition=Available",
                    f"--timeout={self.context.timeout_seconds}s",
                )
            )

        def _envoy_proxy_service(self) -> str:
            result = self._run(
                (
                    "kubectl",
                    "get",
                    "services",
                    "-n",
                    self.namespace,
                    "-l",
                    f"gateway.envoyproxy.io/owning-gateway-name={self.gateway_name}",
                    "-o",
                    "jsonpath={.items[0].metadata.name}",
                )
            )
            service = result.output.strip()
            if not service:
                raise RuntimeError("Envoy Proxy service was not created")
            return service

        @contextmanager
        def _forward_envoy_admin(self) -> Iterator[int]:
            payload = json.loads(
                self._run(
                    (
                        "kubectl",
                        "get",
                        "pods",
                        "-n",
                        self.namespace,
                        "-l",
                        f"gateway.envoyproxy.io/owning-gateway-name={self.gateway_name}",
                        "-o",
                        "json",
                    )
                ).output
            )
            ready = [
                item
                for item in payload.get("items", [])
                if item.get("status", {}).get("phase") == "Running"
                and any(
                    (
                        condition.get("type") == "Ready"
                        and condition.get("status") == "True"
                        for condition in item.get("status", {}).get("conditions", [])
                    )
                )
            ]
            if not ready:
                raise RuntimeError("no ready Envoy Proxy pod was created")
            pod = (
                max(
                    ready,
                    key=lambda item: item.get("metadata", {}).get(
                        "creationTimestamp", ""
                    ),
                )
                .get("metadata", {})
                .get("name", "")
            )
            if not pod:
                raise RuntimeError("ready Envoy Proxy pod has no name")
            with self._forward_resource(f"pod/{pod}", 19000) as port:
                yield port

        def postgresql_query(self, sql: str) -> str:
            pod = self._run(
                (
                    "kubectl",
                    "get",
                    "pods",
                    "-n",
                    self.namespace,
                    "-l",
                    "app.kubernetes.io/name=postgresql,app.kubernetes.io/component=primary",
                    "-o",
                    "jsonpath={.items[0].metadata.name}",
                )
            ).output.strip()
            output = self._run(
                (
                    "kubectl",
                    "exec",
                    "-n",
                    self.namespace,
                    pod,
                    "-c",
                    "postgresql",
                    "--",
                    *E2EPostgresChecker.command(
                        sql,
                        schema="authguard",
                        database_variable="POSTGRES_DATABASE",
                        password_variable="POSTGRES_POSTGRES_PASSWORD",
                    ),
                )
            ).output.strip()
            # kubectl can report a discarded WebSocket stream alongside successful stdout.
            return re.sub(
                r"(?m)^[EW]\d{4}\s+.*\bwebsocket\.go:\d+\] Unknown stream id \d+, discarding message\n?",
                "",
                output,
            ).strip()

    class DockerDeployment(Deployment, E2EDockerDeployer):
        def __init__(self, context: VerificationContext) -> None:
            super().__init__(
                context,
                project_name=os.getenv(
                    "AUTHGUARD_E2E_DOCKER_PROJECT", "e2e-authguard-customer-growth"
                ),
                compose_file=E2EOtherDefinitions.E2E_DIR / "docker-compose.yaml",
                runtime_dir=E2EOtherDefinitions.REPORTS_DIR / ".runtime/docker",
            )
            self.project_name = os.getenv(
                "AUTHGUARD_E2E_DOCKER_PROJECT", "e2e-authguard-customer-growth"
            )
            if not self.project_name.startswith("e2e-authguard-"):
                raise ValueError(
                    "AUTHGUARD_E2E_DOCKER_PROJECT must start with e2e-authguard-"
                )
            self.namespace = self.project_name
            self.release = self.project_name
            self.support_release = self.project_name
            self.authguard_release = "authz"
            self.authguard_authz_service = "authz"
            self.authguard_authn_service = "authn"
            self.authguard_web_service = "web"
            self.redis_service = "redis"
            self.environment.update(
                {
                    "AUTHGUARD_E2E_RUNTIME_DIR": str(self.runtime_dir),
                    "AUTHGUARD_E2E_PROCESS_USER": f"{os.getuid()}:{os.getgid()}",
                    "AUTHGUARD_E2E_OUTBOUND_PROXY": self.outbound_proxy(),
                    "AUTHGUARD_E2E_TOKEN_PUBLIC_KEY_BASE64": base64.b64encode(
                        (E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pub.pem").read_bytes()
                    ).decode(),
                }
            )
            if "DOCKER_HOST" in os.environ:
                self.environment["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
            elif (
                not Path("/var/run/docker.sock").exists()
                and Path("/run/podman/podman.sock").exists()
            ):
                self.environment["DOCKER_HOST"] = "unix:///run/podman/podman.sock"
            self.deploy_dir = E2EOtherDefinitions.DEPLOY_DIR
            self.cleanup_image = self.images.postgres
            self.environment["AUTHGUARD_E2E_MGMT_PORT"] = str(self.management_port)
            settings = E2EOtherDefinitions.values(self.environment)
            ldap = settings["ldap"]
            self.environment.update({
                "AUTHGUARD_E2E_MAILPIT_USERNAME": settings["mailpit"]["username"],
                "AUTHGUARD_E2E_MAILPIT_PASSWORD": settings["mailpit"]["password"],
                "AUTHGUARD_E2E_LDAP_BASE_DN": ldap["baseDn"],
                "AUTHGUARD_E2E_LDAP_ADMIN_DN": ldap["adminDn"],
                "AUTHGUARD_E2E_LDAP_ADMIN_PASSWORD": ldap["adminPassword"],
                "AUTHGUARD_E2E_LDAP_BIND_PASSWORD_HASH": ldap["bindPasswordHash"],
                "AUTHGUARD_E2E_LDAP_USER_PASSWORD_HASH": ldap["userPasswordHash"],
            })
            self.environment.update(
                {
                    "COMPOSE_PROFILES": "postgresql,redis,jaeger,envoy",
                    "AUTHGUARD_AUTHN_ENV_FILE": str(self.runtime_dir / "authn.env"),
                    "AUTHGUARD_AUTHZ_ENV_FILE": str(self.runtime_dir / "authz.env"),
                    "AUTHGUARD_CONFIG_FILE": str(self.runtime_dir / "authguard.yaml"),
                    "AUTHGUARD_SYSTEM_MANIFEST_FILE": str(self.runtime_dir / "authguard-authz.v1.policy.yaml"),
                    "AUTHGUARD_TLS_DIR": str(self.runtime_dir / "tls"),
                    "AUTHGUARD_ENVOY_CONFIG_FILE": str(self.runtime_dir / "envoy.yaml"),
                    "AUTHGUARD_GATEWAY_BIND": "127.0.0.1:",
                    "AUTHGUARD_GATEWAY_PORT": "8082",
                    "AUTHGUARD_GATEWAY_HTTP_BIND": "127.0.0.1:",
                    "AUTHGUARD_GATEWAY_HTTP_PORT": "8080",
                    "AUTHGUARD__STORAGE__POSTGRES__PASSWORD": "e2e-authguard-postgres-password",
                    "AUTHGUARD__CACHE__REDIS__PASSWORD": "e2e-authguard-redis-password",
                }
            )

        @property
        def issuer(self) -> str:
            return "https://keycloak:8080/realms/example-corp"

        @property
        def redis_node(self) -> str:
            return "rediss://redis:6379"

        @property
        def iam_postgres_url(self) -> str:
            return "postgresql://postgresql:5432/e2e_authguard_customer_growth?sslmode=verify-full&sslrootcert=/tmp/authguard-ca.crt&options=-csearch_path%3Dauthguard"

        def workload_service(self, component: str) -> str:
            if component not in self.workload_images:
                raise ValueError(f"unknown workload: {component}")
            return component

        def verify_prerequisites(self) -> None:
            self.require_executables("docker")
            self._run(("docker", "version"))
            self.detect_runtime()
            self._run(("docker", "compose", "version"))
            self._prepare_runtime_files()
            self._compose("config", "--quiet")

        def redeploy(self) -> None:
            if self.context.clean:
                self.cleanup()
            if self.context.build_images:
                self._build_images()
            for image in self.images.docker_pullable_images:
                self._ensure_local_image(image)
            self._prepare_runtime_files()
            support_services = (
                "postgresql",
                "redis",
                "keycloak",
                "ldap",
                "jaeger",
                "mock-idp",
                "mailpit",
                "anvil",
                "solana",
                "anvil-tls",
                "solana-tls",
            )
            self._compose(
                "up", "-d", "--no-build", "--pull", "never", *support_services
            )
            self._wait_for_support_services()
            (self.runtime_dir / "authguard.yaml").write_text(
                self._authguard_runtime_config() + "\n", encoding="utf-8"
            )
            self._compose(
                "up", "-d", "--no-build", "--pull", "never", "--remove-orphans"
            )
            self._wait_for_runtime_services()

        @contextmanager
        def _forward_envoy_admin(self) -> Iterator[int]:
            with self._forward_service("envoy", 19000) as port:
                yield port

        def _envoy_proxy_service(self) -> str:
            return "envoy"

        def postgresql_query(self, sql: str) -> str:
            return self._compose(
                "exec",
                "-T",
                self.postgresql_service,
                *E2EPostgresChecker.command(
                    sql,
                    schema="authguard",
                    database_variable="POSTGRESQL_DATABASE",
                    password_variable="POSTGRESQL_POSTGRES_PASSWORD",
                ),
            ).output.strip()

        def verify_infrastructure_contract(self) -> None:
            """Verify Docker owns the same real services and trust boundaries as Helm."""
            expected_services = {
                "postgresql",
                "redis",
                "keycloak",
                "ldap",
                "jaeger",
                "mock-idp",
                "mailpit",
                "anvil",
                "solana",
                "authz",
                "authn",
                "web",
                "envoy",
                "notification",
                "mailpit",
                *self.workload_images,
            }
            container_ids = re.findall(
                "(?m)(?:^|\\x1b\\[0m)([0-9a-f]{12,64})$",
                self._compose("ps", "-q").output,
            )
            if not container_ids:
                raise RuntimeError("Docker Compose returned no E2E containers")
            containers = json.loads(
                self._run(("docker", "inspect", *container_ids)).output
            )
            by_service = {
                container.get("Config", {})
                .get("Labels", {})
                .get("com.docker.compose.service"): container
                for container in containers
            }
            if missing := (expected_services - set(by_service)):
                raise RuntimeError(
                    f"Docker E2E services are missing: {sorted(missing)}"
                )
            not_running = {
                service: by_service[service].get("State", {}).get("Status")
                for service in expected_services
                if by_service[service].get("State", {}).get("Status") != "running"
            }
            if not_running:
                raise RuntimeError(
                    f"Docker E2E services are not running: {not_running}"
                )
            restarted = {
                service: int(by_service[service].get("RestartCount", 0))
                for service in expected_services
            }
            if failures := {name: count for name, count in restarted.items() if count}:
                raise RuntimeError(f"Docker E2E containers restarted: {failures}")
            web = by_service["web"]
            destinations = {mount["Destination"] for mount in web.get("Mounts", [])}
            theme_path = "/usr/share/nginx/html/assets/themes/custom"
            if theme_path not in destinations:
                raise RuntimeError(
                    "Docker Web container does not mount the local theme directory"
                )
            for service in ("authn", "authz"):
                inspected = by_service[service]
                if theme_path in {
                    mount["Destination"] for mount in inspected.get("Mounts", [])
                }:
                    raise RuntimeError(
                        f"theme assets leaked into Docker service {service}"
                    )
            if self.json_rpc("anvil", 8545, "eth_chainId") != hex(31337):
                raise RuntimeError("Docker Anvil did not expose chain 31337")
            if self.json_rpc("solana", 8899, "getHealth") != "ok":
                raise RuntimeError("Docker Solana test validator is unhealthy")
            self.details.append(
                "Docker Compose runs the real identity stores, local chains, AuthGuard, Envoy, and five business services; the local custom theme is mounted only into Web"
            )

        def _prepare_runtime_files(self) -> None:
            self.runtime_dir.mkdir(parents=True, exist_ok=True)
            (self.runtime_dir / "authguard.yaml").write_text(
                "# rendered after support startup\n"
            )
            (self.runtime_dir / "authguard-authz.v1.policy.yaml").write_bytes(
                (
                    E2EOtherDefinitions.PROJECT_ROOT
                    / "etc/authz/manifests/authguard-authz.v1.policy.yaml"
                ).read_bytes()
            )
            self._write_gateway_tls()
            self._write_rpc_tls_proxies()
            self._write_authguard_environment()
            self._write_keycloak_realm()
            self._write_ldap_config()
            postgres_init = self.runtime_dir / "postgres-init.sh"
            postgres_init.write_text(self._postgres_init_script(), encoding="utf-8")
            postgres_init.chmod(493)

        def _write_gateway_tls(self) -> None:
            material = self._transport_tls()
            for name, source in (
                ("tls.crt", material.certificate_file),
                ("tls.key", material.private_key_file),
                ("ca.pem", material.ca_file),
                ("ca.crt", material.ca_file),
            ):
                (self.runtime_dir / name).write_bytes(source.read_bytes())
            tls_dir = self.runtime_dir / "tls"
            tls_dir.mkdir(exist_ok=True)
            for service in (
                "gateway",
                "authn",
                "authz",
                "web",
                "notification",
                "keycloak",
                "ldap",
                "mock-idp",
                "mailpit",
                "anvil",
                "solana",
                "jaeger",
                "postgresql",
                "redis",
                *self.workload_images,
            ):
                identity = (
                    material if service == "gateway" else self.backend_tls(service)
                )
                directory = tls_dir / service
                directory.mkdir(exist_ok=True)
                for name, source in (
                    ("tls.crt", identity.certificate_file),
                    ("tls.key", identity.private_key_file),
                    ("ca.crt", identity.ca_file),
                ):
                    (directory / name).write_bytes(source.read_bytes())
            for component, identity in self.workload_credentials().items():
                (self.runtime_dir / (component + "-workload.pem")).write_bytes(
                    identity["keyFile"].read_bytes()
                )
            config = yaml.safe_load(
                (E2EOtherDefinitions.AUTHGUARD_CONFIG_DIR / "envoy.yaml").read_text()
            )
            config["static_resources"]["listeners"][0]["filter_chains"][0][
                "transport_socket"
            ] = {
                "name": "envoy.transport_sockets.tls",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                    "common_tls_context": {
                        "tls_certificates": [
                            {
                                "certificate_chain": {
                                    "filename": "/etc/envoy/tls/tls.crt"
                                },
                                "private_key": {"filename": "/etc/envoy/tls/tls.key"},
                            }
                        ]
                    },
                },
            }
            (self.runtime_dir / "envoy.yaml").write_text(
                yaml.safe_dump(config, sort_keys=False)
            )

        def _write_authguard_environment(self) -> None:
            signing_key = (
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "realm-signing-key.pem"
            ).read_bytes()
            resign_key = (
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "resign-jwt-key.pem"
            ).read_bytes()
            signing_certificate = (
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "realm-signing-cert.pem"
            ).read_bytes()
            common = {
                "AUTHGUARD__STORAGE__POSTGRES__PASSWORD": "e2e-authguard-postgres-password",
                "AG_STORAGE_POSTGRES_PASSWORD": "e2e-authguard-postgres-password",
                "AUTHGUARD__CACHE__REDIS__PASSWORD": "e2e-authguard-redis-password",
            }
            settings = E2EOtherDefinitions.values(self.environment)
            authn = {
                "AG_AUTHN_REGISTRATION_TURNSTILE_SECRET_KEY": settings["authguard"]["registrationTurnstileSecretKey"],
                "AG_AUTHN_REGISTRATION_SMTP_USERNAME": settings["mailpit"]["username"],
                "AG_AUTHN_REGISTRATION_SMTP_PASSWORD": settings["mailpit"]["password"],
                "AG_AUTHN_OIDC_CLIENT_SECRET": "e2e-authguard-principal-discovery-client-secret",
                "AG_AUTHN_LDAP_BIND_PASSWORD": "e2e-authguard-ldap-bind-password",
                **{
                    "AG_AUTHN_OAUTH2_"
                    + name.upper()
                    + "_SECRET": "e2e-authguard-"
                    + name
                    + "-secret"
                    for name in ("github", "google", "wechat", "wecom", "qq", "entraid")
                },
                "AG_AUTHN_PASSWORD_TOTP_KEY_BASE64": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
                "AG_AUTHN_SAML2_PRIVATE_KEY_BASE64": base64.b64encode(
                    signing_key
                ).decode(),
                "AG_AUTHN_SAML2_CERTIFICATE_BASE64": base64.b64encode(
                    signing_certificate
                ).decode(),
                "AG_AUTHN_CANONICAL_TOKEN_PRIVATE_KEY_BASE64": base64.b64encode(
                    signing_key
                ).decode(),
            }
            authz = {
                "AG_AUTHZ_SCIM_API_KEY": E2EOtherDefinitions.AUTHGUARD_API_TOKEN,
                "AG_AUTHZ_LDAP_BIND_PASSWORD": "e2e-authguard-ldap-bind-password",
                "AG_AUTHZ_DISCOVERY_KEYCLOAK_PRIVATE_KEY_BASE64": base64.b64encode(
                    (
                        self.project_root / "src/sdk/testdata/workload-key.pem"
                    ).read_bytes()
                ).decode(),
                "AG_AUTHZ_API_KEY": E2EOtherDefinitions.AUTHGUARD_API_TOKEN,
                "AG_AUTHZ_CANONICAL_TOKEN_PUBLIC_KEY_BASE64": settings["keycloak"]["realmSigningPublicKeyBase64"],
                "AG_AUTHZ_CUSTOM_API_KEY": E2EOtherDefinitions.values(self.environment)["mockIdp"]["directoryApiKey"],
                "AG_AUTHZ_SCOPE_HMAC_KEY": "e2e-authguard-access-context-hmac-key",
                "AG_AUTHN_RESIGN_PRIVATE_KEY_BASE64": base64.b64encode(
                    resign_key
                ).decode(),
            }
            for role, owned in (("authn", authn), ("authz", authz)):
                identity = self.backend_tls(role)
                owned["AG_RUNTIME_TLS_CERTIFICATE_BASE64"] = base64.b64encode(identity.certificate_file.read_bytes()).decode()
                owned["AG_RUNTIME_TLS_PRIVATE_KEY_BASE64"] = base64.b64encode(identity.private_key_file.read_bytes()).decode()
                owned["AG_RUNTIME_TLS_CA_BASE64"] = base64.b64encode(identity.ca_file.read_bytes()).decode()
                for protocol in (("REGISTRATION_SMTP", "LDAP", "OIDC", "SAML2", "OAUTH2_GITHUB", "OAUTH2_GOOGLE", "OAUTH2_WECHAT", "OAUTH2_WECOM", "OAUTH2_QQ", "OAUTH2_ENTRAID", "MOBILE_SMS") if role == "authn" else ("LDAP", "SCIM", "KEYCLOAK", "CUSTOM")):
                    owned["AG_" + role.upper() + "_" + protocol + "_TLS_CA"] = base64.b64encode(identity.ca_file.read_bytes()).decode()
                content = "".join(
                    f"{key}={value}\n" for key, value in (common | owned).items()
                )
                target = self.runtime_dir / (role + ".env")
                target.write_text(content, encoding="utf-8")
                target.chmod(0o600)

        def _write_rpc_tls_proxies(self):
            values = E2EOtherDefinitions.values(self.environment)
            values["mockSources"]["enabled"] = True
            values["mockBusiness"]["enabled"] = False
            selected = E2EOtherDefinitions.select(values, "authguard")
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as payload:
                json.dump(selected, payload)
                payload.flush()
                output = self._run(
                    (
                        "helm",
                        "template",
                        "rpc-proxies",
                        str(E2EOtherDefinitions.chart("authguard")),
                        "-n",
                        self.namespace,
                        "-f",
                        payload.name,
                    )
                ).output
            for resource in yaml.safe_load_all(output):
                if (
                    resource
                    and resource.get("kind") == "ConfigMap"
                    and resource["metadata"]["name"]
                    in ("anvil-tls-proxy", "solana-tls-proxy")
                ):
                    (
                        self.runtime_dir / (resource["metadata"]["name"] + ".yaml")
                    ).write_text(resource["data"]["envoy.yaml"])

        def _write_keycloak_realm(self) -> None:
            source = json.loads(
                E2EOtherDefinitions.KEYCLOAK_REALM_PATH.read_text(encoding="utf-8")
            )
            replacements = {
                "${E2E_AUTHGUARD_SAML_SIGNING_CERTIFICATE_DER}": "".join(
                    line
                    for line in (
                        E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR
                        / "realm-signing-cert.pem"
                    )
                    .read_text()
                    .splitlines()
                    if not line.startswith("-----")
                ),
                "${E2E_AUTHGUARD_REALM_SIGNING_PRIVATE_KEY}": (
                    E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "realm-signing-key.pem"
                ).read_text(encoding="utf-8"),
                "${E2E_AUTHGUARD_REALM_SIGNING_CERTIFICATE}": (
                    E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR
                    / "realm-signing-cert.pem"
                ).read_text(encoding="utf-8"),
                "${E2E_AUTHGUARD_PRINCIPAL_DISCOVERY_CLIENT_SECRET}": "e2e-authguard-principal-discovery-client-secret",
                "${E2E_AUTHGUARD_WORKLOAD_CLIENT_SECRET}": "e2e-authguard-workload-client-secret",
                "${E2E_AUTHGUARD_SCIM_AUDIENCE}": self.issuer + "/scim/v2",
                "${E2E_AUTHGUARD_DISCOVERY_JWKS}": E2EOtherDefinitions.values(
                    self.environment
                )["keycloak"]["discoveryJwtJwks"],
            }

            def replace(value: object) -> object:
                if isinstance(value, str):
                    for marker, replacement in replacements.items():
                        value = value.replace(marker, replacement)
                    return value
                if isinstance(value, list):
                    return [replace(item) for item in value]
                if isinstance(value, dict):
                    return {key: replace(item) for key, item in value.items()}
                return value

            target = self.runtime_dir / "keycloak" / "e2e-realm.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(replace(source), indent=2) + "\n", encoding="utf-8"
            )

        def _write_ldap_config(self) -> None:
            values = E2EOtherDefinitions.values(self.environment)["ldap"]
            directory = self.runtime_dir / "ldap"
            directory.mkdir(exist_ok=True)
            for name in ("tree", "entries", "security"):
                (directory / (name + ".ldif")).write_text(values[name])

        @staticmethod
        def _postgres_init_script() -> str:
            roles = {
                "e2e_authguard_service": (
                    "e2e-authguard-postgres-password",
                    "authguard",
                ),
                "e2e_authguard_customer_growth_go_sqlx": (
                    "e2e-authguard-customer-growth-go-sqlx-password",
                    "e2e_authguard_customer_growth_go_sqlx",
                ),
                "e2e_authguard_customer_growth_rust_sqlx": (
                    "e2e-authguard-customer-growth-rust-sqlx-password",
                    "e2e_authguard_customer_growth_rust_sqlx",
                ),
                "e2e_authguard_customer_growth_python_sqlalchemy": (
                    "e2e-authguard-customer-growth-python-sqlalchemy-password",
                    "e2e_authguard_customer_growth_python_sqlalchemy",
                ),
                "e2e_authguard_customer_growth_spring_jdbc": (
                    "e2e-authguard-customer-growth-spring-jdbc-password",
                    "e2e_authguard_customer_growth_spring_jdbc",
                ),
                "e2e_authguard_customer_growth_spring_jpa": (
                    "e2e-authguard-customer-growth-spring-jpa-password",
                    "e2e_authguard_customer_growth_spring_jpa",
                ),
            }
            lines = [
                "#!/bin/bash",
                "set -euo pipefail",
                'export PGPASSWORD="$POSTGRESQL_POSTGRES_PASSWORD"',
            ]
            for role, (password, schema) in roles.items():
                lines.extend(
                    (
                        f"""psql --host=127.0.0.1 --username=postgres --dbname="$POSTGRESQL_DATABASE" --set=ON_ERROR_STOP=1 --set=role_name='{role}' --set=role_password='{password}' --set=schema_name='{schema}' <<'SQL'""",
                        "SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'role_name', :'role_password') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role_name') \\gexec",
                        "SELECT format('CREATE SCHEMA IF NOT EXISTS %I AUTHORIZATION %I', :'schema_name', :'role_name') \\gexec",
                        "SELECT format('ALTER ROLE %I IN DATABASE %I SET search_path = %I', :'role_name', current_database(), :'schema_name') \\gexec",
                        "SQL",
                    )
                )
                if schema != "authguard":
                    lines.append(
                        f"""PGPASSWORD='{password}' PGOPTIONS='-c search_path={schema}' psql --host=127.0.0.1 --username='{role}' --dbname="$POSTGRESQL_DATABASE" --set=ON_ERROR_STOP=1 --file=/e2e-seed/init.sql"""
                    )
            return "\n".join(lines) + "\n"

        def _wait_for_support_services(self) -> None:
            for service, port in (
                ("postgresql", 5432),
                ("redis", 6379),
                ("keycloak", 8080),
                ("ldap", 636),
                ("jaeger", 16686),
                ("mock-idp", 8080),
                ("mailpit", 8025),
                ("anvil", 8545),
                ("solana", 8899),
            ):
                self._wait_for_tcp(service, port)
            self._wait_for_http(
                "keycloak",
                8080,
                "/realms/example-corp/.well-known/openid-configuration",
            )
            self._wait_for_http("mock-idp", 8080, "/healthz")
            self._wait_for_json_rpc("anvil", 8545, "eth_chainId")
            self._wait_for_json_rpc("solana", 8899, "getHealth")

        def _wait_for_runtime_services(self) -> None:
            self._wait_for_http("authn", self.management_port, "/healthz")
            self._wait_for_http("authz", self.management_port, "/healthz")
            self._wait_for_http("web", 8080, "/auth/login")
            for service in self.workload_images:
                self._wait_for_http(service, 8080, "/healthz")
            self._wait_for_http("notification", 8080, "/healthz")
            self._wait_for_tcp("envoy", 8082)

    def init(self, context: VerificationContext) -> None:
        for identity in self.infrastructure.workload_credentials().values():
            principal_id, client_id = identity["principalId"], identity["clientId"]
            self.infrastructure.postgresql_query(
                f"SET search_path TO authguard; INSERT INTO iam_principal(id,kind,display_name,status) VALUES ('{principal_id}','WORKLOAD','{client_id}','ACTIVE') ON CONFLICT(id) DO NOTHING;"
            )
        self.details.append(
            "Seeded eight distinct canonical WORKLOAD Principals; private_key_jwt keys are registered as public JWKS, never password credentials."
        )

    scenario_id = "00"
    title = "Infrastructure: deployment and middleware initialization"

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self._run_scenario)

    def _run_scenario(self) -> None:
        self.step(
            "verify AuthN product/management listener isolation",
            self._verify_authn_listener_isolation,
        )
        self.step(
            "verify the shared Java image activates distinct JDBC/JPA repositories",
            self._verify_java_profiles,
        )
        if self.context.deployer == "docker":
            self.step(
                "verify Docker Compose services, local theme mount, chains, and restart state",
                self.infrastructure.verify_infrastructure_contract,
            )
            self.step("verify AuthGuard IAM schema migrations", self._verify_iam_schema)
            return
        self.step(
            "verify the business Chart keeps AuthGuard opt-in and mounts its local theme files",
            self._verify_business_chart_authguard_integration,
        )
        self.step(
            "verify the isolated E2E namespace and component naming contract",
            self._verify_namespace_and_pod_names,
        )
        self.step(
            "wait for accepted Gateway API resources",
            self._wait_for_gateway_api_acceptance,
        )
        self.step(
            "verify Keycloak, LDAP, mock IdP, and Secret initialization",
            self._verify_identity_middleware_initialization,
        )
        self.step(
            "verify disposable Anvil and Solana nodes through real JSON-RPC",
            self._verify_wallet_nodes,
        )
        self.step(
            "verify canonical middleware ownership", self._verify_middleware_ownership
        )
        self.step("verify Redis Cluster health", self._verify_redis_cluster)
        self.step("verify immutable running images", self._verify_running_images)
        self.step(
            "verify zero container restarts", self._verify_zero_container_restarts
        )
        self.step("verify AuthGuard IAM schema migrations", self._verify_iam_schema)

    def _verify_java_profiles(self):
        for component, profile in (("spring-jdbc", "jdbc"), ("spring-jpa", "jpa")):
            logs = self.infrastructure.service_logs(self.workload_service(component))
            assert re.search(
                rf'profile is active:.*"{profile}"', logs
            ), f"{component}: wrong active Spring profile"
            hibernate_started = "Hibernate ORM core version" in logs
            assert hibernate_started == (
                profile == "jpa"
            ), f"{component}: wrong persistence implementation"
        self.details.append(
            "One Java image runs two Spring profiles; Hibernate starts only for the JPA instance. Both repositories are exercised by scenario 31 CRUD and row-scope assertions."
        )

    def _verify_authn_listener_isolation(self):
        with self._forward_service(self.authguard_authn_service, 8082) as port:
            status, _ = self._http(port, "customer-growth.local", "/healthz")
            self._expect_status(
                "management endpoint on AuthN API listener", status, 404
            )
        with self._forward_service(
            self.authguard_authn_service, self.management_port
        ) as port:
            status, _ = self._http(
                port, "authguard-mgmt.local", "/.well-known/authn.json"
            )
            self._expect_status("AuthN API on management listener", status, 404)
            status, _ = self._http(port, "authguard-mgmt.local", "/healthz")
            self._expect_status("AuthN management health", status, 200)

    def _verify_business_chart_authguard_integration(self) -> None:
        """Prove one business Chart owns local theme files and an optional subchart."""
        default_theme_name = f"{self.support_release}-authguard-theme-v1"
        default_theme = self._run(
            (
                "kubectl",
                "get",
                "configmap",
                default_theme_name,
                "-n",
                self.namespace,
                "--ignore-not-found",
                "-o",
                "name",
            )
        ).output.strip()
        if default_theme:
            raise RuntimeError(
                "the normal business release rendered AuthGuard theme resources by default"
            )
        theme_name = f"{self.authguard_release}-authguard-theme-v1"
        theme = json.loads(
            self._run(
                (
                    "kubectl",
                    "get",
                    "configmap",
                    theme_name,
                    "-n",
                    self.namespace,
                    "-o",
                    "json",
                )
            ).output
        )
        if theme.get("immutable") is not True or set(theme.get("data", {})) != {
            "customer-growth.css",
            "customer-growth.svg",
        }:
            raise RuntimeError(
                "business Chart did not package the exact local login-theme directory"
            )
        if (
            theme.get("metadata", {})
            .get("annotations", {})
            .get("meta.helm.sh/release-name")
            != self.authguard_release
        ):
            raise RuntimeError(
                "local Theme ConfigMap is not owned by the middleware release"
            )
        web = json.loads(
            self._run(
                (
                    "kubectl",
                    "get",
                    "deployment",
                    self.authguard_web_service,
                    "-n",
                    self.namespace,
                    "-o",
                    "json",
                )
            ).output
        )
        pod_spec = web["spec"]["template"]["spec"]
        custom_theme = next(
            (
                volume.get("configMap", {}).get("name")
                for volume in pod_spec.get("volumes", [])
                if volume.get("name") == "custom-themes"
            ),
            None,
        )
        if custom_theme != theme_name or pod_spec.get("initContainers"):
            raise RuntimeError(
                "AuthGuard Web did not mount the business ConfigMap directly or added an unexpected init container"
            )
        deployments = json.loads(
            self._run(
                (
                    "kubectl",
                    "get",
                    "deployment",
                    self.authguard_release,
                    f"{self.authguard_release}-authn",
                    "-n",
                    self.namespace,
                    "-o",
                    "json",
                )
            ).output
        )["items"]
        for deployment in deployments:
            spec = deployment["spec"]["template"]["spec"]
            if any(
                (
                    volume.get("name") == "custom-themes"
                    for volume in spec.get("volumes", [])
                )
            ) or any(
                (
                    mount.get("name") == "custom-themes"
                    for container in spec.get("containers", [])
                    for mount in container.get("volumeMounts", [])
                )
            ):
                raise RuntimeError(
                    f"theme assets leaked into non-Web deployment {deployment['metadata']['name']}"
                )
        self.details.append(
            "normal business Helm release left authguard.enabled=false; the separate opt-in middleware release rendered the vendored AuthGuard tgz and mounted two local Chart files only in AuthGuard Web, without building a theme image"
        )

    def _verify_namespace_and_pod_names(self) -> None:
        """Keep E2E-owned resources obvious during interactive review and cleanup."""
        if self.namespace != "e2e-authguard-system":
            raise RuntimeError(
                f"the Kubernetes E2E default namespace must be e2e-authguard-system; received {self.namespace!r}"
            )
        pods = json.loads(
            self._run(
                ("kubectl", "get", "pods", "-n", self.namespace, "-o", "json")
            ).output
        )
        names = sorted(
            (item.get("metadata", {}).get("name", "") for item in pods.get("items", []))
        )
        expected_prefixes = (
            f"{self.authguard_release}-",
            f"{self.envoy_gateway_deployment}-",
            f"{self.envoy_proxy_deployment}-",
            f"{self.keycloak_service}-",
            f"{self.ldap_service}-",
            f"{self.jaeger_service}-",
            f"{self.postgresql_service}-",
            f"{self.mock_idp_service}-",
            f"{self.anvil_service}-",
            f"{self.solana_service}-",
            f"{self.redis_service}-",
            "notification-",
            "mailpit-",
            self.cert_manager_release + "-",
            *[
                f"{self.workload_service(component)}-"
                for component in self.workload_images
            ],
        )
        unexpected = [name for name in names if not name.startswith(expected_prefixes)]
        if unexpected:
            raise RuntimeError(
                f"E2E namespace contains non-component Pod names: {unexpected}; expected prefixes={expected_prefixes}"
            )
        if not any(
            (name.startswith(f"{self.envoy_proxy_deployment}-") for name in names)
        ):
            raise RuntimeError(
                f"Envoy Gateway did not create its generated data-plane Pod with the expected {self.envoy_proxy_deployment!r} prefix"
            )
        self.details.append(
            "the e2e-authguard-system namespace isolates the suite while every Pod uses its normal component name; the generated Envoy data plane is envoygateway-*"
        )

    def _verify_identity_middleware_initialization(self) -> None:
        """Verify that enterprise directories and OAuth test IdPs initialized."""
        deployments = json.loads(
            self._run(
                (
                    "kubectl",
                    "get",
                    "deployment",
                    self.keycloak_service,
                    self.ldap_service,
                    self.mock_idp_service,
                    "-n",
                    self.namespace,
                    "-o",
                    "json",
                )
            ).output
        )["items"]
        by_name = {item["metadata"]["name"]: item for item in deployments}
        keycloak = by_name[self.keycloak_service]["spec"]["template"]["spec"][
            "containers"
        ][0]
        keycloak_env = {item["name"] for item in keycloak.get("env", [])}
        if "--import-realm" not in keycloak.get("args", []) or not {
            "E2E_AUTHGUARD_PRINCIPAL_DISCOVERY_CLIENT_SECRET",
            "E2E_AUTHGUARD_WORKLOAD_CLIENT_SECRET",
        }.issubset(keycloak_env):
            raise RuntimeError(
                "Keycloak realm/client bootstrap configuration is incomplete"
            )
        ldap = by_name[self.ldap_service]["spec"]["template"]["spec"]
        ldap_container = ldap["containers"][0]
        secret_names = {
            volume.get("secret", {}).get("secretName")
            for volume in ldap.get("volumes", [])
        }
        if (
            not any(
                (
                    port.get("containerPort") == 636
                    for port in ldap_container.get("ports", [])
                )
            )
            or not any(item.get("valueFrom", {}).get("secretKeyRef", {}).get("name") == "ldap-credentials" for item in ldap_container.get("env", []))
        ):
            raise RuntimeError(
                "LDAP scenario data/bind-secret bootstrap configuration is incomplete"
            )
        mock_idp = by_name[self.mock_idp_service]["spec"]["template"]["spec"][
            "containers"
        ][0]
        if not any(
            (port.get("containerPort") == 8080 for port in mock_idp.get("ports", []))
        ):
            raise RuntimeError("mock IdP OAuth2-like endpoints are not exposed")
        runtime = self._authguard_runtime_config()
        config = yaml.safe_load(runtime)
        discovery = config["authz"]["principal_discovery"]
        for protocol, service, port, scheme, field, identity in (
            (
                "keycloak",
                self.keycloak_service,
                8080,
                "https",
                "base_url",
                "keycloak",
            ),
            (
                "ldap",
                self.ldap_service,
                636,
                "ldaps",
                "url",
                "ldap",
            ),
        ):
            provider = discovery[protocol]
            assert provider["enabled"] and protocol == identity and "discovery_id" not in provider
            assert provider[field] == self.service_url(service, port, scheme)
        federation = config["authn"]["federation"]
        oidc = federation["oidc"]["static_providers"][0]
        assert oidc["secret_ref"] == "AG_AUTHN_OIDC_CLIENT_SECRET"
        assert "client_secret" not in oidc and "email_domain" not in oidc
        saml = federation["saml2"]["static_providers"][0]
        assert saml["signing"]["secret_ref"] == "AG_AUTHN_SAML2_PRIVATE_KEY_BASE64"
        assert "private_key_base64" not in saml["signing"]
        for provider in federation["oauth2"]["static_providers"]:
            assert provider["secret_ref"] == f"AG_AUTHN_OAUTH2_{provider['id'].upper()}_SECRET"
            assert "client_secret" not in provider and "email_domain" not in provider

        required = (
            "${AG_AUTHZ_DISCOVERY_KEYCLOAK_PRIVATE_KEY_BASE64}",
            "${AG_AUTHZ_LDAP_BIND_PASSWORD}",
            "${AG_AUTHN_LDAP_BIND_PASSWORD}",
            "${AG_AUTHZ_API_KEY}",
        )
        if missing := [value for value in required if value not in runtime]:
            raise RuntimeError(
                f"role-owned runtime environment references are incomplete: {missing}"
            )
        with self._forward_service(self.keycloak_service, 8080) as port:
            with request.urlopen(
                f"https://127.0.0.1:{port}/realms/example-corp/.well-known/openid-configuration",
                timeout=15,
                context=ssl.create_default_context(cafile=str(self.tls_ca_file)),
            ) as response:
                metadata = json.loads(response.read())
        if metadata.get("issuer") != self.issuer or not metadata.get("token_endpoint"):
            raise RuntimeError(
                "Keycloak imported realm does not expose the expected OIDC metadata"
            )
        with self._forward_service(self.mock_idp_service, 8080) as port:
            with request.urlopen(
                f"https://127.0.0.1:{port}/healthz",
                timeout=15,
                context=ssl.create_default_context(cafile=str(self.tls_ca_file)),
            ) as response:
                mock_health = json.loads(response.read())
        if set(mock_health.get("providers", [])) != {
            "github",
            "google",
            "wechat",
            "wecom",
            "qq",
            "entraid",
        }:
            raise RuntimeError(
                "mock IdP did not initialize all OAuth2-like provider endpoints"
            )
        self._verify_secret_wiring()
        self.details.append(
            "Keycloak imported the deterministic realm/users/groups/clients; LDAP mounted its bind scenario data; the mock IdP exposed GitHub/Google/WeChat/WeCom/QQ/Entra contracts; AuthZ discovery references enterprise directories through Secret-backed credentials"
        )

    def _role_pod(self, role):
        payload = self.infrastructure.kubectl("get", "pods", "-n", self.namespace, "-l", "app.kubernetes.io/component=" + role + ",app.kubernetes.io/instance=" + self.authguard_release, "-o", "json").output
        return next(item["metadata"]["name"] for item in json.loads(payload)["items"] if item["status"].get("phase") == "Running")

    def _verify_secret_wiring(self) -> None:
        """Check role credential names and isolation without reading secret values."""
        template = '{{range $key, $_ := .data}}{{printf "%s\\n" $key}}{{end}}'
        expected = {
            "authn": {
                "AG_AUTHN_OIDC_CLIENT_SECRET",
                "AG_AUTHN_LDAP_BIND_PASSWORD",
                "AG_AUTHN_PASSWORD_TOTP_KEY_BASE64",
                "AG_AUTHN_SAML2_PRIVATE_KEY_BASE64",
                "AG_AUTHN_SAML2_CERTIFICATE_BASE64",
                "AG_AUTHN_CANONICAL_TOKEN_PRIVATE_KEY_BASE64",
                *("AG_AUTHN_" + name + "_TLS_CA" for name in ("REGISTRATION_SMTP", "LDAP", "OIDC", "SAML2", "OAUTH2_GITHUB", "OAUTH2_GOOGLE", "OAUTH2_WECHAT", "OAUTH2_WECOM", "OAUTH2_QQ", "OAUTH2_ENTRAID")),
                "AUTHGUARD__STORAGE__POSTGRES__PASSWORD",
                *(
                    "AG_AUTHN_OAUTH2_" + name + "_SECRET"
                    for name in ("GITHUB", "GOOGLE", "WECHAT", "WECOM", "QQ")
                ),
            },
            "authz": {
                "AG_AUTHZ_LDAP_BIND_PASSWORD",
                "AG_AUTHZ_DISCOVERY_KEYCLOAK_PRIVATE_KEY_BASE64",
                "AG_AUTHZ_API_KEY",
                "AG_AUTHZ_CANONICAL_TOKEN_PUBLIC_KEY_BASE64",
                "AG_AUTHZ_SCOPE_HMAC_KEY",
                "AG_AUTHN_RESIGN_PRIVATE_KEY_BASE64",
                "AUTHGUARD__STORAGE__POSTGRES__PASSWORD",
                "AUTHGUARD__CACHE__REDIS__PASSWORD",
            },
        }
        actual = {}
        for role, required in expected.items():
            payload_keys = self._run(("kubectl", "get", "secret", "authguard-" + role + "-secrets", "-n", self.namespace, "-o", "go-template=" + template)).output.splitlines()
            assert payload_keys == ["env"], "each role Secret must contain one env payload"
            output = self._run(("kubectl", "exec", "-n", self.namespace, self._role_pod(role), "-c", "authguard-" + role, "--", "/bin/sh", "-ec", "cut -d= -f1 /run/secret/authguard/" + role + ".env | sed '/^$/d' | sort -u")).output
            keys = set(output.splitlines())
            assert (
                required <= keys
            ), f"{role} credentials lack expected keys: {sorted(required - keys)}"
            actual[role] = keys
        assert "AG_AUTHN_CANONICAL_TOKEN_PRIVATE_KEY_BASE64" not in actual["authz"]
        assert "AG_AUTHN_RESIGN_PRIVATE_KEY_BASE64" not in actual["authn"]
        assert not any("OAUTH2" in key for key in actual["authz"])
        self.details.append(
            "Verified independent AuthN/AuthZ credential payloads, only necessary common middleware references, and re-sign key isolation; no private value was read"
        )

    def _wait_for_gateway_api_acceptance(self) -> None:
        deadline = time.monotonic() + self.context.timeout_seconds
        expected_routes = {
            self.workload_service(component) for component in self.workload_images
        }
        expected_routes.add("notification")
        expected_routes.add(self.authn_route_name)
        expected_routes.add(self.authguard_web_route)
        last_state = "Gateway API status was not observed"
        while time.monotonic() < deadline:
            resources = json.loads(
                self._run(
                    (
                        "kubectl",
                        "get",
                        "gateway,httproute,securitypolicy",
                        "-n",
                        self.namespace,
                        "-o",
                        "json",
                    )
                ).output
            )["items"]
            gateway_accepted = False
            accepted_routes: set[str] = set()
            policy_accepted = False
            accepted_policy: dict | None = None
            for resource in resources:
                kind = resource["kind"]
                name = resource["metadata"]["name"]
                if kind == "Gateway" and name == self.gateway_name:
                    gateway_accepted = self._has_true_condition(
                        resource.get("status", {}).get("conditions", []), "Accepted"
                    )
                elif kind == "HTTPRoute" and name in expected_routes:
                    parents = resource.get("status", {}).get("parents", [])
                    if any(
                        (
                            self._has_true_condition(
                                parent.get("conditions", []), "Accepted"
                            )
                            for parent in parents
                        )
                    ):
                        accepted_routes.add(name)
                elif kind == "SecurityPolicy" and name == self.authguard_release:
                    ancestors = resource.get("status", {}).get("ancestors", [])
                    policy_accepted = any(
                        (
                            self._has_true_condition(
                                ancestor.get("conditions", []), "Accepted"
                            )
                            for ancestor in ancestors
                        )
                    )
                    accepted_policy = resource
            if (
                gateway_accepted
                and accepted_routes == expected_routes
                and policy_accepted
            ):
                if accepted_policy is None:
                    raise RuntimeError("accepted SecurityPolicy payload is unavailable")
                self._verify_security_policy_contract(accepted_policy)
                self.details.append(
                    "Gateway, five labelled protected business routes, and same-origin public AuthN/UI routes are accepted"
                )
                return
            last_state = f"gateway={gateway_accepted}, routes={len(accepted_routes)}/{len(expected_routes)}, securityPolicy={policy_accepted}"
            time.sleep(1)
        raise RuntimeError(f"Gateway API resources were not accepted: {last_state}")

    @staticmethod
    def _has_true_condition(
        conditions: list[dict[str, object]], condition_type: str
    ) -> bool:
        return any(
            (
                condition.get("type") == condition_type
                and condition.get("status") == "True"
                for condition in conditions
            )
        )

    def _verify_security_policy_contract(self, policy: dict) -> None:
        spec = policy.get("spec", {})
        selectors = spec.get("targetSelectors", [])
        if not any(
            (
                selector.get("group") == "gateway.networking.k8s.io"
                and selector.get("kind") == "HTTPRoute"
                and (
                    selector.get("matchLabels", {}).get("authguard.io/protected")
                    == "true"
                )
                for selector in selectors
            )
        ):
            raise RuntimeError(
                "SecurityPolicy must target explicitly labelled protected HTTPRoutes"
            )
        ext_auth = spec.get("extAuth", {})
        grpc = ext_auth.get("grpc", {})
        backends = grpc.get("backendRefs", [])
        expected_backend = {"name": self.authguard_release, "port": 8080}
        if ext_auth.get("failOpen") is not False:
            raise RuntimeError("SecurityPolicy extAuth must fail closed")
        if not any(
            (
                backend.get("name") == expected_backend["name"]
                and backend.get("port") == expected_backend["port"]
                for backend in backends
            )
        ):
            raise RuntimeError(
                "SecurityPolicy extAuth does not target the Authguard Check gRPC port"
            )
        required_headers = {
            "authorization",
            "cookie",
            "x-request-id",
            "traceparent",
            "tracestate",
        }
        configured_headers = set(ext_auth.get("headersToExtAuth", []))
        if not required_headers.issubset(configured_headers):
            missing = sorted(required_headers - configured_headers)
            raise RuntimeError(
                f"SecurityPolicy does not forward required auth/trace headers to extAuth: missing={missing}"
            )
        providers = spec.get("jwt", {}).get("providers", [])
        issuers = {provider.get("issuer") for provider in providers}
        if issuers != {self.authn_issuer}:
            raise RuntimeError(
                "Envoy JWT policy must trust only the canonical AuthN issuer"
            )
        jwt = spec.get("jwt", {})
        providers = jwt.get("providers", [])
        provider = next(
            (
                candidate
                for candidate in providers
                if candidate.get("issuer") == self.authn_issuer
            ),
            None,
        )
        if jwt.get("optional") is not False or provider is None:
            raise RuntimeError("SecurityPolicy does not require the E2E AuthN issuer")
        if "customer-growth-analysis-platform" not in provider.get("audiences", []):
            raise RuntimeError(
                "SecurityPolicy does not validate the workload JWT audience"
            )
        expected_jwks_config_map = f"{self.keycloak_service}-realm-jwks"
        local_jwks = provider.get("localJWKS", {})
        value_ref = local_jwks.get("valueRef", {})
        if "remoteJWKS" in provider:
            raise RuntimeError("SecurityPolicy unexpectedly loads remote JWKS")
        if (
            local_jwks.get("type") != "ValueRef"
            or value_ref.get("kind") != "ConfigMap"
            or value_ref.get("name") != expected_jwks_config_map
        ):
            raise RuntimeError(
                f"SecurityPolicy does not load the deterministic realm JWKS from the support ConfigMap {expected_jwks_config_map}"
            )
        jwks = json.loads(
            (
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "realm-signing-jwk.json"
            ).read_text(encoding="utf-8")
        )
        if not isinstance(jwks.get("keys"), list) or not jwks["keys"]:
            raise RuntimeError("the deterministic Envoy local JWKS must contain keys")
        self.details.append(
            "SecurityPolicy requires only the AuthN issuer/audience and deterministic local JWKS, then calls fail-closed Authguard ext_auth gRPC on labelled routes"
        )

    def _verify_middleware_ownership(self) -> None:
        for kind, name in (
            ("deployment", self.envoy_gateway_deployment),
            ("deployment", self.jaeger_service),
            ("statefulset", self.postgresql_service),
            ("statefulset", self.redis_service),
        ):
            resource = self.infrastructure.resource(kind, name)
            owner = (
                resource["metadata"]
                .get("annotations", {})
                .get("meta.helm.sh/release-name")
            )
            if owner != self.authguard_release:
                raise RuntimeError(
                    f"{kind}/{name} is owned by {owner!r}, expected AuthGuard release {self.authguard_release!r}"
                )
        self.details.append(
            "Envoy Gateway, PostgreSQL, Redis Cluster and Jaeger are owned by the canonical AuthGuard Chart release"
        )

    def _verify_redis_cluster(self) -> None:
        result = self._run(
            (
                "kubectl",
                "get",
                "pods",
                "-n",
                self.namespace,
                "-l",
                f"app.kubernetes.io/instance={self.authguard_release},app.kubernetes.io/name=redis-cluster",
                "-o",
                "jsonpath={.items[0].metadata.name}",
            )
        )
        pod = result.output.strip()
        cluster = self._run(
            (
                "kubectl",
                "exec",
                "-n",
                self.namespace,
                pod,
                "--",
                "bash",
                "-lc",
                'REDISCLI_AUTH="$REDIS_PASSWORD" /opt/bitnami/redis/bin/redis-cli --tls --cacert /opt/bitnami/redis/certs/ca.crt -h '
                + pod
                + "."
                + self.redis_service
                + "-headless."
                + self.namespace
                + ".svc.cluster.local cluster info",
            )
        )
        if "cluster_state:ok" not in cluster.output:
            raise RuntimeError("Redis Cluster is not healthy")
        self.details.append("Redis Cluster reports all slots covered")

    def _verify_wallet_nodes(self) -> None:
        chain_id = self.infrastructure.json_rpc(self.anvil_service, 8545, "eth_chainId")
        if chain_id != hex(31337):
            raise RuntimeError(f"local Anvil chain id mismatch: {chain_id!r}")
        if self.infrastructure.json_rpc(self.solana_service, 8899, "getHealth") != "ok":
            raise RuntimeError("local Solana validator is not healthy")
        genesis_hash = self.infrastructure.json_rpc(
            self.solana_service, 8899, "getGenesisHash"
        )
        reference = self.infrastructure.solana_chain_reference()
        if not isinstance(genesis_hash, str) or genesis_hash[:32] != reference:
            raise RuntimeError(
                "Solana CAIP-2 reference is not derived from live genesis"
            )
        self.details.append(
            "real local Anvil chain 31337 and Solana validator are healthy; only contract-wallet AuthN receives the Anvil RPC"
        )

    def _verify_running_images(self) -> None:
        result = self._run(
            ("kubectl", "get", "pods", "-n", self.namespace, "-o", "json")
        )
        pod_list = json.loads(result.output)
        images = {
            container["image"]
            for pod in pod_list["items"]
            for container in pod["spec"].get("initContainers", [])
            + pod["spec"].get("containers", [])
            + pod["spec"].get("ephemeralContainers", [])
        }
        expected = {
            *self.images.all_images,
            self.image_references["authguard"],
            self.image_references["web"],
            self.image_references["mock-idp"],
            *self.workload_images.values(),
            self.image_references["notification"],
        }
        # Scenario 04 owns its separate PostgreSQL fixture outside this namespace.
        expected.discard(self.images.oidc_postgres)
        if any(
            pod["metadata"].get("labels", {}).get("app.kubernetes.io/instance")
            == self.infrastructure.cert_manager_release
            for pod in pod_list["items"]
        ):
            expected.update(
                self.image_references["cert_manager_" + component]
                for component in ("controller", "webhook", "cainjector")
            )
            startup = self.image_references["cert_manager_startupapicheck"]
            if startup in images:
                expected.add(startup)
        missing = expected - images
        if missing:
            raise RuntimeError(
                f"expected runtime images are not running: {sorted(missing)}"
            )
        unexpected = images - expected
        if unexpected:
            raise RuntimeError(f"unexpected runtime images: {sorted(unexpected)}")
        self.details.append(
            f"dependency images use the {self.images.source} matrix with per-image platforms; configured AuthGuard and Web references are preserved"
        )

    def _verify_zero_container_restarts(self) -> None:
        result = self._run(
            ("kubectl", "get", "pods", "-n", self.namespace, "-o", "json")
        )
        restarted: list[str] = []
        for pod in json.loads(result.output)["items"]:
            statuses = pod.get("status", {}).get("initContainerStatuses", []) + pod.get(
                "status", {}
            ).get("containerStatuses", [])
            restart_count = sum((status.get("restartCount", 0) for status in statuses))
            if restart_count:
                restarted.append(f"{pod['metadata']['name']}={restart_count}")
        if restarted:
            raise RuntimeError(
                "containers restarted during clean E2E deployment: "
                + ", ".join(restarted)
            )
        self.details.append("all E2E containers remained at zero restarts")

    @staticmethod
    def create_deployer(context: VerificationContext):
        if context.deployer == "kubernetes":
            return E2ES00InfrastructureVerifier.KubernetesDeployment(context)
        if context.deployer == "docker":
            return E2ES00InfrastructureVerifier.DockerDeployment(context)
        raise ValueError(f"unsupported E2E deployer: {context.deployer}")

    def _verify_iam_schema(self) -> None:
        expected = {
            "iam_group",
            "iam_group_member",
            "iam_principal",
            "iam_authn_principal_link",
            "iam_authn_credential",
            "iam_authn_federation_provider",
            "iam_authz_policy",
            "iam_authz_role",
            "iam_authz_role_policy",
            "iam_authz_approver",
            "iam_authz_binding_request",
            "iam_authz_binding",
        }
        actual = set(json.loads(self.infrastructure.postgresql_query(
            "SELECT COALESCE(json_agg(table_name), '[]')::text FROM information_schema.tables "
            "WHERE table_schema = 'authguard' AND table_type = 'BASE TABLE' "
            "AND starts_with(table_name, 'iam_')"
        )))
        assert actual == expected, (
            f"Unexpected IAM tables {sorted(actual - expected)}. "
            f"Missing IAM tables {sorted(expected - actual)}."
        )
        self.details.append("Both IAM services share the policy and group tables.")
