"""Helm render fixtures for automatic PKI, ownership and external secret material."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID

from util.certificates import E2ECertificates

import yaml

from util.constant import E2EOtherDefinitions
from util.images import E2EImagesDefinitions
from verifier.context import BaseVerifier, VerificationContext, VerificationResult


class E2ES06CertificateContractsVerifier(BaseVerifier):
    scenario_id = "06"
    title = "Certificate ownership and issuer contracts; real Kubernetes PKI"

    def deploy(self, context: VerificationContext) -> None:
        """Kubernetes signs a probe through the real scoped platform controller."""
        if context.deployer == "kubernetes":
            self.infrastructure.verify_prerequisites()
            self.infrastructure._run(
                ("kubectl", "create", "namespace", self.infrastructure.namespace),
                allowed_codes={0, 1},
            )
            self.step(
                "bootstrap namespace-scoped cert-manager and private CA",
                lambda: E2ECertificates.install(self.infrastructure),
            )

    def init(self, context: VerificationContext) -> None:
        self.chart = E2EOtherDefinitions.PROJECT_ROOT / "deploy/helm/authguard"
        self.values = {"envoy_gateway": {"enabled": False}}

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self.verify)

    def render(self, changes=None, *, chart=None, flags=()):
        values = json.loads(json.dumps(self.values))
        E2EOtherDefinitions.merge(values, changes or {})
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as payload:
            json.dump(values, payload)
            payload.flush()
            return self._run(
                (
                    "helm",
                    "template",
                    "pki-contract",
                    str(chart or self.chart),
                    "-n",
                    "e2e-authguard-system",
                    "-f",
                    payload.name,
                    *flags,
                ),
                allowed_codes={0, 1},
            )

    def resources(self, changes=None):
        result = self.render(changes)
        assert result.passed, result.output[-2000:]
        return [item for item in yaml.safe_load_all(result.output) if item]

    def verify(self):
        self.step("discover managed proxy peers without exposing an API port", self.forwarding_boundary)
        self.step(
            "derive automatic service identities and one private CA", self.managed
        )
        self.step(
            "reuse shared platform issuers without assuming CA ownership", self.shared
        )
        self.step(
            "keep private keys and external CA material under secrets",
            self.secret_sources,
        )
        self.step(
            "project role bundles without evaluating credentials",
            self.projected_credentials,
        )
        self.step("restrict public ACME to DNS01 Gateway identities", self.acme)
        self.step("business charts own their certificates", self.business)
        self.step("reuse shared application definitions and canonical JWT settings", self.application_registry)
        self.step(
            "reuse the regional PostgreSQL image for TLS certificate copying",
            self.database_init_image,
        )
        self.step(
            "announce Redis node DNS names covered by issued certificates",
            self.redis_endpoints,
        )
        self.step(
            "use runtime Pod ports for ingress policies and keep management internal",
            self.management_boundary,
        )
        self.step(
            "bootstrap the optional controller with regional images", self.controller
        )
        if self.context.deployer == "kubernetes":
            self.step(
                "verify actual private-CA signing without exporting CA keys",
                self.signing_probe,
            )
        self.details.append(
            "Render contracts are fixtures; Kubernetes additionally verifies real cert-manager issuance. Public ACME needs operator-owned DNS and is not claimed as issued here."
        )

    def application_registry(self):
        applications = {
            "business-a": {"hosts": ["a.example.com"], "display_name": "Shared Business",
                           "return_uris": ["https://a.example.com/**"]},
            "business-b": {"hosts": ["b.example.com"], "display_name": "Shared Business",
                           "return_uris": ["https://b.example.com/**"]},
        }
        resources = self.resources({"authguard": {"backend-apps": applications}})
        configmap = next(item for item in resources if "authguard.yaml" in item.get("data", {}))
        runtime = yaml.safe_load(configmap["data"]["authguard.yaml"])
        assert runtime["backend-apps"] == applications
        assert "backend-apps" not in runtime["authn"]["canonical"]
        clients = runtime["authn"]["standalone"]["oidc_server"]["clients"]
        public_keys = {name: client["jwks"] for name, client in clients.items() if client.get("jwks")}
        assert public_keys and all(
            isinstance(key.get("n"), str) and len(key["n"]) >= 342
            for jwks in public_keys.values() for key in jwks["keys"]
        ), "Helm must preserve the RSA JWK n field as a string key"
        gateway_certificate = next(item for item in resources if item["kind"] == "Certificate" and item["metadata"]["name"].endswith("gateway-tls"))
        assert {"a.example.com", "b.example.com"}.issubset(gateway_certificate["spec"]["dnsNames"])
        provider = next(item for item in resources if item["kind"] == "SecurityPolicy")["spec"]["jwt"]["providers"][0]
        assert provider["issuer"] == runtime["authn"]["canonical"]["token"]["issuer"]
        assert provider["audiences"] == [runtime["authn"]["canonical"]["token"]["audience"]]
        assert provider["extractFrom"]["cookies"] == ["authguard_token"]
        assert "includeRouteMetadata" not in next(item for item in resources if item["kind"] == "SecurityPolicy")["spec"]["extAuth"]
        runtime["authn"]["canonical"]["token"].update(issuer="https://canonical.example.com", audience="canonical-api")
        runtime["authn"]["canonical"]["http_params"]["access_cookie"] = "growth_access"
        resources = self.resources({"authguard": {"authguard-config": json.dumps(runtime)}})
        configmap = next(item for item in resources if "authguard.yaml" in item.get("data", {}))
        clients = yaml.safe_load(configmap["data"]["authguard.yaml"])["authn"]["standalone"]["oidc_server"]["clients"]
        assert {name: client["jwks"] for name, client in clients.items() if client.get("jwks")} == public_keys
        provider = next(item for item in resources if item["kind"] == "SecurityPolicy")["spec"]["jwt"]["providers"][0]
        assert provider["issuer"] == "https://canonical.example.com"
        assert provider["audiences"] == ["canonical-api"]
        assert provider["extractFrom"]["cookies"] == ["growth_access"]
        assert yaml.safe_load(configmap["data"]["authguard.yaml"])["authn"]["canonical"]["http_params"]["access_cookie"] == "growth_access"

    def forwarding_boundary(self):
        resources = self.resources()
        peer = next(item for item in resources if item["kind"] == "Service" and item["metadata"]["name"].endswith("-gateway-peers"))
        assert peer["spec"]["clusterIP"] == "None" and not peer["spec"].get("ports")
        selector = peer["spec"]["selector"]
        gateway = next(item for item in resources if item["kind"] == "Gateway")
        assert selector == {
            "gateway.envoyproxy.io/owning-gateway-namespace": "e2e-authguard-system",
            "gateway.envoyproxy.io/owning-gateway-name": gateway["metadata"]["name"],
        }
        config = next(item for item in resources if item["kind"] == "ConfigMap" and "authguard.yaml" in item.get("data", {}))
        runtime = yaml.safe_load(config["data"]["authguard.yaml"])
        managed = peer["metadata"]["name"] + ".e2e-authguard-system.svc"
        assert managed in runtime["server"]["request"]["trusted_proxies"]
        runtime["server"]["request"]["trusted_proxies"] = ["10.10.0.0/24"]
        resources = self.resources({"authguard": {"authguard-config": yaml.safe_dump(runtime)}})
        config = next(item for item in resources if item["kind"] == "ConfigMap" and "authguard.yaml" in item.get("data", {}))
        assert yaml.safe_load(config["data"]["authguard.yaml"])["server"]["request"]["trusted_proxies"] == ["10.10.0.0/24", managed]
        resources = self.resources({"authguard": {"authguard-config": yaml.safe_dump(runtime)}, "envoy_gateway": {"ext_authz": {"gateway": {"create": False}}}})
        assert not any(item["kind"] == "Service" and item["metadata"]["name"].endswith("-gateway-peers") for item in resources)
        config = next(item for item in resources if item["kind"] == "ConfigMap" and "authguard.yaml" in item.get("data", {}))
        assert yaml.safe_load(config["data"]["authguard.yaml"])["server"]["request"]["trusted_proxies"] == ["10.10.0.0/24"]
        self.details.append("Managed Envoy Pods are selected by Gateway ownership labels and exposed through DNS only; explicit external proxy networks are preserved without adding authentication secrets or Kubernetes API permissions.")

    def managed(self):
        resources = self.resources()
        certificates = [item for item in resources if item["kind"] == "Certificate"]
        roots = [item for item in certificates if item["spec"].get("isCA")]
        assert len(roots) == 1
        authority = roots[0]
        assert authority["spec"]["privateKey"]["rotationPolicy"] == "Never"
        leaves = [item for item in certificates if not item["spec"].get("isCA")]
        assert len(leaves) == 7  # AuthN/AuthZ/Web/Gateway/PostgreSQL/Redis/Jaeger.
        secrets = {item["spec"]["secretName"] for item in leaves}
        assert len(secrets) == len(leaves)
        for leaf in leaves:
            assert leaf["spec"]["issuerRef"]["name"] == authority["metadata"]["name"]
            assert leaf["spec"]["privateKey"]["rotationPolicy"] == "Always"
            assert ("client auth" in leaf["spec"]["usages"]) == (
                leaf["spec"]["secretName"] == "pki-contract-redis-cluster-tls"
            )
            assert (
                leaf["metadata"]["annotations"]["meta.helm.sh/release-name"]
                == "pki-contract"
            )
        for resource in resources:
            if resource["kind"] == "BackendTLSPolicy":
                assert (
                    resource["spec"]["validation"]["caCertificateRefs"][0]["name"]
                    in secrets
                )
            if resource["kind"] in ("Deployment", "StatefulSet"):
                for volume in resource["spec"]["template"]["spec"].get("volumes", []):
                    assert (
                        volume.get("secret", {}).get("secretName")
                        != authority["spec"]["secretName"]
                    ), "Signing CA private key must not enter workload pods"
        config = next(
            item
            for item in resources
            if item["kind"] == "ConfigMap" and "authguard.yaml" in item.get("data", {})
        )
        runtime = yaml.safe_load(config["data"]["authguard.yaml"])
        assert "sslmode=verify-full" in runtime["storage"]["postgres"]["url"]
        assert runtime["cache"]["redis"]["nodes"][0].startswith("rediss://")
        assert runtime["mgmt"]["otel"]["endpoint"].startswith("https://")

    def shared(self):
        issuer = {
            "name": "platform-root",
            "kind": "ClusterIssuer",
            "group": "cert-manager.io",
        }
        for values in (
            {"certmanager": {"pki": {"issuerRef": issuer}}},
            {"global": {"pki": {"issuerRef": issuer}}},
        ):
            resources = self.resources(values)
            assert not any(
                item["kind"] in ("Issuer", "ClusterIssuer") for item in resources
            )
            certificates = [item for item in resources if item["kind"] == "Certificate"]
            assert certificates and all(
                item["spec"]["issuerRef"] == issuer for item in certificates
            )
            assert not any(item["spec"].get("isCA") for item in certificates)
        assert not any(
            item["kind"] == "Certificate"
            and item["metadata"]["name"].startswith("notification")
            for item in self.resources()
        )

    def secret_sources(self):
        gcp_secrets = {
            "authnSecretName": "projects/test/secrets/login/versions/latest",
            "authzSecretName": "projects/test/secrets/policy/versions/latest",
        }
        providers = (
            (
                "kubernetes",
                {
                    "authnSecretName": "login-credentials",
                    "authzSecretName": "policy-credentials",
                },
            ),
            ("gcp", gcp_secrets),
            ("gcp", {**gcp_secrets, "providerName": "gke"}),
            (
                "aws",
                {
                    "region": "us-east-1",
                    "authnSecretName": "login",
                    "authzSecretName": "policy",
                },
            ),
            (
                "azure",
                {
                    "vaultName": "identity-test",
                    "tenantId": "00000000-0000-0000-0000-000000000001",
                    "authnClientId": "login-identity",
                    "authzClientId": "policy-identity",
                    "authnSecretName": "login",
                    "authzSecretName": "policy",
                },
            ),
            (
                "alicloud",
                {
                    "kmsInstanceId": "kst-fixture",
                    "authnSecretName": "login",
                    "authzSecretName": "policy",
                },
            ),
            (
                "vault",
                {
                    "authnSecretName": "secret/data/login",
                    "authzSecretName": "secret/policy",
                    "authnRole": "login",
                    "authzRole": "policy",
                    "authzKvVersion": 1,
                },
            ),
        )
        for provider, settings in providers:
            resources = self.resources(
                {
                    "secrets": {"provider": provider, provider: settings},
                }
            )
            pods = [
                item
                for item in resources
                if item["kind"] == "Deployment"
                and item["metadata"]
                .get("labels", {})
                .get("app.kubernetes.io/component")
                in ("authn", "authz")
            ]
            assert len(pods) == 2
            accounts = set()
            for pod in pods:
                role = pod["spec"]["template"]["metadata"]["labels"][
                    "app.kubernetes.io/component"
                ]
                spec = pod["spec"]["template"]["spec"]
                accounts.add(spec["serviceAccountName"])
                app = spec["containers"][0]
                assert "envFrom" not in app
                mounts = {item["name"]: item for item in app["volumeMounts"]}
                assert (
                    "tls" not in mounts
                    and "external-ca" not in mounts
                    and "credential-source" not in mounts
                )
                assert mounts["credentials"]["mountPath"] == "/run/secret/authguard"
                environment = {item["name"]: item.get("value") for item in app["env"]}
                assert "AG_RUNTIME_CONFIG_ENV_FILE" not in environment
                assert app["args"] == [
                    "--config", "/etc/authguard/authguard.yaml", "--env-file",
                    f"/run/secret/authguard/{role}.env", role,
                ]
                assert environment["SSL_CERT_FILE"] == "/tmp/authguard-ca.crt"
                projection = next(
                    item
                    for item in spec["initContainers"]
                    if item["name"] == "project-credentials"
                )
                source = (
                    next(
                        item
                        for item in projection["volumeMounts"]
                        if item["name"] == "credential-source"
                    )
                    if provider != "vault"
                    else None
                )
                if provider == "kubernetes":
                    volume = next(
                        item
                        for item in spec["volumes"]
                        if item["name"] == "credential-source"
                    )
                    assert (
                        volume["secret"]["secretName"] == settings[role + "SecretName"]
                    )
                    assert volume["secret"]["items"] == [{"key": "env", "path": "env"}]
                if provider == "vault":
                    annotations = pod["spec"]["template"]["metadata"]["annotations"]
                    assert (
                        annotations["vault.hashicorp.com/agent-inject-containers"]
                        == "project-credentials"
                    )
                    assert (
                        ".Data.data.env" if role == "authn" else ".Data.env"
                    ) in annotations["vault.hashicorp.com/agent-inject-template-env"]
                else:
                    assert source["readOnly"] is True
                if provider not in ("kubernetes", "vault"):
                    volume = next(
                        item for item in spec["volumes"] if item["name"] == "credential-source"
                    )
                    csi = volume["csi"]
                    gke = provider == "gcp" and settings.get("providerName") == "gke"
                    expected_driver = (
                        "secrets-store-gke.csi.k8s.io" if gke else "secrets-store.csi.k8s.io"
                    )
                    assert csi["driver"] == expected_driver and csi["readOnly"]
                    spc = next(
                        item for item in resources if item["kind"] == "SecretProviderClass"
                        and item["metadata"]["name"] == csi["volumeAttributes"]["secretProviderClass"]
                    )
                    expected_provider = "gke" if gke else {"alicloud": "alibabacloud"}.get(provider, provider)
                    assert spc["spec"]["provider"] == expected_provider
                    parameters = spc["spec"]["parameters"]
                    assert settings[role + "SecretName"] in str(parameters)
                    assert "secretObjects" not in spc["spec"]
                    if provider == "gcp":
                        assert yaml.safe_load(parameters["secrets"]) == [
                            {"resourceName": settings[role + "SecretName"], "path": "env"}
                        ]
                    if provider == "azure":
                        assert parameters["clientID"] == settings[role + "ClientId"]
                    if provider == "alicloud":
                        assert yaml.safe_load(parameters["objects"])[0]["kmsEndpoint"] == (
                            settings["kmsInstanceId"] + ".cryptoservice.kms.aliyuncs.com"
                        )
                if provider == "azure":
                    assert pod["spec"]["template"]["metadata"]["labels"]["azure.workload.identity/use"] == "true"
                assert "env" not in projection and "envFrom" not in projection
                assert all("secretKeyRef" not in entry.get("valueFrom", {}) for entry in app["env"])
                inputs = next(item for item in spec["volumes"] if item["name"] == "credential-inputs")
                tls_items = inputs["projected"]["sources"][0]["secret"]["items"]
                assert {item["key"] for item in tls_items} == {"tls.crt", "tls.key", "ca.crt"}
                assert "AG_RUNTIME_TLS_CERTIFICATE_BASE64" in projection["args"][0]
                assert "AG_RUNTIME_TLS_PRIVATE_KEY_BASE64" in projection["args"][0]
            assert len(accounts) == 2

    def projected_credentials(self):
        import base64
        import os

        for role in ("authn", "authz"):
            pods = [
                item
                for item in self.resources()
                if item["kind"] == "Deployment"
                and item["metadata"]
                .get("labels", {})
                .get("app.kubernetes.io/component")
                == role
            ]
            projection = next(
                item
                for item in pods[0]["spec"]["template"]["spec"]["initContainers"]
                if item["name"] == "project-credentials"
            )
            with tempfile.TemporaryDirectory(
                prefix="authguard-env-contract-"
            ) as directory:
                root = Path(directory)
                (root / "input").mkdir()
                (root / "managed").mkdir()
                (root / "output").mkdir()
                (root / "tmp").mkdir()
                payload = (
                    "AG_TEST_LITERAL=literal$(do-not-execute)$value\nAG_"
                    + role.upper()
                    + "_LDAP_TLS_CA=operator-ca\n"
                )
                (root / "input/env").write_text(payload)
                script = (
                    projection["args"][0]
                    .replace("/run/secret/authguard", str(root / "output"))
                    .replace("/run/authguard-source", str(root / "input"))
                    .replace("/run/authguard-input", str(root / "managed"))
                    .replace("/tmp/authguard-ca.crt", str(root / "tmp/ca.crt"))
                )
                certificate = "fixture-certificate\n" * 100
                private_key = "fixture-private-key\n" * 100
                (root / "managed/tls.crt").write_text(certificate)
                (root / "managed/tls.key").write_text(private_key)
                (root / "managed/ca.crt").write_text("fixture-authority")
                (root / "managed/postgres-password").write_text("fixture-postgres")
                (root / "managed/redis-password").write_text("fixture-redis")
                self._run(("/bin/sh", "-ec", script))
                result = root / "output" / (role + ".env")
                values = dict(
                    line.split("=", 1)
                    for line in result.read_text().splitlines()
                    if "=" in line
                )
                assert values["AG_TEST_LITERAL"] == "literal$(do-not-execute)$value"
                assert values["AUTHGUARD__STORAGE__POSTGRES__PASSWORD"] == "fixture-postgres"
                assert values["AUTHGUARD__CACHE__REDIS__PASSWORD"] == "fixture-redis"
                assert values["AG_" + role.upper() + "_LDAP_TLS_CA"] == "operator-ca"
                domains = (
                    (
                        "OIDC",
                        "SAML2",
                        "OAUTH2_GITHUB",
                        "OAUTH2_GOOGLE",
                        "OAUTH2_WECHAT",
                        "OAUTH2_WECOM",
                        "OAUTH2_QQ",
                        "OAUTH2_ENTRAID",
                    )
                    if role == "authn"
                    else ("SCIM", "KEYCLOAK", "CUSTOM")
                )
                for domain in domains:
                    assert (
                        base64.b64decode(
                            values["AG_" + role.upper() + "_" + domain + "_TLS_CA"]
                        )
                        == b"fixture-authority"
                    )
                assert (
                    base64.b64decode(values["AG_RUNTIME_TLS_CERTIFICATE_BASE64"])
                    == certificate.encode()
                )
                assert (
                    base64.b64decode(values["AG_RUNTIME_TLS_PRIVATE_KEY_BASE64"])
                    == private_key.encode()
                )
                assert (root / "tmp/ca.crt").read_bytes() == b"fixture-authority"
                assert os.stat(result).st_mode & 0o777 == 0o600
                assert list((root / "output").iterdir()) == [result]

    def acme(self):
        changes = {
            "certmanager": {
                "pki": {
                    "acme": {
                        "enabled": True,
                        "email": "test@example.invalid",
                        "solvers": [
                            {
                                "dns01": {
                                    "cloudflare": {
                                        "apiTokenSecretRef": {
                                            "name": "{{ .Values.authguard.authn.dns.cloudflare }}",
                                            "key": "api-token",
                                        }
                                    }
                                }
                            }
                        ],
                    }
                }
            },
            "envoy_gateway": {
                "ext_authz": {"gateway": {"certs": {"dnsNames": ["login.example.org"]}}}
            },
            "authguard": {"authn": {"dns": {"cloudflare": "dns-credentials"}}},
        }
        resources = self.resources(changes)
        issuer = next(
            item
            for item in resources
            if item["kind"] == "Issuer" and "acme" in item["spec"]
        )
        assert (
            issuer["spec"]["acme"]["server"]
            == "https://acme-v02.api.letsencrypt.org/directory"
        )
        assert (
            issuer["spec"]["acme"]["solvers"][0]["dns01"]["cloudflare"][
                "apiTokenSecretRef"
            ]["name"]
            == "dns-credentials"
        )
        for item in resources:
            if item["kind"] == "Certificate" and not item["spec"].get("isCA"):
                public = item["spec"]["issuerRef"]["name"] == issuer["metadata"]["name"]
                assert public == item["metadata"]["name"].endswith("-gateway-tls")
        for override in (
            {"email": ""},
            {"solvers": []},
            {"solvers": [{"http01": {"ingress": {"class": "test"}}}]},
        ):
            invalid = json.loads(json.dumps(changes))
            invalid["certmanager"]["pki"]["acme"].update(override)
            assert not self.render(invalid).passed
        for hostname in (
            "localhost",
            "authguard.namespace.svc",
            "service.cluster.local",
            "internal.local",
        ):
            invalid = json.loads(json.dumps(changes))
            invalid["envoy_gateway"]["ext_authz"]["gateway"]["certs"]["dnsNames"] = [
                hostname
            ]
            assert not self.render(invalid).passed

    def business(self):
        values = E2EOtherDefinitions.values({"IS_GFW": "false"})
        values["mockSources"]["enabled"] = False
        values["mockBusiness"]["enabled"] = True
        result = self.render(
            E2EOtherDefinitions.select(values, "authguard"),
            chart=E2EOtherDefinitions.chart("authguard"),
        )
        assert result.passed, result.output[-2000:]
        certificates = [
            item
            for item in yaml.safe_load_all(result.output)
            if item and item["kind"] == "Certificate"
        ]
        assert len(certificates) == 6
        assert all(
            item["spec"]["issuerRef"] == values["global"]["pki"]["issuerRef"]
            for item in certificates
        )
        assert {item["metadata"]["name"] for item in certificates} == {
            name + "-tls" for name in (*E2EImagesDefinitions.WORKLOADS, "notification")
        }
        resources = [item for item in yaml.safe_load_all(result.output) if item]
        credentials = next(
            item["stringData"]["env"]
            for item in resources
            if item["kind"] == "Secret"
            and item["metadata"]["name"].endswith("authn-secrets")
        )
        credentials = dict(line.split("=", 1) for line in credentials.splitlines())
        assert (
            credentials["AG_AUTHN_OIDC_CLIENT_SECRET"]
            == values["keycloak"]["authnClientSecret"]
        )
        assert all(credentials.values()), (
            "active AuthN fixture credentials must not be empty"
        )

    def database_init_image(self):
        for source in ("aliyun", "global"):
            image = E2EImagesDefinitions.references(
                {"AUTHGUARD_E2E_IMAGE_SOURCE": source}
            )["postgres"]
            if "@" in image:
                repository, digest = image.split("@", 1)
                configured = {"digest": digest}
            else:
                repository, tag = image.rsplit(":", 1)
                configured = {"tag": tag}
            registry, repository = repository.split("/", 1)
            configured.update({"registry": registry, "repository": repository})
            resources = self.resources({"postgresql": {"image": configured}})
            postgres = next(
                item["spec"]["template"]["spec"]
                for item in resources
                if item["kind"] == "StatefulSet"
                and item["metadata"].get("labels", {}).get("app.kubernetes.io/name")
                == "postgresql"
            )
            copy = next(
                item
                for item in postgres["initContainers"]
                if item["name"] == "copy-certs"
            )
            assert copy["image"] == postgres["containers"][0]["image"] == image

    def redis_endpoints(self):
        for name in ("pki-contract-redis-cluster", "custom-cache"):
            resources = self.resources({"redis_cluster": {"fullnameOverride": name}})
            stateful = next(
                item
                for item in resources
                if item["kind"] == "StatefulSet" and item["metadata"]["name"] == name
            )
            container = stateful["spec"]["template"]["spec"]["containers"][0]
            environment = {item["name"]: item.get("value") for item in container["env"]}
            namespace = stateful["metadata"]["namespace"]
            hostname = f"$(POD_NAME).{name}-headless.{namespace}.svc.cluster.local"
            assert environment["REDIS_CLUSTER_ANNOUNCE_HOSTNAME"] == hostname
            assert environment["REDIS_CLUSTER_PREFERRED_ENDPOINT_TYPE"] == "hostname"
            assert "REDIS_EXTRA_FLAGS" not in environment
            certificate = next(
                item
                for item in resources
                if item["kind"] == "Certificate"
                and item["spec"]["secretName"] == name + "-tls"
            )
            assert (
                f"*.{name}-headless.{namespace}.svc.cluster.local"
                in certificate["spec"]["dnsNames"]
            )

    def management_boundary(self):
        resources = self.resources()
        config = next(
            item
            for item in resources
            if item["kind"] == "ConfigMap" and "authguard.yaml" in item.get("data", {})
        )
        runtime = yaml.safe_load(config["data"]["authguard.yaml"])
        runtime["server"]["authn"]["api_http_bind"] = "0.0.0.0:18082"
        runtime["server"]["authz"].update(
            {
                "api_http_bind": "0.0.0.0:19090",
                "ext_auth_grpc_bind": "0.0.0.0:18080",
                "scope_grpc_bind": "0.0.0.0:18081",
            }
        )
        resources = self.resources(
            {
                "authguard": {"authguard-config": yaml.safe_dump(runtime)},
                "redis_cluster": {"metrics": {"enabled": True}},
            }
        )
        policies = {
            item["spec"]["podSelector"]["matchLabels"].get(
                "app.kubernetes.io/component"
            ): item["spec"]
            for item in resources
            if item["kind"] == "NetworkPolicy"
        }
        for role, expected in (("authn", {18082}), ("authz", {18080, 18081, 19090})):
            ports = {
                port["port"]
                for rule in policies[role]["ingress"]
                for port in rule["ports"]
            }
            assert ports == expected | {runtime["mgmt"]["port"]}, (role, ports)
            service = next(
                item["spec"]
                for item in resources
                if item["kind"] == "Service"
                and item["metadata"]
                .get("labels", {})
                .get("app.kubernetes.io/component")
                == role
            )
            assert expected.isdisjoint({port["port"] for port in service.get("ports", [])})
        for resource in resources:
            if resource["kind"] != "Service":
                continue
            service = resource["spec"]
            if any(
                port.get("name") in ("mgmt", "metrics", "http-metrics", "admin-http")
                for port in service.get("ports", [])
            ):
                assert service.get("type", "ClusterIP") == "ClusterIP"
                assert not service.get("externalIPs")
        for service_type in ("NodePort", "LoadBalancer"):
            for changes in (
                {
                    "redis_cluster": {
                        "metrics": {"enabled": True, "service": {"type": service_type}}
                    }
                },
                {
                    "certmanager": {
                        "enabled": True,
                        "webhook": {"serviceType": service_type},
                    }
                },
                {"envoy_gateway": {"enabled": True, "service": {"type": service_type}}},
            ):
                result = self.render(changes)
                assert not result.passed and "must be ClusterIP" in result.output
        result = self.render(
            {
                "certmanager": {
                    "enabled": True,
                    "prometheus": {"enabled": False},
                    "webhook": {"serviceType": "LoadBalancer"},
                },
            }
        )
        assert result.passed, "TLS-only webhook exposure must remain configurable"

    def controller(self):
        disabled = {
            "authguard": {
                name: {"enabled": False} for name in ("authn", "authz", "web")
            },
            "envoy_gateway": {
                "enabled": False,
                "ext_authz": {"enabled": False, "gateway": {"create": False}},
            },
            "postgresql": {"enabled": False},
            "redis_cluster": {"enabled": False},
            "jaeger": {"enabled": False},
            "certmanager": {
                "pki": {"issuerRef": {"name": "platform-root", "kind": "Issuer"}}
            },
        }
        for source in ("aliyun", "global"):
            values = json.loads(json.dumps(disabled))
            values.setdefault("certmanager", {})["enabled"] = True
            expected = E2EImagesDefinitions.references(
                {"AUTHGUARD_E2E_IMAGE_SOURCE": source}
            )
            for component in ("controller", "webhook", "cainjector", "startupapicheck"):
                image = expected["cert_manager_" + component]
                target = (
                    values["certmanager"]
                    if component == "controller"
                    else values["certmanager"].setdefault(component, {})
                )
                target["image"] = {
                    "repository": image.rsplit(":", 1)[0],
                    "tag": image.rsplit(":", 1)[1],
                }
            resources = self.resources(values)
            assert not any(
                item["kind"] in ("Certificate", "Issuer") for item in resources
            )
            images = {
                container["image"]
                for item in resources
                if item["kind"] == "Deployment"
                for container in item["spec"]["template"]["spec"]["containers"]
            }
            for component in ("controller", "webhook", "cainjector"):
                assert expected["cert_manager_" + component] in images

    def signing_probe(self):
        values = {
            "fullnameOverride": "authguard-probe",
            "certmanager": {
                "enabled": False,
                "pki": {
                    "issuerRef": {
                        "name": "authguard-ca",
                        "kind": "Issuer",
                        "group": "cert-manager.io",
                    }
                },
            },
            "authguard": {
                "authn": {"enabled": True},
                "authz": {"enabled": False},
                "web": {"enabled": False},
            },
            "envoy_gateway": {
                "enabled": False,
                "ext_authz": {"enabled": False, "gateway": {"create": False}},
            },
            "postgresql": {"enabled": False},
            "redis_cluster": {"enabled": False},
            "jaeger": {"enabled": False},
        }
        name = "authguard-probe-authn-tls"
        try:
            E2ECertificates.prepare(
                self.infrastructure, "authguard-probe", self.chart, values
            )
            authority = x509.load_pem_x509_certificate(
                self.infrastructure.tls_ca_file.read_bytes()
            )
            leaf = x509.load_pem_x509_certificate(
                E2ECertificates.certificate(self.infrastructure, name)
            )
            authority.public_key().verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                padding.PKCS1v15(),
                leaf.signature_hash_algorithm,
            )
            assert leaf.issuer == authority.subject
            assert (
                ExtendedKeyUsageOID.SERVER_AUTH
                in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            )
            assert (
                f"authguard-probe-authn.{self.namespace}.svc"
                in leaf.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value.get_values_for_type(x509.DNSName)
            )
            self.details.append(
                "A real cert-manager Certificate became Ready and its public certificate verified against the namespace CA; no signing private key was read."
            )
        finally:
            self.infrastructure.kubectl(
                "delete",
                "certificate",
                name,
                "-n",
                self.namespace,
                "--ignore-not-found",
            )
            self.infrastructure.kubectl(
                "delete", "secret", name, "-n", self.namespace, "--ignore-not-found"
            )
