"""Real cert-manager prerequisite and public trust for the namespace-isolated E2E."""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile

import yaml

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class E2ECertificates:
    @staticmethod
    def install(infrastructure):
        E2ECertificates._install_controller(infrastructure)
        values = {
            "fullnameOverride": "authguard",
            "certmanager": {"enabled": False, "pki": {"issuerRef": {}}},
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
        }
        E2ECertificates.prepare(
            infrastructure,
            infrastructure.pki_release,
            infrastructure.helm_chart,
            values,
        )
        infrastructure.helm_install(
            infrastructure.pki_release, infrastructure.helm_chart, values, "--wait"
        )
        E2ECertificates.load_ca(infrastructure)

    @staticmethod
    def prepare(infrastructure, release, chart, values):
        """Issue chart-owned identities before workloads and upstream certgen jobs start."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as payload:
            json.dump(values, payload)
            payload.flush()
            rendered = infrastructure._run(
                (
                    "helm",
                    "template",
                    release,
                    str(chart),
                    "-n",
                    infrastructure.namespace,
                    "-f",
                    payload.name,
                )
            ).output
        certificates = [
            item
            for item in yaml.safe_load_all(rendered)
            if item
            and item.get("apiVersion") == "cert-manager.io/v1"
            and item["kind"] in ("Certificate", "Issuer", "ClusterIssuer")
        ]
        if not certificates:
            return
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml") as payload:
            yaml.safe_dump_all(certificates, payload)
            payload.flush()
            infrastructure.kubectl(
                "apply", "-n", infrastructure.namespace, "-f", payload.name
            )
        infrastructure.kubectl(
            "wait",
            "--for=condition=Ready",
            "certificates",
            "-n",
            infrastructure.namespace,
            "-l",
            "app.kubernetes.io/instance=" + release,
            "--timeout=" + str(infrastructure.context.timeout_seconds) + "s",
        )

    @staticmethod
    def _install_controller(infrastructure):
        controllers = json.loads(
            infrastructure._run(
                (
                    "kubectl",
                    "get",
                    "deployments",
                    "-A",
                    "-l",
                    "app.kubernetes.io/name=cert-manager",
                    "-o",
                    "json",
                )
            ).output
        )["items"]
        for controller in controllers:
            arguments = controller["spec"]["template"]["spec"]["containers"][0].get(
                "args", []
            )
            namespaces = [
                argument.split("=", 1)[1]
                for argument in arguments
                if argument.startswith("--namespace=")
            ]
            if not namespaces or namespaces == [infrastructure.namespace]:
                infrastructure._run(
                    (
                        "kubectl",
                        "rollout",
                        "status",
                        "deployment/" + controller["metadata"]["name"],
                        "-n",
                        controller["metadata"]["namespace"],
                        "--timeout="
                        + str(infrastructure.context.timeout_seconds)
                        + "s",
                    )
                )
                infrastructure.details.append(
                    "Reuse the platform cert-manager controller"
                )
                return
        images = infrastructure.image_references
        existing_crds = infrastructure._run(
            ("kubectl", "get", "crd", "certificates.cert-manager.io", "-o", "name"),
            allowed_codes={0, 1},
        ).passed
        values = {
            "fullnameOverride": infrastructure.cert_manager_release,
            "crds": {"enabled": not existing_crds, "keep": True},
            "global": {"leaderElection": {"namespace": infrastructure.namespace}},
            "extraArgs": ["--namespace=" + infrastructure.namespace],
        }
        selector = {
            "matchLabels": {"kubernetes.io/metadata.name": infrastructure.namespace}
        }
        for component in ("controller", "webhook", "cainjector", "startupapicheck"):
            image = images["cert_manager_" + component]
            infrastructure._ensure_local_image(image)
            infrastructure._import_image(image)
            target = (
                values
                if component == "controller"
                else values.setdefault(component, {})
            )
            target["image"] = {
                "repository": image.rsplit(":", 1)[0],
                "tag": image.rsplit(":", 1)[1],
                "pullPolicy": "Never",
            }
            target["resources"] = {
                "requests": {"cpu": "10m", "memory": "32Mi"},
                "limits": {"cpu": "300m", "memory": "192Mi"},
            }
        values["webhook"]["validatingWebhookConfiguration"] = {
            "namespaceSelector": selector
        }
        values["webhook"]["mutatingWebhookConfiguration"] = {
            "namespaceSelector": selector
        }
        infrastructure.helm_install(
            infrastructure.cert_manager_release,
            infrastructure.helm_chart,
            {
                "certmanager": {
                    "enabled": True,
                    **values,
                    "pki": {
                        "issuerRef": {
                            "name": "authguard-ca",
                            "kind": "Issuer",
                            "group": "cert-manager.io",
                        }
                    },
                },
                "authguard": {
                    component: {"enabled": False}
                    for component in ("authn", "authz", "web")
                },
                "envoy_gateway": {
                    "enabled": False,
                    "ext_authz": {"enabled": False, "gateway": {"create": False}},
                },
                "jaeger": {"enabled": False},
                "postgresql": {"enabled": False},
                "redis_cluster": {"enabled": False},
            },
            "--wait",
            "--timeout=" + str(infrastructure.context.timeout_seconds) + "s",
        )

    @staticmethod
    def certificate(infrastructure, name):
        encoded = infrastructure.kubectl(
            "get",
            "secret",
            name,
            "-n",
            infrastructure.namespace,
            "-o",
            "jsonpath={.data.tls\\.crt}",
        ).output.strip()
        return base64.b64decode(encoded)

    @staticmethod
    def load_ca(infrastructure):
        directory = infrastructure._transport_tls().ca_file.parent
        ca = directory / "kubernetes-ca.pem"
        ca.write_bytes(E2ECertificates.certificate(infrastructure, "authguard-ca"))
        infrastructure.context.state["tls_ca_file"] = ca

    @staticmethod
    def load_trust(infrastructure):
        infrastructure.kubectl(
            "wait",
            "--for=condition=Ready",
            "certificates",
            "--all",
            "-n",
            infrastructure.namespace,
            "--timeout=" + str(infrastructure.context.timeout_seconds) + "s",
        )
        E2ECertificates.load_ca(infrastructure)
        pins = []
        for name in (
            "authguard-gateway-tls",
            infrastructure.keycloak_service + "-tls",
            infrastructure.mock_idp_service + "-tls",
        ):
            certificate = x509.load_pem_x509_certificate(
                E2ECertificates.certificate(infrastructure, name)
            )
            public = certificate.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            pins.append(base64.b64encode(hashlib.sha256(public).digest()).decode())
        infrastructure.context.state["tls_spki"] = ",".join(pins)
        infrastructure.details.append(
            "All chart-owned server certificates are issued by cert-manager; only public CA material is exported to clients"
        )
