"""Real cert-manager prerequisite and public trust for the namespace-isolated E2E."""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class E2ECertificates:
    @staticmethod
    def install(infrastructure):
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
                "certmanager": {"enabled": True, **values},
                "certs": {"enabled": False},
                "authguard": {
                    component: {"enabled": False}
                    for component in ("authn", "authz", "web")
                },
                "envoy_gateway": {
                    "enabled": False,
                    "ext_authz": {"enabled": False, "gateway": {"create": False}},
                },
                "postgresql": {"enabled": False},
                "redis_cluster": {"enabled": False},
            },
            "--wait",
            "--timeout=" + str(infrastructure.context.timeout_seconds) + "s",
        )

    @staticmethod
    def load_trust(infrastructure):
        infrastructure.kubectl(
            "wait",
            "--for=condition=Ready",
            "certificates",
            "--all",
            "--timeout=" + str(infrastructure.context.timeout_seconds) + "s",
        )

        def certificate(name):
            encoded = infrastructure.kubectl(
                "get", "secret", name, "-o", "jsonpath={.data.tls\\.crt}"
            )
            return base64.b64decode(encoded)

        directory = infrastructure._transport_tls().ca_file.parent
        ca = directory / "kubernetes-ca.pem"
        ca.write_bytes(certificate("authguard-ca"))
        gateway = x509.load_pem_x509_certificate(certificate("authguard-gateway-tls"))
        public = gateway.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        infrastructure.context.state["tls_ca_file"] = ca
        infrastructure.context.state["tls_spki"] = base64.b64encode(
            hashlib.sha256(public).digest()
        ).decode()
        infrastructure.details.append(
            "cert-manager issued a common CA and independent Gateway/AuthN/AuthZ/Web/business server identities; only public CA material is exported to clients"
        )
