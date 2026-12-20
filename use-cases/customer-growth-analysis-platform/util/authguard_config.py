"""Temporarily roll role-owned runtime configuration and restore exact fixture state."""

from contextlib import contextmanager
import json
import time

import yaml

from util.constant import E2EOtherDefinitions


class E2EAuthguardConfig:
    """Role-specific fault fixtures shared by registration and policy_manifest scenarios."""

    @classmethod
    @contextmanager
    def temporary(
        cls, case, updates, *, files=None, policy_manifest=None, roles=("authz",)
    ):
        infrastructure = case.infrastructure
        files = files or {}
        deployments = {
            "authn": case.authguard_authn_service,
            "authz": case.authguard_authz_service,
        }
        policy_manifest_configmap = case.authguard_release + "-policy-manifest"
        if case.context.deployer == "docker":
            root = infrastructure.runtime_dir
            original = (root / "authguard.yaml").read_text()
            originals = {
                name: (root / name).read_text() if (root / name).exists() else None
                for name in files
            }
            original_policy_manifest = (
                (root / "authguard-authz.v1.policy.yaml").read_text()
                if policy_manifest is not None and (root / "authguard-authz.v1.policy.yaml").exists()
                else None
            )
            specs = {}
        else:
            name = case.authguard_release + "-config"
            data = json.loads(
                infrastructure.kubectl(
                    "get", "configmap", name, "-n", case.namespace, "-o", "json"
                ).output
            )["data"]
            original = data["authguard.yaml"]
            originals = {name: data.get(name) for name in files}
            original_policy_manifest = None
            if policy_manifest is not None:
                original_policy_manifest = json.loads(
                    infrastructure.kubectl(
                        "get",
                        "configmap",
                        policy_manifest_configmap,
                        "-n",
                        case.namespace,
                        "-o",
                        "json",
                    ).output
                )["data"]["authguard-authz.v1.policy.yaml"]
            specs = {}
            for role in roles:
                deployment = deployments[role]
                specs[deployment] = json.loads(
                    infrastructure.kubectl(
                        "get",
                        "deployment",
                        deployment,
                        "-n",
                        case.namespace,
                        "-o",
                        "json",
                    ).output
                )["spec"]
        config = yaml.safe_load(original)
        E2EOtherDefinitions.merge(config, updates)

        def install(text, assets, policy_manifest_text=None):
            if case.context.deployer == "docker":
                (root / "authguard.yaml").write_text(text)
                for name, value in assets.items():
                    path = root / name
                    if value is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_text(value)
                if policy_manifest_text is not None:
                    (root / "authguard-authz.v1.policy.yaml").write_text(policy_manifest_text)
                infrastructure._compose("restart", *roles)
                for role in roles:
                    infrastructure._wait_for_http(
                        role, infrastructure.management_port, "/readyz"
                    )
            else:
                patch = json.dumps({"data": {"authguard.yaml": text, **assets}})
                infrastructure.kubectl(
                    "patch",
                    "configmap",
                    case.authguard_release + "-config",
                    "-n",
                    case.namespace,
                    "--type=merge",
                    "-p",
                    patch,
                )
                if policy_manifest_text is not None:
                    infrastructure.kubectl(
                        "patch",
                        "configmap",
                        policy_manifest_configmap,
                        "-n",
                        case.namespace,
                        "--type=merge",
                        "-p",
                        json.dumps(
                            {"data": {"authguard-authz.v1.policy.yaml": policy_manifest_text}}
                        ),
                    )
                for role in roles:
                    deployment = deployments[role]
                    pods = infrastructure._deployment_pods(deployment)
                    infrastructure.kubectl(
                        "rollout",
                        "restart",
                        "deployment/" + deployment,
                        "-n",
                        case.namespace,
                    )
                    if pods:
                        infrastructure.kubectl(
                            "delete",
                            "pod",
                            *pods,
                            "-n",
                            case.namespace,
                            "--grace-period=1",
                            "--wait=true",
                        )
                    infrastructure.wait_for_deployment(deployment)

            # Process readiness can precede the gateway's upstream health check.
            probes = []
            if "authn" in roles:
                probes.append(("/.well-known/authn.json", {}))
            if "authz" in roles:
                probes.append((
                    "/auth/management/api/v1/status",
                    {"Authorization": "Bearer " + E2EOtherDefinitions.AUTHGUARD_API_TOKEN},
                ))
            for path, headers in probes:
                with case._forward_service(case._envoy_proxy_service(), 8082) as port:
                    deadline = time.monotonic() + 120
                    while time.monotonic() < deadline:
                        try:
                            status, _ = case._http(
                                port,
                                E2EOtherDefinitions.AUTHN_HOST,
                                path,
                                headers=headers,
                            )
                            if status == 200:
                                break
                        except OSError:
                            pass
                        time.sleep(0.2)
                    else:
                        raise RuntimeError(f"Gateway did not recover {path}")

        try:
            # A fault fixture fits the same single-replica resource envelope as production.
            for deployment in specs:
                pod = specs[deployment]["template"]["spec"]
                aliases = pod.get("hostAliases", [])
                if "gateway_cluster_ip" in case.context.state and not any(
                    E2EOtherDefinitions.AUTHN_HOST in alias["hostnames"]
                    for alias in aliases
                ):
                    aliases = aliases + [
                        {
                            "ip": case.context.state["gateway_cluster_ip"],
                            "hostnames": [E2EOtherDefinitions.AUTHN_HOST],
                        }
                    ]
                patch = {
                    "spec": {
                        "strategy": {"type": "Recreate", "rollingUpdate": None},
                        "template": {"spec": {"hostAliases": aliases}},
                    }
                }
                infrastructure.kubectl(
                    "patch",
                    "deployment",
                    deployment,
                    "-n",
                    case.namespace,
                    "--type=merge",
                    "-p",
                    json.dumps(patch),
                )
            install(yaml.safe_dump(config, sort_keys=False), files, policy_manifest)
            yield
        finally:
            try:
                install(original, originals, original_policy_manifest)
            finally:
                for deployment, spec in specs.items():
                    original_aliases = spec["template"]["spec"].get("hostAliases")
                    current = json.loads(
                        infrastructure.kubectl(
                            "get",
                            "deployment",
                            deployment,
                            "-n",
                            case.namespace,
                            "-o",
                            "json",
                        ).output
                    )["spec"]["template"]["spec"].get("hostAliases")
                    if current != original_aliases:
                        pods = infrastructure._deployment_pods(deployment)
                        patch = {
                            "spec": {
                                "template": {"spec": {"hostAliases": original_aliases}}
                            }
                        }
                        infrastructure.kubectl(
                            "patch",
                            "deployment",
                            deployment,
                            "-n",
                            case.namespace,
                            "--type=merge",
                            "-p",
                            json.dumps(patch),
                        )
                        if pods:
                            infrastructure.kubectl(
                                "delete",
                                "pod",
                                *pods,
                                "-n",
                                case.namespace,
                                "--grace-period=1",
                                "--wait=true",
                            )
                        infrastructure.wait_for_deployment(deployment)
                    patch = {"spec": {"strategy": spec["strategy"]}}
                    infrastructure.kubectl(
                        "patch",
                        "deployment",
                        deployment,
                        "-n",
                        case.namespace,
                        "--type=merge",
                        "-p",
                        json.dumps(patch),
                    )
