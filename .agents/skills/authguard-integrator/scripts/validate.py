#!/usr/bin/env python3
"""Validate an AuthGuard business service Helm Chart integration without changing it."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

import yaml


ALLOWED_SUFFIXES = {".css", ".svg", ".png", ".webp", ".woff", ".woff2"}
MAX_CONFIG_MAP_BYTES = 900 * 1024
AUTHGUARD_OCI_REFERENCE = "oci://ghcr.io/wl4g/authguard-charts"
SERVER_GATE = "authguard.server.enabled"
INTEGRATION_GATE = "authguard.integration.enabled"
MODES = {
    "standalone": (False, False),
    "bundled-iam": (True, True),
    "shared-iam": (False, True),
}
SERVER_SOURCE = re.compile(r"(?m)^# Source: [^/]+/charts/authguard/charts/server/")
THEME_LABEL = "app.kubernetes.io/component: authguard-login-theme"


class ValidationError(RuntimeError):
    """A business service Helm Chart violates the AuthGuard integration contract."""


def command(arguments: list[str], *, input_text: str | None = None) -> str:
    completed = subprocess.run(
        arguments,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        input=input_text,
    )
    if completed.returncode != 0:
        raise ValidationError(
            f"command failed ({completed.returncode}): {' '.join(arguments)}\n"
            f"{completed.stderr or completed.stdout}"
        )
    return completed.stdout


def read_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValidationError(f"{path} must contain a YAML mapping")
    return data


def latest_stable_version() -> str:
    metadata = command(
        ["helm", "show", "chart", AUTHGUARD_OCI_REFERENCE, "--version", ">=0.0.0"]
    )
    match = re.search(r"(?m)^version:\s*['\"]?([^'\"\s]+)['\"]?\s*$", metadata)
    if match is None:
        raise ValidationError("GHCR AuthGuard Chart metadata does not declare a version")
    return match.group(1)


def validate_lock(path: Path, dependency: dict) -> None:
    lock = read_yaml(path)
    pin = {key: dependency[key] for key in ("name", "repository", "version")}
    if pin not in lock.get("dependencies", []) or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", lock.get("digest", "")
    ):
        raise ValidationError(f"{path} does not lock {pin['name']} at {pin['version']}")


def validate_dependency(chart: Path, wrapper: dict | None, allow_local: bool) -> str:
    if not wrapper or wrapper.get("condition") != SERVER_GATE:
        raise ValidationError(f"the authguard wrapper dependency must be gated by {SERVER_GATE}")
    repository = wrapper.get("repository", "")
    if not repository.startswith("file://"):
        raise ValidationError("the authguard wrapper must use a local file:// repository")

    source = (chart / repository.removeprefix("file://")).resolve()
    wrapper_chart = read_yaml(source / "Chart.yaml")
    dependencies = wrapper_chart.get("dependencies", [])
    if (
        len(dependencies) != 1
        or dependencies[0].get("name") != "authguard-charts"
        or dependencies[0].get("alias") != "server"
        or wrapper_chart.get("version") != wrapper.get("version")
    ):
        raise ValidationError("the wrapper must pin a single authguard-charts dependency aliased as server")
    upstream = dependencies[0]
    version = upstream.get("version", "")
    if not re.fullmatch(r"v?\d+\.\d+\.\d+(?:\+[0-9A-Za-z.-]+)?", version):
        raise ValidationError("AuthGuard dependency must pin one exact stable release")
    upstream_repository = upstream.get("repository", "")
    if upstream_repository == "oci://ghcr.io/wl4g":
        latest = latest_stable_version()
        if version != latest:
            raise ValidationError(f"AuthGuard {version} is pinned, but GHCR latest stable is {latest}")
    elif not (allow_local and upstream_repository.startswith("file://")):
        raise ValidationError("AuthGuard dependency must come from oci://ghcr.io/wl4g")

    validate_lock(source / "Chart.lock", upstream)
    validate_lock(chart / "Chart.lock", wrapper)
    for root, name, pinned_version in (
        (source, "authguard-charts", version),
        (chart, "authguard", wrapper["version"]),
    ):
        archive = root / "charts" / f"{name}-{pinned_version}.tgz"
        if set((root / "charts").glob(f"{name}-*.tgz")) != {archive}:
            raise ValidationError(f"{root}/charts must contain exactly one {archive.name}")
        with tarfile.open(archive) as package:
            metadata = yaml.safe_load(package.extractfile(f"{name}/Chart.yaml"))
            if metadata.get("version") != pinned_version:
                raise ValidationError(f"{archive.name} does not contain version {pinned_version}")
            if name == "authguard":
                embedded = package.extractfile("authguard/charts/authguard-charts/Chart.yaml")
                if (
                    metadata != wrapper_chart
                    or yaml.safe_load(embedded).get("version") != version
                ):
                    raise ValidationError("the packaged wrapper differs from its dependency pin")
    return version


def validate_application_hosts(application_id: str | None, hosts: list[str]) -> None:
    if bool(application_id) != bool(hosts):
        raise ValidationError(
            "--application-id and at least one --application-host must be provided together"
        )
    domain = re.compile(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    )
    for host in hosts:
        if host != host.lower() or domain.fullmatch(host) is None:
            raise ValidationError(
                f"Application host must be an exact lower-case DNS name: {host!r}"
            )


def validate_assets(theme_dir: Path, application_id: str | None) -> list[Path]:
    if theme_dir.is_symlink() or not theme_dir.is_dir():
        raise ValidationError(f"theme directory does not exist: {theme_dir}")
    assets = sorted(path for path in theme_dir.rglob("*") if path.is_file())
    if not assets:
        raise ValidationError(f"theme directory is empty: {theme_dir}")
    if any(path.is_symlink() for path in theme_dir.rglob("*")):
        raise ValidationError("theme directory must not contain symbolic links")
    invalid = [path for path in assets if path.suffix.lower() not in ALLOWED_SUFFIXES]
    if invalid:
        raise ValidationError(f"unsupported theme assets: {invalid}")
    if sum(path.stat().st_size for path in assets) > MAX_CONFIG_MAP_BYTES:
        raise ValidationError("theme assets exceed the 900 KiB ConfigMap safety budget")
    basenames = [path.name for path in assets]
    if len(basenames) != len(set(basenames)):
        raise ValidationError(
            "theme asset basenames must be unique because ConfigMap keys are flat"
        )

    css_files = [path for path in assets if path.suffix.lower() == ".css"]
    if not css_files:
        raise ValidationError("theme requires at least one CSS file")
    for path in css_files:
        source = path.read_text(encoding="utf-8")
        lowered = source.lower()
        if (
            "@import" in lowered
            or "javascript:" in lowered
            or "expression(" in lowered
            or re.search(r"url\(\s*['\"]?\s*(?:https?:)?//", lowered)
        ):
            raise ValidationError(
                f"theme CSS must be self-contained and non-executable: {path}"
            )
        if application_id and not re.search(
            rf"data-application-theme\s*=\s*(['\"]){re.escape(application_id)}\1",
            source,
        ):
            raise ValidationError(
                f"theme CSS is not scoped to application {application_id!r}: {path}"
            )
    for path in (path for path in assets if path.suffix.lower() == ".svg"):
        lowered = path.read_text(encoding="utf-8").lower()
        if (
            any(
                token in lowered
                for token in ("<script", "javascript:", "<foreignobject")
            )
            or re.search(r"\bon[a-z]+\s*=", lowered)
            or re.search(r"(?:href|xlink:href)\s*=\s*(['\"])\s*(?:https?:|//)", lowered)
        ):
            raise ValidationError(f"SVG contains executable or remote content: {path}")
    return assets


def render(
    chart: Path,
    release: str,
    helm_values: list[str],
    *,
    namespace: str | None = None,
) -> str:
    arguments = ["helm", "template", release, str(chart)]
    if namespace:
        arguments.extend(("--namespace", namespace))
    return command(arguments + helm_values)


def topology_values(server: bool, integration: bool) -> list[str]:
    return [
        "--set", f"{SERVER_GATE}={str(server).lower()}",
        "--set", f"{INTEGRATION_GATE}={str(integration).lower()}",
    ]


def certificate_manifests(rendered: str) -> str:
    """Select declarative PKI without applying workload or credential resources."""
    selected = []
    for document in re.split(r"(?m)^---\s*$", rendered):
        if re.search(
            r"(?m)^apiVersion:\s*cert-manager\.io/v1\s*$", document
        ) and re.search(
            r"(?m)^kind:\s*(?:Certificate|Issuer|ClusterIssuer)\s*$", document
        ):
            selected.append(document.strip())
    return "\n---\n".join(selected)


def prepare_certificates(
    rendered: str, release: str, namespace: str, timeout: str, kubectl: list[str]
) -> str:
    manifests = certificate_manifests(rendered)
    if not manifests:
        return ""
    command(kubectl + ["get", "crd", "certificates.cert-manager.io"])
    namespace_manifest = command(
        kubectl + ["create", "namespace", namespace, "--dry-run=client", "-o", "yaml"]
    )
    command(kubectl + ["apply", "-f", "-"], input_text=namespace_manifest)
    command(
        kubectl + ["apply", "--namespace", namespace, "-f", "-"], input_text=manifests
    )
    if re.search(r"(?m)^kind:\s*Certificate\s*$", manifests):
        command(
            kubectl + [
                "wait",
                "--namespace",
                namespace,
                "--for=condition=Ready",
                "certificates",
                "-l",
                "app.kubernetes.io/instance=" + release,
                "--timeout=" + timeout,
            ]
        )
    return manifests


def deploy(
    chart: Path,
    release: str,
    namespace: str,
    timeout: str,
    helm_values: list[str],
    context: str,
    cleanup: bool,
) -> None:
    helm = ["helm", "--kube-context", context]
    kubectl = ["kubectl", "--context", context]
    arguments = helm + [
        "upgrade",
        "--install",
        release,
        str(chart),
        "--namespace",
        namespace,
        "--create-namespace",
        "--atomic",
        "--wait",
        "--timeout",
        timeout,
    ]

    installed = False
    prepared = ""
    try:
        rendered = render(
            chart, release, helm_values, namespace=namespace
        )
        prepared = certificate_manifests(rendered)
        prepare_certificates(rendered, release, namespace, timeout, kubectl)
        command(arguments + helm_values)
        installed = True
        try:
            status = json.loads(
                command(
                    helm + [
                        "status",
                        release,
                        "--namespace",
                        namespace,
                        "--output",
                        "json",
                    ]
                )
            )
        except json.JSONDecodeError as error:
            raise ValidationError("Helm status did not return valid JSON") from error
        if status.get("info", {}).get("status") != "deployed":
            raise ValidationError(
                "deployment smoke test did not reach Helm deployed status"
            )
    finally:
        if cleanup and installed:
            command(helm + ["uninstall", release, "--namespace", namespace, "--wait"])
        elif cleanup and prepared:
            command(
                kubectl + [
                    "delete",
                    "--namespace",
                    namespace,
                    "--ignore-not-found",
                    "-f",
                    "-",
                ],
                input_text=prepared,
            )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate standalone, bundled IAM, or shared IAM deployment values."
    )
    parser.add_argument(
        "--chart", type=Path, required=True, help="Business service Helm Chart root"
    )
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--release", default="authguard-integration-check")
    parser.add_argument("--application-id")
    parser.add_argument(
        "--application-host",
        action="append",
        default=[],
        help="Developer-provided business service DNS host; repeat for additional hosts",
    )
    parser.add_argument(
        "--allow-local-repository",
        action="store_true",
        help="Allow a file:// AuthGuard dependency only for repository-local Chart development",
    )
    parser.add_argument(
        "--deploy-release",
        help="Explicit Helm release for an authorized deployment smoke test",
    )
    parser.add_argument(
        "--deploy-namespace",
        help="Explicit Kubernetes namespace for an authorized deployment smoke test",
    )
    parser.add_argument("--deploy-context", help="Explicit Kubernetes context for the test release")
    parser.add_argument("--deploy-timeout", default="10m")
    parser.add_argument(
        "--cleanup-deployment",
        action="store_true",
        help="Uninstall the smoke-test release after a successful deployment",
    )
    parser.add_argument("--values", action="append", default=[], type=Path)
    parser.add_argument(
        "--set",
        action="append",
        default=[],
        dest="set_values",
        help="Additional Helm key=value used for every render; repeat as needed",
    )
    return parser.parse_args()


def validate_tls_routes(rendered: str) -> None:
    """Application routes bind HTTPS; HTTP parents may only redirect to HTTPS."""
    documents = re.split(r"(?m)^---\s*$", rendered)
    for document in documents:
        if not re.search(r"(?m)^kind: HTTPRoute\s*$", document):
            continue
        parents = re.search(r"(?ms)^  parentRefs:(.*?)(?=^  \S|\Z)", document)
        if parents is None:
            raise ValidationError("HTTPRoute must explicitly select its HTTPS listener")
        block = parents.group(1)
        names = re.findall(r"\bname\s*:", block)
        sections = re.findall(r"\bsectionName\s*:\s*['\"]?([\w-]+)", block)
        if len(names) != len(sections) or not names:
            raise ValidationError("every HTTPRoute parent must select its listener")
        if all(section == "https" for section in sections):
            continue
        if (
            not all(section == "http" for section in sections)
            or "backendRefs:" in document
        ):
            raise ValidationError(
                "HTTP listeners cannot forward application API requests"
            )
        for pattern in (
            r"type:\s*RequestRedirect\b",
            r"scheme:\s*https\b",
            r"statusCode:\s*308\b",
        ):
            if not re.search(pattern, document):
                raise ValidationError("HTTP routes must only issue 308 HTTPS redirects")


def validate_application(rendered: str, application_id: str, hosts: list[str]) -> None:
    for document in yaml.safe_load_all(rendered):
        if not document or document.get("kind") != "ConfigMap":
            continue
        runtime = document.get("data", {}).get("authguard.yaml")
        if runtime:
            application = yaml.safe_load(runtime).get("backend-apps", {}).get(application_id)
            if application and set(hosts).issubset(application.get("hosts", [])):
                return
    raise ValidationError(
        f"rendered AuthGuard runtime lacks Application {application_id!r} with hosts {hosts}"
    )


def validate_render(rendered: str, *, server: bool, integration: bool) -> None:
    if bool(SERVER_SOURCE.search(rendered)) != server:
        raise ValidationError(f"AuthGuard server resources do not match {SERVER_GATE}={server}")
    if not server and THEME_LABEL in rendered:
        raise ValidationError("AuthGuard theme ConfigMap rendered with the server gate off")
    if not integration:
        for manifest in re.split(r"(?m)^---\s*$", rendered):
            if SERVER_SOURCE.search(manifest):
                continue
            document = yaml.safe_load(manifest)
            if document and document.get("kind") == "HTTPRoute":
                labels = document.get("metadata", {}).get("labels") or {}
                if str(labels.get("authguard.io/protected")).lower() == "true":
                    raise ValidationError("protected business route rendered with integration disabled")


def main() -> int:
    args = parse_args()
    validate_application_hosts(args.application_id, args.application_host)
    deployment = (args.deploy_release, args.deploy_namespace, args.deploy_context)
    if any(deployment) and not all(deployment):
        raise ValidationError("supply --deploy-release, --deploy-namespace and --deploy-context together")
    if args.cleanup_deployment and not args.deploy_release:
        raise ValidationError("--cleanup-deployment requires deployment arguments")

    chart = args.chart.resolve()
    values = read_yaml(chart / "values.yaml")
    authguard = values.get("authguard", {})
    if (
        "authguard-middleware" in values
        or not isinstance(authguard, dict)
        or set(authguard) != {"server", "integration"}
    ):
        raise ValidationError("business values must use only authguard.server and authguard.integration")
    if any(
        not isinstance(section, dict) or section.get("enabled") is not False
        for section in authguard.values()
    ):
        raise ValidationError("both AuthGuard gates must default to false in values.yaml")

    dependencies = read_yaml(chart / "Chart.yaml").get("dependencies", [])
    if any(dependency.get("name") == "authguard-charts" for dependency in dependencies):
        raise ValidationError("AuthGuard server must be packaged through the authguard wrapper")
    server, integration = MODES[args.mode]
    version = None
    if server:
        wrapper = next((dep for dep in dependencies if dep.get("name") == "authguard"), None)
        version = validate_dependency(chart, wrapper, args.allow_local_repository)

    helm_values = []
    for path in args.values:
        helm_values.extend(("--values", str(path)))
    for value in args.set_values:
        helm_values.extend(("--set", value))

    helm_values.extend(topology_values(server, integration))
    command(["helm", "lint", str(chart)] + helm_values)
    rendered = render(chart, args.release, helm_values)
    validate_render(rendered, server=server, integration=integration)
    if server:
        validate_tls_routes(rendered)
        if args.application_id:
            validate_application(rendered, args.application_id, args.application_host)
        theme_dir = chart / "files/authguard-theme"
        if theme_dir.exists() or (chart / "templates/authguard-theme.yaml").exists():
            assets = validate_assets(theme_dir, args.application_id)
            if THEME_LABEL not in rendered or any(
                not re.search(rf"(?m)^  {re.escape(path.name)}:", rendered) for path in assets
            ):
                raise ValidationError("bundled theme ConfigMap lacks its assets")
            mount = "/usr/share/nginx/html/assets/themes/custom"
            if rendered.count(mount) != 1:
                raise ValidationError("custom theme must be mounted exactly once, in AuthGuard Web")
        if "theme-pack-installer" in rendered:
            raise ValidationError("obsolete theme image/init-container delivery is present")

    if args.deploy_release:
        deploy(
            chart, args.deploy_release, args.deploy_namespace, args.deploy_timeout,
            helm_values, args.deploy_context, args.cleanup_deployment,
        )
        print(f"Helm deployed {args.deploy_release} in {args.deploy_namespace}")

    version_detail = f" with AuthGuard {version}" if version else ""
    print(f"PASS: {chart} rendered in {args.mode} mode{version_detail}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, KeyError, tarfile.TarError, yaml.YAMLError, ValidationError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
