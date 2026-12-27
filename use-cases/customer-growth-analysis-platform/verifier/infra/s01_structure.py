"""Verify that the use case has one cohesive root and five independent projects."""

from __future__ import annotations
from util.images import E2EImagesDefinitions
from util.constant import E2EOtherDefinitions
from util.process import E2EProcessHelper
from pathlib import Path
import sys
import tempfile
import ast
import importlib
import tarfile
import tomllib
import yaml
import time
import json
import hashlib
import base64
import re
import xml.etree.ElementTree as ET
from verifier.context import VerificationContext, VerificationResult, BaseVerifier

REQUIRED_PATHS = {
    "mock-biz-growth-job-service-golang": (
        "pkg/authorization",
        "pkg/controller",
        "pkg/dto",
        "pkg/entity",
        "pkg/repository",
        "pkg/service",
        "pkg/telemetry/telemetry.go",
    ),
    "mock-biz-growth-job-service-rust": (
        "src/authorization",
        "src/config.rs",
        "src/controller",
        "src/dto",
        "src/entity",
        "src/repository",
        "src/server.rs",
        "src/service",
    ),
    "mock-biz-growth-job-service-python": (
        "app/authorization",
        "app/controller",
        "app/dto",
        "app/entity",
        "app/repository",
        "app/service",
        "app/telemetry.py",
    ),
    "mock-biz-growth-job-service-java": (
        "src/main/java/com/authguard/usecases/authorization",
        "src/main/java/com/authguard/usecases/config",
        "src/main/java/com/authguard/usecases/controller",
        "src/main/java/com/authguard/usecases/dto",
        "src/main/java/com/authguard/usecases/entity",
        "src/main/java/com/authguard/usecases/repository",
        "src/main/java/com/authguard/usecases/service",
    ),
}
SUPPORT_PROJECTS = {
    "grafana",
    "mailpit",
    "mock-biz-gateway-service",
    "anvil",
    "solana",
    "keycloak",
    "ldap",
    "mock-external-idp-service",
    "mock-notification-service",
    "prometheus",
}
AUTHGUARD_REQUIRED_PATHS = (
    "src/common/src/route/management.rs",
    "src/common/src/utils/policy_urn.rs",
    "src/common/src/apm/pprof.rs",
    "src/common/src/apm/telemetry.rs",
    "src/common/src/apm/metrics.rs",
    "src/common/src/storage/base_sqlite.rs",
    "src/common/src/storage/base_postgres.rs",
    "src/common/src/storage/authn/credential_sqlite.rs",
    "src/common/src/storage/authn/credential_postgres.rs",
    "src/common/src/storage/migration/postgres.rs",
    "src/common/src/storage/migration/sqlite.rs",
    "src/common/src/storage/authn/principal_sqlite.rs",
    "src/common/src/storage/authn/principal_postgres.rs",
    "src/common/src/storage/authz/principal_sqlite.rs",
    "src/common/src/storage/authz/principal_postgres.rs",
    "src/common/src/utils/shutdown.rs",
    "src/common/src/storage/authz/role_sqlite.rs",
    "src/common/src/storage/authz/role_postgres.rs",
    "src/common/src/config/constants.rs",
    "src/common/src/config/config.rs",
    "src/common/src/model/principal.rs",
    "src/common/src/model/identity.rs",
    "src/common/src/model/role.rs",
    "src/common/src/model/policy.rs",
    "src/common/src/principal/custom.rs",
    "src/cmd/src/main.rs",
    "src/authn/src/server.rs",
    "src/authn/src/router/federation/oauth2.rs",
    "src/authn/src/router/appresolver.rs",
    "src/authn/src/router/standalone/oidc.rs",
    "src/authn/src/router/standalone/password.rs",
    "src/authn/src/router/standalone/mobile.rs",
    "src/authn/src/router/standalone/webauthn.rs",
    "src/authn/src/router/standalone/wallet.rs",
    "src/authn/src/router/federation/oidc.rs",
    "src/authn/src/router/federation/ldap.rs",
    "src/authn/src/handler/standalone/oidc/oidc.rs",
    "src/authn/src/handler/federation/ldap.rs",
    "src/authn/src/handler/meta.rs",
    "src/authn/src/provider/principal.rs",
    "src/authn/src/handler/standalone/oidc/issuer.rs",
    "src/authn/src/provider/ldap/mod.rs",
    "src/authn/src/handler/federation/oauth2.rs",
    "src/authn/src/handler/standalone/password/mod.rs",
    "src/authn/src/handler/standalone/password/password.rs",
    "src/authn/src/handler/standalone/mobile.rs",
    "src/authn/src/handler/standalone/webauthn.rs",
    "src/authn/src/handler/standalone/wallet.rs",
    "src/authn/src/provider/mod.rs",
    "src/authn/src/provider/normalization.rs",
    "src/authn/src/provider/mobile.rs",
    "src/authn/src/provider/oauth2/oauth2.rs",
    "src/authn/src/provider/password/mod.rs",
    "src/authn/src/provider/password/totp.rs",
    "src/authn/src/provider/webauthn/mod.rs",
    "src/authn/src/provider/wallet/caip.rs",
    "src/authn/src/provider/wallet/evm.rs",
    "src/authn/src/provider/wallet/bitcoin.rs",
    "src/authn/src/provider/oauth2/github.rs",
    "src/authn/src/provider/oauth2/google.rs",
    "src/authn/src/provider/oidc/mod.rs",
    "src/authn/src/provider/oauth2/qq.rs",
    "src/authn/src/provider/oauth2/wechat.rs",
    "src/authz/src/server.rs",
    "src/authz/src/router/authorization.rs",
    "src/authz/src/router/policy.rs",
    "src/authz/src/router/principal.rs",
    "src/authz/src/router/scim.rs",
    "src/authz/src/handler/policy/mod.rs",
    "src/authz/src/handler/policy/policy.rs",
    "src/authz/src/handler/authorization.rs",
    "src/authz/src/handler/principal.rs",
    "src/authz/src/handler/scim.rs",
    "src/authz/src/principal/ldap/mod.rs",
    "src/authz/src/principal/ldap/ldap.rs",
    "src/authz/src/principal/ldap/model.rs",
    "src/authz/tests/principal/ldap/ldap.rs",
    "src/authz/src/principal/keycloak/mod.rs",
    "src/authz/src/principal/keycloak/keycloak.rs",
    "src/authz/src/principal/keycloak/model.rs",
    "src/authz/tests/principal/keycloak/keycloak.rs",
    "src/authz/src/principal/scim/mod.rs",
    "src/authz/src/principal/scim/model.rs",
    "src/authz/src/principal/scim/scim.rs",
    "src/authz/src/principal/scim/discovery.rs",
    "src/authz/tests/principal/scim/mod.rs",
    "use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm/Chart.lock",
    "use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm/charts/authguard-charts-0.1.0.tgz",
    "use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm/templates/authguard-theme.yaml",
    "use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm/files/authguard-theme/customer-growth.svg",
    "use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm/files/authguard-theme/customer-growth.css",
    "deploy/helm/authguard/bootstrap/authguard-authn.env.example",
    "deploy/helm/authguard/bootstrap/authguard-authz.env.example",
    "deploy/helm/authguard/bootstrap/secret-setup.sh",
    "deploy/docker/authn.env.example",
    "deploy/docker/authz.env.example",
    ".agents/skills/authguard-integrator/SKILL.md",
    ".agents/skills/authguard-integrator/agents/openai.yaml",
    ".agents/skills/authguard-integrator/scripts/validate.py",
    ".agents/skills/authguard-integrator/references/contract.md",
    ".agents/skills/authguard-integrator/assets/authguard-theme.yaml",
    ".agents/skills/authguard-integrator/assets/theme.css",
)
AUTHN_ROLE_TYPES = {
    "server.rs": "AuthnServer",
    "router/mod.rs": "AuthnRoutes",
    "router/standalone/oidc.rs": "OidcStandaloneRouter",
    "router/standalone/password.rs": "PasswordStandaloneRouter",
    "router/standalone/mobile.rs": "MobileStandaloneRouter",
    "router/standalone/wallet.rs": "WalletStandaloneRouter",
    "router/standalone/webauthn.rs": "WebauthnStandaloneRouter",
    "router/federation/ldap.rs": "LdapFederationRouter",
    "router/federation/oauth2.rs": "OAuth2LikeFederationRouter",
    "router/federation/oidc.rs": "OidcFederationRouter",
    "router/federation/saml2.rs": "Saml2FederationRouter",
    "handler/standalone/oidc/oidc.rs": "OidcStandaloneHandler",
    "handler/standalone/password/password.rs": "PasswordStandaloneHandler",
    "handler/standalone/mobile.rs": "MobileLinkHandler",
    "handler/standalone/wallet.rs": "WalletStandaloneHandler",
    "handler/standalone/webauthn.rs": "WebauthnStandaloneHandler",
    "handler/federation/ldap.rs": "LdapFederationHandler",
    "handler/federation/oauth2.rs": "OAuth2LikeFederationHandler",
    "handler/federation/oidc.rs": "OidcFederationHandler",
    "handler/federation/saml2.rs": "Saml2FederationHandler",
}

AUTHGUARD_FORBIDDEN_PATHS = (
    "src/authn/src/route",
    "src/authz/src/route",
    "src/authn/src/provider/transport.rs",
    "src/authn/src/provider/base",
    "src/authn/src/provider/standalone",
    "src/authn/src/provider/password.rs",
    "src/authn/src/provider/totp.rs",
    "src/authn/src/provider/oidc.rs",
    "src/authn/src/provider/saml.rs",
    "src/authn/src/provider/ldap.rs",
    "src/authn/src/provider/github.rs",
    "src/authn/src/provider/google.rs",
    "src/authn/src/provider/qq.rs",
    "src/authn/src/provider/wechat.rs",
    "src/authn/src/handler/standalone/oidc.rs",
    "src/authn/src/handler/standalone/password.rs",
    "src/authn/src/router/standalone/password",
    "src/common/src/access",
    "src/common/src/security",
    "src/common/src/model/authn",
    "src/common/src/model/authz",
    "src/common/src/storage/database",
    "src/common/src/storage/entity",
    "src/common/src/storage/repository",
    "src/common/src/storage/sqlite.rs",
    "src/common/src/storage/postgres.rs",
    "src/authn/src/account",
    "src/authn/src/apm",
    "src/authn/src/config",
    "src/authn/src/main.rs",
    "src/authn/src/standalone",
    "src/authn/src/wallet",
    "src/authn/src/handler/account_linking.rs",
    "src/authn/src/handler/authentication.rs",
    "src/authn/src/authentication",
    "src/authn/src/principal",
    "src/authz/src/apm",
    "src/authz/src/config",
    "src/authz/src/model",
    "src/authz/src/utils",
    "src/authz/src/main.rs",
    "src/authz/src/handler/envoy_authz.rs",
    "src/authz/src/handler/management.rs",
    "src/authz/src/router/scim",
    "src/authz/src/principal/custom.rs",
    "src/authz/src/principal/resign.rs",
    "web/public/assets/branding/customer-growth.svg",
    "web/public/assets/themes/customer-growth/theme.css",
    "deploy/helm/authguard/theme-packs/customer-growth",
    "use-cases/customer-growth-analysis-platform/deploy/mocksvc-service",
    "use-cases/customer-growth-analysis-platform/deploy/scim-sync-agent-service",
    "use-cases/customer-growth-analysis-platform/deploy/customer-growth-theme-pack",
)
REAL_E2E_VERIFIERS = (
    "infra/s00_infrastructure.py",
    "authn/standalone/s04_oidc_login.py",
    "authn/standalone/s07_saml2_login.py",
    "authz/s30_principal_preauthorization.py",
    "authz/s31_gateway_authorization.py",
    "web/s40_authguard_ui.py",
    "web/s41_hosted_login.py",
    "otel/s50_metrics.py",
    "otel/s51_tracing.py",
    "otel/s52_logs.py",
    "otel/s53_grafana.py",
)
AUTHN_PROTOCOL_VERIFIERS = tuple(
    module.removeprefix("verifier.").replace(".", "/") + ".py"
    for _, module in E2EOtherDefinitions.SCENARIOS.values()
    if module.startswith("verifier.authn.")
)
KUBERNETES_FORBIDDEN_METHODS = (
    "verify_principal_preauthorization",
    "verify_authentication",
    "verify_gateway_authorization",
    "_verify_metrics",
    "_verify_trace_inventory",
    "_verify_observability_logs",
    "_verify_postgresql_schema_isolation",
    "_http",
    "_api_http",
    "_expect_status",
    "_expect_job_ids",
)
E2E_NAMESPACE = "e2e-authguard-system"
E2E_SQL_PREFIX = "e2e_authguard_"


class E2ES01StructureVerifier(BaseVerifier):
    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    scenario_id = "01"
    title = "Use-case structure and project boundaries"
    requires_deployer = False

    def verifier(self, context: VerificationContext) -> VerificationResult:
        structure = self.step(
            "inspect source, deployment, and verifier boundaries",
            lambda: E2ES01StructureVerifier._verify(self.context),
        )
        self.details.extend(structure.details)
        if structure.passed and context.deployer == "kubernetes":
            return self.execute(
                lambda: self.step(
                    "render standalone, bundled IAM, and shared IAM through the skill validator",
                    self._verify_skill_topologies,
                )
            )
        return structure

    def _verify_skill_topologies(self) -> None:
        root = E2EOtherDefinitions.PROJECT_ROOT
        skill = root / ".agents/skills/authguard-integrator"
        upstream = root / "deploy/helm/authguard"
        upstream_version = yaml.safe_load((upstream / "Chart.yaml").read_text())["version"]

        def run(*arguments: str, error: str | None = None) -> None:
            result = E2EProcessHelper.run_command(
                arguments, cwd=root, timeout_seconds=self.context.timeout_seconds, stream=False,
            )
            self.commands.append(result)
            if error:
                assert not result.passed and error in result.output, result.output
            else:
                assert result.passed, result.output

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            app = base / "business"
            templates = app / "templates"
            templates.mkdir(parents=True)
            chart = {"apiVersion": "v2", "name": "business", "version": "0.1.0"}
            manifest = app / "Chart.yaml"
            manifest.write_text(yaml.safe_dump(chart))
            (app / "values.yaml").write_text(yaml.safe_dump({"authguard": {
                "server": {"enabled": False}, "integration": {"enabled": False},
            }}))
            route = templates / "route.yaml"
            route_template = """apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: business
  {{- if .Values.authguard.integration.enabled }}
  labels:
    authguard.io/protected: "true"
  annotations:
    fixture.example.test/issuer: {{ required "IAM issuer required" .Values.authguard.integration.issuer | quote }}
  {{- end }}
spec:
  parentRefs:
    - name: gateway
      sectionName: https
"""
            route.write_text(route_template)
            validate = (sys.executable, str(skill / "scripts/validate.py"), "--chart", str(app))
            standalone = (*validate, "--mode", "standalone")
            shared_values = base / "shared-values.yaml"
            shared_values.write_text(yaml.safe_dump({"authguard": {
                "server": {"enabled": False},
                "integration": {"enabled": True, "issuer": "https://iam.example.test"},
            }}))
            shared = (*validate, "--mode", "shared-iam", "--values", str(shared_values))
            run(*shared)
            route.write_text(route_template.replace("if .Values.authguard.integration.enabled", "if true"))
            run(*standalone, "--set", "authguard.integration.issuer=https://iam.example.test",
                error="protected business route rendered")
            route.write_text(route_template)

            wrapper = base / "authguard-server"
            wrapper.mkdir()
            (wrapper / "Chart.yaml").write_text(yaml.safe_dump({
                **chart, "name": "authguard", "type": "application",
                "dependencies": [{
                    "name": "authguard-charts", "alias": "server",
                    "version": upstream_version, "repository": f"file://{upstream}",
                }],
            }))
            manifest.write_text(yaml.safe_dump({
                **chart, "dependencies": [{
                    "name": "authguard", "condition": "authguard.server.enabled",
                    "version": "0.1.0", "repository": "file://../authguard-server",
                }],
            }))
            run("helm", "dependency", "update", str(wrapper))
            run("helm", "dependency", "update", str(app))

            theme_dir = app / "files/authguard-theme"
            theme_dir.mkdir(parents=True)
            (theme_dir / "business.css").write_text(
                (skill / "assets/theme.css").read_text().replace("APPLICATION_ID", "business")
            )
            (templates / "authguard-theme.yaml").write_text(
                (skill / "assets/authguard-theme.yaml").read_text()
            )
            bundled = (*validate, "--mode", "bundled-iam", "--allow-local-repository")
            overrides = base / "bundled-values.yaml"
            overrides.write_text(yaml.safe_dump({
                "global": {"authguard": {"themeConfigMap": "{{ .Release.Name }}-theme"}},
                "authguard": {
                    "server": {
                        "enabled": True,
                        "envoy_gateway": {"enabled": False},
                        "authguard": {"backend-apps": {"business": {"hosts": ["app.example.test"]}}},
                    },
                    "integration": {"enabled": True, "issuer": "https://app.example.test"},
                },
            }))
            application = (*bundled, "--values", str(overrides), "--application-id", "business")
            run(*application, "--application-host", "app.example.test")
            run(*application, "--application-host", "unregistered.example.test",
                error="lacks Application")
            run(*standalone)
            run(*shared)

        self.details.append("Helm validated three modes of the same business Chart using distinct values.")

    @staticmethod
    def _verify_mock_chart_dependencies(errors: list[str]) -> None:
        """Keep one shared library in the gateway and its mock subcharts current."""
        gateway = E2EOtherDefinitions.chart("authguard")
        expected = gateway / "charts/customer-growth-lib-0.1.0.tgz"
        libraries = list(
            E2EOtherDefinitions.DEPLOY_DIR.rglob("customer-growth-lib-*.tgz")
        )
        if libraries != [expected]:
            errors.append(
                "customer-growth-lib must be packaged only in mock-biz-gateway-service/helm/charts"
            )
        dependencies = {
            item.get("alias", item["name"]): item
            for item in yaml.safe_load((gateway / "Chart.yaml").read_text())[
                "dependencies"
            ]
        }
        for component, alias in E2EOtherDefinitions.CHART_ALIASES.items():
            source = E2EOtherDefinitions.chart(component)
            metadata = yaml.safe_load((source / "Chart.yaml").read_text())
            if metadata.get("dependencies") or list((source / "charts").glob("*.tgz")):
                errors.append(
                    f"{source.parent.name}: mock subcharts must use the gateway's library scope"
                )
            dependency = dependencies.get(alias, {})
            if (
                dependency.get("name") != metadata["name"]
                or dependency.get("version") != metadata["version"]
            ):
                errors.append(f"gateway dependency differs from {source.parent.name}")
            archive = (
                gateway / "charts" / f"{metadata['name']}-{metadata['version']}.tgz"
            )
            try:
                with tarfile.open(archive, "r:gz") as chart:
                    for path in (
                        source / "values.yaml",
                        *(source / "templates").rglob("*"),
                    ):
                        if not path.is_file():
                            continue
                        name = f"{metadata['name']}/{path.relative_to(source)}"
                        member = chart.extractfile(name)
                        if member is None or member.read() != path.read_bytes():
                            errors.append(f"gateway mock dependency is stale: {path}")
            except (OSError, KeyError, tarfile.TarError) as error:
                errors.append(
                    f"cannot read gateway mock dependency {archive.name}: {error}"
                )

    @staticmethod
    def _verify_vendored_authguard_chart(errors: list[str]) -> None:
        """Keep the business-chart dependency byte-for-byte aligned with its source Chart."""
        source_chart = E2EOtherDefinitions.PROJECT_ROOT / "deploy/helm/authguard"
        archive = (
            E2EOtherDefinitions.USE_CASE_DIR
            / "deploy/mock-biz-gateway-service/helm/charts/authguard-charts-0.1.0.tgz"
        )
        source_files = (
            source_chart / "values.yaml",
            *(source_chart / "files/manifests").glob("*.yaml"),
            *(source_chart / "templates").rglob("*.yaml"),
            *(source_chart / "templates").rglob("*.tpl"),
        )
        try:
            with tarfile.open(archive, "r:gz") as chart:
                members = set(chart.getnames())
                for source in source_files:
                    member_name = f"authguard-charts/{source.relative_to(source_chart)}"
                    if member_name not in members:
                        errors.append(
                            f"vendored AuthGuard Chart is missing {member_name}"
                        )
                        continue
                    member = chart.extractfile(member_name)
                    if member is None:
                        errors.append(
                            f"vendored AuthGuard Chart is missing {member_name}"
                        )
                    elif member.read() != source.read_bytes():
                        errors.append(
                            f"vendored AuthGuard Chart is stale: {source.relative_to(E2EOtherDefinitions.PROJECT_ROOT)}"
                        )
        except (OSError, tarfile.TarError) as error:
            errors.append(f"cannot read vendored AuthGuard Chart: {error}")

    @staticmethod
    def authguard_verify_maven_cache(authguard_errors: list[str]) -> None:
        """Connect CI cache invalidation and restoration to the actual Java builds."""
        authguard_root = E2EOtherDefinitions.PROJECT_ROOT
        authguard_action_path = ".github/actions/authguard-maven-cache/action.yml"
        authguard_action = yaml.safe_load(
            (authguard_root / authguard_action_path).read_text()
        )
        authguard_steps = authguard_action["runs"]["steps"]
        authguard_cache = authguard_steps[0]["with"]
        authguard_injection = authguard_steps[1]["with"]
        for authguard_pattern in (
            "**/pom.xml",
            authguard_action_path,
            "use-cases/customer-growth-analysis-platform/util/maven/settings.xml",
            "use-cases/customer-growth-analysis-platform/util/images.py",
            "use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-java/Dockerfile",
        ):
            if f"'{authguard_pattern}'" not in authguard_cache["key"]:
                authguard_errors.append(
                    f"Maven cache must invalidate on {authguard_pattern}"
                )
        if "'.github/workflows/" in authguard_cache["key"]:
            authguard_errors.append(
                "CI orchestration changes must not invalidate Maven dependencies"
            )
        if authguard_cache.get("restore-keys"):
            authguard_errors.append(
                "Maven cache must not restore artifacts from an older POM key"
            )
        authguard_map = yaml.safe_load(authguard_injection["cache-map"])
        if (
            set(authguard_map) != {authguard_cache["path"]}
            or authguard_injection["builder"] != "default"
        ):
            authguard_errors.append(
                "CI must restore the cached repository into the default Docker builder"
            )
        authguard_mount = next(iter(authguard_map.values()))
        for authguard_project in ("spring-jdbc", "spring-jpa"):
            authguard_dockerfile = (
                E2EOtherDefinitions.DEPLOY_DIR
                / E2EOtherDefinitions.WORKLOAD_DIRECTORIES[authguard_project]
                / "Dockerfile"
            )
            authguard_mounts = [
                dict(
                    authguard_option.split("=", 1)
                    for authguard_option in authguard_line.split("--mount=")[1]
                    .split()[0]
                    .split(",")
                )
                for authguard_line in authguard_dockerfile.read_text().splitlines()
                if "--mount=type=cache" in authguard_line
            ]
            if not authguard_mounts or any(
                any(
                    authguard_actual.get(authguard_field)
                    != authguard_mount.get(authguard_field)
                    for authguard_field in ("target", "id", "sharing")
                )
                for authguard_actual in authguard_mounts
            ):
                authguard_errors.append(
                    f"{authguard_project}: CI cache must match both Maven build mounts"
                )
        authguard_workflow = yaml.safe_load(
            (authguard_root / ".github/workflows/ci.yml").read_text()
        )
        for authguard_job in ("e2e-kubernetes", "e2e-docker"):
            authguard_uses = [
                authguard_step.get("uses", "")
                for authguard_step in authguard_workflow["jobs"][authguard_job]["steps"]
            ]
            if "./.github/actions/authguard-maven-cache" not in authguard_uses:
                authguard_errors.append(
                    f"{authguard_job}: Maven build cache is missing"
                )
        authguard_warmer = yaml.safe_load(
            (authguard_root / ".github/workflows/authguard-maven-cache.yml").read_text()
        )
        authguard_push = authguard_warmer.get("on", authguard_warmer.get(True, {}))[
            "push"
        ]
        if (
            authguard_push["branches"] != ["main"]
            or "**/pom.xml" not in authguard_push["paths"]
        ):
            authguard_errors.append(
                "Main must warm POM changes so later PRs can access the shared cache"
            )
        authguard_warm_steps = authguard_warmer["jobs"]["authguard_warm_maven"]["steps"]
        if not any(
            authguard_step.get("uses") == "./.github/actions/authguard-maven-cache"
            for authguard_step in authguard_warm_steps
        ):
            authguard_errors.append(
                "Main and PR jobs must use the same Maven cache definition"
            )
        settings = ".github/maven-settings.xml"
        for workflow, jobs in (
            (authguard_workflow, ("build-and-test", "e2e-kubernetes", "e2e-docker")),
            (authguard_warmer, ("authguard_warm_maven",)),
        ):
            if workflow.get("env", {}).get("MAVEN_ARGS") != (
                "--settings ${{ github.workspace }}/" + settings
            ):
                authguard_errors.append(
                    "Native Maven must share the CI Central settings"
                )
            for job in jobs:
                java = next(
                    step["with"]
                    for step in workflow["jobs"][job]["steps"]
                    if step.get("uses") == "actions/setup-java@v4"
                )
                if java.get("cache") != "maven" or set(
                    java.get("cache-dependency-path", "").split()
                ) != {"**/pom.xml", settings}:
                    authguard_errors.append(
                        f"{job}: SDK Maven cache must track POM and settings changes"
                    )
        if not any(
            step.get("run") == "make test-java" for step in authguard_warm_steps
        ):
            authguard_errors.append(
                "Main must populate the SDK's native Maven cache too"
            )
        ns = "{http://maven.apache.org/SETTINGS/1.2.0}"
        mirrors = ET.parse(authguard_root / settings).findall(f"{ns}mirrors/{ns}mirror")
        if (
            len(mirrors) != 1
            or mirrors[0].findtext(f"{ns}mirrorOf") != "central"
            or not mirrors[0].findtext(f"{ns}url", "").startswith("https://")
        ):
            authguard_errors.append(
                "CI must use one HTTPS mirror for Maven Central only"
            )

    @staticmethod
    def _verify_image_sources(errors: list[str]) -> None:
        from unittest.mock import patch
        from urllib import error

        prune = (
            "image",
            "prune",
            "--force",
            "--filter",
            "label=com.wl4g.e2e.project=e2e-authguard-customer-growth",
        )
        for host, context in (("Darwin", ("--context", "colima")), ("Linux", ())):
            with patch.object(E2EImagesDefinitions, "host_system", return_value=host):
                command = E2EImagesDefinitions.dirty_storage_cleanup_command()
            if command != ("docker", *context, *prune):
                errors.append(
                    f"{host}: image cleanup must target only this project's dangling images"
                )

        for environment, source in (
            ({"IS_GFW": "true"}, "aliyun"),
            ({"IS_GFW": "false"}, "global"),
            ({"IN_GFW": "true"}, "aliyun"),
            ({"NON_GFW": "true"}, "global"),
            ({"E2E_IMAGE_NETWORK": "IN_GFW"}, "aliyun"),
            ({"E2E_IMAGE_NETWORK": "NON_GFW"}, "global"),
            ({"IS_GFW": "true", "AUTHGUARD_E2E_IMAGE_SOURCE": "global"}, "global"),
        ):
            images = E2EImagesDefinitions.references(environment)
            if E2EImagesDefinitions.source(environment) != source:
                errors.append(f"Incorrect image source for {environment}")
            for component, reference in images.items():
                upstream = E2EImagesDefinitions.UPSTREAM_OBSERVABILITY_IMAGES.get(component)
                if upstream:
                    expected = (
                        E2EImagesDefinitions.HOST_OVERRIDES
                        .get(E2EImagesDefinitions.host_system(), {})
                        .get(component, upstream)
                        if source == "aliyun"
                        else upstream
                    )
                    if reference != expected:
                        errors.append(f"Incorrect {source} observability image for {component}: {reference}")
                    continue
                mirrored = reference.startswith("registry.cn-shenzhen.aliyuncs.com/")
                if mirrored != (source == "aliyun"):
                    errors.append(
                        f"Incorrect {source} image for {component}: {reference}"
                    )
        for variable in ("IS_GFW", "AUTHGUARD_E2E_IMAGE_SOURCE", "E2E_IMAGE_NETWORK"):
            try:
                E2EImagesDefinitions.source({variable: "invalid"})
            except ValueError:
                pass
            else:
                errors.append(f"Invalid {variable} was accepted")
        # Network fixtures test classification only; all runtime images remain real.
        probe = E2EImagesDefinitions.detect_source.__wrapped__
        for failure, source in (
            (
                error.HTTPError(
                    "https://registry-1.docker.io/v2/", 401, "auth", None, None
                ),
                "global",
            ),
            (
                error.HTTPError(
                    "https://registry-1.docker.io/v2/", 429, "limit", None, None
                ),
                "global",
            ),
            (error.URLError("blocked"), "aliyun"),
        ):
            with patch("util.images.request.build_opener") as opener:
                opener.return_value.open.side_effect = failure
                if probe() != source:
                    errors.append(f"Incorrect automatic image classification: {source}")

    @staticmethod
    def _verify(_context: VerificationContext) -> VerificationResult:
        started = time.monotonic()
        errors: list[str] = []
        E2ES01StructureVerifier._verify_image_sources(errors)
        authguard_project = E2EOtherDefinitions.PROJECT_ROOT
        keys = json.loads(
            (
                E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / "realm-signing-jwk.json"
            ).read_text()
        )["keys"]
        for key in keys:
            canonical = json.dumps(
                {name: key[name] for name in ("e", "kty", "n")},
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            expected = (
                base64.urlsafe_b64encode(hashlib.sha256(canonical).digest())
                .decode()
                .rstrip("=")
            )
            if key.get("kid") != expected:
                errors.append(
                    "Envoy canonical JWKS kid must match the AuthN RFC 7638 key thumbprint"
                )

        authguard_core_manifest = tomllib.loads(
            (authguard_project / "Cargo.toml").read_text()
        )
        authguard_sdk_manifest = tomllib.loads(
            (authguard_project / "src/sdk/rust/Cargo.toml").read_text()
        )
        if set(authguard_core_manifest["workspace"]["members"]) != {
            "src/cmd",
            "src/common",
            "src/authn",
            "src/authz",
        }:
            errors.append(
                "Service Rust workspace must contain only cmd/common/authn/authz; SDKs are independent projects"
            )
        if (
            "workspace" not in authguard_sdk_manifest
            or not (authguard_project / "src/sdk/rust/Cargo.lock").is_file()
        ):
            errors.append("Rust SDK must own its workspace and lockfile")
        if "exclude" in authguard_core_manifest["workspace"]:
            errors.append(
                "The service workspace must not reference independent SDK projects"
            )
        for name, dependency in authguard_sdk_manifest.get("dependencies", {}).items():
            if (
                name.startswith("authguard-")
                or isinstance(dependency, dict)
                and "path" in dependency
            ):
                errors.append(
                    "Rust SDK must own its protocol types and use only independent dependencies"
                )
        for language, base, entry in (
            ("rust", authguard_project / "src/sdk/rust/src/sdk/authz", "mod.rs"),
            ("python", authguard_project / "src/sdk/python/sdk/authz", "__init__.py"),
        ):
            for package in ("access", "filter", "model", "util"):
                if not (base / package / entry).is_file():
                    errors.append(
                        f"{language} authz SDK is missing the {package} package"
                    )
        for authguard_table in ("package", "dependencies", "dev-dependencies", "lints"):
            if any(
                isinstance(authguard_value, dict)
                and authguard_value.get("workspace") is True
                for authguard_value in authguard_sdk_manifest.get(
                    authguard_table, {}
                ).values()
            ):
                errors.append(
                    f"Rust SDK {authguard_table} must not inherit service workspace settings"
                )
        root = E2EOtherDefinitions.USE_CASE_DIR
        directories = {
            path.name
            for path in root.iterdir()
            if path.is_dir() and path.name != "__pycache__"
        }
        if directories != {"deploy", "verifier", "reports", "util"}:
            errors.append(f"E2E root directories differ: {sorted(directories)}")
        if (root / "util/tests").exists():
            errors.append(
                "util/tests is obsolete; verifier modules own acceptance checks"
            )
        allowed_utilities = {
            "__init__.py",
            "process.py",
            "images.py",
            "postgres.py",
            "pgvector.py",
            "sqlite.py",
            "kubernetes.py",
            "docker.py",
            "report.py",
            "constant.py",
            "ldap.py",
            "tls.py",
            "certificates.py",
            "authguard_config.py",
        }
        for utility in (root / "util").glob("*.py"):
            if utility.name not in allowed_utilities:
                errors.append(f"unexpected utility: {utility.name}")
            tree = ast.parse(utility.read_text())
            if any(
                (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    for node in tree.body
                )
            ):
                errors.append(f"{utility.name}: utils APIs must be class methods")
        for component, directory in E2EOtherDefinitions.COMPONENTS.items():
            for relative in (
                "docker-compose.yaml",
                "helm/Chart.yaml",
                "helm/values.yaml",
            ):
                if not (
                    E2EOtherDefinitions.DEPLOY_DIR / directory / relative
                ).is_file():
                    errors.append(f"{component}: missing component-owned {relative}")
        actual_projects = {
            path.name
            for path in E2EOtherDefinitions.DEPLOY_DIR.iterdir()
            if path.is_dir() and path.name != "__pycache__"
        }
        expected_projects = (
            set(E2EOtherDefinitions.WORKLOAD_DIRECTORIES.values()) | SUPPORT_PROJECTS
        )
        if actual_projects != expected_projects:
            errors.append(
                f"deploy projects differ: actual={sorted(actual_projects)}, expected={sorted(expected_projects)}"
            )
        for directory in E2EOtherDefinitions.WORKLOAD_DIRECTORIES.values():
            source = E2EOtherDefinitions.DEPLOY_DIR / directory / "source"
            for relative in ("tests", "test", "src/test"):
                if (source / relative).exists():
                    errors.append(
                        f"{directory}: verification code belongs in Python scenario verifiers, not source/{relative}"
                    )
        if (
            E2EOtherDefinitions.DEPLOY_DIR / "mock-biz-gateway-service/source"
        ).exists():
            errors.append(
                "AuthGuard deployment configuration belongs in deploy/mock-biz-gateway-service/config"
            )
        for path in (root / "verifier").rglob("s[0-9][0-9]_*.py"):
            parts = path.relative_to(root / "verifier").parts
            if not (
                len(parts) == 2
                or len(parts) == 3
                and parts[:2] in (("authn", "federation"), ("authn", "standalone"))
            ):
                errors.append(
                    f"{path}: scenarios must be one directory below verifier/"
                )
            tree = ast.parse(path.read_text())
            expected_name = (
                "E2ES"
                + path.name[1:3]
                + "".join((word.title() for word in path.stem[4:].split("_")))
                + "Verifier"
            )
            verifier = next(
                (
                    n
                    for n in tree.body
                    if isinstance(n, ast.ClassDef) and n.name == expected_name
                ),
                None,
            )
            module_name = "verifier." + path.relative_to(root / "verifier").with_suffix(
                ""
            ).as_posix().replace("/", ".")
            scenario_type = getattr(
                importlib.import_module(module_name), expected_name, None
            )
            if verifier is None or not all(
                callable(getattr(scenario_type, method, None))
                for method in ("deploy", "init", "verifier")
            ):
                errors.append(f"{path.name}: missing class lifecycle contract")
            if (
                scenario_type is not None
                and scenario_type.scenario_id != path.name[1:3]
            ):
                errors.append(
                    f"{path.name}: scenario_id must match its registered filename"
                )

            if any(
                (
                    isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                    for n in tree.body
                )
            ):
                errors.append(
                    f"{path.name}: module-level verifier functions are forbidden"
                )
        for name in (
            "storage",
            "cache",
            "postgresql",
            "pgvector",
            "redis",
            "kafka",
            "emqx",
            "observability",
        ):
            if (root / "verifier" / name).exists():
                errors.append(
                    f"verifier/{name} is a horizontal technology folder; put assertions in the producing scenario"
                )
        for name in (
            "process.py",
            "kubernetes.py",
            "docker.py",
            "postgres.py",
            "sqlite.py",
        ):
            source = (root / "util" / name).read_text()
            if (
                "E2EOtherDefinitions" in source
                or "customer-growth" in source
                or "authguard" in source.lower()
            ):
                errors.append(f"util/{name} contains case-specific deployment coupling")
        numbered = list((root / "verifier").rglob("s[0-9][0-9]_*.py"))
        declared = {
            module.removeprefix("verifier.").replace(".", "/") + ".py"
            for _, module in E2EOtherDefinitions.SCENARIOS.values()
        }
        protocol_paths = set(AUTHN_PROTOCOL_VERIFIERS)
        actual = {path.relative_to(root / "verifier").as_posix() for path in numbered}
        if actual != declared | protocol_paths:
            errors.append(
                f"scenario registration differs: unregistered={sorted(actual - declared - protocol_paths)}, missing={sorted((declared | protocol_paths) - actual)}"
            )
        identifiers = [path.name[1:3] for path in numbered]
        if len(identifiers) != len(set(identifiers)):
            errors.append("scenario numbers must be unique")
        shared_modules = {
            "context.py",
            "infra/tls_protocol.py",
            "authn/authn_protocol.py",
            "authn/standalone/oidc_topology.py",
            "authn/standalone/wallet.py",
            "authn/standalone/account.py",
            "authn/standalone/workload_identity.py",
            "authn/standalone/saml2_sp.py",
            "authn/federation/oauth2_base_login.py",
            "otel/otel_contract.py",
            "web/browser_authenticator.py",
        }
        for path in (root / "verifier").rglob("*"):
            if path.is_file() and path.suffix in {".go", ".rs", ".java", ".sh"}:
                errors.append(f"{path}: verifier code must be Python E2E scenarios")
        for path in (root / "verifier").rglob("*.py"):
            relative = path.relative_to(root / "verifier").as_posix()
            if (
                path.name != "__init__.py"
                and path not in numbered
                and (relative not in shared_modules)
            ):
                errors.append(f"unexpected shared verifier module: {relative}")
        for data_path in (
            E2EOtherDefinitions.AUTHGUARD_INIT_SQL_PATH,
            E2EOtherDefinitions.SCENARIOS_PATH,
        ):
            if not data_path.is_file():
                errors.append(f"missing shared scenario data {data_path.name}")
        verifier_dir = E2EOtherDefinitions.USE_CASE_DIR / "verifier"
        if not (verifier_dir / "context.py").is_file():
            errors.append("missing shared verifier/context.py")
        for verifier in REAL_E2E_VERIFIERS:
            if not (verifier_dir / verifier).is_file():
                errors.append(f"missing ordered real-E2E verifier/{verifier}")
        for verifier in AUTHN_PROTOCOL_VERIFIERS:
            path = verifier_dir / verifier
            if not path.is_file():
                errors.append(f"missing protocol E2E verifier/{verifier}")
            elif "class " not in path.read_text(encoding="utf-8"):
                errors.append(
                    f"{verifier}: protocol verifier must use class encapsulation"
                )
        observability_source = (verifier_dir / "otel/otel_contract.py").read_text(
            encoding="utf-8"
        )
        jaeger_query_markers = (
            "class JaegerQueryClient",
            'self._get("/api/services")',
            'self._get(f"/api/traces?{query}")',
            'self._get(f"/api/traces/{trace.trace_id}")',
            "request.urlopen",
        )
        if missing := [
            marker
            for marker in jaeger_query_markers
            if marker not in observability_source
        ]:
            errors.append(
                f"Jaeger contracts must query the real API directly: {missing}"
            )
        constant_source = (root / "util/constant.py").read_text()
        deployment_source = (root / "verifier/infra/s00_infrastructure.py").read_text()
        base_deployer_source = (
            E2EOtherDefinitions.USE_CASE_DIR / "verifier/context.py"
        ).read_text(encoding="utf-8")
        kubernetes_source = (
            E2EOtherDefinitions.USE_CASE_DIR / "util/kubernetes.py"
        ).read_text(encoding="utf-8")
        docker_source = (E2EOtherDefinitions.USE_CASE_DIR / "util/docker.py").read_text(
            encoding="utf-8"
        )
        if any(
            (
                endpoint in kubernetes_source
                for endpoint in ("/api/services", "/api/traces?", "/api/traces/")
            )
        ):
            errors.append(
                "Jaeger API verification must not leak into Kubernetes orchestration"
            )
        leaked_methods = [
            method
            for method in KUBERNETES_FORBIDDEN_METHODS
            if f"def {method}(" in kubernetes_source
        ]
        if leaked_methods:
            errors.append(
                f"Kubernetes infrastructure contains verifier responsibilities: {leaked_methods}"
            )
        runner_source = (E2EOtherDefinitions.USE_CASE_DIR / "runner.py").read_text(
            encoding="utf-8"
        )
        cleanup_contract = (
            '"cleanup"',
            '"--cleanup"',
            '"--cleanup-after-run"',
            "finally:",
            "cleanup_requested",
            "cleanup_deployment(context)",
            "create_deployer(context).cleanup()",
        )
        if missing := [
            marker for marker in cleanup_contract if marker not in runner_source
        ]:
            errors.append(f"runner cleanup lifecycle is incomplete: {missing}")
        if "def cleanup(" not in kubernetes_source:
            errors.append("Kubernetes infrastructure must expose one cleanup lifecycle")
        isolated_gateway_markers = (
            "gateway_controller_name",
            '"controllerName": self.gateway_controller_name',
        )
        if missing := [
            marker
            for marker in isolated_gateway_markers
            if marker not in kubernetes_source + deployment_source
        ]:
            errors.append(
                f"E2E Envoy Gateway controller isolation is incomplete: {missing}"
            )
        for verifier in REAL_E2E_VERIFIERS:
            module = importlib.import_module("verifier." + verifier.removesuffix(".py").replace("/", "."))
            if not any(
                isinstance(candidate, type)
                and candidate.__module__ == module.__name__
                and issubclass(candidate, BaseVerifier)
                for candidate in vars(module).values()
            ):
                errors.append(f"{verifier}: scenario must be a BaseVerifier subclass")
        deployment_sources = "\n".join(
            (
                path.read_text(encoding="utf-8")
                for path in (
                    E2EOtherDefinitions.USE_CASE_DIR
                    / "deploy/mock-biz-gateway-service/helm/values.yaml",
                    E2EOtherDefinitions.USE_CASE_DIR
                    / "util/helm/templates/_helpers.tpl",
                    E2EOtherDefinitions.USE_CASE_DIR / "verifier/context.py",
                    E2EOtherDefinitions.USE_CASE_DIR / "util/kubernetes.py",
                    E2EOtherDefinitions.USE_CASE_DIR / "util/docker.py",
                    E2EOtherDefinitions.USE_CASE_DIR / "docker-compose.yaml",
                    E2EOtherDefinitions.DEPLOY_DIR / "keycloak/docker-compose.yaml",
                    E2EOtherDefinitions.USE_CASE_DIR / "util/images.py",
                )
            )
        )
        required_prefixes = (
            E2E_NAMESPACE,
            "self.authguard_release = self.release",
            'self.envoy_proxy_deployment = "envoygateway"',
            "e2e_authguard_customer_growth",
            "range(28800, 28900)",
        )
        if missing := [
            value
            for value in required_prefixes
            if value not in deployment_sources + constant_source + deployment_source
        ]:
            errors.append(f"E2E resource/host-port isolation is incomplete: {missing}")
        if any(
            (
                value in deployment_sources
                for value in ("e2e-customer-growth", "e2e_customer_growth")
            )
        ):
            errors.append(
                "legacy E2E resource prefixes remain in deployment configuration"
            )
        if "hostPort:" in deployment_sources or "nodePort:" in deployment_sources:
            errors.append("E2E charts must not allocate fixed cluster host ports")
        for local_chain in ("anvil", "solana"):
            for required in ("Dockerfile", "docker-compose.yaml"):
                if not (
                    E2EOtherDefinitions.DEPLOY_DIR / local_chain / required
                ).is_file():
                    errors.append(f"{local_chain}: missing real local-chain {required}")
        wallet_nodes_source = "\n".join(
            (
                (
                    E2EOtherDefinitions.DEPLOY_DIR
                    / component
                    / "helm/templates/resources.yaml"
                ).read_text()
                for component in ("anvil", "solana")
            )
        )
        wallet_verifier_source = "\n".join(
            path.read_text()
            for path in (verifier_dir / "authn/standalone").glob("*wallet*.py")
        )
        mock_idp_source = (
            E2EOtherDefinitions.DEPLOY_DIR
            / "mock-external-idp-service/source/app/server.py"
        ).read_text(encoding="utf-8")
        real_wallet_markers = (
            "anvil_setCode",
            "eth_getCode",
            "requestAirdrop",
            "getGenesisHash",
            "EVM_OFFLINE_EOA_CHAIN_REFERENCE",
        )
        if missing := [
            marker
            for marker in real_wallet_markers
            if marker not in wallet_verifier_source
        ]:
            errors.append(f"wallet E2E lacks real/offline chain assertions: {missing}")
        if (
            "app.kubernetes.io/component: anvil" not in wallet_nodes_source
            or "app.kubernetes.io/component: solana" not in wallet_nodes_source
        ):
            errors.append("Helm does not deploy both real local wallet nodes")
        successful_rpc_routes = (
            '@app.post("/ethereum/<chain_id>")',
            '@app.post("/ethereum/<chain_id>/<mode>")',
        )
        if "eth_call" in mock_idp_source or any(
            (route in mock_idp_source for route in successful_rpc_routes)
        ):
            errors.append("mock IdP must not implement successful Ethereum RPC")
        if "/fault/ethereum/<chain_id>/timeout" not in mock_idp_source:
            errors.append(
                "mock IdP lacks the isolated contract-RPC timeout scenario data"
            )
        web_verifier_source = "\n".join(
            (
                (verifier_dir / path).read_text(encoding="utf-8")
                for path in (
                    "web/s40_authguard_ui.py",
                    "web/s41_hosted_login.py",
                    "web/browser_authenticator.py",
                )
            )
        )
        browser_markers = (
            "sync_playwright",
            "WebAuthn.addVirtualAuthenticator",
            "navigator.credentials.create/get",
            "personal_sign",
            "Customer Growth computed theme contract changed",
            "missing custom theme falls back",
            "business-sign-out",
        )
        if missing := [
            marker for marker in browser_markers if marker not in web_verifier_source
        ]:
            errors.append(f"web E2E lacks real Chromium journeys: {missing}")
        hosted_login_source = (verifier_dir / "web/s41_hosted_login.py").read_text(
            encoding="utf-8"
        )
        business_logout_sources = "\n".join(
            (
                path.read_text(encoding="utf-8")
                for path in (
                    E2EOtherDefinitions.DEPLOY_DIR
                    / "mock-biz-growth-job-service-python/source/app/server.py",
                    E2EOtherDefinitions.AUTHGUARD_CONFIG_DIR / "envoy.yaml",
                    E2EOtherDefinitions.USE_CASE_DIR
                    / "util/helm/templates/_workloads.tpl",
                )
            )
        )
        logout_markers = (
            "/workflows/logout-proof",
            "fetch('/auth/logout'",
            'data-testid="business-sign-out"',
            "cluster: python_sqlalchemy",
            "kind: HTTPRoute",
        )
        if missing := [
            marker for marker in logout_markers if marker not in business_logout_sources
        ]:
            errors.append(
                f"business logout deployment contract is incomplete: {missing}"
            )
        if "page.set_content" in hosted_login_source:
            errors.append("Hosted Login E2E must use a real HTTP-served business page")
        if (
            "session_status != 200" not in hosted_login_source
            or "session_status != 401" not in hosted_login_source
        ):
            errors.append(
                "business logout E2E must prove the session before and after sign-out"
            )
        chart_templates = (
            E2EOtherDefinitions.PROJECT_ROOT / "deploy/helm/authguard/templates"
        )
        template_modules = {
            "authn": (
                "deployment.yaml",
                "disruption-budget.yaml",
                "network-policy.yaml",
                "public-route.yaml",
                "service.yaml",
            ),
            "authz": (
                "deployment.yaml",
                "disruption-budget.yaml",
                "network-policy.yaml",
                "service-monitor.yaml",
                "service.yaml",
            ),
            "gateway": (
                "backend-tls.yaml",
                "http-redirect-route.yaml",
                "canonical-jwks-configmap.yaml",
                "gateway.yaml",
                "protected-route.yaml",
                "security-policy.yaml",
            ),
            "certs": (
                "selfsign-issuer.yaml",
                "acme-issuer.yaml",
                "certificates.yaml",
                "_helpers.tpl",
            ),
            "platform": (
                "runtime-configmap.yaml",
                "secrets-store.yaml",
                "service-account.yaml",
            ),
            "web": (
                "dashboard-route.yaml",
                "deployment.yaml",
                "hosted-login-route.yaml",
                "network-policy.yaml",
                "service.yaml",
            ),
        }
        for module, file_names in template_modules.items():
            for file_name in file_names:
                path = chart_templates / module / file_name
                if not path.is_file():
                    errors.append(
                        "AuthGuard Helm template is missing "
                        + str(path.relative_to(E2EOtherDefinitions.PROJECT_ROOT))
                    )
        unexpected_root_templates = {
            path.name
            for path in chart_templates.iterdir()
            if path.is_file() and path.name not in {"NOTES.txt", "_helpers.tpl"}
        }
        if unexpected_root_templates:
            errors.append(
                "AuthGuard Helm templates must be module-scoped; unexpected root files: "
                + ", ".join(sorted(unexpected_root_templates))
            )
        web_dockerfile_source = E2EOtherDefinitions.AUTHGUARD_WEB_DOCKERFILE.read_text(
            encoding="utf-8"
        )
        mainland_images = E2EImagesDefinitions.references(
            {"AUTHGUARD_E2E_IMAGE_SOURCE": "aliyun"}
        )
        mainland_base_image_markers = (
            mainland_images["web_builder"],
            mainland_images["web_runtime"],
        )
        if missing := [
            marker
            for marker in mainland_base_image_markers
            if marker not in web_dockerfile_source
        ]:
            errors.append(
                f"AuthGuard Web defaults lack mainland-accessible base images: {missing}"
            )
        makefile_source = (E2EOtherDefinitions.PROJECT_ROOT / "Makefile").read_text(
            encoding="utf-8"
        )
        image_catalog_source = (
            E2EOtherDefinitions.USE_CASE_DIR / "util/images.py"
        ).read_text(encoding="utf-8")
        runtime_dockerfile_source = E2EOtherDefinitions.AUTHGUARD_DOCKERFILE.read_text(
            encoding="utf-8"
        )
        image_source_markers = (
            "AUTHGUARD_E2E_IMAGE_SOURCE",
            "registry-1.docker.io/v2/",
            E2EImagesDefinitions.references({"AUTHGUARD_E2E_IMAGE_SOURCE": "global"})[
                "envoy"
            ],
            "registry.cn-shenzhen.aliyuncs.com/wl4g/",
            "class E2EImageCatalog",
            'RUN ["/usr/local/bin/authguard", "--version"]',
        )
        image_source_contract = (
            makefile_source + image_catalog_source + runtime_dockerfile_source
        )
        if missing := [
            marker
            for marker in image_source_markers
            if marker not in image_source_contract
        ]:
            errors.append(f"regional image-source selection is incomplete: {missing}")
        route_template_contracts = {
            "authn/public-route.yaml": ("value: /auth/", "value: /.well-known/"),
            "web/hosted-login-route.yaml": (
                "value: /auth/login",
                "value: /auth/account/security",
                "value: /auth/profile",
                "value: /auth/assets/",
                "value: /auth/management/api",
            ),
            "web/dashboard-route.yaml": ("value: /api/", "value: /"),
            "gateway/protected-route.yaml": ('authguard.io/protected: "true"',),
        }
        for relative_path, markers in route_template_contracts.items():
            source = (chart_templates / relative_path).read_text(encoding="utf-8")
            if missing := [marker for marker in markers if marker not in source]:
                errors.append(
                    f"{relative_path} does not own its documented route boundary: {missing}"
                )
        dashboard_route_source = (
            chart_templates / "web/dashboard-route.yaml"
        ).read_text(encoding="utf-8")
        if ".Values.authguard.authz.service.apiPort" not in dashboard_route_source:
            errors.append("Dashboard /api route must target the AuthZ API port")
        if "mgmt" in dashboard_route_source.lower():
            errors.append(
                "Dashboard route must never reference the process mgmt listener"
            )
        authz_server_source = (
            E2EOtherDefinitions.PROJECT_ROOT / "src/authz/src/server.rs"
        ).read_text(encoding="utf-8")
        authn_server_source = (
            E2EOtherDefinitions.PROJECT_ROOT / "src/authn/src/server.rs"
        ).read_text(encoding="utf-8")
        listener_isolation_markers = (
            "pub fn api_router(",
            "pub fn management_router(",
            "config.authz_api_addr()",
            "AuthnRoutes::management",
            "config.mgmt_addr()",
        )
        listener_sources = authz_server_source + authn_server_source
        if missing := [
            marker
            for marker in listener_isolation_markers
            if marker not in listener_sources
        ]:
            errors.append(f"API/mgmt listener isolation is incomplete: {missing}")
        helm_web_source = "\n".join(
            (
                (chart_templates / "web" / file_name).read_text(encoding="utf-8")
                for file_name in template_modules["web"]
            )
        )
        helm_values_source = (
            E2EOtherDefinitions.PROJECT_ROOT / "deploy/helm/authguard/values.yaml"
        ).read_text(encoding="utf-8")
        helm_config_source = "\n".join(
            (
                path.read_text(encoding="utf-8")
                for path in (
                    chart_templates / "platform/runtime-configmap.yaml",
                    chart_templates / "_helpers.tpl",
                )
            )
        )
        chart_values = yaml.safe_load(helm_values_source)
        if "certs" in chart_values or any(
            name in chart_values["secrets"]
            for name in ("files", "dns", "caCertificates", "serviceAccount")
        ):
            errors.append(
                "Shared root certs/files/role settings must not duplicate per-service ownership"
            )
        for role in ("authn", "authz"):
            owner = chart_values["authguard"][role]
            if any(
                name not in owner
                for name in ("certs", "dns", "serviceAccount")
            ):
                errors.append(
                    f"authguard.{role} must own its certificate, DNS and service-account settings"
                )
            for provider in ("kubernetes", "gcp", "aws", "azure", "alicloud", "vault"):
                if role + "SecretName" not in chart_values["secrets"][provider]:
                    errors.append(f"secrets.{provider} is missing {role}SecretName")
        if (
            chart_values["certmanager"]["enabled"] is not False
            or "pki" not in chart_values["certmanager"]
        ):
            errors.append(
                "The optional cert-manager controller and shared PKI policy must have independent configuration"
            )
        theme_config_map_markers = (
            "automountServiceAccountToken: false",
            "readOnlyRootFilesystem: true",
            "/usr/share/nginx/html/assets/themes/custom",
            "global.authguard.themeConfigMap",
            "existingConfigMap",
            'set $parsedConfig "backend-apps" $applications',
        )
        theme_config_map_sources = (
            helm_web_source
            + helm_values_source
            + helm_config_source
            + base_deployer_source
            + deployment_source
            + kubernetes_source
            + docker_source
        )
        if missing := [
            marker
            for marker in theme_config_map_markers
            if marker not in theme_config_map_sources + deployment_source
        ]:
            errors.append(
                f"Helm static theme ConfigMap boundary is incomplete: {missing}"
            )
        obsolete_theme_image_markers = (
            "theme-pack-installer",
            "themePack:",
            "theme.pack",
            "sourcePath: /opt/authguard/theme",
        )
        if present := [
            marker
            for marker in obsolete_theme_image_markers
            if marker in helm_web_source + helm_values_source
        ]:
            errors.append(f"obsolete theme image delivery remains in Helm: {present}")
        business_chart_root = (
            E2EOtherDefinitions.USE_CASE_DIR / "deploy/mock-biz-gateway-service/helm"
        )
        business_chart_source = "\n".join(
            (
                path.read_text(encoding="utf-8")
                for path in (
                    business_chart_root / "Chart.yaml",
                    business_chart_root / "values.yaml",
                    business_chart_root / "templates/authguard-theme.yaml",
                    E2EOtherDefinitions.USE_CASE_DIR
                    / "util/helm/templates/_helpers.tpl",
                    business_chart_root / "templates/authguard-access-context.yaml",
                    E2EOtherDefinitions.DEPLOY_DIR
                    / "keycloak/helm/templates/resources.yaml",
                    E2EOtherDefinitions.USE_CASE_DIR
                    / "util/helm/templates/_workloads.tpl",
                    E2EOtherDefinitions.USE_CASE_DIR / "util/kubernetes.py",
                    E2EOtherDefinitions.USE_CASE_DIR / "util/docker.py",
                    E2EOtherDefinitions.USE_CASE_DIR / "docker-compose.yaml",
                    E2EOtherDefinitions.DEPLOY_DIR / "keycloak/docker-compose.yaml",
                    E2EOtherDefinitions.USE_CASE_DIR / "util/images.py",
                )
            )
        )
        business_chart_markers = (
            "alias: authguard-middleware",
            "condition: authguard-middleware.enabled",
            "enabled: false",
            ".Files.Glob",
            "global.authguard.themeConfigMap",
            'authguard_values["enabled"] = True',
            '"authguard-middleware": authguard_values',
            "authguard-middleware:\n  enabled: false",
            "$authguard := .Values.authguard",
            '["grpcTarget"] =',
            'self.runtime_dir / "keycloak" / "e2e-realm.json"',
            "${AUTHGUARD_E2E_RUNTIME_DIR}/keycloak/e2e-realm.json",
            "str(self.support_chart)",
        )
        if missing := [
            marker
            for marker in business_chart_markers
            if marker not in business_chart_source + constant_source + deployment_source
        ]:
            errors.append(
                f"business umbrella Chart optional AuthGuard integration is incomplete: {missing}"
            )
        docker_root = E2EOtherDefinitions.PROJECT_ROOT / "deploy/docker"
        docker_compose = docker_root / "docker-compose.yaml"
        docker_env = docker_root / ".env.example"
        docker_envoy = docker_root / "config/envoy.yaml"
        docker_authguard_config = docker_root / "config/authguard.yaml"
        for path in (
            docker_compose,
            docker_env,
            docker_envoy,
            docker_authguard_config,
            docker_root / "authn.env.example",
            docker_root / "authz.env.example",
        ):
            if not path.is_file():
                errors.append(
                    f"Docker deployment is missing {path.relative_to(E2EOtherDefinitions.PROJECT_ROOT)}"
                )
        if docker_authguard_config.is_file() and docker_compose.is_file():
            runtime = yaml.safe_load(docker_authguard_config.read_text())
            services = yaml.safe_load(docker_compose.read_text())["services"]
            base = runtime.get("extends")
            reference = E2EOtherDefinitions.PROJECT_ROOT / "etc/authguard.yaml"
            if not base or (docker_authguard_config.parent / base).resolve() != reference:
                errors.append("Docker runtime configuration must inherit the shared YAML")
            else:
                for role in ("authn", "authz"):
                    mount = f"../../etc/authguard.yaml:/etc/authguard/{base}:ro"
                    if mount not in services[role]["volumes"]:
                        errors.append(f"Docker {role} must mount the inherited runtime YAML")
        for obsolete in (
            docker_root / "compose.yaml",
            docker_root / "nginx.compose.conf",
        ):
            if obsolete.exists():
                errors.append(
                    f"Docker deployment retains obsolete {obsolete.relative_to(E2EOtherDefinitions.PROJECT_ROOT)}"
                )
        if docker_env.is_file():
            for line in docker_env.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _value = line.split("=", 1)
                if not key.startswith("AUTHGUARD__") and key not in {
                    "COMPOSE_PROFILES",
                    "AUTHGUARD_TLS_DIR",
                    "AUTHGUARD_AUTHN_ENV_FILE",
                    "AUTHGUARD_AUTHZ_ENV_FILE",
                }:
                    errors.append(
                        "Docker .env exposes an unsupported deployment key: " + key
                    )
        if docker_envoy.is_file():
            envoy_source = docker_envoy.read_text(encoding="utf-8")
            required_envoy_filters = (
                "envoy.filters.http.jwt_authn",
                "envoy.filters.http.ext_authz",
                "authz_grpc",
                "remote_jwks",
                "/auth/oidc/jwks",
            )
            if missing := [
                marker
                for marker in required_envoy_filters
                if marker not in envoy_source
            ]:
                errors.append(f"Docker Envoy PEP is incomplete: {missing}")
            routes = next(
                host["routes"]
                for listener in yaml.safe_load(envoy_source)["static_resources"]["listeners"]
                for chain in listener["filter_chains"]
                for entry in chain["filters"]
                for host in entry["typed_config"].get("route_config", {}).get("virtual_hosts", [])
                if host["name"] == "public"
            )
            authn_fallback = next(
                (index for index, route in enumerate(routes) if route["match"] == {"prefix": "/auth/"}),
                0,
            )
            before_fallback = routes[:authn_fallback]
            profile_match = {
                "path": "/auth/profile",
                "headers": [{"name": ":method", "string_match": {"exact": "GET"}}],
            }
            if not any(
                route["match"] == profile_match and route["route"] == {"cluster": "web"}
                for route in before_fallback
            ):
                errors.append(
                    "Docker Envoy must route GET /auth/profile to Web before the AuthN fallback"
                )
            if not any(
                route["match"] == {"prefix": "/auth/management/api/"}
                and route["route"] == {"cluster": "authz_api", "prefix_rewrite": "/api/"}
                for route in before_fallback
            ):
                errors.append(
                    "Docker Envoy must rewrite the hosted management API prefix to the AuthZ API"
                )
        telemetry_contracts = {
            "Helm workloads": (
                E2EOtherDefinitions.USE_CASE_DIR / "util/helm/templates/_workloads.tpl",
                ("OTEL_SERVICE_NAME", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"),
            ),
            "Go workload": (
                E2EOtherDefinitions.DEPLOY_DIR
                / "mock-biz-growth-job-service-golang/source/pkg/telemetry/telemetry.go",
                ("otlptracehttp.New", "otelhttp.NewHandler"),
            ),
            "Rust workload": (
                E2EOtherDefinitions.DEPLOY_DIR
                / "mock-biz-growth-job-service-rust/source/src/controller/http.rs",
                ("propagate_http_trace_context",),
            ),
            "Python workload": (
                E2EOtherDefinitions.DEPLOY_DIR
                / "mock-biz-growth-job-service-python/source/app/telemetry.py",
                ("OTLPSpanExporter", "FlaskInstrumentor"),
            ),
        }
        for component, (path, markers) in telemetry_contracts.items():
            source = path.read_text(encoding="utf-8")
            if missing := [marker for marker in markers if marker not in source]:
                errors.append(f"{component} OTel wiring is incomplete: {missing}")
        docker_e2e_source = "\n".join(
            (
                path.read_text()
                for path in E2EOtherDefinitions.DEPLOY_DIR.glob("*/docker-compose.yaml")
            )
        )
        docker_envoy_source = (
            E2EOtherDefinitions.AUTHGUARD_CONFIG_DIR / "envoy.yaml"
        ).read_text(encoding="utf-8")
        if "service_name: envoygateway" not in docker_envoy_source:
            errors.append(
                "Docker Envoy tracing must use the envoygateway service identity"
            )
        for component in E2EImagesDefinitions.WORKLOADS:
            if f"OTEL_SERVICE_NAME: {component}" not in docker_e2e_source:
                errors.append(
                    f"Docker {component} must use its component name as the OTel service"
                )
        spring_trace_services = {
            "mock-biz-growth-job-service-java": "spring-jdbc",
        }
        for project, component in spring_trace_services.items():
            pom = (
                E2EOtherDefinitions.DEPLOY_DIR / project / "source" / "pom.xml"
            ).read_text(encoding="utf-8")
            if (
                "micrometer-tracing-bridge-otel" not in pom
                or "opentelemetry-exporter-otlp" not in pom
            ):
                errors.append(
                    f"{project}: Spring OTel exporter dependencies are incomplete"
                )
            application = (
                E2EOtherDefinitions.DEPLOY_DIR
                / project
                / "source"
                / "src/main/resources/application.yaml"
            ).read_text(encoding="utf-8")
            if f"${{OTEL_SERVICE_NAME:{component}}}" not in application:
                errors.append(
                    f"{project}: Spring application name must follow OTEL_SERVICE_NAME"
                )
        for protocol, test_module in (
            ("keycloak", "keycloak.rs"),
            ("ldap", "ldap.rs"),
            ("scim", "mod.rs"),
        ):
            package = (
                E2EOtherDefinitions.PROJECT_ROOT / "src/authz/src/principal" / protocol
            )
            actual = {path.name for path in package.iterdir() if path.is_file()}
            expected = {f"{protocol}.rs", "model.rs", "mod.rs"}
            if protocol == "scim":
                expected.add("discovery.rs")
            if actual != expected:
                errors.append(
                    f"{protocol} Principal package differs: actual={sorted(actual)}, expected={sorted(expected)}"
                )
            source = package / test_module
            test_declaration = f'#[cfg(test)]\n#[path = "../../../tests/principal/{protocol}/{test_module}"]\nmod tests;'
            if source.is_file() and test_declaration not in source.read_text(
                encoding="utf-8"
            ):
                errors.append(
                    f"{protocol} Principal tests are not wired into their source module"
                )
        for project_name, required_paths in REQUIRED_PATHS.items():
            project_dir = E2EOtherDefinitions.DEPLOY_DIR / project_name / "source"
            for relative in required_paths:
                if not (project_dir / relative).exists():
                    errors.append(f"{project_name}: missing {relative}")
        for relative in AUTHGUARD_REQUIRED_PATHS:
            if not (E2EOtherDefinitions.PROJECT_ROOT / relative).is_file():
                errors.append(f"AuthGuard source boundary: missing {relative}")
        for relative in AUTHGUARD_FORBIDDEN_PATHS:
            if (E2EOtherDefinitions.PROJECT_ROOT / relative).exists():
                errors.append(
                    f"AuthGuard source boundary: obsolete path remains: {relative}"
                )
        authn_source = E2EOtherDefinitions.PROJECT_ROOT / "src/authn/src"
        for relative, name in AUTHN_ROLE_TYPES.items():
            path = authn_source / relative
            if not path.is_file() or not re.search(
                r"\bstruct\s+" + name + r"\b", path.read_text()
            ):
                errors.append(f"AuthN package role must be {name}: {relative}")
        for path in authn_source.rglob("*.rs"):
            source = path.read_text()
            if re.search(
                r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+", source, re.MULTILINE
            ):
                errors.append(
                    f"AuthN functions must belong to an impl: {path.relative_to(authn_source)}"
                )
            if "Pipeline" in source:
                errors.append(
                    f"AuthN must use route -> handler -> provider: {path.relative_to(authn_source)}"
                )
        E2ES01StructureVerifier._verify_mock_chart_dependencies(errors)
        E2ES01StructureVerifier._verify_vendored_authguard_chart(errors)
        E2ES01StructureVerifier.authguard_verify_maven_cache(errors)
        details = [
            "One use-case root",
            f"Four business projects (five profiles) plus gateway, notification, IdP, and local-chain support: {', '.join(sorted(expected_projects))}",
            "Mock sources keep application layers; Python E2E scenarios verify deployed APIs and data",
            "AuthGuard common/AuthN/AuthZ source boundaries match the converged module contract",
            f"The {E2E_NAMESPACE} namespace isolates formal component resource names; SQL uses {E2E_SQL_PREFIX}; host forwards use 288xx",
            "Kubernetes and Docker share deployment, authentication, authorization, UI and observability scenarios through 52. Kubernetes also runs the Grafana UI in scenario 53.",
            "Runner selects a deployer and supports one-shot or post-run cleanup of owned resources",
            "Docker Compose uses the same reflected AuthGuard keys, real dependencies, and Envoy PEP order as Helm",
            "Hosted Login theming uses an immutable Web image plus a business service Helm Chart local directory mounted as a ConfigMap",
            "The vendored AuthGuard dependency is byte-for-byte aligned with the source Chart templates and values",
            "Both CI backends restore the actual Java BuildKit cache mounts; all POMs and build definitions invalidate the cache without stale-key fallback",
        ]
        details.extend(errors)
        return VerificationResult(
            scenario_id="01",
            title="Use-case structure and project boundaries",
            passed=not errors,
            duration_seconds=time.monotonic() - started,
            details=details,
        )
