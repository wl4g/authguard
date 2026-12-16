"""Validate the shared SQL data and authorization scenario contract."""

from __future__ import annotations
from util.sqlite import E2ESQLiteImporter, E2ESQLiteChecker
from util.constant import E2EOtherDefinitions
import json
import re
import sqlite3
import time
import yaml
from contextlib import closing
from verifier.context import VerificationContext, VerificationResult, BaseVerifier

BUSINESS_TABLE = "e2e_authguard_customer_growth_jobs"


class E2ES02ScenarioDataConsistencyVerifier(BaseVerifier):
    def deploy(self, context: VerificationContext) -> None:
        """Reuse infrastructure owned by scenario 00."""

    def init(self, context: VerificationContext) -> None:
        """No additional scenario test data initialization is required."""

    scenario_id = "02"
    title = "Shared SQL and authorization scenario data consistency"
    requires_deployer = False

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.step(
            "validate SQL seeds and all authorization scenario contracts",
            lambda: E2ES02ScenarioDataConsistencyVerifier._verify(self.context),
        )

    @staticmethod
    def _verify_runtime_fixture(scenario_data: dict, errors: list[str]) -> None:
        path = E2EOtherDefinitions.AUTHGUARD_CONFIG_DIR / "authguard.yaml"
        try:
            runtime = yaml.safe_load(path.read_text())
        except yaml.YAMLError as failure:
            errors.append(
                f"Runtime fixture must be valid YAML before topology substitution: {failure}"
            )
            return
        reference = yaml.safe_load(
            (E2EOtherDefinitions.PROJECT_ROOT / "etc/authguard.yaml").read_text()
        )

        def complete_reference(value, path=()):
            if value is None or isinstance(value, dict) and not value:
                errors.append(
                    "active reference values cannot be null or empty maps: " + ".".join(path)
                )
            elif isinstance(value, dict):
                for name, child in value.items():
                    complete_reference(child, (*path, str(name)))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    complete_reference(child, (*path, str(index)))

        complete_reference(reference)
        # Commented examples are documentation, not enabled runtime fixtures.
        # The independent use-case configuration defines integration coverage.
        for section, protocols in (
            ("standalone", ("password", "oidc_server", "mobile", "wallet", "webauthn")),
            ("federation", ("ldap", "oidc", "saml2", "oauth2")),
        ):
            configured = reference.get("authn", {}).get(section, {})
            for protocol in protocols:
                if protocol in configured and not isinstance(configured[protocol].get("enabled"), bool):
                    errors.append(f"configured authn.{section}.{protocol} requires an explicit switch")
        applications = runtime.get("applications", {})
        for component, application in E2EOtherDefinitions.WORKLOAD_APPLICATION_IDS.items():
            entry = applications.get(application, {})
            if E2EOtherDefinitions.WORKLOAD_HOSTS[component] not in entry.get("hosts", []):
                errors.append(f"{component} must have an independent application/audience")
            if entry.get("theme") != applications.get("customer-growth", {}).get("theme"):
                errors.append(f"{component} must reuse the shared Hosted Login theme")
        if any("applications" in runtime.get(section, {}) for section in ("authn", "authz")):
            errors.append("applications must be shared at the runtime root")
        authn = runtime.get("authn", {})
        authz = runtime.get("authz", {})
        if list(authn) != ["canonical", "resign", "standalone", "federation"]:
            errors.append(
                "AuthN runtime sections must be canonical, resign, standalone, federation in that order"
            )
        if list(authz) != ["principal_discovery", "identity", "entitlement", "scope_delivery"]:
            errors.append(
                "AuthZ runtime sections must be principal_discovery, identity, entitlement, scope_delivery in that order"
            )
        server = runtime.get("server", {})
        if any(
            key in server
            for key in ("host", "port", "authn_port", "scope_port", "service_name")
        ):
            errors.append(
                "Runtime listener configuration must use server.authn/server.authz"
            )
        for component, bindings in (
            ("authn", ("api_http_bind",)),
            ("authz", ("api_http_bind", "ext_auth_grpc_bind", "scope_grpc_bind")),
        ):
            settings = server.get(component, {})
            if not settings.get("service_name"):
                errors.append(f"server.{component}.service_name is required")
            for binding in bindings:
                value = settings.get(binding)
                if (
                    component == "authz"
                    and binding == "api_http_bind"
                    and value is None
                ):
                    continue
                if not isinstance(value, str) or not re.fullmatch(
                    r"(?:\[[0-9a-fA-F:]+\]|[0-9.]+):[0-9]{1,5}", value
                ):
                    errors.append(
                        f"server.{component}.{binding} must be one socket binding"
                    )
        federation = authn.get("federation", {})

        def validate_tls(entry, label):
            trust = entry.get("tls")
            if (
                not isinstance(trust, dict)
                or trust.get("enabled") is not True
                or not trust.get("trust_ca_cert_base64")
            ):
                errors.append(f"{label} requires explicit verified TLS trust")

        validate_tls(federation["ldap"], "authn.federation.ldap")
        for protocol in ("oidc", "saml2", "oauth2"):
            providers = federation.get(protocol, {}).get("static_providers", [])
            ids = [provider["id"] for provider in providers]
            if len(ids) != len(set(ids)):
                errors.append(f"Duplicate static {protocol} provider IDs")
            for provider in providers:
                if "email_domain" in provider:
                    errors.append(f"Static {protocol} provider must use path-based selection")
                validate_tls(provider, f"authn.federation.{protocol}.static_providers.{provider['id']}")
        oauth = {provider["id"] for provider in federation["oauth2"]["static_providers"]}
        expected = {
            flow["provider_id"]
            for flow in scenario_data.get("authn", {}).get("provider_flows", [])
        }
        if set(oauth) != expected:
            errors.append(
                "Runtime static OAuth2 providers must match all six provider-flow fixtures"
            )
        discovery = authz.get("principal_discovery", {})
        protocols = ("ldap", "scim", "keycloak", "custom")
        if list(discovery) != list(protocols):
            errors.append(
                "Discovery must define one ldap/scim/keycloak/custom entry in that order"
            )
        for protocol in protocols:
            if not isinstance(discovery.get(protocol), dict):
                errors.append(
                    f"AuthZ principal_discovery.{protocol} must be one configuration"
                )
        if "secrets" in runtime:
            errors.append(
                "runtime credentials must use role env bundles, not a secrets YAML root"
            )
        for protocol in protocols:
            entry = discovery[protocol]
            if "discovery_id" in entry:
                errors.append(f"singleton {protocol} must not configure discovery_id")
            validate_tls(entry, f"authz.principal_discovery.{protocol}")
            if "auth" in entry and protocol != "ldap":
                auth = entry["auth"]
                if auth.get("type", "api_key") not in ("api_key", "private_key_jwt"):
                    errors.append(f"{protocol} auth.type is invalid")

        def no_file_sources(value, path=()):
            if isinstance(value, dict):
                for name, child in value.items():
                    if str(name).endswith("_file") and (*path, str(name)) not in {
                        ("authz", "entitlement", "schema_file"),
                        ("authz", "entitlement", "definitions_file"),
                    }:
                        errors.append(
                            "runtime file fallback must be removed: "
                            + ".".join((*path, str(name)))
                        )
                    no_file_sources(child, (*path, str(name)))
            elif isinstance(value, list):
                for child in value:
                    no_file_sources(child, path)

        no_file_sources(runtime)
        canonical = authn.get("canonical", {})
        expected_linking = (
            scenario_data.get("authn", {})
            .get("account_linking", {})
            .get("support_providers")
        )
        if set(
            canonical.get("account_linking", {}).get("support_providers") or []
        ) != set(expected_linking or []):
            errors.append(
                "Runtime canonical account-linking support providers differ from the scenario data"
            )
        opaque_maps = {
            "headers",
            "query",
            "body",
            "claims",
            "trusted_claims",
            "attribute_mapping",
            "settings",
            "jwks",
        }
        indexed_maps = {
            "applications",
            "providers",
            "clients",
            "eip155",
            "bip122",
        }
        credential_fields = {
            "private_key_base64",
            "credential_encryption_key_base64",
            "trust_ca_cert_base64",
            "client_secret",
            "api_key",
            "bind_password",
            "direct_context_hmac_key",
        }

        def inspect(value, path=()):
            if isinstance(value, list):
                for item in value:
                    inspect(item, path)
            elif isinstance(value, dict):
                parent = path[-1] if path else ""
                if parent in opaque_maps:
                    return  # Protocol headers, claims, attributes and JWKs retain wire spelling.
                indexed = parent in indexed_maps
                for key, item in value.items():
                    if not indexed and not re.fullmatch(
                        r"[a-z][a-z0-9_]*", str(key)
                    ):
                        errors.append(
                            "Runtime config key must use snake_case: "
                            + ".".join((*path, str(key)))
                        )
                    if key in {
                        "private_key",
                        "private_key_b64",
                        "certificate_b64",
                        "credential_encryption_key",
                    }:
                        errors.append(
                            "Runtime key/certificate material must use *_base64: "
                            + ".".join((*path, key))
                        )
                    if key in credential_fields and isinstance(item, str):
                        for variable in re.findall(r"\$\{([A-Z0-9_]+)\}", item):
                            if not re.fullmatch(
                                r"AG_[A-Z0-9]+_[A-Z0-9]+(?:_[A-Z0-9]+)+", variable
                            ):
                                errors.append(
                                    "Explicit secret references must use AG_<MODULE>_<DOMAIN> names: "
                                    + variable
                                )
                    inspect(item, (*path, str(key)))

        inspect(runtime)

    @staticmethod
    def _verify(_context: VerificationContext) -> VerificationResult:
        started = time.monotonic()
        errors: list[str] = []
        sql = E2EOtherDefinitions.AUTHGUARD_INIT_SQL_PATH.read_text(encoding="utf-8")
        scenario_data = json.loads(
            E2EOtherDefinitions.SCENARIOS_PATH.read_text(encoding="utf-8")
        )
        E2ES02ScenarioDataConsistencyVerifier._verify_runtime_fixture(
            scenario_data, errors
        )
        mock_idp = (
            E2EOtherDefinitions.DEPLOY_DIR
            / "mock-external-idp-service/source/app/server.py"
        ).read_text(encoding="utf-8")
        authorization_verifier = (
            E2EOtherDefinitions.DEPLOY_DIR.parent
            / "verifier/authz/s31_gateway_authorization.py"
        ).read_text(encoding="utf-8")
        with closing(sqlite3.connect(":memory:")) as connection:
            E2ESQLiteImporter.import_file(
                connection, E2EOtherDefinitions.AUTHGUARD_INIT_SQL_PATH
            )
            database_ids = {
                row[0]
                for row in E2ESQLiteChecker.query(
                    connection, "SELECT id FROM e2e_authguard_customer_growth_jobs"
                )
            }
            row_count = len(database_ids)
        scenarios = scenario_data.get("authz", {}).get("scenarios", [])
        scenario_ids = [scenario.get("id") for scenario in scenarios]
        if scenario_data.get("version") != 4:
            errors.append("AuthGuard E2E scenario data version must be 4")
        if f"CREATE TABLE {BUSINESS_TABLE}" not in sql:
            errors.append(
                f"shared scenario data must create isolated business table {BUSINESS_TABLE}"
            )
        authn = scenario_data.get("authn", {})
        provider_flows = authn.get("provider_flows", [])
        linking = authn.get("account_linking", {})
        federation = scenario_data.get("principal_federation", {})
        keycloak = federation.get("keycloak", {})
        ldap = federation.get("ldap", {})
        provider_ids = {flow.get("provider_id") for flow in provider_flows}
        if provider_ids != {"github", "google", "wechat", "wecom", "qq", "entraid"}:
            errors.append(
                "AuthN scenario data must cover GitHub, Google, WeChat, WeCom, QQ and tenant-pinned Entra provider flows"
            )
        protocols = {
            flow.get("provider_id"): flow.get("protocol") for flow in provider_flows
        }
        if protocols != {
            "github": "oauth2",
            "google": "oauth2",
            "wechat": "oauth2-like",
            "wecom": "oauth2-like",
            "qq": "oauth2-like",
            "entraid": "oauth2",
        }:
            errors.append(
                "mock IdP flows must stay OAuth/OAuth-like; OIDC belongs to Keycloak"
            )
        mock_endpoints = {
            "/github/login/oauth/authorize": "get",
            "/github/login/oauth/access_token": "post",
            "/github/user": "get",
            "/google/o/oauth2/v2/auth": "get",
            "/google/token": "post",
            "/google/oauth2/v3/userinfo": "get",
            "/wechat/connect/qrconnect": "get",
            "/wechat/sns/oauth2/access_token": "get",
            "/wecom/connect/oauth2/authorize": "get",
            "/wecom/cgi-bin/gettoken": "get",
            "/wecom/cgi-bin/auth/getuserinfo": "get",
            "/qq/oauth2.0/authorize": "get",
            "/qq/oauth2.0/token": "get",
            "/qq/oauth2.0/me": "get",
            "/entraid/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize": "get",
            "/entraid/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token": "post",
            "/entraid/graph/v1.0/me": "get",
            "/directory/v1/<kind>/search": "get",
            "/directory/v1/<kind>": "post",
            "/directory/v1/<kind>/<identifier>": "route",
            "/sms/send": "post",
            "/sms/code": "get",
        }
        actual_mock_endpoints = {
            endpoint: method
            for method, endpoint in re.findall(
                r'@app\.(get|post|route)\("([^"{]+)"', mock_idp
            )
        }
        expected_mock_endpoints = {
            **mock_endpoints,
            "/healthz": "get",
            "/__e2e/<provider>/calls": "get",
            "/__e2e/<provider>/fault": "post",
            "/fault/ethereum/<chain_id>/timeout": "post",
        }
        if actual_mock_endpoints != expected_mock_endpoints:
            errors.append(
                f"mock service routes must match the OAuth-like, directory, health and explicit fault contracts: actual={sorted(actual_mock_endpoints)}"
            )
        wire_contracts = (
            'return _authorize("github", "client_id")',
            '"application/json" in request.headers.get("Accept", "")',
            'return _authorize("google", "client_id")',
            'return _authorize("wechat", "appid")',
            'request.args.get("secret", "")',
            'return _authorize("qq", "client_id")',
            'request.args.get("fmt") == "json"',
            'request.args.get("access_token", "")',
            "docs.github.com/",
            "developers.google.com/",
            "developers.weixin.qq.com/",
            "wiki.connect.qq.com/",
        )
        if missing := [value for value in wire_contracts if value not in mock_idp]:
            errors.append(f"mock IdP wire/docs contracts are incomplete: {missing}")
        expected_support = {
            "ldap",
            "oidc",
            "saml2",
            "oauth2:github",
            "oauth2:google",
            "oauth2:wechat",
            "oauth2:qq",
            "oauth2:wecom",
            "oauth2:entraid",
        }
        if set(linking.get("support_providers", [])) != expected_support:
            errors.append(
                "AuthN scenario data must expose explicit linking for the configured federation providers"
            )
        keycloak_users = keycloak.get("users", [])
        keycloak_groups = keycloak.get("groups", [])
        if (
            len(keycloak_users) != 3
            or len(keycloak_groups) != 2
            or (not keycloak.get("workload"))
        ):
            errors.append(
                "Keycloak federation must cover three users, two groups, and one workload"
            )
        federated_ids = [
            identity.get("principal_id")
            for identity in [
                *keycloak_users,
                *keycloak_groups,
                keycloak.get("workload", {}),
            ]
        ]
        if len(federated_ids) != len(set(federated_ids)) or any(
            (not value for value in federated_ids)
        ):
            errors.append(
                "federated Keycloak principal IDs must be non-empty and unique"
            )
        if not ldap.get("direct", {}).get("provider_id") or not ldap.get(
            "identity", {}
        ).get("immutable_id_attribute"):
            errors.append(
                "direct LDAP federation must define a provider and immutable identity"
            )
        if len(scenarios) < 30:
            errors.append("at least 30 authorization scenarios are required")
        if len(scenario_ids) != len(set(scenario_ids)):
            errors.append("authorization scenario ids must be unique")
        gateway_contracts = (
            "LIST action with empty data scope",
            "empty data scope hides every seeded row",
            "create denied by AuthZ",
            "forbidden create Envoy ext_authz.denied",
            "workload without create action is rejected by AuthZ",
            "all five PostgreSQL schemas exactly match",
            "row matrix verified",
        )
        if missing := [
            value for value in gateway_contracts if value not in authorization_verifier
        ]:
            errors.append(
                f"real gateway resource-authorization assertions are incomplete: {missing}"
            )
        row_oracle_principals = (
            "01a23497-772c-7114-aeb7-f240899f2874",
            "01a23497-772c-79e7-82d6-88ab824493bb",
            "01a23497-772c-7007-8c90-fc7bfb27e3b2",
            "01a23497-772c-7dd0-a2a5-12f6db3daf22",
        )
        if missing := [
            principal
            for principal in row_oracle_principals
            if principal not in authorization_verifier
        ]:
            errors.append(f"phase 17 row-access oracle is incomplete: {missing}")
        for scenario in scenarios:
            referenced_ids = set(scenario.get("expected_job_ids", []))
            if not referenced_ids.issubset(database_ids):
                errors.append(f"{scenario.get('id')}: expected unknown database ids")
            parts = scenario.get("resource_urn", "").split(":")
            if (
                len(parts) < 7
                or parts[:2] != ["urn", "iam"]
                or parts[2] != "global"
                or parts[4] != "customer-growth"
            ):
                errors.append(
                    f"{scenario.get('id')}: route resource must use the global "
                    "partition and customer-growth service"
                )
            urns = [
                *scenario.get("allow_resource_urns", []),
                *scenario.get("deny_resource_urns", []),
            ]
            if any((not urn.startswith("urn:iam:") for urn in urns)):
                errors.append(f"{scenario.get('id')}: grant contains a non-IAM URN")
        operations = {scenario.get("operation") for scenario in scenarios}
        if operations != {"list", "get", "create", "update", "delete"}:
            errors.append(
                f"CRUD operation coverage is incomplete: {sorted(operations)}"
            )
        if not any(
            (
                "/*" in urn
                for scenario in scenarios
                for urn in scenario.get("allow_resource_urns", [])
            )
        ):
            errors.append("single-segment wildcard coverage is missing")
        if not any(
            (
                "/**" in urn or urn.endswith(":**")
                for scenario in scenarios
                for urn in scenario.get("allow_resource_urns", [])
            )
        ):
            errors.append("recursive globstar coverage is missing")
        condition_scenarios = [
            scenario for scenario in scenarios if scenario.get("conditions")
        ]
        if len(condition_scenarios) < 10:
            errors.append(
                "at least ten conditional authorization scenarios are required"
            )
        if not any(
            ("sourceIp" in scenario["conditions"] for scenario in condition_scenarios)
        ):
            errors.append("source IP condition coverage is missing")
        details = [
            f"Shared database rows: {row_count}",
            f"Isolated business table: {BUSINESS_TABLE}",
            f"Shared authorization scenarios: {len(scenarios)}",
            f"Conditional gateway scenarios: {len(condition_scenarios)}",
            "CRUD, action isolation, *, **, explicit deny, IP, transport, MFA, and claims",
            "AuthN covers realistic OAuth-like contracts including tenant-pinned Entra; custom discovery uses its own directory API",
            "Enterprise federation covers Keycloak USER/GROUP/WORKLOAD and direct LDAP identity",
            "All five deployed Biz services assert functional 403 and zero-row data scopes for user/workload callers",
        ]
        details.extend(errors)
        return VerificationResult(
            scenario_id="02",
            title="Shared SQL and authorization scenario data consistency",
            passed=not errors,
            duration_seconds=time.monotonic() - started,
            details=details,
        )
