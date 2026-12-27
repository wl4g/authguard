"""Case topology, scenario data paths and execution definitions."""

from __future__ import annotations
from util.images import E2EImagesDefinitions
import os
from functools import cache
from pathlib import Path


class E2EOtherDefinitions:
    WORKLOAD_DIRECTORIES = {
        "go-sqlx": "mock-biz-growth-job-service-golang",
        "rust-sqlx": "mock-biz-growth-job-service-rust",
        "python-sqlalchemy": "mock-biz-growth-job-service-python",
        "spring-jdbc": "mock-biz-growth-job-service-java",
        "spring-jpa": "mock-biz-growth-job-service-java",
    }
    JOB_LIST_SCOPE = "customer-growth.job.list"
    JOB_LIST_ROLE = "Customer Growth Collection Reader"
    CUSTOMER_GROWTH_URN = "urn:iam:default:customer-growth:job:"
    JOB_PROJECT_PATH = "/customer-growth/workspace/customer-insights/project/{project}/jobs"
    RETENTION_JOBS = JOB_PROJECT_PATH.format(project="retention-analytics")
    FORECAST_JOBS = JOB_PROJECT_PATH.format(project="lifetime-value-forecasting")
    WORKLOAD_HOSTS = {
        component: f"e2e-authguard-{component}.customer-growth.local"
        for component in E2EImagesDefinitions.WORKLOADS
    }
    E2E_DIR = Path(__file__).resolve().parents[1]
    USE_CASE_DIR = E2E_DIR
    PROJECT_ROOT = USE_CASE_DIR.parents[1]
    DEPLOY_DIR = E2E_DIR / "deploy"
    AUTHGUARD_DEPLOY_DIR = DEPLOY_DIR / "mock-biz-gateway-service"
    AUTHGUARD_DOCKERFILE = AUTHGUARD_DEPLOY_DIR / "Dockerfile"
    AUTHGUARD_WEB_DOCKERFILE = AUTHGUARD_DEPLOY_DIR / "web" / "Dockerfile"
    AUTHGUARD_CONFIG_DIR = AUTHGUARD_DEPLOY_DIR / "config"
    POLICY_FIXTURE_PATH = AUTHGUARD_CONFIG_DIR / "customer-growth.v1.policy.json"
    AUTHGUARD_INIT_SQL_PATH = AUTHGUARD_CONFIG_DIR / "init.sql"
    SCENARIOS_PATH = E2E_DIR / "verifier" / "scenarios.json"
    AUTHGUARD_JWT_KEYS_DIR = AUTHGUARD_CONFIG_DIR / "jwt-keys"
    KEYCLOAK_CONFIG_DIR = DEPLOY_DIR / "keycloak" / "source"
    KEYCLOAK_REALM_PATH = KEYCLOAK_CONFIG_DIR / "realm.json"
    REPORTS_DIR = E2E_DIR / "reports"
    SCENARIOS = {
        "01": (
            "Use-case structure and project boundaries",
            "verifier.infra.s01_structure",
        ),
        "02": (
            "Shared SQL and scenario data consistency",
            "verifier.infra.s02_scenario_data_consistency",
        ),
        "03": (
            "Release provenance and PR-scoped cleanup (API fixtures)",
            "verifier.infra.s03_release_lifecycle",
        ),
        "04": (
            "Native OIDC server, SQLite/PostgreSQL and four SDK clients over TLS",
            "verifier.authn.standalone.s04_oidc_login",
        ),
        "08": (
            "AuthN: dynamic tenant federation through native OIDC and SAML",
            "verifier.authn.federation.s08_dynamic_federation_login",
        ),
        "07": (
            "Native SAML 2.0 IdP and browser SSO with OneLogin python3-saml",
            "verifier.authn.standalone.s07_saml2_login",
        ),
        "00": (
            "Infrastructure: deployment and middleware initialization",
            "verifier.infra.s00_infrastructure",
        ),
        "06": (
            "Certificate and secret ownership, private/public issuers (render fixtures)",
            "verifier.infra.s06_certificate_contracts",
        ),
        "05": (
            "Transport: verified TLS and fail-closed upstream trust",
            "verifier.infra.s05_transport_tls",
        ),
        "30": (
            "AuthZ: federation and administrator pre-authorization",
            "verifier.authz.s30_principal_preauthorization",
        ),
        "10": (
            "AuthN: github OAuth2-like login and business access",
            "verifier.authn.federation.s10_oauth2_github_federation_login",
        ),
        "11": (
            "AuthN: google OAuth2-like login and business access",
            "verifier.authn.federation.s11_oauth2_google_federation_login",
        ),
        "12": (
            "AuthN: wechat OAuth2-like login and business access",
            "verifier.authn.federation.s12_oauth2_wechat_federation_login",
        ),
        "13": (
            "AuthN: wecom OAuth2-like login and business access",
            "verifier.authn.federation.s13_oauth2_wecom_federation_login",
        ),
        "14": (
            "AuthN: qq OAuth2-like login and business access",
            "verifier.authn.federation.s14_oauth2_qq_federation_login",
        ),
        "15": (
            "AuthN: tenant-pinned Entra v2 and Graph profile (local IdP)",
            "verifier.authn.federation.s15_oauth2_entraid_federation_login",
        ),
        "16": (
            "AuthN: OIDC federation login and business access",
            "verifier.authn.federation.s16_oidc_federation_login",
        ),
        "17": (
            "AuthN: SAML federation login and business access",
            "verifier.authn.federation.s17_saml2_federation_login",
        ),
        "18": (
            "AuthN: LDAP password/TOTP login and business access",
            "verifier.authn.federation.s18_ldap_federation_login",
        ),
        "19": (
            "AuthN: password/TOTP login and business access",
            "verifier.authn.standalone.s19_password_login",
        ),
        "20": (
            "AuthN: WebAuthn login and business access",
            "verifier.authn.standalone.s20_webauthn_login",
        ),
        "21": (
            "AuthN: Bitcoin BIP-322 login and business access",
            "verifier.authn.standalone.s21_wallet_bitcoin_login",
        ),
        "22": (
            "AuthN: CAIP/Solana login and business access",
            "verifier.authn.standalone.s22_wallet_caip_login",
        ),
        "23": (
            "AuthN: EVM EOA/contract login and business access",
            "verifier.authn.standalone.s23_wallet_evm_login",
        ),
        "24": (
            "Workload SA authentication and analysis-to-notification authorization",
            "verifier.authn.standalone.s24_workload_sa_login",
        ),
        "25": (
            "Public registration (official Cloudflare test keys), TLS SMTP, invitations and MFA",
            "verifier.authn.standalone.s25_account_registration",
        ),
        "26": (
            "AuthN: mobile-number OTP account linking",
            "verifier.authn.standalone.s26_mobile_linking",
        ),
        "32": (
            "Stable directory identities and explicit canonical Principal crosswalks",
            "verifier.authz.s32_identity_bindings",
        ),
        "33": (
            "Enterprise LDAP groups and self-service resource policy",
            "verifier.authz.s33_resource_policy",
        ),
        "31": (
            "AuthZ: gateway and all five business CRUD stacks",
            "verifier.authz.s31_gateway_authorization",
        ),
        "40": (
            "Web: authentication and Dashboard journeys",
            "verifier.web.s40_authguard_ui",
        ),
        "41": (
            "Web: hosted branding and return-target safety",
            "verifier.web.s41_hosted_login",
        ),
        "42": (
            "Web: Module Federation and UI isolation (API fixtures)",
            "verifier.web.s42_module_federation",
        ),
        "50": ("Observability: metrics and diagnostics", "verifier.otel.s50_metrics"),
        "51": ("Observability: distributed tracing", "verifier.otel.s51_tracing"),
        "52": ("Observability: structured logs", "verifier.otel.s52_logs"),
        "53": ("Observability: Grafana infrastructure and application dashboards", "verifier.otel.s53_grafana"),
    }
    KUBERNETES_ONLY_SCENARIOS = frozenset({"53"})
    # Independent fixtures finish before the full topology to bound memory.
    DEFAULT_SCENARIOS = (
        "01",
        "02",
        "03",
        "42",
        "04",
        "07",
        "08",
        "06",
        "00",
        "05",
        "30",
        "32",
        "10",
        "11",
        "12",
        "13",
        "14",
        "15",
        "16",
        "17",
        "18",
        "19",
        "20",
        "21",
        "22",
        "23",
        "24",
        "31",
        "40",
        "41",
        "50",
        "51",
        "52",
        "53",
        # Registration faults roll both services and reset process-local metrics.
        "25",
        "26",
        "33",
    )
    COMPONENTS = {
        "mailpit": "mailpit",
        "notification": "mock-notification-service",
        "authguard": "mock-biz-gateway-service",
        "keycloak": "keycloak",
        "ldap": "ldap",
        "mock-idp": "mock-external-idp-service",
        "anvil": "anvil",
        "solana": "solana",
        **WORKLOAD_DIRECTORIES,
    }
    SUPPORT_COMPONENTS = (
        "mailpit",
        "keycloak",
        "ldap",
        "mock-idp",
        "anvil",
        "solana",
    )

    CHART_ALIASES = {
        "mailpit": "mock-mailpit",
        "notification": "mock-notification-service",
        "keycloak": "mock-keycloak",
        "ldap": "mock-ldap",
        "mock-idp": "mock-external-idp-service",
        "anvil": "mock-anvil",
        "solana": "mock-solana",
        "go-sqlx": "mock-biz-growth-job-service-golang",
        "rust-sqlx": "mock-biz-growth-job-service-rust",
        "python-sqlalchemy": "mock-biz-growth-job-service-python",
        "spring-jdbc": "mock-biz-growth-job-service-java",
        "spring-jpa": "mock-biz-growth-job-service-java",
    }

    @classmethod
    def chart(cls, component: str) -> Path:
        return E2EOtherDefinitions.DEPLOY_DIR / cls.COMPONENTS[component] / "helm"

    @staticmethod
    def select(values: dict, component: str) -> dict:
        if component in E2EOtherDefinitions.WORKLOAD_DIRECTORIES:
            return {
                **{
                    key: values[key]
                    for key in (
                        "global",
                        "support",
                        "authguard",
                        "postgresql",
                        "gateway",
                        "customerGrowth",
                    )
                },
                "workloads": {
                    key: values["workloads"][key]
                    for key in (
                        ("spring-jdbc", "spring-jpa")
                        if component in ("spring-jdbc", "spring-jpa")
                        else (component,)
                    )
                },
            }
        keys = {
            "mailpit": ("support", "mailpit"),
            "notification": ("support", "notification", "authguard", "gateway"),
            "authguard": (
                "support",
                "global",
                "authguard",
                "authguard-middleware",
                "mockSources",
                "mockBusiness",
            ),
            "keycloak": ("support", "keycloak"),
            "ldap": ("support", "ldap"),
            "mock-idp": ("support", "mockIdp"),
            "anvil": ("support", "anvil"),
            "solana": ("support", "solana"),
        }[component]
        selected = {key: values[key] for key in ("global", *keys) if key in values}
        if component == "authguard" and values.get("support", {}).get("enabled", False):
            selected["keycloak"] = {
                key: values["keycloak"][key]
                for key in (
                    "authnClientSecret",
                    "realmSigningPrivateKey",
                    "realmSigningCertificate",
                    "realmSigningPublicKeyBase64",
                    "resignJwtPrivateKey",
                    "discoveryJwtPrivateKeyBase64",
                    "discoveryJwtJwks",
                )
            }
            selected["ldap"] = {"bindPassword": values["ldap"]["bindPassword"]}
            selected["mockIdp"] = {"directoryApiKey": values["mockIdp"]["directoryApiKey"]}
            selected["mailpit"] = values["mailpit"]
            selected["databaseBootstrap"] = values["postgresql"]
            selected["workloads"] = values["workloads"]
            for child, alias in E2EOtherDefinitions.CHART_ALIASES.items():
                selected[alias] = E2EOtherDefinitions.select(values, child)
        return selected

    @classmethod
    def values(cls, environment=None) -> dict:
        import yaml

        values = {}
        for directory in dict.fromkeys(cls.COMPONENTS.values()):
            own = (
                yaml.safe_load(
                    (
                        E2EOtherDefinitions.DEPLOY_DIR / directory / "helm/values.yaml"
                    ).read_text()
                )
                or {}
            )
            cls.merge(values, own)
        values["postgresql"] = values.pop("databaseBootstrap")
        values["keycloak"][
            "realm"
        ] = E2EOtherDefinitions.KEYCLOAK_REALM_PATH.read_text()
        keys = {
            "realmSigningPrivateKey": "realm-signing-key.pem",
            "realmSigningCertificate": "realm-signing-cert.pem",
            "realmSigningJwks": "realm-signing-jwk.json",
            "resignJwtPrivateKey": "resign-jwt-key.pem",
            "resignJwtPublicKey": "resign-jwt-key.pub.pem",
        }
        values["keycloak"].update(
            {
                name: (E2EOtherDefinitions.AUTHGUARD_JWT_KEYS_DIR / file).read_text()
                for name, file in keys.items()
            }
        )
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        import base64
        import json

        realm_certificate = x509.load_pem_x509_certificate(
            values["keycloak"]["realmSigningCertificate"].encode()
        )
        values["keycloak"]["realmSigningPublicKeyBase64"] = base64.b64encode(
            realm_certificate.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        ).decode()

        private = (cls.PROJECT_ROOT / "src/sdk/testdata/workload-key.pem").read_bytes()
        public = (
            serialization.load_pem_private_key(private, None)
            .public_key()
            .public_numbers()
        )
        encode = (
            lambda number: base64.urlsafe_b64encode(
                number.to_bytes((number.bit_length() + 7) // 8, "big")
            )
            .decode()
            .rstrip("=")
        )
        values["keycloak"]["discoveryJwtPrivateKeyBase64"] = base64.b64encode(
            private
        ).decode()
        values["keycloak"]["discoveryJwtJwks"] = json.dumps(
            {
                "keys": [
                    {
                        "kty": "RSA",
                        "alg": "RS256",
                        "use": "sig",
                        "kid": "discovery",
                        "n": encode(public.n),
                        "e": encode(public.e),
                    }
                ]
            }
        )

        values["postgresql"][
            "initSQL"
        ] = E2EOtherDefinitions.AUTHGUARD_INIT_SQL_PATH.read_text()
        from util.ldap import E2ELdap
        ldap = values["ldap"]
        ldap["bindPasswordHash"] = E2ELdap.password_hash(ldap["bindPassword"])
        ldap["userPasswordHash"] = E2ELdap.password_hash(ldap["userPassword"])
        for asset in ("tree", "entries", "security"):
            ldap[asset] = (cls.DEPLOY_DIR / "ldap/source" / (asset + ".ldif")).read_text()
        values["config"] = (
            E2EOtherDefinitions.AUTHGUARD_CONFIG_DIR / "envoy.yaml"
        ).read_text()
        values["authguard"]["grpcTarget"] = "authguard:8081"
        values["gateway"] = {"name": "gateway"}
        for path, image in E2EImagesDefinitions.helm_values(environment).items():
            cls.set_value(values, path, image)
        return values

    @classmethod
    def merge(cls, target: dict, source: dict) -> None:
        for key, value in source.items():
            if isinstance(value, dict) and isinstance(target.get(key), dict):
                cls.merge(target[key], value)
            else:
                target[key] = value

    @staticmethod
    def set_value(values: dict, path: str, value: str) -> None:
        keys = path.split(".")
        for key in keys[:-1]:
            values = values.setdefault(key, {})
        values[keys[-1]] = value

    WORKLOAD_APPLICATION_IDS = {'go-sqlx': 'growth-job-service-golang', 'rust-sqlx': 'growth-job-service-rust', 'python-sqlalchemy': 'growth-job-service-python', 'spring-jdbc': 'growth-job-service-java-jdbc', 'spring-jpa': 'growth-job-service-java-jpa'}

    AUTHGUARD_API_TOKEN = "e2e-authguard-api-token"
    AUTHN_HOST = "e2e-authguard-authn.customer-growth.local"
    CUSTOMER_GROWTH_HOST = "customer-growth.local"
    CUSTOMER_GROWTH_FALLBACK_HOST = "customer-growth-default.local"
    AUTHN_BROWSER_HOST = AUTHN_HOST
    LOCAL_PORT_RANGE = range(28800, 28900)
    GROUP_EXTERNAL_IDS = {
        "direct-readers": "group:11111111-1111-4111-8111-111111111111",
        "token-editors": "group:22222222-2222-4222-8222-222222222222",
    }
    GROUP_PRINCIPAL_IDS = {
        "direct-readers": "01a23497-772c-7d5b-b39d-8bd5c2cd38f5",
        "token-editors": "01a23497-772c-7b84-8e99-c11ed7472e83",
    }

    @classmethod
    @cache
    def management(cls) -> dict:
        import yaml

        config = yaml.safe_load((cls.PROJECT_ROOT / "etc/authguard.yaml").read_text())[
            "mgmt"
        ]
        port = int(config["port"])
        path = config["metrics"]["path"]
        if not 0 < port < 65536 or not path.startswith("/"):
            raise ValueError("invalid management endpoint in etc/authguard.yaml")
        return config
