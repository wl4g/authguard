use std::sync::Mutex;

use super::*;
use crate::config::{
    DiscoveryAuthProperties, KeycloakPrincipalDiscoveryProperties, PrivateKeyJwtProperties,
};

impl AppConfigProperties {
    fn from_default_yaml() -> anyhow::Result<Self> {
        Config::builder()
            .add_source(File::from_str(DEFAULT_CONFIG_YAML, FileFormat::Yaml))
            .build()?
            .try_deserialize::<Self>()
            .context("decode default AuthGuard configuration")
    }
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn native_oidc_requires_shared_cache_outside_loopback_development() {
    let mut authn = AuthnProperties::default();
    authn.standalone.oidc.enabled = true;
    authn.canonical.token.issuer = "https://login.authguard.example".into();
    let cache = CacheProperties::default();
    assert!(validate_authn(&authn, &cache).is_err());
    authn.canonical.token.issuer = "https://localhost:8443".into();
    validate_authn(&authn, &cache).unwrap();
    authn.standalone.oidc.enabled = false;
    authn.standalone.password.totp.enabled = true;
    assert!(validate_authn(&authn, &cache).is_err());
    authn.standalone.password.totp.credential_encryption_key_base64 =
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into();
    validate_authn(&authn, &cache).unwrap();
    authn.canonical.token.issuer = "https://login.authguard.example".into();
    assert!(validate_authn(&authn, &cache).is_err());
}

struct EnvCleanup(Vec<&'static str>);

impl Drop for EnvCleanup {
    fn drop(&mut self) {
        for name in &self.0 {
            std::env::remove_var(name);
        }
    }
}

fn apply_overrides(yaml: &str, entries: &[(&str, &str)]) -> serde_yaml::Value {
    let mut value = serde_yaml::from_str(yaml).expect("test YAML");
    apply_environment_entries(
        &mut value,
        entries.iter().map(|(name, value)| ((*name).to_string(), (*value).to_string())),
    )
    .expect("environment overrides");
    value
}

#[test]
fn environment_overrides_scalar_types_and_relaxed_names() {
    let value = apply_overrides(
        "server: {authz: {service_name: yaml, api_http_bind: 0.0.0.0:8080}}\nmgmt: {otel: {enabled: false}}\n",
        &[
            ("AUTHGUARD__SERVER__AUTHZ__SERVICE_NAME", "env-service"),
            ("AUTHGUARD__SERVER__AUTHZ__API_HTTP_BIND", "0.0.0.0:8180"),
            ("AUTHGUARD__MGMT__OTEL__ENABLED", "true"),
        ],
    );
    assert_eq!(value["server"]["authz"]["service_name"], "env-service");
    assert_eq!(value["server"]["authz"]["api_http_bind"], "0.0.0.0:8180");
    assert_eq!(value["mgmt"]["otel"]["enabled"], true);
}

#[test]
fn environment_overrides_scalar_array_elements() {
    let value = apply_overrides(
        "cache: {redis: {nodes: [redis-0:6379, redis-1:6379]}}\n",
        &[("AUTHGUARD__CACHE__REDIS__NODES[1]", "redis-2:6379")],
    );
    assert_eq!(value["cache"]["redis"]["nodes"][1], "redis-2:6379");
}

#[test]
fn environment_overrides_objects_inside_arrays() {
    let value = apply_overrides(
        "arbitrary: {entries: [{enabled: false}, {enabled: false}]}\n",
        &[("AUTHGUARD__ARBITRARY__ENTRIES[1]__ENABLED", "true")],
    );
    assert_eq!(value["arbitrary"]["entries"][1]["enabled"], true);
}

#[test]
fn environment_supports_kubernetes_safe_array_indices() {
    let mut config = serde_yaml::Value::Null;
    apply_environment_entries(
        &mut config,
        [("AUTHGUARD__ARBITRARY__ENTRIES__INDEX_0__ENABLED".to_string(), "true".to_string())],
    )
    .expect("Kubernetes-safe array override");
    assert_eq!(config["arbitrary"]["entries"][0]["enabled"], true);
}

#[test]
fn environment_supports_bracket_indices_on_arbitrary_nested_shapes() {
    let value = apply_overrides(
        "arbitrary: {entries: [{adapter: {enabled: false}}, {adapter: {enabled: false}}]}\n",
        &[("AUTHGUARD__ARBITRARY__ENTRIES[1]__ADAPTER__ENABLED", "true")],
    );
    assert_eq!(value["arbitrary"]["entries"][1]["adapter"]["enabled"], true);
}

#[test]
fn environment_overrides_dynamic_provider_maps() {
    let value = apply_overrides(
        "authn: {federation: {oauth2: {providers: {github: {identity: {subject: '$.id'}}}}}}\n",
        &[(
            "AUTHGUARD__AUTHN__FEDERATION__OAUTH2__PROVIDERS__GITHUB__IDENTITY__SUBJECT",
            "$.node_id",
        )],
    );
    assert_eq!(
        value["authn"]["federation"]["oauth2"]["providers"]["github"]["identity"]["subject"],
        "$.node_id"
    );
}

#[test]
fn environment_creates_nested_map_and_array_values() {
    let value = apply_overrides(
        "authn: {canonical: {account_linking: {allow_link: {}}}}\n",
        &[("AUTHGUARD__AUTHN__CANONICAL__ACCOUNT_LINKING__ALLOW_LINK__CORPORATE_DSP[0]", "github")],
    );
    assert_eq!(
        value["authn"]["canonical"]["account_linking"]["allow_link"]["corporate_dsp"][0],
        "github"
    );
}

#[test]
fn provider_runtime_templates_are_not_treated_as_secret_environment_refs() {
    let mut value = serde_yaml::from_str(
            "authn: {federation: {oauth2: {providers: {wechat: {token: {query: {appid: '{{client_id}}', secret: '{{client_secret}}', code: '{{code}}', redirect: '{{redirect_uri}}'}}}}}}}\n",
        )
        .expect("provider YAML");
    expand_authn_owned_env_refs(&mut value, &HashMap::new()).expect("runtime templates");
    let query = &value["authn"]["federation"]["oauth2"]["providers"]["wechat"]["token"]["query"];
    assert_eq!(query["appid"], "{{client_id}}");
    assert_eq!(query["secret"], "{{client_secret}}");
    assert_eq!(query["code"], "{{code}}");
    assert_eq!(query["redirect"], "{{redirect_uri}}");
}

#[test]
fn environment_rejects_malformed_array_indices() {
    let mut value = serde_yaml::from_str("authn: {}\n").expect("test YAML");
    let error = apply_environment_entries(
        &mut value,
        [("AUTHGUARD__AUTHN__PROVIDERS[one]".to_string(), "github".to_string())],
    )
    .expect_err("invalid index must fail");
    assert!(error.to_string().contains("parse environment override"));
}

#[test]
fn arbitrary_nested_environment_values_override_yaml() {
    let _guard = ENV_LOCK.lock().unwrap();
    let cleanup = EnvCleanup(vec![
        "AUTHGUARD__AUTHN__CANONICAL__TOKEN__AUDIENCE",
        "AUTHGUARD__AUTHN__CANONICAL__CHALLENGE_TTL",
        "AUTHGUARD__STORAGE__POSTGRES__MAX_CONNECTIONS",
        "AUTHGUARD__MGMT__OTEL__ENABLED",
    ]);
    let directory = std::env::temp_dir().join(format!("authguard-config-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("authguard.yaml");
    std::fs::write(
        &file,
        r"
authn:
  canonical:
    token:
      audience: yaml-audience
    challenge_ttl: 1m
storage:
  provider: SQLite
  postgres:
    max_connections: 2
logging: {}
mgmt:
  metrics: {}
  otel:
    enabled: false
",
    )
    .unwrap();
    std::env::set_var("AUTHGUARD__AUTHN__CANONICAL__TOKEN__AUDIENCE", "env-audience");
    std::env::set_var("AUTHGUARD__AUTHN__CANONICAL__CHALLENGE_TTL", "3m");
    std::env::set_var("AUTHGUARD__STORAGE__POSTGRES__MAX_CONNECTIONS", "17");
    std::env::set_var("AUTHGUARD__MGMT__OTEL__ENABLED", "true");

    let config = AppConfigProperties::load_for_authn(&file).unwrap();
    std::fs::remove_dir_all(&directory).ok();
    drop(cleanup);

    assert_eq!(config.authn.canonical.token.audience, "env-audience");
    assert_eq!(config.authn.canonical.challenge_ttl, Duration::from_secs(180));
    assert_eq!(config.storage.postgres.max_connections, 17);
    assert!(config.mgmt.otel.enabled);
}

#[test]
fn each_service_resolves_only_its_owned_secret_subtree() {
    let mut authorization_view = serde_yaml::from_str::<serde_yaml::Value>(
        r"
authn:
  canonical:
    token:
      private_key_base64: ${AUTHN_ONLY_KEY}
authz:
  api:
    token: resolved-authz-secret
",
    )
    .unwrap();
    expand_authz_owned_env_refs(&mut authorization_view, &HashMap::new()).unwrap();
    assert_eq!(
        authorization_view["authn"]["canonical"]["token"]["private_key_base64"].as_str(),
        Some("${AUTHN_ONLY_KEY}")
    );

    let mut authentication_view = serde_yaml::from_str::<serde_yaml::Value>(
        r"
authn:
  federation:
    oauth2:
      providers: {}
authz:
  api:
    token: ${AUTHZ_ONLY_SECRET}
storage: {}
logging: {}
mgmt: {}
",
    )
    .unwrap();
    expand_authn_owned_env_refs(&mut authentication_view, &HashMap::new()).unwrap();
    assert_eq!(authentication_view["authz"]["api"]["token"].as_str(), Some("${AUTHZ_ONLY_SECRET}"));
}

#[test]
fn provider_yaml_keeps_protocol_and_linking_policy_separate() {
    let config: AuthnProperties = serde_yaml::from_str(
        r"
canonical:
  account_linking:
    strategy: explicit
    authoritative_providers:
    - corporate-dsp
    allow_link:
      corporate-dsp:
      - github
      - wechat
federation:
  oauth2:
    providers:
      corporate-oidc:
        type: oidc
        issuer: https://sso.example.com/realms/corporate
        client_id: authguard
        client_secret: test-only-secret
        callback_url: https://app.example.com/auth/federation/oidc/corporate-oidc/callback
        scopes:
        - openid
        - profile
        - email
        userinfo: true
        token_introspection:
          endpoint: https://sso.example.com/realms/corporate/protocol/openid-connect/token/introspect
          accepted_audiences:
          - customer-growth-analysis-platform
        identity:
          subject: $.sub
          username: $.preferred_username
          email: $.email
      github:
        type: oauth2
        issuer: https://github.com
        authorization:
          endpoint: https://github.com/login/oauth/authorize
          scopes:
          - read:user
          - user:email
        token:
          endpoint: https://github.com/login/oauth/access_token
          method: POST
        identity:
          endpoint: https://api.github.com/user
          subject: $.id
          username: $.login
          email: $.email
",
    )
    .expect("provider configuration");

    let ProviderProperties::Oidc(oidc) = &config.federation.oauth2.providers["corporate-oidc"]
    else {
        panic!("corporate-oidc must decode as OIDC");
    };
    assert_eq!(
        oidc.token_introspection.as_ref().expect("introspection").accepted_audiences,
        ["customer-growth-analysis-platform"]
    );
    assert!(matches!(config.federation.oauth2.providers["github"], ProviderProperties::OAuth2(_)));
    assert_eq!(config.canonical.account_linking.strategy, LinkingStrategy::Explicit);
    assert!(config.canonical.account_linking.allow_link["corporate-dsp"].contains("github"));
}

#[test]
fn provider_cannot_declare_account_governance_role() {
    let error = serde_yaml::from_str::<AuthnProperties>(
        r"
federation:
  oauth2:
    providers:
      github:
        type: oauth2
        role: secondary
",
    )
    .expect_err("provider governance field must be rejected");
    assert!(error.to_string().contains("unknown field"));
}

#[test]
fn annotated_default_configuration_is_valid() {
    let config = AppConfigProperties::from_default_yaml().expect("decode defaults");
    config.validate().expect("valid");
    assert_eq!(config.server.authz.service_name, "authguard-authz");
    assert_eq!(config.mgmt.port, 9091);
    assert_eq!(config.server.authz.api_http_bind.unwrap().port(), 9090);
    assert_eq!(config.storage.provider, "SQLite");
    assert_eq!(config.cache.provider, "Memory");
    assert_eq!(config.cache.memory.max_capacity, 65_535);
}

#[test]
fn password_only_standalone_does_not_require_redis_but_totp_does() {
    let mut authn = AuthnProperties::default();
    authn.standalone.password.enabled = true;
    let cache = CacheProperties::default();

    validate_authn(&authn, &cache).expect("password-only standalone AuthN");

    authn.standalone.password.totp.enabled = true;
    authn.standalone.password.totp.credential_encryption_key_base64 =
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into();
    assert!(validate_authn(&authn, &cache)
        .expect_err("TOTP must require Redis")
        .to_string()
        .contains("cache.provider=Redis"));
}

#[test]
fn caip_chain_references_use_the_caip_2_bound() {
    validate_caip_reference("mainnet", "solana").expect("valid reference");
    assert!(validate_caip_reference(&"a".repeat(33), "solana").is_err());
    assert!(validate_caip_reference("contains:colon", "bip122").is_err());
}

#[test]
fn evm_eoa_chain_does_not_require_contract_rpc() {
    let authn: AuthnProperties = serde_yaml::from_str(
        r"
standalone:
  wallet:
    enabled: true
    domain: auth.example.com
    uri: https://auth.example.com
    chains:
      eip155:
        '1': {}
        '31337':
          rpc: http://anvil:8545
",
    )
    .expect("wallet configuration");
    let cache = CacheProperties {
        provider: "Redis".to_string(),
        redis: RedisClusterProperties {
            nodes: vec!["redis://127.0.0.1:6379".to_string()],
            ..RedisClusterProperties::default()
        },
        ..CacheProperties::default()
    };

    validate_authn(&authn, &cache).expect("offline EOA plus contract-wallet RPC");
    assert_eq!(authn.standalone.wallet.chains.eip155["1"].rpc, None);
    assert_eq!(
        authn.standalone.wallet.chains.eip155["31337"].rpc.as_deref(),
        Some("http://anvil:8545")
    );
}

#[test]
fn hosted_login_applications_require_exact_https_origins() {
    let mut authn = AuthnProperties::default();
    authn.canonical.applications.insert(
        "example-app".to_string(),
        ApplicationProperties {
            hosts: BTreeSet::from(["app.example.com".to_string()]),
            display_name: "Example App".to_string(),
            logo: "/auth/assets/themes/custom/example-app.svg".to_string(),
            theme: Some(ApplicationThemeProperties {
                id: "example-app".to_string(),
                stylesheet: "/auth/assets/themes/custom/example-app.css".to_string(),
            }),
            return_uris: vec!["https://app.example.com/**".to_string()],
        },
    );
    validate_authn(&authn, &CacheProperties::default()).expect("valid hosted application");

    let mut fallback = authn.clone();
    let fallback_application =
        fallback.canonical.applications.get_mut("example-app").expect("application");
    fallback_application.logo.clear();
    fallback_application.theme = None;
    validate_authn(&fallback, &CacheProperties::default())
        .expect("text branding with the built-in visual fallback");

    authn
        .canonical
        .applications
        .get_mut("example-app")
        .expect("application")
        .theme
        .as_mut()
        .expect("theme")
        .stylesheet = "https://cdn.example.com/theme.css".to_string();
    assert!(validate_authn(&authn, &CacheProperties::default()).is_err());
    authn
        .canonical
        .applications
        .get_mut("example-app")
        .expect("application")
        .theme
        .as_mut()
        .expect("theme")
        .stylesheet = "/auth/assets/themes/custom/example-app.css".to_string();
    authn.canonical.applications.get_mut("example-app").expect("application").return_uris =
        vec!["http://app.example.com/**".to_string()];
    assert!(validate_authn(&authn, &CacheProperties::default()).is_err());
}

#[test]
fn hosted_login_host_must_belong_to_one_application() {
    let application = ApplicationProperties {
        hosts: BTreeSet::from(["app.example.com".to_string()]),
        display_name: "Example App".to_string(),
        logo: String::new(),
        theme: None,
        return_uris: vec!["https://app.example.com/**".to_string()],
    };
    let mut authn = AuthnProperties::default();
    authn.canonical.applications.insert("first-app".to_string(), application.clone());
    authn.canonical.applications.insert("second-app".to_string(), application);

    assert!(validate_authn(&authn, &CacheProperties::default()).is_err());
}

#[test]
fn rejects_unbounded_worker_configuration() {
    let config = AppConfigProperties {
        server: ServerProperties {
            performance: PerformanceProperties {
                worker_threads: 0,
                ..PerformanceProperties::default()
            },
            ..ServerProperties::default()
        },
        ..AppConfigProperties::default()
    };
    assert!(config.validate().is_err());
}

#[test]
fn rejects_removed_file_storage_and_cache_providers() {
    let mut file_storage = AppConfigProperties::default();
    file_storage.storage.provider = "file".to_string();
    assert!(file_storage.validate().is_err());

    let mut file_cache = AppConfigProperties::default();
    file_cache.cache.provider = "File".to_string();
    assert!(file_cache.validate().is_err());
}

#[test]
fn rejects_process_local_providers_in_multi_replica_deployments() {
    let mut memory = AppConfigProperties::default();
    memory.storage.provider = "postgres".to_string();
    memory.server.deployment.replica_count = 2;
    assert!(memory.validate_deployment().is_err());

    let mut sqlite = AppConfigProperties::default();
    sqlite.cache.provider = "Redis".to_string();
    sqlite.server.deployment.replica_count = 2;
    assert!(sqlite.validate_deployment().is_err());

    let mut shared = AppConfigProperties::default();
    shared.storage.provider = "postgres".to_string();
    shared.cache.provider = "Redis".to_string();
    shared.server.deployment.replica_count = 2;
    assert!(shared.validate_deployment().is_ok());
    shared.server.deployment.replica_count = 0;
    assert!(shared.validate_deployment().is_err());
}

#[test]
fn rejects_redis_replica_reads_for_scope_tokens() {
    let mut config = AppConfigProperties::default();
    config.cache.provider = "Redis".to_string();
    config.cache.redis.read_from_replica = true;

    assert!(config.validate().is_err());
}

#[test]
fn validates_discovery_credentials_and_rejects_ambiguous_modes() {
    let mut config = AppConfigProperties::default();
    config.authz.principal_discovery.keycloak = KeycloakPrincipalDiscoveryProperties {
        enabled: true,
        base_url: "https://id.example.com".into(),
        realm: "corporate".into(),
        auth: DiscoveryAuthProperties { api_key: "management-token".into(), ..Default::default() },
        ..Default::default()
    };
    config.validate().expect("API-key discovery is valid");
    config.authz.principal_discovery.keycloak.auth.private_key_jwt =
        Some(PrivateKeyJwtProperties {
            client_id: "discovery".into(),
            key_id: "primary".into(),
            private_key_file: "/run/secrets/private.pem".into(),
            ..Default::default()
        });
    assert!(config.validate().is_err(), "two authentication modes are ambiguous");
    config.authz.principal_discovery.keycloak.auth.api_key.clear();
    config.validate().expect("private key credentials derive the Keycloak token endpoint");
}

#[test]
fn skips_disabled_federated_connector_entries() {
    let config = AppConfigProperties::default();
    config.validate().expect("disabled discovery clients are not validated");
}

#[test]
fn discovery_protocols_are_single_configurations() {
    assert!(serde_yaml::from_str::<PrincipalDiscoveryProperties>("keycloak: [{enabled: false}]\n")
        .is_err());
    let discovery: PrincipalDiscoveryProperties = serde_yaml::from_str(
        "custom: {response_max_bytes: 1m}\nldap: {user: {enabled_attribute: ''}}\n",
    )
    .expect("human byte bounds and empty optional LDAP attributes");
    assert_eq!(discovery.custom.response_max_bytes, 1_000_000);
    assert!(discovery.ldap.user.enabled_attribute.is_none());
}

#[test]
fn validates_resign_configuration() {
    let mut config = AppConfigProperties::default();
    config.validate().expect("resign JWT is disabled by default");

    config.authn.resign.enabled = true;
    config.authn.resign.private_key_base64 = "bm90IGEga2V5".to_string();
    config.authn.resign.max_ttl = Duration::ZERO;
    assert!(config.validate().is_err(), "positive ttl is required");

    config.authn.resign.max_ttl = Duration::from_secs(60);
    config.validate().expect("inline private key is valid");
}

#[test]
fn projected_env_file_supports_structural_overrides_with_process_priority() {
    let _guard = ENV_LOCK.lock().unwrap();
    let _cleanup = EnvCleanup(vec!["AUTHGUARD__SERVER__AUTHZ__API_KEY"]);
    let directory =
        std::env::temp_dir().join(format!("authguard-secret-config-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&directory).unwrap();
    let env = directory.join("authz.env");
    std::fs::write(
        &env,
        "AG_AUTHZ_API_KEY=short-file-key\nAUTHGUARD__SERVER__AUTHZ__API_KEY=structural-file-key\n",
    )
    .unwrap();
    let yaml = directory.join("authguard.yaml");
    std::fs::write(
        &yaml,
        format!(
            "secrets:\n  env_file: {}\nserver:\n  authz:\n    api_key: '${{AG_AUTHZ_API_KEY}}'\n",
            env.display()
        ),
    )
    .unwrap();
    assert_eq!(
        AppConfigProperties::load(&yaml).unwrap().server.authz.api_key,
        "structural-file-key"
    );
    std::env::set_var("AUTHGUARD__SERVER__AUTHZ__API_KEY", "process-key");
    assert_eq!(AppConfigProperties::load(&yaml).unwrap().server.authz.api_key, "process-key");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn rejects_removed_authn_flat_keys_and_raw_signing_key_sources() {
    for yaml in [
        "token: {}",
        "providers: {}",
        "accountLinking: {}",
        "canonical: {token: {private_key: secret}}",
        "canonical: {token: {privateKeyB64: secret}}",
    ] {
        assert!(serde_yaml::from_str::<AuthnProperties>(yaml).is_err());
    }
}
