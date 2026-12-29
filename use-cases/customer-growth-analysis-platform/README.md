# Customer Growth Analysis Platform

A runnable AuthGuard example for teams that share an API and PostgreSQL table but need different permissions on the records inside it. Analysts read jobs, editors maintain selected jobs, and workloads deliver notifications under their own identities.

[See the API results](#same-api-different-rows) · [Follow the authorization decision](#how-a-request-reaches-postgresql) · [Run the case](#run) · [Reuse the integration](#reuse-the-integration)

## Same API, different rows

Both users call `GET /customer-growth/workspace/customer-insights/project/retention-analytics/jobs`.

| Request | Grant | Expected result |
| --- | --- | --- |
| `direct-reader` lists jobs | Read the project | HTTP 200, row IDs `1, 2, 6` |
| `token-editor` lists the same jobs | Read selected jobs, with an explicit deny on the VIP audit job | HTTP 200, row IDs `1, 6` |
| `token-editor` opens the VIP audit job directly | The deny applies to job `2` | HTTP 403 |
| `direct-reader` updates `daily-churn-risk-score` | Read access only | HTTP 403, job `1` stays `READY` |

The seed data includes a `partner-corp` row with the same workspace, project, and job slug as job `1`. It is excluded from the `example-corp` results. Scenario 31 checks the deployed gateway-to-PostgreSQL path with seeded identities and rows across Go, Rust, Python, Spring JDBC, and Spring JPA. [Scenario 31](verifier/authz/s31_gateway_authorization.py) · [Seed data](deploy/mock-biz-gateway-service/config/init.sql)

## How a request reaches PostgreSQL

1. **AuthN resolves the identity.** Local or federated sign-in and workload authentication resolve to a stable Principal. Scenario 30 provisions the Principals and grants used in this example. [Identity and policy setup](verifier/authz/s30_principal_preauthorization.py)
2. **Envoy enforces the API decision.** Envoy verifies the JWT and calls AuthZ through `ext_authz`. AuthZ maps the application host, HTTP method, and path to an action and a resource URN, evaluates Policy and Binding conditions, and returns the decision and applicable scope. The reader's list grant covers `jobs/**` and requires the trusted `tenant_id` claim to match `example-corp`. Explicit denies take precedence. [Resource policy](../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#resource-policy)
3. **The business service enforces row access.** The SDK verifies signed context or resolves a short-lived scope token, then maps resource grants to a parameterized SQL predicate. The service combines that predicate with business filters for reads and mutations. For creates, the service also validates the candidate record against the allowed scope. [Scope contract](../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#scope-enforcement) · [Python resource mapping](deploy/mock-biz-growth-job-service-python/source/app/authorization/customer_growth_job_resource_filter.py)

The collection URN follows the protected route. A single-job request appends the job slug.

```text
urn:iam:default:customer-growth:job:customer-growth/workspace/customer-insights/project/retention-analytics/jobs
```

## Run

From the repository root, use Make with Python, Node.js/npm, and Docker Compose available. On macOS, use the existing Colima `default` VM with `DOCKER_CONTEXT=colima`.

```bash
make e2e-docker E2E_DOCKER_SCENARIOS=00,30,31 E2E_DOCKER_ARGS=--cleanup-after-run
```

Make prepares the runner and invokes [`runner.py`](runner.py). Scenario **00** deploys the topology, **30** publishes identities and grants, and **31** checks returned rows, rejected requests, and database state. The runner writes `reports/00_summary.md` and a report for each scenario under `reports/round-XX/`. The cleanup flag removes the run's resources after verification.

For Kubernetes, use `make e2e-k8s E2E_K8S_SCENARIOS=00,30,31 E2E_K8S_ARGS=--cleanup-after-run` with Helm and kubectl configured for your target cluster. Local Colima Kubernetes runs use context `colima` and isolated `e2e-authguard-*` namespaces.

## Reuse the integration

The reference application adds its own routes, policy, seed data, and Hosted Login theme to the production AuthGuard Helm and Compose definitions. Start with the policy examples and the repository implementation closest to your stack. [Helm chart](../../deploy/helm/authguard) · [Compose stack](../../deploy/docker/docker-compose.yaml) · [Policy](deploy/mock-biz-gateway-service/config/customer-growth.v1.policy.json) · [Binding](deploy/mock-biz-gateway-service/config/customer-growth.v1.binding.yaml) · [SDK walkthrough](../../src/sdk/README.md#protect-one-route)

| Go | Rust | Python | Spring JDBC | Spring JPA |
| --- | --- | --- | --- | --- |
| [sqlx repository](deploy/mock-biz-growth-job-service-golang/source/pkg/repository/sqlx_customer_growth_job_repository.go) | [SQLx repository](deploy/mock-biz-growth-job-service-rust/source/src/repository/sqlx_customer_growth_job_repository.rs) | [SQLAlchemy repository](deploy/mock-biz-growth-job-service-python/source/app/repository/sqlalchemy_customer_growth_job_repository.py) | [JDBC repository](deploy/mock-biz-growth-job-service-java/source/src/main/java/com/authguard/usecases/repository/impl/JdbcCustomerGrowthJobRepository.java) | [JPA repository](deploy/mock-biz-growth-job-service-java/source/src/main/java/com/authguard/usecases/repository/impl/JPACustomerGrowthJobRepository.java) |

## More application scenarios

| Workflow | What it demonstrates | Evidence |
| --- | --- | --- |
| Enterprise and local sign-in | Tenant domains route to configured IdPs. Native OIDC and SAML resolve the same canonical identity. Local sign-in includes password with TOTP and passkeys. | [08 · Keycloak federation](verifier/authn/federation/s08_dynamic_federation_login.py) · [19 · Password and TOTP](verifier/authn/standalone/s19_password_login.py) · [20 · Passkeys](verifier/authn/standalone/s20_webauthn_login.py) |
| Employee access requests | A reviewer approves a resource-scoped Binding. The resulting grant allows reads in scope across all five profiles. | [33 · Delegated approval and scoped reads](verifier/authz/s33_resource_policy.py) |
| Service-to-service authorization | Job runners obtain tokens with `private_key_jwt`. The notification API requires WORKLOAD identity, `scope=api`, and an explicit grant. | [24 · Workload notification delivery](verifier/authn/standalone/s24_workload_sa_login.py) |
| Hosted Login and embedded UI | Hosted Login is exercised against the deployed stack. A separate scenario loads real React remotes and uses HTTP API fixtures for host integration checks. | [41 · Hosted Login](verifier/web/s41_hosted_login.py) · [42 · Module Federation](verifier/web/s42_module_federation.py) |
| Transport and observability | Envoy fails closed on upstream TLS trust errors. Traces, metrics, and logs make the request path observable. Grafana checks run on Kubernetes. | [05 · TLS verification](verifier/infra/s05_transport_tls.py) · [50–53 · Runtime evidence](verifier/otel/) |

## Verification and operations

<details>
<summary>Runner, deployment, and evidence</summary>

- **Select scenarios.** After setup, run `util/.venv/bin/python runner.py --list` from this directory. Use `--scenario` to select IDs or `--rounds` to repeat a run. All E2E checks use the same runner. [Scenario registry](util/constant.py) · [Runner](runner.py)
- **Run or clean up the full stack.** From the repository root, `make e2e-k8s` and `make e2e-docker` run their full matrices. Use `--skip-clean` for retained-state diagnosis, `--skip-image-build` to reuse local images, or `make e2e-cleanup E2E_DEPLOYER=docker` to remove the isolated Compose environment. The runner archives prior reports and keeps scenario evidence in `reports/round-XX/evidence/NN/`. [Report conventions](util/report.py)
- **Find the topology.** Scenario 00 owns deployment. The integration Chart and Compose overrides supply fixtures and service wiring to the production definitions. Update the gateway Chart's packaged dependencies after changing a subchart. [Scenario 00](verifier/infra/s00_infrastructure.py) · [Platform Chart](deploy/mock-biz-gateway-service/helm/) · [Compose entry](docker-compose.yaml) · [Structure checks](verifier/infra/s01_structure.py)
- **Select build images.** The image matrix owns versions and sources. Use `AUTHGUARD_E2E_IMAGE_SOURCE=aliyun|global` for an explicit source. The normal matrix uses Linux AMD64 images, with the macOS mainland Solana override in the catalog. If builds need the local proxy, set `HTTPS_PROXY=http://127.0.0.1:8800`. [Images and overrides](util/images.py) · [Kubernetes loader](util/kubernetes.py) · [Compose backend](util/docker.py)
- **Check trust and credentials.** AuthN and AuthZ load separate role credential bundles. The business SDK verifies the internal token and scope, and each service profile uses its own PostgreSQL login and schema. The Chart manages native TLS and certificate ownership. Scenario 06 uses real cert-manager issuance on Kubernetes and render fixtures on Compose. [Runtime configuration](../../etc/authguard.yaml) · [TLS and credential ownership](../../deploy/helm/authguard/README.md#tls-identities-and-trust) · [Scenario 06](verifier/infra/s06_certificate_contracts.py) · [Scenario 31](verifier/authz/s31_gateway_authorization.py)
- **Read each scenario at its scope.** Scenarios 04 and 07 check native OIDC and SAML with real backends. Provider-specific social login scenarios use test IdP fixtures. Scenario 25 uses public Turnstile test keys and real TLS SMTP. Scenario 03 uses GitHub/GHCR API fixtures. [04 · OIDC](verifier/authn/standalone/s04_oidc_login.py) · [07 · SAML](verifier/authn/standalone/s07_saml2_login.py) · [25 · Registration](verifier/authn/standalone/s25_account_registration.py) · [03 · Release workflow](verifier/infra/s03_release_lifecycle.py)
- **Trace policy changes.** Scenario 33 uses real LDAPS, Envoy, AuthN/AuthZ, and PostgreSQL. It covers concurrent requests and reviews, self-approval rejection, role and deny intersection, membership removal, L0/L1 definition lifecycle, bootstrap and runtime approvers, restart persistence, and revocation. It restores the configuration after exercising its temporary definitions. [Scenario 33](verifier/authz/s33_resource_policy.py)
- **Inspect browser and dashboard evidence.** Scenario 42 exercises Profile/menu remotes, return navigation, locale and theme synchronization, and responsive style isolation with API fixtures. For the Kubernetes Grafana dashboards, select `00,30,32,18,53` through the runner. [Scenario 42](verifier/web/s42_module_federation.py) · [Scenario 53](verifier/otel/s53_grafana.py)

</details>
