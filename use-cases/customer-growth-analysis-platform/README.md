# Customer Growth Analysis Platform

This portable E2E use case models an enterprise data team that collaborates on
customer growth jobs in the same workspace. Analysts, job runners, workspace owners,
external users, and auditors share one job API and table, with different Resource
URN grants.

## Same API, different rows

Scenario 31 uses the seeded data below to verify these results across Go, Rust,
Python, Spring JDBC, and Spring JPA. Both users list the same
`/customer-growth/workspace/customer-insights/project/retention-analytics/jobs` route.

| Request | Effective grant | Expected result |
| --- | --- | --- |
| List jobs as `direct-reader` | Project-wide read access | HTTP 200 with IDs `1, 2, 6` |
| List jobs as `token-editor` | Read grants on selected jobs and an explicit deny on `vip-retention-risk-audit` | HTTP 200 with IDs `1, 6`. A direct read of job `2` returns 403. |
| Update `daily-churn-risk-score` as `direct-reader` | Read access only | HTTP 403. A subsequent read verifies job `1` is still `READY`. |

The fixture binds business routes to the `example-corp` tenant; partner-corp rows verify
URN/SQL isolation. Social providers and wallets do not fabricate tenant claims.

Envoy checks the JWT and calls AuthZ to evaluate the action, Resource URN, and
conditions. On an allowed request, the service verifies the returned scope and
uses its SDK to constrain the query or write. Scenario 31 checks the deployed
Envoy, AuthZ, and PostgreSQL path with test identities and seed data.
[Scenario 31](verifier/authz/s31_gateway_authorization.py) · [Seed rows](deploy/mock-biz-gateway-service/config/init.sql)

Scenario 24 demonstrates a service account using its own token and a separate
notification grant. Scenario 33 follows an employee's access request through
approval to a scoped read in all five service profiles.
[Workload scenario 24](verifier/authn/standalone/s24_workload_sa_login.py) · [Approval scenario 33](verifier/authz/s33_resource_policy.py)

## Verification overview

Every `sNN_description.py` exposes `E2ESNNDescriptionVerifier` with
`deploy(context)`, `init(context)`, and `verifier(context)` in that order.
Scenario 00 owns the full deployment. The runner executes independent
structure/data/release/MF/native protocol scenarios first, then deploy the real topology,
publish administrator grants (30), and execute each authentication protocol (10–23),
gateway CRUD (31), browser journeys (40/41), and observability (50–52). Each protocol
has its own vertical scenario, including both cookie and bearer business access.
Persistent-state checks belong to the scenario that produces them.
The [request flow](../../docs/index.md#architecture) and the architecture boundaries
in the IAM whitepaper are covered by authentication, Principal federation/provisioning,
SDK scopes, gateway CRUD, browser login and runtime evidence. The
[implementation review](../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#reference-implementation)
lists which architecture requirements each scenario covers.



Scenario 03 executes the production release preparation and cleanup scripts against
explicit GitHub/GHCR API fixtures, real Git trees, and real Helm archives. It verifies
CI provenance, aligned versions, unchanged chart payloads, force-push cleanup,
other-PR/stable preservation, reruns, and visible failure handling. The merged
Release workflow separately verifies actual GHCR manifests and chart pulls.

Scenario 04 starts the current AuthN/AuthZ binaries, production Web assets, real Envoy,
and disposable SQLite and PostgreSQL databases. It covers native user and workload OIDC,
verified LDAP with TOTP, and all four SDKs and five example stacks. Run it through
`runner.py --scenario 04`. Scenario 24 covers the deployed workload-to-notification flow.

[Scenario 08](verifier/authn/federation/s08_dynamic_federation_login.py) owns dynamic
enterprise federation. It registers different tenants against real Keycloak, verifies
exact work-domain routing, and completes browser authentication through both the native
OIDC server and the native SAML IdP with a OneLogin SP. Both downstream protocols verify
the same canonical identity for each upstream provider. SQLite and PostgreSQL cover
conflicting activation, switching the tenant's active IdP, callback rejection, restart
persistence and removal. Scenarios 16 and 17 exercise static providers.

Scenario 07 exercises AuthGuard as a native SAML IdP with a OneLogin
`python3-saml` service provider over a real TLS Envoy edge. Chromium runs the
production Hosted Login UI and posts the assertion to the SP. The toolkit
imports metadata, generates signed requests, and validates the response and
assertion signatures before the SP issues its session. Run it through
`runner.py --scenario 07`.

The suite deploys the complete request path through Kubernetes or Docker Compose:
Keycloak as an E2E-only external IdP, Envoy Gateway or Envoy, AuthN/AuthZ, Redis,
PostgreSQL, LDAP, Jaeger, local Anvil/Solana nodes, and all five HTTP services.
It also deploys the repository's production `authguard-web` image on the AuthN
listener. Playwright drives real headless Chromium journeys for GitHub, Google,
WeChat, WeCom, QQ, password, WebAuthn, CAIP wallet, Principal, and Policy controls.
It additionally proves the Envoy Gateway JWT public-key requirement with a
deterministic realm key, the workload OAuth2 client_credentials flow, and the
resign-JWT Authguard-origin boundary inside a business microservice.

Middleware definitions live in [`deploy/helm/authguard`](../../deploy/helm/authguard)
and [`deploy/docker/docker-compose.yaml`](../../deploy/docker/docker-compose.yaml).
The use case supplies test overrides instead of reimplementing those services.
`mock-biz-gateway-service` is the simulated platform's unified authentication and
authorization gateway: the production AuthGuard middleware with this platform's
Hosted Login theme, routes and configuration. Its `helm/` is the E2E Helm entry.
The mock identity sources, notification service and four `mock-biz-growth-job-service-*` projects are subcharts;
`customer-growth-lib` is packaged only under the gateway Chart and provides their
shared labels and workload templates.

Each language's `CustomerGrowthAnalysisJob.execute()` logs a simulated 25% customer
growth result, then asks its long-lived NotificationClient to deliver it. That client uses
the SDK's `AuthguardAuthnClient.fromEnv().forWorkloadIdentity()` entry and feature (language-equivalent
function) to create a reusable cached `WorkloadIdentityClient` from `authn/workloadidentity/` and acquire
an OIDC access token using the service's mounted RSA key. Both token issuance and notification invocation use the real HTTPS
Envoy gateway. Scenario 24 checks canonical WORKLOAD claims, ten deliveries across five
profiles, and zero business arrivals for missing/tampered/expired/wrong-audience tokens,
missing scope, ungranted services and a USER with the same notification role. The PDP
requires WORKLOAD kind plus `scope=api` and an explicit action/resource grant. This API
permission is separate from the user URN-to-SQL row policy exercised by scenario 31.
Bitcoin BIP-322 verification is offline; EVM contract and CAIP/Solana cases retain real
Anvil/Solana nodes.

## Structure

```text
customer-growth-analysis-platform/
  deploy/                              horizontal service/component ownership
    mock-biz-growth-job-service-{golang,python,rust,java}/
                                       four projects; Java runs JDBC/JPA profiles
      source/                          deployable mock service implementation only
      Dockerfile                       buildable component only; upstream middleware uses pinned images
      docker-compose.yaml              component-owned Compose service
      helm/                            component-owned Chart, values and templates
    mock-notification-service/         SA-only notification API; no SQL row filtering
    mock-biz-gateway-service/           customized AuthGuard gateway and platform Helm entry
      config/                          runtime config, init.sql and E2E signing keys
      Dockerfile                       link to the production server Dockerfile
      web/Dockerfile                   link to the production Web Dockerfile
      docker-compose.yaml              overrides for the canonical Compose stack
      helm/
        files/authguard-theme/         platform login theme
        charts/                        AuthGuard, one shared library and mock subcharts
  verifier/                            vertical scenario ownership
    context.py                         VerificationContext and shared runtime/result contract
    scenarios.json                     shared verification inputs and expected outcomes
    infra/s00..s03_*.py, s05_*.py, s06_*.py
    authn/federation/s08_*.py          dynamic tenant federation through native OIDC and SAML
    authn/federation/s10..s18_*.py      provider-specific OAuth2, OIDC, SAML and LDAP
    authn/standalone/s04_*.py, s07_*.py, s19..s24_*.py
                                       native OIDC and SAML conformance, credentials and workload SA
    authn/standalone/account.py, workload_identity.py
                                       shared account/TOTP state and workload proof helpers
    authz/s30_*.py, s31_*.py, s32_*.py
    web/s40..s42_*.py
    otel/s50_metrics.py, s51_tracing.py, s52_logs.py, s53_grafana.py
  util/
    process.py                         E2EProcessHelper
    images.py                          E2EImagesDefinitions; the only image matrix
    constant.py                        E2EOtherDefinitions; case paths and topology
    postgres.py, sqlite.py             reusable import/query helpers
    kubernetes.py, docker.py           backend deployers, cleaners and runtime detection
    report.py                          E2EReportHelper; Markdown and rolling archives
    helm/                              shared Helm library
    maven/settings.xml                 common build-tool configuration
    .venv/                             ignored local Python environment
  reports/                             ignored reports, evidence and archived rounds
  runner.py                            common entry point
  docker-compose.yaml                  component include list
  requirements.txt
```

The top-level Compose file includes the canonical `../../deploy/docker/docker-compose.yaml`
with use-case overrides, followed by the mock and business components. Each service owns its
`depends_on` beside its deployment definition, so Compose 2.38 can load the
same dependency graph without overriding imported resources.

Each mock business service keeps its implementation in `source/`, beside its
Dockerfile, Compose definition and child Chart. Render the child Charts through
`deploy/mock-biz-gateway-service/helm`; the parent owns the shared library package.
Configuration-only middleware keeps its custom input under `source/`; AuthGuard
deployment overrides and test signing keys live under `deploy/mock-biz-gateway-service/config/`.
The server and Web Dockerfiles, including their Docker ignore files, link to the
production build recipes. Web builds use the repository's `web/` as their context.

All E2E verification code under `verifier/` is Python. Services contain no
acceptance-test source directories or external UT profiles. AuthZ 31 verifies
all five deployed services: JWT/authorization gates, scoped row visibility,
query-filter intersections, complete JSON request/response fields, CRUD,
PostgreSQL persistence, unchanged seed rows after denied calls, and distributed
traces. The existing AuthN, Principal, browser, metrics, tracing and log checks
remain in their owning scenarios.

All five business stacks use `AuthguardAuthzClient` for inbound context resolution,
framework adapters and action-bound SQL scopes. Repository implementations bind every data
value; scenario 31 verifies malicious filters and literal create/update payloads through Envoy.
Java JDBC/JPA implementations live in `repository/impl/`; query criteria live alongside the
business entity in every language (Java uses a nested record in `CustomerGrowthJobEntity`).
Rust and Python authorization SDKs use `access/`, `filter/`, `model/`, `util/` packages; the
Rust SDK owns its protocol types and has no dependency on server crates.

SDK unit tests belong to [`src/sdk`](../../src/sdk) and run through the normal
product test targets. They are not invoked or counted by the E2E runner.
Use `runner.py`, `make e2e`, `e2e-k8s`, or `e2e-docker` for deployment verification.

The canonical resource shape is:

```text
urn:iam:<partition>:customer-growth:<region>:<project>:workspace/<workspace_id>/project/<project_id>/job/<job_id>
```

All five business workloads list and create jobs at
`/customer-growth/workspace/{workspace}/project/{project}/jobs`.
The HTTP method selects the list or create policy. The create policy uses that
route as its URN resource path, for example
`urn:iam:default:customer-growth:job:customer-growth/workspace/customer-insights/project/retention-analytics/jobs`.
The workload checks that the body identifies the same workspace and project
before writing a job. The verifier checks each requested project separately and
compares the union of its authorized rows with the fixture's expected set.
The single-job route appends the immutable `job_id` to the collection path.
The mock services validate new job IDs as portable URL path segments.

## Run

Run one clean round from the repository root:

```bash
make e2e
```

Run repeated clean rebuilds or select a focused scenario through the same entry point:

```bash
# Run this block from use-cases/customer-growth-analysis-platform/.
python3 -m venv util/.venv
util/.venv/bin/python -m pip install -r requirements.txt
util/.venv/bin/python -m playwright install --only-shell chromium
util/.venv/bin/python runner.py --rounds 3
util/.venv/bin/python runner.py --scenario 01,02,03,06
util/.venv/bin/python runner.py --list
util/.venv/bin/python runner.py --cleanup-after-run
```

For the row-level case, select `--scenario 00,30,31 --cleanup-after-run` with
the same runner. Scenario 00 deploys the reference topology, 30 prepares the
Principals and grants, and 31 checks API decisions, returned rows, and
database state after denied writes. See the report under `reports/round-XX/`.

By default, every round cleans the selected deployment, builds its service images,
and verifies the deployed request path. `--skip-clean` is available for local
diagnosis. Reports are written to `reports/`; previous reports are archived
before the next invocation.

Scenario 04 creates its disposable configuration, SQLite database, and TLS
materials in a `.authguard-oidc-e2e-*` directory under
`deploy/mock-biz-gateway-service/`. The scenario removes its own directory when
the processes stop. Reports and archived evidence remain under `reports/`.

Before each selected scenario, the runner prunes dangling Docker images labelled
`com.wl4g.e2e.project=e2e-authguard-customer-growth`. The E2E build applies this
label to its output images so ownership survives the loss of a tag. Docker keeps
tagged images and images referenced by a container. On macOS the cleanup uses
the `colima` Docker context.

Deployment resources are retained by default for troubleshooting. Add
`--cleanup-after-run` to remove resources owned by the selected backend after
success, failure, or interruption.

Run the real Kubernetes path from the repository root:

```bash
HTTPS_PROXY=http://127.0.0.1:8800 make e2e-k8s
```

On this workstation, local deployment uses only the existing Colima `default` VM and its
Docker/Kubernetes context `colima`; never create or start a separate project VM. Each project
owns its `e2e-authguard-*` namespace. Select the context explicitly and inspect retained resources:

```bash
DOCKER_CONTEXT=colima HTTPS_PROXY=http://127.0.0.1:8800 make e2e-k8s
kubectl --context colima get pods -n e2e-authguard-system
```

Scenario 00 creates the complete application topology. Scenario 06 can verify the real
namespace-scoped PKI independently; scenario 04's process fixtures and remote CI resources
will not appear as application Pods in the local cluster. `--cleanup-after-run` removes owned
resources after the selected run. CI supplies its isolated native K3s kubeconfig explicitly.
The portable image-loader implementations remain available for their corresponding runtimes:

| Environment | Local image handling |
| --- | --- |
| Colima Docker/K3s | Use context `colima` for the existing default VM; verify the shared daemon; no import/image deletion |
| Colima containerd/K3s | Export from Docker and import through `colima -p default ssh -- ... ctr` |
| OrbStack Docker/Kubernetes | Use Docker context `orbstack`; Pods share its image store |
| Native Docker-backed Kubernetes | Reuse the local node's Docker daemon |
| Native K3s/Kubernetes containerd | Import on the node through local `k3s ctr` or `ctr` |

Local Docker Compose also uses `DOCKER_CONTEXT=colima`. Existing
kind, minikube, and K3d loaders are also retained. Set
`AUTHGUARD_E2E_KUBERNETES_IMAGE_LOADER` to one of those values to select it
explicitly; set `AUTHGUARD_E2E_KUBERNETES_CLUSTER` when an explicit kind or
K3d target is not encoded in the current context. Host-containerd loading is
only selected when the active Kubernetes node resolves to the local host.

The image policy is centralized in `util/images.py`. macOS, Linux and Windows
use Linux container engines and select **`linux/amd64` for every normal service**,
including on ARM64 nodes with instruction translation enabled. Solana on macOS uses the native ARM64 mirror only in the mainland profile. The loader never changes the default platform
back to the Kubernetes node architecture.

| Host | Network | Solana reference | Solana platform | Other images |
| --- | --- | --- | --- | --- |
| macOS | IN_GFW | `registry.cn-shenzhen.aliyuncs.com/wl4g/anza_solana:3.1.14-arm64` | `linux/arm64` | `linux/amd64` |
| Linux / Windows | IN_GFW | `registry.cn-shenzhen.aliyuncs.com/wl4g/anza_solana:3.1.14` | `linux/amd64` | `linux/amd64` |
| macOS / Linux / Windows | NON_GFW | `docker.io/anzaxyz/agave:v3.1.14` | `linux/amd64` | `linux/amd64` |

The macOS Solana mirror is used only in the mainland profile; overseas uses the official AMD64 image. To use the already-loaded short tag instead,
set `AUTHGUARD_E2E_SOLANA_IMAGE=solana:3.1.14-arm64`. This is a local alias; the
runner requires it to be preloaded and does not try to download a nonexistent
Docker Hub `library/solana` image. `AUTHGUARD_E2E_SOLANA_PLATFORM` is exported by
the matrix and consumed by Compose, pull/cache checks and containerd imports.

IN_GFW resolves dependencies/build bases through Aliyun; NON_GFW resolves their
official Docker Hub, GHCR or Quay repositories. Anvil uses the pinned official
`ghcr.io/foundry-rs/foundry:v1.7.1` image overseas, with an explicit `anvil`
entrypoint. Test application images are local build outputs tagged under the
selected Aliyun/GHCR namespace. Explicit CI image overrides remain supported.
To reuse a local Rust toolchain image, set `RUST_BUILDER_IMAGE` to an
amd64 image with a clean source workspace. The build copies the current checkout
and reuses the Cargo registry and target caches. Set `CARGO_MIRROR` to an empty
value in the mainland profile to use an existing crates.io cache.
The normal E2E build does not rebuild Anvil or Solana from source.
Aliyun Python uses `python:3.12-slim-amd64`; the existing ARM64-only
`python:3.12-slim` tag is preserved for other consumers.

`deploy/solana/Dockerfile` is an exact copy of the audited AgentVault Dockerfile.
For an explicit source build, its context must be a clean official Agave checkout
including `.git`, at the pinned version/revision. `RUST_BUILDER_IMAGE` and
`RUNTIME_IMAGE` are supplied by the matrix as the common Rust 1.99.1 Slim and
Debian Trixie Slim bases; the Dockerfile retains source and dependency lockfiles
in the output image. A macOS build through `util/images.py` selects ARM64 for
this component without changing the other E2E images. Follow the audited
Dockerfile example with `E2E_IMAGE_NETWORK=NON_GFW` for an ARM64 source build
using the official multi-architecture bases. The normal E2E
uses the already-published native ARM64 Solana image and does not require
this expensive source build.

The two CI E2E jobs use separate Ubuntu 24.04 runners. The fixed OS baseline
avoids Ubuntu 26.04's containerd/AppArmor stacked-profile signal regression
([containerd#14485](https://github.com/containerd/containerd/issues/14485)), which
can leave PostgreSQL in startup while denying its internal process signals.
Self-hosted affected nodes need the corrected runtime AppArmor policy; the
workloads retain their normal confinement. `AUTHGUARD_E2E_RUNNER` still selects
an explicitly managed runner.

Both CI backends persist the Docker BuildKit `authguard-growth-maven` cache
mount at `/root/.m2`, including dependency JARs, POMs and Maven plugins. The cache
key hashes every `pom.xml`, Maven settings, Java Dockerfiles, the image matrix
and cache mount configuration; unrelated CI workflow edits keep the same key.
There is no fallback to a previous dependency key:
changing a POM creates a cold cache and downloads the new dependencies from
Maven Central; an unchanged key restores the repository for subsequent runs.
SDK and business source files are still compiled from the current checkout.
The main-branch `Maven dependency cache` workflow runs the Java SDK tests and
the shared Java builder to warm the native `setup-java` repository and the
Docker cache when their definitions change. These main-branch caches are
available to subsequent PRs. The workflow can be triggered manually after
eviction; it does not deploy or run E2E tests. Native CI and Docker builds use
the Google-hosted Maven Central mirror to avoid shared-runner 429s. POM or
repository-setting changes still require fresh dependency resolution.

PostgreSQL uses the same 18.6 upstream build in both image sources. Its Kubernetes
startup probe checks the Pod's TCP listener rather than the temporary loopback
server used during initialization. Rollout failures include Pod state, recent
container logs and Kubernetes events in the report before cleanup.

Each round recreates an isolated `e2e-` namespace. The AuthGuard release owns the
canonical Envoy Gateway, PostgreSQL, Redis Cluster, and Jaeger. The same gateway
Chart groups mock identity sources and business services in a separate platform
release. The runner enables sources first, installs AuthGuard and Gateway API
CRDs, then enables business subcharts through a platform release upgrade.
The normal Customer Growth support/workload release uses the business Chart's
default `authguard.enabled=false`. A separate one-time release of that same
Chart enables its vendored `charts/authguard-charts-0.1.0.tgz`; `.Files.Glob` packages
`files/authguard-theme/` into an immutable ConfigMap. This models normal
business upgrades without rebuilding a theme image or owning the AuthGuard
middleware lifecycle.

All image references (including build bases and AuthGuard's own modules) are
selected by `util/images.py`. Component Charts keep image fields empty and
component Compose files require the matrix environment; Dockerfiles receive
base-image arguments from the same catalog. Environment overrides are applied
once there. Do not add a versioned image URL to a component definition.

From `use-cases/customer-growth-analysis-platform/`, use the gateway Chart for Helm
commands and each service Dockerfile for image builds:

```bash
util/.venv/bin/python util/images.py -- helm template customer-growth deploy/mock-biz-gateway-service/helm --set mockSources.enabled=true --set mockBusiness.enabled=true
util/.venv/bin/python util/images.py -- docker build -f deploy/mock-biz-growth-job-service-rust/Dockerfile ../..
util/.venv/bin/python util/images.py -- docker build -f deploy/mock-biz-gateway-service/web/Dockerfile ../../web
```

The production Chart owns middleware resources. The use-case integration Chart
owns only test credentials, PostgreSQL seed/bootstrap inputs, and theme assets. The runner supplies
those integration values to dependent services. The gateway parent loads one shared Helm library for all mock subcharts. Run
`helm dependency update deploy/mock-biz-gateway-service/helm` after changing a mock
Chart; the structure verifier checks that its packaged copy is current. The Kubernetes topology uses the bundled Envoy Gateway controller; Compose
uses the native Envoy service from the production Compose stack.
The E2E signing test data are test-only, not production secrets.

The runner keeps role env bundles at `0600` and runs AuthN/AuthZ with their host
owner UID/GID so the production non-root image can read the mounted files.

Run the equivalent Docker Compose path when Kubernetes is unavailable:

```bash
HTTPS_PROXY=http://127.0.0.1:8800 make e2e-docker
```

It runs the same real PostgreSQL, Redis Cluster, Keycloak, LDAP, Jaeger,
Anvil, Solana, AuthN/AuthZ/Web, native Envoy PEP, and five business workloads.
The business theme directory is bind-mounted only into AuthGuard Web. Use
`make e2e-cleanup E2E_DEPLOYER=docker` to remove its isolated project and
volumes.
Authguard first starts with the Action/Role catalog and no RoleBinding. A mock
external social IdP then drives the real browser protocol through Envoy's
public AuthN listener: authorize redirect, callback, POST token exchange,
userinfo lookup, `ExternalIdentity` normalization, durable account linking,
and canonical-token issuance. AuthN and AuthZ share one PostgreSQL IAM schema,
so AuthZ sees the resulting internal Principal without learning the provider
subject. The administrator binds those Principal IDs in one revision-checked
policy replacement. A second login must resolve to the same IDs before any
business request is sent. Equal email values are never used for linking.

Wallet success cases do not mock chain RPC. A disposable Anvil node validates
ERC-1271 contract wallets, while a real local Solana validator anchors the test
account and CAIP-2 genesis reference. EVM EOA, Solana Ed25519, and Bitcoin
BIP-322 authentication requests are then verified entirely offline by AuthN;
only contract-wallet chains receive a server-configured RPC. The mock IdP has
one wallet endpoint solely for deterministic RPC-timeout fault injection.

The same verifier exercises every supported Principal-discovery path with live
dependencies. Repeated materialization proves canonical projection is idempotent.
Authguard then searches one LDAP-only user through the Keycloak Admin API and
materializes it twice, proving Keycloak's LDAP federation path; a separate
RFC 4511 connector resolves the same directory entry by its immutable UUID and
also materializes it idempotently. Finally, SCIM RFC 7643 User and Group events
exercise repeated upsert, disabled tombstone, and reactivation behavior. SCIM
records converge only when the request supplies the same canonical
`principal_id`; equal external subjects or emails never trigger a merge. The generated report
contains provider paths, lifecycle results, counts, and stable-identity
assertions, but never bearer tokens, client secrets, or LDAP bind credentials.

### Deterministic realm signing key

The realm imports a fixed RSA key pair (see `deploy/mock-biz-gateway-service/config/jwt-keys/`) through the
realm `keys[]` signing data instead of letting Keycloak generate one at first start.
The paired public JWKS is rendered as a ConfigMap by the support chart, and the
Authguard SecurityPolicy consumes it through `authguard.authn.canonical_jwt.local_jwks.existing_config_map`, so
Envoy Gateway JWT verification never depends on a dynamic realm key that would
invalidate existing tokens or drift across `--skip-clean` redeploys. The
verifier asserts the SecurityPolicy loads that exact ConfigMap.

### Workload client_credentials (machine identity)

The realm defines the confidential client `e2e-growth-job-runner` with service
accounts enabled, an audience mapper stamping `customer-growth-analysis-platform`,
and canonical `principal_id`/`principal_kind=WORKLOAD` claims. The verifier exchanges the SA secret for an
access token with `grant_type=client_credentials` — no browser, no user login —
asserts the audience claim, then sends it through Envoy: the JWT provider
verifies the signature (foreign tokens would fail with HTTP 401) and Authguard
denies the unbound SA with HTTP 403, proving both gates ran on the
machine-identity flow.

### Resign-JWT origin boundary

`authn.resign` owns the authentication-signing policy. The existing AuthZ external Check
invokes the shared signer only after an allowed decision, producing a short-lived RS256 JWT
carrying `authguardOrigin: true`; moving the configuration does not add a network hop.
The re-sign private key is supplied only to the AuthZ role that consumes it. Canonical token
and federation credentials remain in the AuthN role Secret. The rust-sqlx service mounts the paired public key
(`resign-jwt-key.pub.pem`) and enforces the boundary in its middleware: the
valid user JWT re-signed by Authguard passes through Envoy and is accepted,
while the same AuthN canonical token sent directly to the workload — bypassing Envoy —
is rejected with HTTP 401, proving business microservices can refuse direct
client calls.

The services share database `e2e_customer_growth`. AuthN and AuthZ share the
dedicated `e2e_authguard` login and `authguard` IAM schema; that schema has one
`iam_principal` table plus the AuthN-owned identity bindings and AuthZ-owned
policy tables. Business services connect through separate login roles and schemas:
`e2e_customer_growth_go_sqlx`, `e2e_customer_growth_rust_sqlx`,
`e2e_customer_growth_python_sqlalchemy`, `e2e_customer_growth_spring_jdbc`, and `e2e_customer_growth_spring_jpa`.
Cross-schema `USAGE` is denied and verified. The Python verifier calls the same
HTTP list/get/create/update/delete contract for every implementation, verifies
direct and opaque scope delivery, and checks that rejected writes do not mutate
PostgreSQL.

The Kubernetes verifier also proves the authentication and authorization order
from live runtime evidence: a tampered AuthN JWT increments Envoy's
`jwt_authn.denied` counter without calling Authguard, while a valid AuthN JWT
increments `jwt_authn.allowed`, `ext_authz.ok`, and exactly one
`envoy.service.auth.v3.Authorization/Check` request. It inspects Envoy's runtime
xDS configuration to require `jwt_authn -> ext_authz -> router`, then queries the
Jaeger API for one W3C trace containing `e2e-keycloak`, `e2e-envoy-proxy`, and
`authguard-authz` spans. The trace models the real causality as two verifier client
branches—an auxiliary workload token issuance from optional Keycloak, followed
by the protected request to Envoy;
Authguard's Check span must be an Envoy descendant. The report records the trace
ID and a local Jaeger UI command for independent review.

Runtime and build images use one source selection in `util/images.py`. Set `IS_GFW=true`
for Aliyun or `IS_GFW=false` for official repositories. When unset, Make and the runner probe
Docker Hub directly without local proxy settings; reachable responses (including authentication
or rate limiting) select official repositories, while blocked/unreachable access selects Aliyun.
Exact versions for both profiles are pinned in the matrix, including cert-manager, PostgreSQL,
Redis Cluster, Envoy Gateway and Solana. The optional cert-manager controller is bootstrapped
from the vendored production dependency only when a platform controller is absent.

Portable-mode prerequisites are the same local toolchains used by the
repository: Rust/Cargo, Go, Python 3 with SQLAlchemy, Java 17/Maven, and their
cached or reachable package repositories. Kubernetes mode additionally needs
Docker, Helm, kubectl, and a local Kubernetes cluster. The authentication verifiers use PyOTP as
an RFC 6238 authenticator-app oracle, FIDO2 CBOR plus `cryptography` for a real
virtual ES256 WebAuthn ceremony, and `viem` for browser-wallet-equivalent
EIP-191 signing. AuthGuard still performs every server-side verification.

Shared verifier modules are limited to actual reuse: `authn/authn_protocol.py`
provides native OIDC completion and business-access assertions to all authentication protocols;
`otel/otel_contract.py` provides trace generation, Jaeger queries and
trace graph assertions to authentication and authorization scenarios;
`web/browser_authenticator.py` provides the wallet and CTAP2 browser transport
to both browser journeys. `authn/federation/oauth2_base_login.py` shares provider wire assertions,
`authn/standalone/wallet.py` shares proof signers, and `authn/standalone/oidc_topology.py` owns
the isolated native-OIDC fixture. Metrics and log assertions live in
their numbered scenarios.

### Grafana observability

Scenario `53` installs Prometheus, Grafana, and the Redis and PostgreSQL exporters
in the customer-growth Kubernetes namespace. Run it with the business and LDAP
fixtures from scenarios `00`, `30`, `32`, and `18`.

```bash
use-cases/customer-growth-analysis-platform/util/.venv/bin/python \
  use-cases/customer-growth-analysis-platform/runner.py \
  --deployer kubernetes --scenario 00,30,32,18,53
```

The Infrastructure dashboard shows node and pod CPU and memory, plus CPU and
memory grouped by Deployment or StatefulSet pod
name. Prometheus reads kubelet metrics over TLS with `nodes/metrics` access.
It retains the selected namespace's pod series and the node-level series.

The Applications dashboard shows AuthN authentication outcomes and p50, p90,
and p99 flow latency. AuthZ shows Envoy `Check` allow and deny/error ratios
and p50, p90, and p99 decision latency. Links open the upstream Redis and PostgreSQL
exporter dashboards. The runner uses live LDAP and protected business requests
to generate traffic. Playwright checks the data frames Grafana loads for the
plotted curves and records screenshots in `reports/round-XX/evidence/53/`.

The upstream dashboard snapshots come from [Redis Exporter v1.100.0](https://github.com/oliver006/redis_exporter/blob/v1.100.0/contrib/grafana_prometheus_redis_dashboard.json)
and [PostgreSQL Exporter v0.21.1](https://github.com/prometheus-community/postgres_exporter/blob/v0.21.1/postgres_mixin/dashboards/postgres-overview.json).
Their datasource references point to the provisioned Prometheus instance. The Kubernetes
matrix includes scenario `53`. The Docker Compose matrix covers its existing scenarios.

Persistent-state checks follow the function being exercised:

| Scenario | Persistent assertions |
| --- | --- |
| 00 infrastructure | AuthGuard IAM schema migrations |
| 10–24 authentication | identity bindings, active password/TOTP/WebAuthn credentials, canonical CAIP identities |
| 30 administrator pre-authorization | materialized enterprise Principals, roles, actions and bindings |
| 31 gateway/business CRUD | five business schemas/tables, denied cross-schema privileges and row results |
| 40 browser administration | Action counts restored and deleted Principals leave no identity/credential rows |
| 41 hosted login | account state after browser login and passkey/wallet operations |

`verifier/` directories describe functional journeys. PostgreSQL, pgvector, Redis,
Kafka or EMQX assertions belong to the scenario that invokes the feature; shared
query/import mechanics belong to the whitelisted `util/` classes.

`util/docker.py` and `util/kubernetes.py` contain reusable transport, runtime
selection, image loading and cleanup operations. Scenario 00 owns this case's
service topology and backend specializations. `verifier/context.py` contains
shared verification state/results and evidence clients, not deployment recipes.
The process helper owns the common subprocess/runtime contract.

`IS_GFW=true|false`, `IN_GFW=true|false` and `NON_GFW=true|false` are accepted by the runner/image
matrix and Make entry points; `E2E_IMAGE_NETWORK=IN_GFW|NON_GFW` is also accepted;
`AUTHGUARD_E2E_IMAGE_SOURCE=aliyun|global` remains the explicit override. Each deployment resolves its image catalog from the current
environment, rather than freezing a catalog during module import.

Metrics read the management port and path from `etc/authguard.yaml`, retain the
previous business-event samples, check counter/histogram accounting, and assert
that three controlled AuthN/AuthZ requests each increment their labelled counter
by exactly three. E2E AuthGuard uses `sample_rate: 1.0`; every business workload
explicitly uses `OTEL_TRACES_SAMPLER=always_on`.


Scenario 42 builds the current AuthGuard Web and business host production bundles, then verifies
real ESM federation using deterministic HTTP API fixtures. It runs through the same entry point
and report/evidence helpers as every other scenario; it does not claim deployed AuthN/AuthZ E2E:

```bash
util/.venv/bin/python runner.py --scenario 42
```

Install the dependencies from `requirements.txt` and Playwright Chromium in the runner environment.
Scenario 42 installs frontend dependencies when absent and records both frontend builds in its
standard command report. Optional `AUTHGUARD_BROWSER_EXECUTABLE` or `AUTHGUARD_BROWSER_CHANNEL`
selects an existing browser. Every screenshot and step JSON is registered through
`BaseVerifier.evidence_path()` / `record_evidence()` under `reports/round-XX/evidence/32/`, linked
from `reports/round-XX/32_*.md` and the common `reports/00_summary.md`. The runner archives previous
reports using its existing rules; no scenario-specific root report directory is used.

Coverage includes menu/workspace round trips, independent pages, language/theme props and public
setters, browser locale detection and saved preferences, isolation, dialogs, remote/session errors,
and 390–1920px layouts. Desktop evidence includes 1440×1000 and 1920×1080 light/dark captures.
The language bar uses `EN / 中 / 繁 / 日語 / 한글 / DE / FR` in a compact single row inside the profile
menu. Appearance uses adjacent Light/Dark buttons; neither control opens a nested menu.

Policy regressions in scenario 42 cover nonempty Actions/Roles/Bindings lists in standalone and
embedded modes. API responses are explicitly held and released to verify list clearing, out-of-order
success/error handling, loading/error recovery, same-type refreshes, delayed save/delete completions and obsolete delete errors
after tab changes or unmount, and credential removal/restoration without fixed-delay race assumptions.

Scenario 42 also verifies independently exposed profile menu items. The production host fixture
accepts `?menu_items=language,theme,accessManagement` (or `all` / an individual item); omitting it
keeps the host-owned controls to retain coverage for both integration choices. Cases cover all
six individual imports, requested/empty selections and unselected-chunk laziness, zero session/API
calls for presentation-only items, two-way settings and public setters, management/history/return
round trips, seven-language compact layouts at 390–1920px, shadow style/focus isolation, live
credential changes with delayed responses, pending/failed/retried sign-out, individual chunk failure
and session recovery. Standalone Dashboard/account menus exercise the same implementations.

For a custom local runtime, `AUTHGUARD_E2E_HOST_GATEWAY` selects the host address
used by the native OIDC fixture and loopback build proxies. Scope `DOCKER_CONTEXT`
and `KUBECONFIG` to the disposable Authguard environment; do not change shared defaults.

## Runtime configuration and signing boundaries

[`etc/authguard.yaml`](../../etc/authguard.yaml) is the shared runtime schema. Component
service names and bind addresses live under `server.authn` and `server.authz`; the latter
also owns the administration `api_key`. `api_http_bind: null` disables the AuthZ HTTP API.
The console derives its HTTPS address from that binding rather than a second endpoint setting.
AuthN contains `canonical`, `resign`, `standalone` and `federation` in that order. Standalone
password/TOTP, OIDC, wallet and WebAuthn settings stay in their own domains; federation uses
one LDAP, OIDC and SAML server plus the `oauth2.providers` registry. AuthZ contains singular
`principal_discovery` connectors, `identity`, and `scope_delivery`.

Cryptographic values use only `*_base64: ${AG_...}` and reject invalid Base64.
`--env-file` (`-E`) selects one role-specific literal `KEY=VALUE` bundle.
Hardcoded credential references use names such
as `${AG_AUTHN_OAUTH2_GITHUB_SECRET}`, `${AG_AUTHN_RESIGN_PRIVATE_KEY_BASE64}` and
`${AG_AUTHZ_DISCOVERY_KEYCLOAK_CLIENT_ID}`. Automatic structural overrides retain the
`AUTHGUARD__` separator, for example `AUTHGUARD__SERVER__AUTHZ__API_HTTP_BIND` and
`AUTHGUARD__AUTHN__CANONICAL__TOKEN__PRIVATE_KEY_BASE64`. Precedence is defaults, YAML,
projected structural environment, then process environment; inactive-role secrets are not resolved.
OAuth request templates use `{{client_id}}`, `{{client_secret}}`, `{{code}}`, and `{{redirect_uri}}`,
which are runtime substitutions rather than environment variables.

Discovery HTTP connectors accept a pre-issued bearer `auth.api_key` or standard
`auth.private_key_jwt` client credentials. The latter signs an assertion using
`private_key_base64`; a client secret is not an asymmetric signing key.
Optional `tls.enabled`/`tls.trust_ca_cert_base64` configures provider trust. LDAP search
values are RFC 4515 escaped before replacing every `{0}` placeholder. The example person
filter matches `uid` or `mail`; directory attribute names such as `displayName` remain wire values.

## Certificate ownership and transport verification

The platform installs cert-manager once. The Chart's optional `certmanager.enabled` defaults
to false, while `certmanager.pki` selects shared infrastructure issuers. A private CA is created
automatically when no external issuer is supplied. AuthGuard role identity overrides belong to
`authguard.authn.certs` and `authguard.authz.certs`; their `dns` and
`serviceAccount` settings also stay with the consuming service. Business charts own their
`Certificate` objects and reference the same infrastructure Issuer/ClusterIssuer. A common
platform ClusterIssuer preserves one Root CA across namespaces without distributing its private key.

The complete Kubernetes E2E creates **23 managed Certificate objects: one private Root CA
and 22 distinct leaf identities**. Replicas, API ports and Redis nodes reuse their service's
identity; they do not require separate keys.

| Owner | Identity / TLS Secret | Count |
|---|---|---:|
| Infrastructure PKI | `authguard-ca` | 1 Root CA |
| AuthGuard services | `authguard-authn-tls`, `authguard-authz-tls`, `authguard-web-tls` | 3 |
| Public Gateway | `authguard-gateway-tls` | 1 |
| Bundled middleware | `postgresql-tls`, `authguard-redis-tls`, `authguard-jaeger-tls` | 3 |
| Identity / mail / chain fixtures | `keycloak-tls`, `ldap-tls`, `mock-idp-tls`, `mailpit-tls`, `anvil-tls`, `solana-tls` | 6 |
| Business services | `go-sqlx-tls`, `rust-sqlx-tls`, `python-sqlalchemy-tls`, `spring-jdbc-tls`, `spring-jpa-tls`, `notification-tls` | 6 |
| Envoy control plane | `envoy-gateway`, `envoy`, `envoy-rate-limit` | 3 |

The bootstrap self-signed Issuer and the private CA Issuer are policies, not additional
certificates. The short-lived scenario 06 probe adds one temporary leaf and removes it.
cert-manager independently bootstraps its Kubernetes admission-webhook trust; that controller
internal CA and its `caBundle` are separate from the application PKI inventory. JWT signing,
SAML signing and workload assertion keys are protocol credentials, not transport identities.
Redis Cluster's native TLS peer bus requires server/client certificate usages between nodes.
Its application-facing API still uses password authentication without client certificates;
PostgreSQL likewise uses TLS and passwords, with no client-certificate requirement.

No operator generates per-service CA/key files: cert-manager issues and renews the managed
identities. Public ACME replaces only the Gateway leaf's issuer and adds its ACME account key;
internal services continue trusting the same private Root CA.

Credential providers select separate `authnSecretName` and `authzSecretName` references under
`secrets.kubernetes`, `secrets.gcp`, `secrets.aws`, `secrets.azure`, `secrets.alicloud`, or `secrets.vault`. Private JWT signing keys,
passwords and externally supplied certificate material use these role-specific sources; managed
server identities are issued by cert-manager. Upstream CA values belong to the consuming role env bundle; there is no generic
credential-file mount. Each service has its own key,
while API ports and replicas reuse that service identity.

Public Gateway certificates may opt into `certmanager.pki.acme` with a real public domain,
account email and DNS01 solver credentials. Internal `.svc`/localhost names continue to use
private PKI. Public ACME is disabled by default and is not claimed as issued in an environment
without operator-owned DNS. Certificate renewal updates Secrets; file-loading workloads must
roll or reload their identity before the previous certificate expires.

The complete deployed topology uses TLS for AuthN/AuthZ HTTP and gRPC, Web, business APIs,
and exposed middleware interfaces. PostgreSQL rejects non-TLS network sessions; Redis uses
TLS endpoints and certificate-valid hostnames. Jaeger and identity services use verified TLS.
Anvil's raw listener stays on loopback. Solana Test Validator's native RPC, PubSub and
faucet listeners are isolated by a Kubernetes NetworkPolicy or a Docker network-init
firewall; the service-owned TLS proxy connects within the same network namespace.
Peers cannot connect directly to plaintext backends. Application data paths do not require
client certificates; existing Envoy control-plane authentication remains separate.

Process management endpoints (`/healthz`, `/readyz`, `/metrics`, profiling and shutdown) are
internal only. Their HTTP listener may be plaintext, but its Service stays ClusterIP and no
Gateway route, NodePort, LoadBalancer or external IP exposes it. Public HTTP listeners perform
only method-preserving HTTPS redirects; product APIs and middleware data interfaces use TLS.
TLS-only cert-manager webhook exposure remains independent from its optional HTTP metrics.

Scenario 05 checks method-preserving HTTP-to-HTTPS redirects, native/proxy TLS exposure,
server identities and the real Envoy upstream configuration. It replaces an upstream CA or SAN,
requires 503 plus certificate-validation evidence, and restores routing before continuing. It
also rejects untrusted CA, wrong SAN and exposed plaintext access. Scenario 06 independently
checks ownership, role-specific secrets and private/public issuer render contracts. In Kubernetes
mode it additionally boots/reuses real cert-manager and verifies a signed probe Certificate against
the namespace CA without reading the signing private key. In Docker mode those issuer/render
contracts are fixtures; real cert-manager issuance belongs to the Kubernetes evidence.

Scenario 25 verifies public email registration against Cloudflare's actual HTTPS Siteverify
service using its official dummy keys, and reads the verification message from a real
TLS-required Mailpit SMTP server. The dummy API returns the reserved `example.com`
hostname without an action, so only this fixture declares that hostname and an empty
Turnstile action. Production keeps a real site key, a bound action and its own application
hosts; there is no test-key bypass in AuthN. SMTP and mailbox credentials are fixture-only.
This verifies integration and error handling; production bot-detection efficacy requires
operator-owned Turnstile keys and is not covered by the dummy-key results.
New users prove email ownership or use an administrator-issued, one-use invitation, then
set a password and enroll TOTP before obtaining an AS session. Defaults enable both modes,
expire activation links after one hour, and lock normalized email/IP registration attempts
for 72 hours. All requests and browser flows run through the standard runner. Scenario 04
uses explicitly provisioned legacy password fixtures to retain first-factor/TOTP migration
coverage; registration is disabled there and tested independently by scenario 25.

Scenario 33 exercises the enterprise permission lifecycle against real LDAPS, AuthN/AuthZ, PostgreSQL, Envoy and all five business stacks: immutable group projection, employee Profile requests, concurrent submissions/reviews, CSRF and identity boundaries, self-approval rejection, administrative grants, role/deny intersection, directory membership removal, L0/L1 definition upsert/retirement, bootstrap/runtime approver administration, restart persistence and revocation. Scenario 42 additionally renders actual production Profile/menu remotes with deterministic employee API fixtures to verify host-state, navigation, seven locales, themes and 390–1920px isolation. Both run only through `runner.py`; scenario 33 temporarily enables its reviewed L0/L1 definitions and bootstrap approver and restores exact configuration afterwards.
