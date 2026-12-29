# AuthGuard

> - AuthGuard is a universal IAM platform for unified Authentication and Row-Level resources Authorization (Based [RFC-8141](https://www.rfc-editor.org/info/rfc8141/) URNs).
> - AuthN maps identities from local, federated, and workload authentication to a
canonical Principal and provides OIDC and SAML 2.0 authentication to client
applications. For each protected request, Envoy Gateway calls AuthZ to evaluate
policy conditions and enforces its decision as the policy enforcement point
(PEP). The business SDK applies the authorized scope to SQL reads and writes.

[See row-level authorization](use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows) · [Try locally](#quick-start) · [Protect your API](#protect-a-business-service) · [Compare IAM platforms](docs/advantages/IAM-Comparison.md) · [简体中文](README_ZH.md)

[![Build & Test](https://github.com/wl4g/authguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wl4g/authguard/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.99.1-000000?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)
[![OAuth 2.0](https://img.shields.io/badge/auth-OAuth%202.0-EB5424)](https://www.rfc-editor.org/rfc/rfc6749)
[![OpenID Connect](https://img.shields.io/badge/auth-OpenID%20Connect-F78C40?logo=openid)](https://openid.net/specs/openid-connect-core-1_0.html)
[![WebAuthn](https://img.shields.io/badge/auth-WebAuthn-2496ED)](https://www.w3.org/TR/webauthn-3/)
[![CAIP](https://img.shields.io/badge/wallet-CAIP%20%2F%20SIWX-6C5CE7)](https://standards.chainagnostic.org/CAIPs/caip-122)
[![Helm](https://img.shields.io/badge/deploy-Helm-0F1689?logo=helm)](https://helm.sh/)

## Architecture

[![AuthGuard request architecture from identity federation through API authorization to scoped SQL](docs/architecture/assets/authguard-authn-authz-overview.svg)](docs/architecture/assets/authguard-authn-authz-overview.svg)

- AuthZ maps a protected request to a named action and a hierarchical resource
such as `urn:iam:default:crm:customer:stores/nyc/customers/123`.
Policies and bindings govern which Principals can act on it, with conditions such as
source IP, time window, or verified identity claims. The SDK verifies the
request-bound scope and compiles its allowed and denied resources using
application-owned column mappings and bound SQL parameters.
[URN syntax (RFC 8141)](https://www.rfc-editor.org/rfc/rfc8141.html#section-2) · [Resource policy](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#resource-policy) · [Scope delivery and enforcement](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#scope-enforcement)

- [Architecture overview](docs/index.md#architecture)
    - [Logical idea diagram](docs/architecture/assets/authguard-authn-authz-logical.jpg)
    - [Physical call diagram](docs/architecture/assets/authguard-authn-authz-architecture.jpg)

- [Real E2E Case · customer-growth-analysis-platform](use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)

## Features

| Integration role | Supported capabilities |
| --- | --- |
| **Downstream OAuth 2.0 / OpenID Connect server** | Discovery, Authorization Code with S256 PKCE for users, and `client_credentials` with `private_key_jwt` for registered workloads. [`authn.standalone.oidc_server`](etc/authguard.yaml#L206) |
| **Downstream SAML 2.0 identity provider (IdP)** | SP-initiated browser SSO with IdP metadata and signed assertions. Enable [`authn.standalone.saml2_server`](etc/authguard.yaml#L250) and register each SP. |
| **Upstream identity federation** | AuthGuard connects as an OIDC/OAuth 2.0 client or SAML 2.0 service provider and supports LDAP user bind. Keep your enterprise IdP and map verified identities to stable Principals. |
| **Local sign-in** | Password with optional TOTP, WebAuthn/passkeys, and optional CAIP/SIWX wallet sign-in for EVM, Solana, and Bitcoin with the `web3` build feature |

- **Resource grants and approvals.** Assign policy and role bindings with explicit deny rules, or enable employee resource requests, scoped reviewer delegation, and expiring approvals.
- **Identity lifecycle.** Link approved identities, discover directory users for pre-authorization, and ingest a supported subset of SCIM users and groups.
- **Application integration.** Brand the Hosted Login, use the standalone Dashboard or embed React pages, and enforce data scopes with Rust, Go, Java, or Python SDKs.
- **Deployment and operations.** Use Docker Compose or Helm, PostgreSQL or SQLite, Redis, and Prometheus/OpenTelemetry.

[Identity protocols and configuration](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#identity-protocols)

## Quick Start

- [See the row-level results](use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows) and find the existing runner scenario for the full gateway-to-database path.
- [Try Docker Compose](deploy/docker/README.md) to configure login and check a protected route. The example includes credential setup and cleanup.
- [Choose how to integrate](docs/index.md#get-started) for a standalone deployment, a shared AuthGuard instance, or an existing enterprise IdP.

## Develop and test from source

### Requirements

- Rust 1.99.1 for the pinned local, CI, and container toolchain; the workspace MSRV remains 1.91 for the optional `web3` feature
- Node.js 22+, Go 1.24+, JDK 21, and Python 3.12 for the complete test matrix
- Helm 3.17+ and a Docker-compatible builder for deployment artifacts

### Build and run

```bash
git clone https://github.com/wl4g/authguard.git
cd authguard

# Build the backend, React UI, and language modules.
make build

# Opt in to CAIP/SIWX wallet verification and Web3 dependencies.
cargo build -p authguard-cmd --features web3

# AuthN and AuthZ read the same configuration file.
./target/debug/authguard --config etc/authguard.yaml authn
./target/debug/authguard --config etc/authguard.yaml authz
```

The unauthenticated metadata endpoint lets clients render only enabled login
methods:

```bash
curl --cacert /etc/authguard/tls/ca.crt -fsS https://127.0.0.1:8082/.well-known/authn.json | jq
```

### Test

```bash
# Inspect the auto-selected dependency source: Aliyun behind the GFW, otherwise
# pinned official upstream images. Override with IN_CN_GFW=true|false when needed.
make image-source

# Rust, React, SDK, use-case, and Helm checks.
make test

# Full disposable Kubernetes matrix: infrastructure, AuthN, AuthZ, SDKs, Chromium UI,
# PostgreSQL, logs, metrics, and Jaeger evidence.
HTTPS_PROXY=http://127.0.0.1:8800 make e2e-k8s

# Equivalent Docker Compose matrix with native Envoy when Kubernetes is unavailable.
HTTPS_PROXY=http://127.0.0.1:8800 make e2e-docker
```

The reproducible application and verifier suite lives in
[`use-cases/customer-growth-analysis-platform`](use-cases/customer-growth-analysis-platform).

## Deployment

### Release artifacts

| Artifact | OCI reference | Purpose |
|---|---|---|
| Runtime | `ghcr.io/wl4g/authguard:<version>` | `authn`, `authz`, and `api` commands |
| Web UI | `ghcr.io/wl4g/authguard-web:<version>` | Static React Dashboard and Hosted Login UI |
| Helm chart | `oci://ghcr.io/wl4g/authguard-charts:<version>` | Envoy Gateway, AuthGuard, Redis Cluster, PostgreSQL, Jaeger, routes, and policies |

CI selects checks from the whole PR diff. Docs-only changes use a lightweight
planning check. CI and maintenance changes run the release-contract fixture.
Product changes and changes to the E2E suite run the full Kubernetes and Docker
Compose matrices using `dirty-pr<PR>-<sha8>` images and the
`<chart-version>-dirty.pr<PR>.g<sha8>` chart.

Release promotes the tested images and chart for product changes to one
`MAJOR.MINOR.PATCH` version. Across commits that affect changed product files,
the highest increment wins. `fix` and other product maintenance increment PATCH,
`feat` increments MINOR, and `refactor` or an explicit breaking change increments
MAJOR. Merged PR cleanup removes that PR's dirty versions, including artifacts
from force-pushed commits. `make release` remains the manual build, publish,
and pull-verification entry point.

To retry an unpublished release for a merged PR, run the [Release workflow](.github/workflows/release.yml)
from `main` with its `pr_number`. Recovery requires the retained CI chart artifact
and stops if a later stable release already includes the PR.

### Install with Helm

Prepare separate AuthN and AuthZ credential files before installing. The
examples and provider options are documented in the
[Helm chart guide](deploy/helm/authguard/README.md#2-initialise-credential-sources).

```bash
export AUTHGUARD_NAMESPACE=authguard
kubectl create namespace "$AUTHGUARD_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
for AUTHGUARD_COMPONENT in authn authz; do
  cp "deploy/helm/authguard/bootstrap/authguard-${AUTHGUARD_COMPONENT}.env.example" \
    "authguard-${AUTHGUARD_COMPONENT}.env"
done
# Fill each role's secret file, then bootstrap its credential Secret.
for AUTHGUARD_COMPONENT in authn authz; do
  deploy/helm/authguard/bootstrap/secret-setup.sh \
    --component "$AUTHGUARD_COMPONENT" --env-file "$PWD/authguard-${AUTHGUARD_COMPONENT}.env" \
    kubernetes --namespace "$AUTHGUARD_NAMESPACE" | kubectl apply --server-side -f -
done
```

Then install an immutable chart version:

```bash
AUTHGUARD_VERSION=$(helm show chart oci://ghcr.io/wl4g/authguard-charts | awk '/^version:/ { print $2; exit }')
helm upgrade --install authguard oci://ghcr.io/wl4g/authguard-charts \
  --version "$AUTHGUARD_VERSION" \
  --namespace "$AUTHGUARD_NAMESPACE" \
  --set authguard.authn.image.repository=ghcr.io/wl4g/authguard \
  --set authguard.authz.image.repository=ghcr.io/wl4g/authguard \
  --set authguard.web.image.repository=ghcr.io/wl4g/authguard-web \
  --set secrets.kubernetes.authnSecretName=authguard-authn-secrets \
  --set secrets.kubernetes.authzSecretName=authguard-authz-secrets
```

For a single-host deployment without Kubernetes, use the
[Docker Compose topology](deploy/docker/README.md). It uses the same
role-specific secret bundles as Helm.

Authentication-only deployment:

```bash
AUTHGUARD_VERSION=$(helm show chart oci://ghcr.io/wl4g/authguard-charts | awk '/^version:/ { print $2; exit }')
helm upgrade --install authguard oci://ghcr.io/wl4g/authguard-charts \
  --version "$AUTHGUARD_VERSION" --namespace authguard --create-namespace \
  --set authguard.authz.enabled=false \
  --set envoy_gateway.ext_authz.enabled=false
```

Select an authentication-only or full deployment using the
[deployment profiles](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#specification).

### Configuration and secrets

Both services mount the same `authguard.authguard-config`. Supply a production
file with `--set-file authguard.authguard-config=authguard.yaml`; nested values
may also be overridden with `AUTHGUARD__...` environment variables.

Runtime configuration uses snake_case: `server.authn` / `server.authz` own listeners;
`authn` groups `canonical`, `resign`, `standalone`, and `federation`; `authz` groups
`principal_discovery`, `policy`, and `scope_delivery`. Certificate and key material
uses `*_base64` from the owning service’s secret bundle. Automatic nested overrides use
`AUTHGUARD__...`; explicit `${AG_<MODULE>_<DOMAIN>_...}` placeholders select short secret keys.

Credentials use separate AuthN/AuthZ Secrets through `secrets.<provider>.authnSecretName`
and `authzSecretName`. Runtime fields are documented in
[`etc/authguard.yaml`](etc/authguard.yaml); chart settings and secret bootstrap
options are in the [Helm guide](deploy/helm/authguard/README.md).

## Administration and Integration

### Pre-authorize Principals and policy

Manage Principals and resource policy through the Dashboard or console. Run the console in the AuthZ pod with its role configuration. Commands call the administration handlers in-process using the pod's storage credentials. AuthZ also exposes `ext_auth_grpc_bind` and `scope_grpc_bind`. `--config` / `-c` is the sole configuration argument:

```bash
agctl() {
  kubectl exec -n <namespace> deploy/<authz-deployment> -- authguard --config /etc/authguard/authguard.yaml console "$@"
}

# Discover and materialize a federated identity before assigning policy.
agctl discover --file principal-search.json
agctl materialize --file principal-materialization.json
agctl create action --file action.json
agctl create role --file role.json
agctl create role-binding --file role-binding.json

authguard console list principals
authguard console policy get
authguard console status
```

### Protect a business service

1. Register the business host and protected route in the gateway and AuthGuard
   configuration. [Route and policy setup](deploy/helm/authguard/README.md#employee-resource-policy)
2. Define the route's action and resource in a Policy, then assign it to a
   Principal or role with a Binding. [Example Policy](use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.policy.json) · [Example Binding](use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.binding.yaml)
3. Verify the trusted context in the service and apply the SDK's scope to
   queries and writes. On creation, validate the new record's tenant, owner,
   and parent resource. [One-route SDK integration](src/sdk/README.md#protect-one-route)

Use `/.well-known/openid-configuration` to discover `/auth/oidc/authorize` and
`/auth/oidc/token`. Users use Authorization Code with S256 PKCE. Registered
workloads use `client_credentials` with a signed client assertion.
[Native OIDC configuration and key rotation](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#native-oidc)

Alternatively, exchange an enterprise OAuth2 token after pre-binding its WORKLOAD identity:

```bash
EXTERNAL_TOKEN=$(curl -fsS https://idp.example.com/oauth2/token \
  -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -d grant_type=client_credentials \
  -d audience=customer-growth-analysis-platform | jq -r .access_token)

WORKLOAD_TOKEN=$(curl -fsS \
  https://app.example.com/auth/oauth2/corporate-oidc/token-exchange \
  -H 'content-type: application/json' \
  -d "{\"subjectToken\":\"${EXTERNAL_TOKEN}\",\"kind\":\"WORKLOAD\"}" \
  | jq -r .accessToken)

curl -fsS https://jobs.example.com/api/v1/customer-growth/jobs \
  -H "Authorization: Bearer ${WORKLOAD_TOKEN}"
```

### Hosted Login

Configure application hosts and branding using the
[Helm integration guide](deploy/helm/authguard/README.md#4-verify-and-configure).
See the [Web guide](web/README.md) for local development and theme settings.
Repository-aware agents can use the
[`authguard-integrator` skill](.agents/skills/authguard-integrator/SKILL.md) to integrate the
Chart, React management UI, OIDC user/workload identity and resource policies.

## Documentation

- [Documentation index](docs/index.md) · [中文](docs/index_ZH.md)
- [AuthN/AuthZ specification](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md) · [中文](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md)
- [Helm deployment](deploy/helm/authguard/README.md) · [Docker Compose](deploy/docker/README.md)
- [SDK integration](src/sdk/README.md)
- [Customer Growth reference application](use-cases/customer-growth-analysis-platform/README.md)
- [Protocol references](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#references)

## License

AuthGuard is licensed under the [Apache License 2.0](LICENSE).

## Contact

For questions, proposals, and support:

- **Issues:** [github.com/wl4g/authguard/issues](https://github.com/wl4g/authguard/issues)
- **Discussions:** [github.com/wl4g/authguard/discussions](https://github.com/wl4g/authguard/discussions)
- **Security reports:** [private vulnerability report](https://github.com/wl4g/authguard/security/advisories/new)
- **Email:** <jameswong1376@gmail.com>

## Acknowledgments

AuthGuard uses these open-source projects and standards:

- [Envoy](https://www.envoyproxy.io/) · [Envoy Gateway](https://gateway.envoyproxy.io/)
- [Tokio](https://tokio.rs/) · [Axum](https://github.com/tokio-rs/axum)
- [webauthn-rs](https://github.com/kanidm/webauthn-rs) · [Chain Agnostic Standards Alliance](https://chainagnostic.org/)
- [Alloy](https://github.com/alloy-rs/alloy) · [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin)
- [SQLx](https://github.com/launchbadge/sqlx) · [Redis](https://redis.io/)
- [React](https://react.dev/) · [Vite](https://vite.dev/) · [Reown AppKit](https://docs.reown.com/appkit/overview)
- [OpenTelemetry](https://opentelemetry.io/) · [Prometheus](https://prometheus.io/)
