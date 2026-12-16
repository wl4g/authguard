# AuthGuard Helm chart

Installs Envoy Gateway, AuthN, AuthZ, Web, Redis Cluster, and PostgreSQL.
Keycloak remains an external OIDC or Principal-discovery integration.

## Template layout

The Chart keeps every rendered resource with its owning boundary:
`authn/`, `authz/`, `web/`, `gateway/`, `certs/`, and `platform/` for shared runtime
configuration, role-specific secret-store bindings and ServiceAccounts. Only Helm's
`_helpers.tpl` and release `NOTES.txt` remain at the template root.

For request-path review, start with these non-overlapping route owners:

| Template | Paths and responsibility |
| --- | --- |
| `web/hosted-login-route.yaml` | `GET /auth/login`, account security UI, and `/auth/assets/*` |
| `authn/public-route.yaml` | `/.well-known/*` and remaining `/auth/*` AuthN APIs |
| `gateway/protected-route.yaml` | a labelled business route protected by JWT + `ext_authz` |
| `web/dashboard-route.yaml` | optional dedicated AuthGuard Dashboard hostname |

Envoy Gateway, PostgreSQL, Redis Cluster, and Jaeger are enabled by default. They
are deployed once by this Chart, including when it is a business Chart dependency.
E2E uses this same Chart and supplies its test data separately.

| Bundled component | Disable when using an existing service | External connection |
| --- | --- | --- |
| Envoy Gateway controller | `envoy_gateway.enabled=false` | Configure `envoy_gateway.ext_authz.gateway` for the existing controller/Gateway |
| PostgreSQL | `postgresql.enabled=false` | Set `storage.postgres` in `authguard.authguard-config` and supply its credentials |
| Redis Cluster | `redis_cluster.enabled=false` | Set `cache.redis` in `authguard.authguard-config` and supply its credentials |
| Jaeger | `jaeger.enabled=false` | Set `authguard.mgmt.otelEndpoint` to an OTLP/gRPC collector, or disable `otelEnabled` |

The bundled Jaeger keeps bounded traces in memory. `authguard.mgmt.otelEndpoint`
overrides its default endpoint. Gateway tracing remains separately configurable
under `envoy_gateway.ext_authz.tracing`.

When bundled PostgreSQL is enabled, AuthN and AuthZ wait for its ready Service
before starting. This keeps database initialization outside their normal connection
timeout. Disabling `postgresql.enabled` removes that startup gate.

## 1. Prepare role credentials

Require Helm 3, kubectl, an existing cluster, and a ready platform cert-manager controller.
AuthN and AuthZ use independent credential payloads. Native PostgreSQL and Redis generate
and retain their own password Secrets by default; both services reference only the required
password keys. Existing native credential Secrets remain configurable through upstream values.

```bash
cp deploy/helm/authguard/bootstrap/authguard-authn.env.example authguard-authn.env
cp deploy/helm/authguard/bootstrap/authguard-authz.env.example authguard-authz.env
```

Replace active placeholders without printing their contents. AuthN owns canonical JWT,
MFA and upstream login credentials. AuthZ owns its admin API key, scope HMAC, discovery
credentials and optional allowed-decision re-signing key. The latter has the logical
`authn.resign` configuration path but is used only by the AuthZ decision process.

## 2. Initialise credential sources

The Kubernetes helper creates one role Secret per invocation:

```bash
deploy/helm/authguard/bootstrap/setup-secret-k8s.sh --component authn --secret-file "$PWD/authguard-authn.env"
deploy/helm/authguard/bootstrap/setup-secret-k8s.sh --component authz --secret-file "$PWD/authguard-authz.env"
```

Cloud/Vault helpers use the same `--component authn|authz` selection and produce one
role-specific values override. Merge both role overrides when installing the Chart.
Their optional Kubernetes mirrors require `--kubernetes-mirror`; middleware passwords
and cloud-backed app credentials do not require copying complete role payloads.

| Source | Role helper | Generated values |
| --- | --- | --- |
| GCP | `setup-secret-gcp.sh --component ROLE --project PROJECT --account ACCOUNT --secret-file FILE` | `authguard-gcp-ROLE-values.yaml` |
| AWS | `setup-secret-aws.sh --component ROLE --profile PROFILE --region REGION --cluster CLUSTER --secret-file FILE` | `authguard-aws-ROLE-values.yaml` |
| Vault | `setup-secret-vault.sh --component ROLE --secret-file FILE` | `authguard-vault-ROLE-values.yaml` |

The scripts live under `bootstrap/`; `--help` documents identities, encryption policy
and platform prerequisites. They do not print secret values. Role-specific GCP/AWS
SecretProviderClasses and Vault annotations prevent mounting the other role's payload.

## 3. Install or upgrade

Issue and wait for the Chart's `Certificate` resources before installing workloads and
Envoy's certgen job; the integration skill and E2E runner perform this preparation.
Use one shared platform Issuer/ClusterIssuer where available, or the automatic private CA
for an isolated environment. The optional cert-manager controller must be ready first.

```bash
AUTHGUARD_VERSION=$(helm show chart oci://ghcr.io/wl4g/authguard-charts | awk '/^version:/ { print $2; exit }')
helm upgrade --install authguard oci://ghcr.io/wl4g/authguard-charts \
  --version "$AUTHGUARD_VERSION" \
  --namespace authguard --create-namespace \
  --set fullnameOverride=authguard \
  --set secrets.kubernetes.authnSecretName=authguard-authn-secrets \
  --set secrets.kubernetes.authzSecretName=authguard-authz-secrets
```

For GCP, AWS or Vault append both generated role values files. Never pass secret values
through Helm `--set`. Public business hostnames and OIDC clients must match the actual
application; storage, cache and telemetry remain independently configurable.

## 4. Verify and configure

```bash
kubectl -n authguard rollout status deployment/authguard-authn && \
kubectl -n authguard rollout status deployment/authguard && \
kubectl -n authguard get pods
```

AuthN and AuthZ share the typed `authguard.yaml` in
[`values.yaml`](values.yaml). Envoy Gateway is the PEP: protected routes use
canonical JWT validation followed by `ext_authz`; AuthZ receives only Principal,
resource, action, and context. Configure providers, wallet RPC mappings, and
external storage by overriding that one runtime configuration block.

For Hosted Login, set `authguard.applications` with each
trusted business host, display name, optional `/auth/assets/...` logo/theme,
and HTTPS `return_uris`. The chart overlays that map onto the runtime
configuration, including when `authguard.authguard-config` is replaced. Keep
the AuthGuard Web image immutable.

The simplest business integration needs no extra image. Vendor the immutable
AuthGuard tgz, keep CSS/SVG/font files inside the business Chart, and create a
ConfigMap with `.Files.Glob`:

```yaml
# business/Chart.yaml
dependencies:
  - name: authguard-charts
    alias: authguard-middleware
    version: 0.1.0
    repository: oci://ghcr.io/wl4g
    condition: authguard-middleware.enabled
```

```yaml
# business/values.yaml
global:
  authguard:
    themeRevision: v1
    themeConfigMap: '{{ .Release.Name }}-authguard-theme-{{ .Values.global.authguard.themeRevision }}'
authguard:
  enabled: false
  theme:
    files: files/authguard-theme/*
  authguard:
    applications:
      example-app:
        hosts: [app.example.com]
        display_name: Example App
        logo: /auth/assets/themes/custom/example-app.svg
        theme:
          id: example-app
          stylesheet: /auth/assets/themes/custom/example-app.css
        return_uris: [https://app.example.com/**]
```

```yaml
# business/templates/authguard-theme.yaml
{{- $authguard := index .Values "authguard-middleware" }}
{{- if $authguard.enabled }}
{{- $files := .Files.Glob $authguard.theme.files }}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ tpl .Values.global.authguard.themeConfigMap . }}
immutable: true
data:
{{ $files.AsConfig | indent 2 }}
{{- end }}
```

Put uniquely named files under `business/files/authguard-theme/`; Helm packages
the directory into the business tgz and AuthGuard mounts it read-only at
`/auth/assets/themes/custom/`. `.Files` can only read files inside the Chart,
not an arbitrary host directory outside its package. Keep ConfigMap-backed
assets below Kubernetes' object-size limit (approximately 1 MiB), so CSS, SVG,
and fonts should remain compact. To update an immutable theme, increment
`global.authguard.themeRevision`; custom URLs are revalidated, while hashed Web
bundles retain their immutable cache policy.

Use a separate one-time middleware release from the same business Chart. This
is important: disabling a dependency in a later upgrade of the *same* release
would delete resources previously owned by that release.

```bash
helm upgrade --install business-authguard ./business \
  --set application.enabled=false \
  --set authguard-middleware.enabled=true \
  --set-string 'authguard-middleware.theme.files=files/authguard-theme/*'

# Frequent application releases keep authguard-middleware.enabled=false and therefore
# never create, upgrade, or remove the separate middleware release.
helm upgrade --install business ./business
```

`application.enabled` represents the business Chart's own workload gate; use
its actual name. The Customer Growth reference uses `support.enabled=false`.

The complete executable reference is
[`use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm`](../../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/helm):
its default business release disables AuthGuard, while a second release enables
the vendored tgz and packages `files/authguard-theme/`. The real Chromium E2E
verifies both that ConfigMap mount and the no-theme fallback.

Repository-aware coding agents can use
[`$authguard-integrator`](../../../.agents/skills/authguard-integrator/SKILL.md)
to discover the latest stable GHCR Chart, vendor and pin that exact release,
obtain the real business service domain, wire the complete opt-in dependency
values, validate disabled/enabled renders, and run an explicitly targeted
deployment smoke test. A scoped local Hosted Login theme remains optional.

Both `logo` and `theme` are optional per Application. If neither is configured,
Hosted Login still replaces the product name from Host-resolved metadata while
rendering the built-in AuthGuard mark and cyan trust-fabric visual. No asset
volume is required for that fallback.
The chart never loads theme JavaScript or arbitrary HTML. The Web HTTPRoute owns only
`GET /auth/login`, `GET /auth/oidc/callback`, `GET /auth/account/security`, and `GET /auth/assets/*`; the
AuthN HTTPRoute owns `/.well-known/*` and the remaining `/auth/*`. This leaves
an application's `/api/*` and `/*` routes to its own chart. Enable
`authguard-middleware.authguard.web.route.dashboard` only on a dedicated AuthGuard Dashboard hostname.

Application routes attach to the HTTPS listener, so Hosted Login remains on the application's
browser origin. Label each protected business `HTTPRoute` with
`authguard.io/protected: "true"`; the chart's route-scoped SecurityPolicy then
applies canonical JWT validation and fail-closed `ext_authz` only there. The
selector is same-namespace by default. For a business route in another
namespace, set `envoy_gateway.ext_authz.protectedRouteSelector.namespaces.from=All`
and create the required Gateway API `ReferenceGrant` in that namespace.

For a local non-Kubernetes deployment, use the [Docker Compose guide](../../docker/README.md).

Native OIDC user/workload configuration is documented in
[the protocol guide](../../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#native-oidc).

Configure deployment-owned providers in `authn.federation.{oidc,saml2,oauth2}.static_providers`
in the runtime YAML. Static providers are selected by path. For email-domain SSO, register
verified customer domains with `POST /api/federation/providers` on the private AuthN management
listener. Set `server.authn.federation_admin_secret_ref` and put its value and the provider
`secret_ref` values in the AuthN credential bundle. Grant access to the onboarding workload using
the management NetworkPolicy selectors. Browser requests use the AuthN API listener.

Runtime addresses come from `server.authn` and `server.authz`: `service_name`,
`api_http_bind`, `ext_auth_grpc_bind` and `scope_grpc_bind`. The shared YAML uses snake_case
keys throughout. A null AuthZ `api_http_bind` disables its administration HTTP API; in default
Chart values, setting `authguard.authz.service.apiPort=null` generates that configuration.
The console derives the HTTPS origin from this binding and uses the configured certificate
chain; service certificates include loopback SANs unless explicitly overridden.

AuthN configuration is ordered `canonical`, `resign`, `standalone`, `federation`; AuthZ is
ordered `principal_discovery`, `identity`, `scope_delivery`. LDAP federation and AuthZ principal discovery use individual configurations. Redirect-based
federation protocols each define a `static_providers` list. Protocol field
names and attribute values such as SCIM `displayName` retain their wire spelling.
`etc/authguard.yaml` is the fully expanded reference, including disabled features and
example values. Keep its component definitions populated; use `enabled: false` instead
of replacing configuration blocks with `null` or `{}`. Only active credentials resolve.
Deployment loading combines typed defaults with the supplied YAML and environment;
it never imports demonstration clients or providers from the reference file.

## TLS identities and trust

The Gateway exposes application routes only on HTTPS. Its HTTP listener returns 308
redirects, preserving host, path, query and method. Native AuthN/AuthZ/Web, PostgreSQL,
Redis and Jaeger listeners use automatically issued certificates; BackendTLSPolicy
verifies each routed backend against the CA in its own managed TLS Secret. Internal
management listeners also use HTTPS. Application clients do not need mTLS certificates.
Redis Cluster's native encrypted peer bus requires client authentication between nodes;
its managed identity therefore has server/client usages while the Redis client API
keeps `tls.authClients=false`. PostgreSQL uses TLS with password authentication.

`certmanager.enabled=false` reuses a platform controller. For a new isolated cluster, the
vendored `charts/certmanager-v1.21.3.tgz` installs that controller; wait for its webhook
before creating project issuers. Shared issuer policy belongs to `certmanager.pki`:

```yaml
certmanager:
  enabled: false
  pki:
    issuerRef: {}  # automatic private CA; set a platform issuer to reuse it
    acme:
      enabled: false
      email: ""
      server: https://acme-v02.api.letsencrypt.org/directory
      solvers: []  # cert-manager DNS01 solvers
```

A parent Chart can provide `global.pki.issuerRef` once for AuthGuard and its own business
services. Use a ClusterIssuer when services span namespaces. AuthGuard issues certificates
only for resources it owns; business Charts issue their own `Certificate` resources using
that shared issuer. The signing CA's private key never mounts in application pods.

Per-service identity overrides live beside each component: `authguard.authn.certs`,
`authguard.authz.certs`, `authguard.web.certs`, `envoy_gateway.ext_authz.gateway.certs`,
`postgresql.certs`, `redis_cluster.certs`, and `jaeger.certs`. Empty maps derive DNS names,
Secret names, 90-day lifetimes and 15-day renewal windows. No per-API or per-replica key
configuration is needed. Envoy control-plane and Redis peer identities retain required
server/client usages while application identities use server authentication only.

ACME is optional because public authorities cannot issue internal Service DNS names or
localhost certificates. It applies only to the public Gateway identity; internal services
continue using the shared private issuer. DNS01 preserves the redirect-only HTTP policy.
DNS credential references belong to the owning service's `dns` map, and ACME solvers can
reference them with Helm `tpl`, for example `.Values.authguard.authn.dns.cloudflare`.

Each role consumes one env file at `/run/secret/authguard/authn.env` or
`/run/secret/authguard/authz.env`. Kubernetes Secrets contain one `env` payload;
AWS/GCP/Vault provide the same payload. The application has no `envFrom` or
individual credential/PEM mounts. A restricted init container preserves the role
payload literally and appends cert-manager-issued identities as Base64 values.
The public trust anchor is derived under `/tmp`; CA private keys never enter Pods.

Runtime cryptographic properties support only `*_base64: ${AG_...}`. Upstream trust
uses `tls.enabled` and e.g. `${AG_AUTHZ_SCIM_TLS_CA}`. Discovery `auth.type` selects
`api_key` or `private_key_jwt`; inactive credentials are not loaded. Each singleton
LDAP/OIDC/SAML authentication or discovery source uses its protocol identity without
a configurable provider/discovery ID. DNS and service-account settings stay with
their owning role.

cert-manager renews Secrets and rotates leaf keys. Roll file-loading services to activate
renewed identities; coordinate CA rollover with overlapping trust. Scenario 05 verifies
real issuance, routing, trust rejection and recovery, and scenario 06 covers render contracts.

The official cert-manager dependency has one integration-only schema patch: its root
values schema permits `pki` for the parent Chart. Controller templates, CRDs, version and
Chart metadata remain upstream; keep this allowance when refreshing the vendored archive.

Registration policy lives in `authn.standalone.password.registration` inside the
`authguard.authguard-config` runtime YAML.
Public and invitation modes both default to enabled, while the parent password feature
remains opt-in. Public registration requires Cloudflare Turnstile and a TLS SMTP sender;
configure their credentials in the AuthN env bundle using
`AG_AUTHN_REGISTRATION_TURNSTILE_SECRET_KEY`, `AG_AUTHN_REGISTRATION_SMTP_USERNAME`,
`AG_AUTHN_REGISTRATION_SMTP_PASSWORD` and optional `AG_AUTHN_REGISTRATION_SMTP_TLS_CA`.
Use `smtp.security: starttls` (mandatory upgrade) or `implicit`; plaintext is unsupported.
Invitation-only deployments can disable SMTP when email-based credential linking is unused.
Shared Redis carries one-use activation grants across AuthZ and AuthN. The administrator
API creates a link tied to an explicit Principal, not a password; the recipient sets their
password and proves TOTP before an AS session is established. Configure
`server.request.trusted_proxies` accepts CIDRs or DNS names. A managed Gateway adds its
DNS-discovered Envoy peers automatically; external proxy sources can be added explicitly.
The resolver walks standard `X-Forwarded-For` from the trusted boundary towards the client;
untrusted forwarding headers are ignored. Keep direct backend
network access restricted. `authguard.authn.extraEnvVars` supports standard enterprise
HTTPS proxy environment variables; exclude internal service names from `NO_PROXY`.

Managed peer discovery uses a headless Service with no ports or management endpoint.
DNS membership is refreshed to follow Envoy Pod replacement; no Kubernetes API credentials
or client certificates are required in AuthN. Configure any trusted HTTP load-balancer
hops explicitly; the managed edge defaults to using the actual downstream peer.

### Employee resource entitlement

Keep `authz.entitlement.enabled: false` until the platform owns a reviewed L0 schema, L1 policy records and bootstrap approver. Set the enabled runtime block in `authguard.authguard-config`, use canonical USER Principal IDs in `bootstrap_approvers` (deployment root approvers), and configure verified TLS trust for the existing AuthN `/auth/session` endpoint. Additional approvers are managed at runtime through `/api/v1/entitlement/approvers`; bootstrap entries cannot be removed through that API.

The image packages [the L0 schema](../../../etc/authz/schema/entitlement.v1.schema.json) and [the L1 catalog for AuthGuard's AuthN and AuthZ APIs](../../../etc/authz/entitlement.base.yaml). The Chart renders that catalog into the `<fullname>-entitlement` ConfigMap and mounts it at `authguard.entitlement.mountPath` (default `/etc/authz/entitlement.yaml`). To deploy a business catalog, add the complete L1 file at `files/entitlement/entitlement-<environment>.yaml` in the Chart and select it with `--set authguard.environment=dev|staging|pprd|prod`. AuthZ validates the selected L1 catalog with L0 at startup and reports the failing instance path if registration is rejected.

The Web `/auth/profile` page and the independent `authguard/Profile` / `ProfileMenuItem` remotes provide employee requests and single-step approvals. Employee APIs use a canonical USER session; a management API key cannot impersonate an employee. Approvals grant no functional actions and preserve explicit denies. See the [architecture contract](../../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md) for directory ownership and scope lifetime boundaries.
