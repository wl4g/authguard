# AuthGuard Helm chart

Installs Envoy Gateway, AuthN, AuthZ, Web, Redis Cluster, and PostgreSQL.
Keycloak remains an external OIDC or Principal-discovery integration.

## Template layout

The Chart keeps every rendered resource with its owning boundary:
`authn/`, `authz/`, `web/`, `gateway/`, and `platform/` for shared runtime
configuration, secret-store bindings, and the ServiceAccount. Only Helm's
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

## 1. Prepare

Require Helm 3, a writable StorageClass, and an existing Kubernetes cluster.
Create one logical Secret payload; all active values must be single-line.

```bash
cp deploy/helm/authguard/bootstrap/authguard-secret.env.example authguard-secrets.env && \
${EDITOR:-vi} authguard-secrets.env
```

The required base keys are PostgreSQL, Redis, canonical JWT, AuthZ HMAC, and
the AuthZ API token. Optional provider credentials use their matching
`AUTHGUARD__...` path; see the [Secret template](bootstrap/authguard-secret.env.example) for examples.

## 2. Initialise the Secret source

[Kubernetes Secret setup](bootstrap/setup-secret-k8s.sh) is the default and works with bundled PostgreSQL and Redis:

```bash
deploy/helm/authguard/bootstrap/setup-secret-k8s.sh \
  --secret-file "$PWD/authguard-secrets.env"
```

For a managed Secret store, run one setup command and keep the generated values
file for step 3:

| Source | Setup command | Values file |
| --- | --- | --- |
| [GCP](bootstrap/setup-secret-gcp.sh) | `deploy/helm/authguard/bootstrap/setup-secret-gcp.sh --project PROJECT --account ACCOUNT --secret-file FILE` | `authguard-gcp-values.yaml` |
| [AWS](bootstrap/setup-secret-aws.sh) | `deploy/helm/authguard/bootstrap/setup-secret-aws.sh --profile PROFILE --region REGION --cluster EKS_CLUSTER --secret-file FILE` | `authguard-aws-values.yaml` |
| [Vault](bootstrap/setup-secret-vault.sh) | `deploy/helm/authguard/bootstrap/setup-secret-vault.sh --secret-file FILE` | `authguard-vault-values.yaml` |

Use `--help` on a setup script for common flags. Optional IaC templates are
generated without cloud writes via `setup-secret-gcp.sh --write-replication-policy FILE`
or `setup-secret-aws.sh --write-kms-key-policy FILE`.

## 3. Install or upgrade

```bash
AUTHGUARD_VERSION=$(helm show chart oci://ghcr.io/wl4g/authguard-charts | awk '/^version:/ { print $2; exit }')
helm upgrade --install authguard oci://ghcr.io/wl4g/authguard-charts \
  --version "$AUTHGUARD_VERSION" \
  --namespace authguard --create-namespace \
  --set secrets.kubernetes.existingSecret=authguard-secrets \
  --set authguard.authn.image.repository=ghcr.io/wl4g/authguard \
  --set authguard.authz.image.repository=ghcr.io/wl4g/authguard \
  --set authguard.web.image.repository=ghcr.io/wl4g/authguard-web
```

For GCP, AWS, or Vault append `-f authguard-<provider>-values.yaml`. Do not put
Secret values in Helm `--set` arguments. Bundled middleware defaults to Aliyun
mirrors; product image paths above may be replaced with an approved registry.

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

For Hosted Login, set `authguard.authn.applications` with each
trusted business host, display name, optional `/auth/assets/...` logo/theme,
and HTTPS `returnUris`. The chart overlays that map onto the runtime
configuration, including when `authguard.authguard-config` is replaced. Keep
the AuthGuard Web image immutable.

The simplest business integration needs no extra image. Vendor the immutable
AuthGuard tgz, keep CSS/SVG/font files inside the business Chart, and create a
ConfigMap with `.Files.Glob`:

```yaml
# business/Chart.yaml
dependencies:
  - name: authguard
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
    authn:
      applications:
        example-app:
          hosts: [app.example.com]
          displayName: Example App
          logo: /auth/assets/themes/custom/example-app.svg
          theme:
            id: example-app
            stylesheet: /auth/assets/themes/custom/example-app.css
          returnUris: [https://app.example.com/**]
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
[`$authguard-chart-integrator`](../../../.agents/skills/authguard-chart-integrator/SKILL.md)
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

AuthN reads its listen socket from the shared YAML `server.host` / `server.authn_port` (default
8082). `authguard.authn.service.port` controls the Kubernetes Service port; the container target
is derived from the rendered YAML. Service CLI configuration uses only `--config` / `-c`.
SAML SP providers use the same `authn.providers` map and Secret injection as other federation
protocols; see the [whitepaper](../../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#521-saml-20-federation)
for metadata trust, signed request/callback configuration and certificate rotation. Public
capability metadata v2 separates federation providers and standalone leaf enable flags.

The managed Gateway forwards application requests only on HTTPS at `envoy_gateway.ext_authz.gateway.tls.port`
(default 443), using the existing TLS Secret named by `tls.certificateSecretName`.
The certificate must cover the public application/AuthN hostnames. HTTP on `gateway.httpPort`
(default 80) returns 308 redirects to HTTPS, preserving Host, path, query and method. A shared
redirect HTTPRoute handles all paths on the `http` listener. Authguard and business routes
attach exclusively to `parentRefs.sectionName: https`, including on externally managed Gateways.

Each AuthN/AuthZ/Web server mounts its own `authguard.<component>.tls.certificateSecretName`
at `/etc/authguard/tls`. BackendTLSPolicy reads `authguard.tls.caCertificateRefs` (Secret or
ConfigMap) and verifies the corresponding `<service>.<namespace>.svc` DNS SAN. AuthZ's
HTTP, gRPC and private management listeners share its identity. Health and metrics also use
HTTPS, stay on their separate internal ports, and are never exposed as business routes.
Opaque scope clients use `AUTHGUARD_GRPC_TLS=true` and `AUTHGUARD_GRPC_TLS_CA_FILE`.
The administrative console reads `authz.api.endpoint` from YAML. Helm fills the HTTPS Service
DNS origin so hostname verification matches its certificate; trust comes from the configured
server certificate chain. Outside Helm, an empty endpoint derives the local listener address,
which requires a certificate covering that IP.

`certmanager.enabled` controls the optional, pinned upstream controller dependency and defaults
to `false`. Reuse the platform controller when available. For a new cluster, install the vendored
`charts/certmanager-v1.21.3.tgz` controller first and wait for its webhook before enabling project
certificates. E2E uses a controller-only bootstrap release of this Chart, then the application release.
Install one controller per cluster; application releases leave this switch disabled.

The templates under `templates/certs/` manage project certificates through that controller. Enable `certs.enabled` to issue enabled Authguard components'
certificates and the managed Gateway certificate. Gateway DNS names come from the configured
Applications and Authguard routes. Include any additional business-route hostnames in
`certs.certificates.gateway.dnsNames`, using the actual domains or approved wildcard.
No certificate is needed per API or HTTPRoute; one server identity covers all its API ports.

Reuse an enterprise `certs.issuerRef` by default. For an isolated private PKI,
`certs.createIssuer=true` creates a SelfSigned bootstrap Issuer, one root CA Certificate,
and a CA Issuer backed by its Secret. Set `authguard.tls.caCertificateRefs` to that CA Secret.
The CA Secret uses `certs.issuerRef.name`; no separate `selfSignCaSecret` setting is needed.
The CA private key stays with the issuer; application Pods mount only their own identity.
Distribute the public CA to browsers, SDKs and external clients that do not already trust it.

```yaml
certmanager:
  enabled: false  # use the already installed platform controller
certs:
  enabled: true
  createIssuer: true
  issuerRef: { name: authguard-ca, kind: Issuer, group: cert-manager.io }
  certificates:
    notification:
      serviceName: notification
authguard:
  tls:
    caCertificateRefs: [{ group: "", kind: Secret, name: authguard-ca }]
```

For an internal service, `serviceName` adds its short/namespace/FQDN Service DNS names;
`secretName` defaults to `<entry-name>-tls`. Use explicit `dnsNames` for other endpoints.
Business certificates use the same map and issuer. A certificate may override `issuerRef`,
for example to use a public issuer for the edge while retaining the enterprise issuer internally.
Default leaf lifetimes are 90 days, renewal starts 15 days before expiry, and private keys rotate
on renewal. Roll the workloads after their Secrets renew so file-loaded server identities reload;
plan CA rollover separately with overlapping trust. cert-manager does not restart applications.

The analysis-platform E2E has one CA and ten server identities: Gateway, AuthN, AuthZ, Web,
five business instances (including separate JDBC/JPA profiles), and notification. SA JWT assertion
keys and AuthN token-signing keys are separate from TLS identities. Scenario 05 validates this
inventory, distinct keys, 308 redirects, trust rejection, and recovery through the real Gateway.
