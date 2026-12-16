# AuthGuard business service Helm Chart contract

## 1. Dependency state

```yaml
# Chart.yaml
dependencies:
  - name: authguard-charts
    alias: authguard-middleware
    version: "<version-reported-by-helm-show>"
    repository: oci://ghcr.io/wl4g
    condition: authguard-middleware.enabled
```

The resolved latest stable version must be exact. The Chart must contain one matching
`charts/authguard-charts-<version>.tgz` plus Helm-generated `Chart.lock`; forbid floating versions,
multiple AuthGuard archives, and hand-edited lock data.

## 2. Required values

Replace every placeholder with developer-provided values.

```yaml
# values.yaml
authguard-middleware:
  nameOverride: authguard-middleware
  enabled: false
  envoy_gateway:
    # Keep false when the cluster already owns a compatible controller.
    enabled: false
  authguard:
    applications:
      "<application-id>":
        hosts: ["<business-service-domain>"]
        display_name: "<business-service-name>"
        return_uris: ["https://<business-service-domain>/**"]
    authn:
      enabled: true
    web:
      enabled: true
    authz:
      enabled: true
```

Obtain every public domain from the developer unless the repository already contains an
unambiguous production value. Hosts are exact lower-case DNS names without schemes or paths.
Return URIs are HTTPS URLs for those hosts and may use only a trailing `/**` wildcard.

Configure PostgreSQL, Redis, Envoy Gateway, images, storage, replicas, and observability according
to actual ownership. Reuse the business service Helm Chart's Secret mechanism; never store
production credentials in values. Keep `authguard-middleware.enabled: false` for normal service
releases and enable it only for the separately managed AuthGuard release.

Use the application ID in the business SDK's `forApplication(...)` initialization.
Runtime `applications` is shared by Web metadata, AuthN and AuthZ. AuthZ derives
an allowed request's re-signed JWT audience from the registered request host;
the business verifies the audience against its own constant. Do not create a
second audience map, Gateway annotation, or per-service audience environment
variable. Enable `authn.resign` when using this SDK verifier; its private key
belongs only in the AuthZ role payload. Supply the paired public signing key to
the business SDK, never the private key. For a custom complete `authguard-config`, define `applications`
once inside that YAML or override it through `authguard.applications`.

## 3. Routing boundary

Web owns GET `/auth/login`, `/auth/register`, `/auth/activate`, `/auth/oidc/callback`, `/auth/account/security`, `/auth/profile`, and `/auth/assets/*` (including the federation entry); AuthN owns
`/.well-known/*` and `/auth/*`. Web also publishes `/auth/assets/authguard-remoteEntry.js`. The dedicated `/auth/management/api/*` route rewrites to the AuthZ management API without claiming the business API namespace. The business service Helm Chart retains `/api/*` and `/*`. The
browser-facing business Web route MUST use that same Gateway origin; a NodePort, port-forward, or
direct Service URL bypasses Hosted Login routing and is not a valid integration endpoint. Protect
only intended business HTTPRoutes by setting their **`metadata.labels`**, for example:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: business-api
  labels:
    authguard.io/protected: "true"
# spec: retain the business application's Gateway, hostnames, matches and backendRefs.
```

The AuthGuard Chart renders an Envoy Gateway `SecurityPolicy` when both
`envoy_gateway.ext_authz.enabled` and `authguard.authz.enabled` are true. Its
`spec.targetSelectors` targets `kind: HTTPRoute` using
`envoy_gateway.ext_authz.protectedRouteSelector.matchLabels` (the label above by default).
Envoy Gateway reconciles these resources and configures Envoy to validate canonical JWTs and
call AuthGuard's fail-closed gRPC `ext_authz` Check service for selected routes. AuthGuard's
authorization service does not read Pod annotations to activate protection. Putting this key in
`HTTPRoute.metadata.annotations`, Pod labels, or Pod annotations does not match this selector.

Selection defaults to the policy's namespace (`protectedRouteSelector.namespaces.from: Same`).
For cross-namespace selection, configure the selector's namespaces explicitly and a matching
`ReferenceGrant` in the target namespace; the target namespace must be watched by Envoy Gateway.
Verify the route labels, active policy selector, and policy/route acceptance status; the label
alone does not create a policy or prove that requests are protected. Never attach the AuthGuard
Dashboard catch-all to a business service domain. Resolve Applications from the
Gateway-preserved `Host`, never query parameters or `X-Forwarded-Host`.

### TLS transport and credential ownership

Use verified TLS from clients to Gateway and from Gateway to every application backend,
including AuthN/AuthZ gRPC. HTTP listeners only issue 308 HTTPS redirects preserving host,
path, query and method. Application HTTPRoutes select `parentRefs.sectionName: https`;
only the shared redirect route selects `http`. Existing Gateways need the same policy.

`certmanager.enabled=false` reuses the platform controller. `certmanager.pki.issuerRef`
selects the shared signing authority; an empty reference bootstraps a private CA automatically.
A parent may set `global.pki.issuerRef` once for AuthGuard and its business services. Use a
platform ClusterIssuer across namespaces. The optional `certmanager.pki.acme` issuer uses
DNS01 and applies only to public Gateway DNS names; internal Service names continue using
the private issuer. Public ACME requires real domain ownership and DNS credentials.

Identity overrides belong to the owning component: `authguard.authn.certs`,
`authguard.authz.certs`, Web, Gateway, or the bundled middleware's `certs` block. Empty
maps derive independent keys, Service DNS SANs and Secret names. Business Charts own
their own `Certificate`, HTTPS listeners and BackendTLSPolicy, referencing the same issuer.
AuthGuard does not create business certificates. Envoy trusts `ca.crt` from each owned
leaf Secret; applications never mount the signing CA's private key.

Prepare and wait for chart-owned Issuer/Certificate resources before the Helm workload
install, preserving Helm release ownership annotations. This prevents Envoy's certgen job
from racing automatic issuance. cert-manager renews Secrets; roll file-loading workloads
to activate renewed identities and plan CA rollover with overlapping trust. Every application
identity is server-authenticated TLS; application mTLS is not required.

Role credentials use `secrets.<provider>.authnSecretName` and `authzSecretName`, for
`kubernetes`, `gcp`, `aws` or `vault`. AuthN owns canonical signing, MFA and login provider
credentials. AuthZ owns its API key, scope HMAC, principal-discovery credentials and the
allowed-decision re-signing key at logical `authn.resign`. Never put canonical/provider
private credentials into the AuthZ payload. Bundled PG/Redis retain one native password
source and inject only those password keys into both roles; external client credentials stay
in the relevant role payload. Role-specific `dns` and `serviceAccount` settings
belong under `authguard.authn` or `authguard.authz`.

Each role supplies one `env` payload through Kubernetes, AWS, GCP or Vault. The
application mounts only `/run/secret/authguard/authn.env` or `authz.env`; a restricted
projection init adds managed cert-manager identities as Base64 values. Cryptographic
runtime inputs support only `*_base64: ${AG_...}`; no file fallback exists. Discovery
`auth.type` explicitly selects `api_key` or `private_key_jwt`, and only selected
credentials are resolved. The `tls` block includes `enabled` and `trust_ca_cert_base64`.
Singleton protocol provider/discovery IDs are derived from their protocol.

For opaque scopes, enable `AUTHGUARD_GRPC_TLS=true` and mount the issuing CA through
`AUTHGUARD_GRPC_TLS_CA_FILE`. Runtime sockets live in `server.authn` / `server.authz`,
using `service_name`, `api_http_bind`, `ext_auth_grpc_bind` and `scope_grpc_bind`. A null
AuthZ `api_http_bind` disables the administration API; its credential is
`server.authz.api_key`. There is no `authz.api` block or separate console endpoint.
Product TLS identities use `server.tls.certificate_base64` and
`private_key_base64`. Internal health/metrics remain HTTPS and
unrouted. Validate real issuance, rejected plaintext, wrong CA/SAN and recovery via runner
scenario 05; scenario 06 covers declarative contracts and disposable PKI bootstrap.

## 4. Optional Hosted Login theme

When requested, merge `theme.files: files/authguard-theme/*` into the existing top-level
`authguard-middleware` map. Under its existing Application, add `logo`, `theme.id`, and `theme.stylesheet`
using `/auth/assets/themes/custom/<application-id>.*`; do not create another values root. Set the
ConfigMap name through `global.authguard.themeConfigMap` and version it with
`global.authguard.themeRevision`.

Store assets under `files/authguard-theme/` and the ConfigMap template at
`templates/authguard-theme.yaml`. Use unique basenames and only CSS, SVG, PNG, WebP, WOFF, or WOFF2
within the 900 KiB safety budget. Mount it read-only only in Web at
`/usr/share/nginx/html/assets/themes/custom`. Increment `themeRevision` when content changes;
without this delta, retain the built-in cyan fallback.

## 5. Acceptance

- The locked version equals GHCR's latest stable version at integration time.
- The default render contains no AuthGuard dependency resources; the enabled render contains them.
- Only selected components and infrastructure render, with correct Applications, routes, and Secrets.
- The authorized test release reaches Helm `deployed` and its workloads become ready.
- Metadata, Hosted Login/AuthN, and one protected route pass smoke tests.
- A real business-page sign-out reaches `POST /auth/logout`, clears the canonical cookie, and
  returns to `GET /auth/login` through the same Gateway origin without a 404.
- Optional theme assets mount only in Web, and the no-theme fallback remains functional.
- Normal service upgrades cannot own, upgrade, or delete the separate AuthGuard release.

React applications also complete the default [federation integration](federation.md) and its acceptance checks.

## 6. Unified OIDC user/workload authentication

Enable `authn.standalone.oidc_server` in the Authguard runtime configuration only after registering its clients.
Set `authn.canonical.token.issuer` to the actual public HTTPS Gateway origin. Register the UI application
with `grant_types: [authorization_code]`, `token_endpoint_auth_method: none`, exact HTTPS
`redirect_uris`, and scopes `openid`, `profile`, `api`. The shipped first-party UI can use
`browser_session: true` only at the issuer origin with its `/auth/oidc/callback` route; the client key must match the Application ID. A separate
business origin implements its own OIDC RP callback and session; it must not receive the
Authguard first-party cookie. Users authenticate in Hosted Login; password/TOTP endpoints remain
private ceremony APIs and are never exposed as a password grant or client credentials.

Register each workload independently with `grant_types: [client_credentials]`,
`token_endpoint_auth_method: private_key_jwt`, its own active WORKLOAD `principal_id`, audience,
short `token_ttl`, `scopes: [api]`, and trusted `claims` (`tenant_id`, `env`, `component`).
Register the workload's RS256 RSA public JWKs under `jwks.keys` (distinct `kid`, at least
2048 bits, at most eight keys); never place private key material in AuthN configuration.
Mount the PKCS#8 private key only in the business Pod. Use a new `kid` and overlapping public
keys for rotation, then remove the old key. RoleBindings remain separate; registration grants
no business permissions. Client IDs such as `browser` never infer identity type.
Password/TOTP, wallet, Passkey and federation ceremonies establish an AS login session only.
Both USER Authorization Code + PKCE and WORKLOAD Client Credentials obtain business tokens
exclusively from `/auth/oidc/token`; no password grant or legacy token endpoints exist.
Federation `connect` returns JSON `{authorizationUri}` and a browser-bound state cookie; navigate the browser to that URI. Callbacks consume that bound state before establishing the AS session.
External OIDC providers use `/auth/federation/oidc/{provider}/{connect,callback}`, OAuth-like
providers use `/auth/federation/oauth2/{provider}/{connect,callback}`, and LDAP verifies through
`/auth/federation/ldap/verify`. Passkey ceremonies use `/auth/webauthn/*`.

SDK configuration belongs to `sdk.authn.*`: use the shared `AUTHGUARD__` prefix,
double underscores between levels, and single underscores within leaf names.
Inject `AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT`, `AUTHGUARD__SDK__AUTHN__CLIENT_ID`,
`AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE`, `AUTHGUARD__SDK__AUTHN__KEY_ID`, optional `AUTHGUARD__SDK__AUTHN__SCOPE`/`AUTHGUARD__SDK__AUTHN__TLS_CA_FILE`
into each business Pod. Create the total authentication entry with
`AuthguardAuthnClient.fromEnv()` (`from_env()` in Rust/Python,
`NewAuthguardAuthnClientFromEnv()` in Go), then call its instance `forWorkloadIdentity()`
(`for_workload_identity()` in Rust/Python, `ForWorkloadIdentity()` in Go). Repeated
default calls reuse the configured feature and its cache. Reuse the returned
`WorkloadIdentityClient` feature from `authn/workloadidentity/`; related options, builders and
errors use the `WorkloadIdentity` prefix. Rust/Go/Java/Python (Java serves JDBC and JPA)
refresh and cache in memory with single-flight.
Use HTTPS and mounted credentials. Send the cached token as `Authorization: Bearer` on outbound
business calls; inbound services authorize the WORKLOAD Principal only through RoleBindings. A 401
may conditionally invalidate the token used; a 403 does not trigger reauthentication, and the SDK
never replays business writes.

Configure `AuthguardAuthzClient.fromEnv()` (language-equivalent `from_env` or
`NewAuthguardAuthzClientFromEnv`) once for inbound authorization. Use its Spring interceptor,
HTTP/WSGI adapter and action-bound scope entry points; keep SQL values in driver-bound
parameters. SDK protocol models are independent of Authguard server packages.

Production OIDC/TOTP challenges require shared Redis. An in-process cache is accepted only for
an issuer on literal loopback/localhost development. Principal-owned `authn.standalone.password.totp` factors
apply equally to local and LDAP user passwords, using the single `authn.standalone.password.totp.credential_encryption_key_base64` Secret value. All internal IAM IDs
and configured workload `principal_id` values must be UUID v7, obtained from Principal creation/materialization. Do not create a second credential store or compatibility aliases. Validate discovery, PKCE/nonce/single-use
codes, SDK TLS/cache/rotation, disabled Principals and absence of browser cookies on workload
responses through the unified E2E runner (scenario 04); retain the deployed workload/notification (24) and user row-policy (31) cases as well.

Capability discovery uses metadata v3. Read the enabled static arrays in
`federation.{ldap,oauth2,oidc,saml2}`, `federation.discoverEndpoint`, and the standalone
`enabled` flags. Configure static providers under their protocol's `static_providers` list
and register the callback path for each stable ID. Supply OIDC endpoints explicitly and use
`secret_ref` from the AuthN secret bundle. Native RP settings live in `standalone.oidc_server`.
AuthN's socket comes from `server.authn.api_http_bind`.

For email-based SSO, verify the customer's domain ownership, then register the provider and
`email_domain` via `POST /api/federation/providers` on the private AuthN management listener.
Set `server.authn.federation_admin_secret_ref` for the onboarding client. Verify discovery,
the protocol callback and password fallback through the actual Gateway.
For SAML, register the SP `/metadata` descriptor with the IdP. Configure `entity_id`,
`callback_url`, and `idp_metadata_url` or explicit trusted SSO endpoints and certificates.
Use `signing.secret_ref` with the SP signing certificate when requested by the IdP.
SAML also establishes only an AS session; business tokens still come from `/auth/oidc/token`.
Publish overlapping IdP certificates and roll AuthN before removing the old key. Artifact/ECP,
unsolicited login, encrypted/multiple assertions and SLO are not advertised or accepted.

## 7. Runtime grouping and discovery

Keep runtime AuthN sections ordered `canonical`, `resign`, `standalone`, `federation`.
`canonical` owns token signing and account linking; root `applications` is shared by Web/AuthN/AuthZ; standalone owns local
password/TOTP, OIDC, wallet and WebAuthn. Federation configures LDAP user bind and static provider lists under OIDC, SAML2 and OAuth2. Configuration keys
are snake_case; protocol attribute values and standard claims keep their wire spelling.

AuthZ is ordered `principal_discovery`, `identity`, `entitlement`, `scope_delivery`. Discovery LDAP,
SCIM, Keycloak and custom entries are single configurations. Optional TLS uses
`tls.enabled` / `trust_ca_cert_base64`; bearer `api_key` is the default HTTP
authentication mode. `private_key_jwt` uses `token_endpoint`, `client_id`, `key_id`,
`private_key_base64`, `scope` and a bounded token cache. It never uses
a symmetric `client_secret` as an asymmetric signing key. SCIM keeps inbound provisioning;
an endpoint additionally enables pull discovery. Custom mapping uses `request_params` and
`response_extractor`. LDAP interpolates escaped runtime query values into RFC 4515 filters.

OAuth templates use literal `{{client_id}}`, `{{client_secret}}`, `{{code}}` and
`{{redirect_uri}}`; discovery uses `{{kind}}`, `{{search}}`, `{{offset}}` and `{{limit}}`.
These are runtime protocol variables, preserved through Helm `tpl`; they are not secret
environment references or legacy camelCase placeholders.

## 8. Primary account activation

When enabling password login, configure `authn.standalone.password.registration` in the
runtime YAML. Its public and invitation switches both default to true. Public registration
requires a real Cloudflare Turnstile site/secret pair, matching region and action, application
hostname validation, and certificate-validated SMTP (`starttls` or `implicit`). Put SMTP
credentials and optional base64 CA in the existing AuthN env bundle; never in AuthZ.

`POST /auth/password/register` accepts an email and Turnstile proof and sends a verification
link without creating credentials or a session. Administrators use the existing protected
`POST /api/v1/principal-invitations` API to issue a one-use link tied to a canonical USER;
it does not set or reset passwords. Links use opaque URL fragments, a hashed Redis record,
and a one-hour default deadline. The recipient completes `/auth/activate`: choose password,
scan the authenticator QR and verify TOTP. Only the final transaction persists password/MFA
and establishes the AS session; business tokens remain exclusive to the OIDC token endpoint.
Authenticated primary-password linking also requires email verification.

Normalized-email and client-IP registration limits default to five and twenty attempts per
hour, with a fixed 72-hour lock. Managed Gateways automatically contribute DNS-discovered Envoy peers to
`server.request.trusted_proxies`. Add CIDRs/DNS names for external trusted proxy hops;
standard `X-Forwarded-For` is walked from the trusted boundary, and client-supplied
prefixes from untrusted peers are ignored. Peer discovery exposes no API port. Verify SMTP TLS, bot rejection, invitation revocation and
expiry, one-use/concurrency, disabled recipients, mandatory MFA and both switches through the
unified runner (scenario 25), plus the real activation UI in scenario 40.

## 9. Enterprise resource entitlement

HR/ServiceNow owns corporate directory/group provisioning; AuthGuard maps stable identities and consumes trusted group functional grants. Fine data access belongs to the business platform. Policy URNs use `urn:iam:<partition>:<region>:<service>:<tenant>:<resource-path>`: `partition` is the default non-interoperable legal/compliance isolation domain (for example `global` or `cn`), `region` may use `global` when it is irrelevant, the fixed service must equal the L1 `service`, and only resource-path segments accept `*` (anywhere) or a trailing `**`. Deployment environment belongs in record conditions, never in the URN. Canonical USER tokens carry `partition`, `tenant`, `region` and `authguard_scope`; the Gateway enforces the partition, service-audience, tenant, region and path/method/scope/condition gates, with Redis caching the identity sets. When enabled, configure `authz.entitlement` with canonical USER `bootstrap_approvers` (deployment root approvers), `schema_file`, `definitions_file`, verified AuthN-session TLS trust and timeout. Additional approvers are managed at runtime via `/api/v1/entitlement/approvers`. L0 is a standard JSON Schema maintained by platform architects; L1 is the business definitions file. The image packages L0 and the AuthGuard API catalog. For a business integration, add the complete L1 file at `files/entitlement/entitlement-<environment>.yaml` inside the AuthGuard Chart and select it with `--set authguard-middleware.authguard.environment=dev|staging|pprd|prod`. The Chart mounts the selected catalog at `authguard-middleware.authguard.entitlement.mountPath`. Startup compiles L0, validates L1 and upserts only accepted definitions; a schema violation rejects registration with the failing instance path. Business services compile granted records into driver-bound row predicates with the AuthZ SDK entitlement entry points (`currentScopeForTable`, `compileEntitlementScope` and language equivalents); never concatenate URN values into SQL.

Mount `authguard/ProfileMenuItem` in the business header and navigate to a host-owned slot loading `authguard/Profile`. Cookie sessions work at the first-party Gateway origin; other hosts may pass their current canonical USER token in `authguard_access_token` in memory. Never supply a management key to employee requests. The profile includes request history, withdrawal, one-step approvals and administrator grant/revocation; self-approval and direct self-grants are denied. Approval only intersects current functional RoleBinding data scope, preserves denies and never grants an Action. Re-login refreshes LDAP groups; current grants apply on the next protected check, subject to already-issued scope TTLs. Preserve existing `scope_delivery` settings and verify scenario 33 plus real production remotes in 42 through the unified runner.
