# AuthGuard business service Helm Chart contract

## 1. Topology and values

Use one application-facing `authguard:` root in the business Chart.

| Deployment | `authguard.server.enabled` | `authguard.integration.enabled` |
| --- | --- | --- |
| Standalone app (`standalone`, default) | false | false |
| IAM bundled with the app (`bundled-iam`) | true | true |
| Shared IAM (`shared-iam`) | false | true |

```yaml
# Business values.yaml
authguard:
  server:
    enabled: false
  integration:
    enabled: false
    applicationId: ""
    issuer: ""
```

`server` owns deployment and upstream Chart values. `integration` owns the business
Application ID, expected HTTPS issuer, SDK endpoints, client IDs and references to
workload credentials or trust. Supply real values in environment overlays. The integration
gate alone controls feature wiring in the business Pods, Gateway and browser. Ship one Chart
with standalone defaults and separate bundled and shared IAM overlays. Use the same business
integration code in both enabled modes, configured by the issuer, service endpoints and trust
in the selected environment. For an existing integration, migrate the old values to their
respective blocks and keep deployed resource
names and release ownership stable. Changing the server gate from true to false on the same
release removes its previously managed resources on upgrade.

### Shared IAM onboarding

The shared IAM overlay keeps the vendored server dependency disabled.

```yaml
authguard:
  server:
    enabled: false
  integration:
    enabled: true
    applicationId: "<application-id>"
    issuer: "https://<shared-iam-domain>"
```

Use the operator-approved OIDC discovery endpoint and verify its issuer, JWKS, CA and supported
clients. Configure the AuthZ/scope target and required trust provided by the
operator. Ask the operator to register the business Application and HTTPS return URIs, OIDC
client redirects and workload public JWKs, and approve policy/RoleBindings and route protection.
Keep central runtime settings, infrastructure and role Secrets under the IAM operator's ownership.

For separate business and IAM origins, the business owns its OIDC callback and session.
Coordinate the [business-origin routes for embedded UI](federation.md#remote-and-routing-contract)
and the selected business route's active AuthZ policy. Pass the canonical access token as a
Bearer credential where the business Gateway's policy requires it. Confirm that the installed
AuthGuard release supports the SDK and requested remotes.

For a business application that consumes SAML browser SSO, register its SAML SP
entity ID and HTTPS ACS with the IAM operator under `authn.standalone.saml2_server.clients`.
Import the IdP metadata at `/auth/saml2/metadata` and validate the signed response at
the application's ACS. The OIDC client and SDK settings above apply to AuthGuard
API access and workload credentials.

## 2. Bundled IAM Helm dependency

Use bundled IAM for personal development and other isolated environments that need AuthGuard
deployed alongside the business app from the same Helm Chart.

Use a template-free wrapper Chart named `authguard` in a sibling directory. Helm resolves
`condition` in the parent's values and passes values to a child by name or alias. The wrapper
maps the nested `authguard.server` block to the unmodified upstream Chart. It has no resources
of its own.

```yaml
# <business-chart>/Chart.yaml (merge with existing dependencies)
dependencies:
  - name: authguard
    version: "0.1.0"
    repository: file://../authguard-server
    condition: authguard.server.enabled
```

```yaml
# <business-chart>/../authguard-server/Chart.yaml
apiVersion: v2
name: authguard
type: application
version: 0.1.0
dependencies:
  - name: authguard-charts
    alias: server
    version: "<latest-stable-version>"
    repository: oci://ghcr.io/wl4g
```

Use the stable release selected by Helm and record the OCI digest reported by the pull.
Build the wrapper before the business Chart. Commit both Helm-generated locks, the upstream
archive in the wrapper's `charts/` and the generated wrapper archive in the business Chart's
`charts/`. Bump the wrapper version when its dependency pin changes and update both locks.

```bash
helm show chart oci://ghcr.io/wl4g/authguard-charts --version '>=0.0.0'
mkdir -p <business-chart>/../authguard-server/charts
helm pull oci://ghcr.io/wl4g/authguard-charts --version <latest-stable-version> \
  --destination <business-chart>/../authguard-server/charts
helm dependency update <business-chart>/../authguard-server
helm dependency update <business-chart>
```

Example bundled IAM overlay (merge with the defaults above):

```yaml
authguard:
  server:
    enabled: true
    envoy_gateway:
      # Keep false when the platform already owns a compatible controller.
      enabled: false
    authguard:
      backend-apps:
        "<application-id>":
          hosts: ["<business-domain>"]
          display_name: "<business-name>"
          return_uris: ["https://<business-domain>/<allowed-path>"]
      authn:
        enabled: true
      web:
        enabled: true
      authz:
        enabled: true
  integration:
    enabled: true
    applicationId: "<application-id>"
    issuer: "https://<issuer-domain>"
```

Application hosts are exact lower-case DNS names. Return URIs use HTTPS on registered
hosts and support just a trailing `/**` wildcard where needed.

Configure PostgreSQL, Redis, Envoy Gateway, images, storage, replicas and observability
according to ownership. Reuse the business Chart's Secret mechanism and keep secret values
outside values files. Where IAM needs its own Helm release, use the Chart's actual business
workload gate in its server-only release. The business release then uses the shared-IAM flags
against that endpoint.

Use the application ID in the business SDK's `forApplication(...)` initialization.
Runtime `backend-apps` is shared by Web metadata, AuthN and AuthZ. AuthZ derives
an allowed request's re-signed JWT audience from the registered request host;
the business verifies the audience against its own constant. Do not create a
second audience map, Gateway annotation, or per-service audience environment
variable. Enable `authn.resign` when using this SDK verifier; its private key
belongs only in the AuthZ role payload. Supply the paired public signing key to
the business SDK, never the private key. For a custom complete `authguard-config`, define `backend-apps`
once inside that YAML or override it through `authguard.backend-apps`.

## 3. Routing boundary

Web owns GET `/auth/login`, `/auth/register`, `/auth/activate`, `/auth/oidc/callback`, `/auth/account/security`, `/auth/profile`, and `/auth/assets/*` (including the federation entry); AuthN owns
`/.well-known/*` and `/auth/*`. Web also publishes `/auth/assets/authguard-remoteEntry.js`. The dedicated `/auth/management/api/*` route rewrites to the AuthZ management API without claiming the business API namespace. The business service Helm Chart retains `/api/*` and `/*`. Use the browser-facing Gateway for validation. Set **`metadata.labels`** only on intended
business HTTPRoutes while `authguard.integration.enabled` is true, for example:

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
For a route attached to a Gateway in another namespace, configure listener `allowedRoutes`.
For Service backends in another namespace, obtain a `ReferenceGrant` from the backend owner.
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
`kubernetes`, `gcp`, `aws`, `azure`, `alicloud` or `vault`. AuthN owns canonical signing, MFA and login provider
credentials. AuthZ owns its API key, scope HMAC, principal-discovery credentials and the
allowed-decision re-signing key at logical `authn.resign`. Never put canonical/provider
private credentials into the AuthZ payload. Bundled PG/Redis retain one native password
source and project those password keys as files into both role initializers; external client credentials stay
in the relevant role payload. Role-specific `dns` and `serviceAccount` settings
belong under `authguard.authn` or `authguard.authz`.

Each role supplies one `env` payload through its configured credential provider.
The application reads `/run/secret/authguard/authn.env` or `authz.env` with `--env-file` (`-E`).
A restricted init container projects managed cert-manager identities as Base64 values. Cryptographic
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

For bundled IAM deployments, use [the theme CSS](../assets/theme.css) and
[ConfigMap template](../assets/authguard-theme.yaml) when requested. In the bundled Application
(`authguard.server.authguard.backend-apps`), reference its optional `logo`, `theme.id` and
`theme.stylesheet` via `/auth/assets/themes/custom/<application-id>.*`.
Set `global.authguard.themeConfigMap` and increment `global.authguard.themeRevision` when
content changes. The Helm `global` bridge propagates the ConfigMap name to the bundled Web Chart.

```yaml
global:
  authguard:
    themeRevision: v1
    themeConfigMap: '{{ .Release.Name }}-authguard-theme-{{ .Values.global.authguard.themeRevision }}'
```

Place assets in `files/authguard-theme/` and the template in `templates/authguard-theme.yaml`.
Use unique basenames and CSS, SVG, PNG, WebP, WOFF or WOFF2 within the 900 KiB budget.
Scope CSS under `.authguard-root[data-application-theme='<application-id>']`. Preserve
authentication controls, focus/error states, light/dark, mobile and reduced-motion behavior.
Exclude remote URLs, `@import`, tracking pixels and executable content. Mount the ConfigMap
read-only only in Web at `/usr/share/nginx/html/assets/themes/custom`. Verify the built-in
cyan fallback for an Application without theme assets. In shared IAM, the operator owns any
requested theme and publishes its assets on the IAM deployment.

## 5. Acceptance

- With both gates off the business app runs on its existing paths without AuthGuard deployment,
  credentials, SDK activity, protected route labels or remote requests.
- Bundled IAM renders include the selected AuthGuard workloads, Application config and TLS
  routes. Validate the pinned package and both lock files.
- Shared-IAM renders enable business integration without creating the server, its infrastructure,
  Secrets or theme. Verify the Application and clients at the approved issuer and prove that the
  Gateway policy applies to the selected business route.
- In a separate server-only release the integration gate stays off. Check that business release
  upgrades leave the separately managed IAM resources alone.
- In either integrated mode test discovery, Hosted Login/callback, authorized and denied
  business requests, and business-page sign-out. A first-party sign-out reaches `POST /auth/logout`
  and clears the canonical cookie. A separate-origin RP clears its own session and uses the
  operator-supported issuer logout flow.
- React hosts also complete [federation acceptance](federation.md#isolation-and-acceptance).

## 6. Unified OIDC user/workload authentication

Enable `authn.standalone.oidc_server` in the Authguard runtime configuration only after registering its clients.
Set `authn.canonical.token.issuer` to the actual public HTTPS Gateway origin. Both `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` return the same issuer metadata. Register the UI application
with `grant_types: [authorization_code]`, `token_endpoint_auth_method: none`, exact HTTPS
`redirect_uris`, and scopes `openid`, `profile`, `api`. The shipped first-party UI can use
`browser_session: true` only at the issuer origin with its `/auth/oidc/callback` route; the client key must match the Application ID. A separate
business origin implements its own OIDC RP callback and session; it must not receive the
Authguard first-party cookie. Users authenticate in Hosted Login; password/TOTP endpoints remain
private ceremony APIs and are never exposed as a password grant or client credentials.

When the deployment customizes public authentication names in `authn.canonical.http_params`,
the bundled Gateway reads the configured `access_cookie` from the rendered runtime YAML.
For shared IAM with a separate Gateway, use the operator's access cookie name if the route
authenticates first-party browser requests.

Register each workload independently with `grant_types: [client_credentials]`,
`token_endpoint_auth_method: private_key_jwt`, its own active WORKLOAD `principal_id`, audience,
short `token_ttl`, `scopes: [api]`, and trusted `claims` (`tenant_id`, `env`, `component`).
Register the workload's public JWKs under `jwks.keys` with distinct `kid` values and at most eight keys. The AuthGuard SDKs use RS256 RSA keys of at least 2048 bits. Other workloads can use PS256 RSA keys with `alg: PS256` or ES256 P-256 keys. Keep private key material in the workload Pod.
Mount the PKCS#8 private key only in the business Pod. Use a new `kid` and overlapping public
keys for rotation, then remove the old key. RoleBindings remain separate; registration grants
no business permissions. Client IDs such as `browser` never infer identity type.
Password/TOTP, wallet, Passkey and federation ceremonies establish an AS login session only.
Both USER Authorization Code + PKCE and WORKLOAD Client Credentials obtain business tokens
exclusively from `/auth/oidc/token`; no password grant or legacy token endpoints exist.
Federation `connect` redirects the browser and sets a state cookie. Callbacks consume the state before establishing the AS session.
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
`canonical` owns token signing and account linking; root `backend-apps` is shared by Web/AuthN/AuthZ; standalone owns local
password/TOTP, OIDC, wallet and WebAuthn. Federation configures LDAP user bind and static provider lists under OIDC, SAML2 and OAuth2. Configuration keys use snake_case with the root `backend-apps` registry. Protocol attributes and claims retain their wire spelling.

AuthZ groups `principal_discovery`, `policy`, and `scope_delivery`. Canonical identity uses the protocol constants shared with AuthN. Discovery LDAP,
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

## 9. Enterprise resource policy

Map the gateway host to its service in `backend-apps`. Import the business Policy manifest with authenticated `PUT /api/v1/policy`, `Content-Type: application/json`, and `data.policies`. The Chart supplies the private AuthGuard System Manifest. Keep business policies in the business deployment's API registration step.

Use `urn:iam:<partition>:<service>:<resource_type>:<resource_path>`. Match all fixed segments exactly. The path reuses the service's router-relative path. Use named segments such as `{jobId}`, single-segment `*`, or terminal `**`. Map captured values through the application allowlist using `resource_filter.key_map` and the optional `selector`. Give each operation a scope and optional method. Omit statements for one unconditional ALLOW. For row enforcement, use the AuthZ SDK's `currentScopeForTable` or `compilePolicyScope` equivalent with bound parameters. Parenthesize the entire SDK predicate before adding business filters. For a project-specific collection, include the workspace and project in the route so AuthZ can intersect the effective row grants with that request.

Enable `authz.policy` for employee self-service and supply the AuthN canonical signing public key PEM as `AG_AUTHZ_CANONICAL_TOKEN_PUBLIC_KEY_BASE64` in the AuthZ role bundle. Set `authz.policy.request_config` for direct Policy requests, use the Role version’s request rules for Role requests, and delegate approvers through the management API. AuthZ evaluates current Bindings on each request. Mount `authguard/ProfileMenuItem` and `authguard/Profile` in host-owned slots. Use the first-party cookie or supply a canonical USER token in memory. Keep the management credential server-side. Validate the bound operation, denied boundaries, revocation and the real Profile remote through the unified runner.
