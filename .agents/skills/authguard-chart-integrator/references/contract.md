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
    authn:
      enabled: true
      applications:
        "<application-id>":
          hosts: ["<business-service-domain>"]
          displayName: "<business-service-name>"
          returnUris: ["https://<business-service-domain>/**"]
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

## 3. Routing boundary

Web owns GET `/auth/login`, `/auth/oidc/callback`, `/auth/account/security`, and `/auth/assets/*` (including the federation entry); AuthN owns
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

### TLS transport

Both transport legs require TLS: clients to Gateway, and Gateway to AuthN, AuthZ
(including gRPC ext_authz), Web and every business backend. The managed Gateway
forwards application requests only on HTTPS; its HTTP listener only returns 308 redirects. Provision `envoy_gateway.ext_authz.gateway.tls.certificateSecretName`
in the Gateway namespace with the public hostname certificate. Bind every application
HTTPRoute to `parentRefs.sectionName: https`; the shared redirect route binds only to `http`,
preserves Host/path/query and redirects to the configured HTTPS port. Existing Gateways must
provide the same listener names and redirect-only HTTP routing; there is no plaintext fallback.

Mount each backend identity through `authguard.<component>.tls.certificateSecretName`.
Its SANs must include its Service DNS (`<service>.<namespace>.svc`). Configure the common
issuer CA through `authguard.tls.caCertificateRefs`; Envoy Gateway accepts cert-manager Secrets
directly, so no extra CA-copying Job or trust-controller is required. The Chart renders
BackendTLSPolicy for each Authguard Service. Business charts must similarly configure
native HTTPS listeners, mounts and BackendTLSPolicy on their own Services. An existing
Gateway needs the same HTTPS and backend trust settings. Do not use verification bypasses
or client certificates: this contract requires ordinary server-authenticated TLS, not mTLS.

For opaque scopes, set `AUTHGUARD_GRPC_TLS=true` and mount the CA specified by
`AUTHGUARD_GRPC_TLS_CA_FILE` in all business Pods. Authguard product listeners read
`server.tls.certificate_file` and `server.tls.private_key_file`; missing or invalid identities
fail startup. Internal health/metrics also use TLS on the separate, unrouted management listener.
Keep `certmanager.enabled=false` when the platform controller exists. The optional vendored
controller is for platform bootstrap; wait for its webhook before issuing project certificates.
`certs.enabled=true` issues the Gateway and
enabled Authguard component certificates; add business identities under
`certs.certificates` using `serviceName` (automatic Service DNS SANs), or explicit
`dnsNames`. `secretName` defaults to `<entry-name>-tls`; `issuerRef` may be overridden.
Reuse the enterprise `certs.issuerRef`; only set `createIssuer=true` when explicitly
creating a namespaced private CA is intended. One common CA may sign all server identities,
but use independent keys per service. AuthZ API/gRPC/management ports share one identity.
Ensure the Gateway certificate covers every business HTTPRoute hostname as well as Authguard
hosts; add actual extra domains to `certs.certificates.gateway.dnsNames`. Clients must
trust the root CA. Pure callers need no TLS client certificates; replicas share a service identity. Roll workloads after Secret renewal to load file-based identities;
CA rollover needs overlapping trust. Neither a Certificate nor cert-manager restarts applications.

Validate successful TLS requests and rejected plaintext, wrong CA/SAN and upstream trust
failures through runner scenario 05 as well as the existing authentication/business scenarios.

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

Enable `authn.oidc` in the Authguard runtime configuration only after registering its clients.
Set `authn.token.issuer` to the actual public HTTPS Gateway origin. Register the UI application
with `grantTypes: [authorization_code]`, `tokenEndpointAuthMethod: none`, exact HTTPS
`redirectUris`, and scopes `openid`, `profile`, `api`. The shipped first-party UI can use
`browserSession: true` only at the issuer origin with its `/auth/oidc/callback` route; the client key must match the Application ID. A separate
business origin implements its own OIDC RP callback and session; it must not receive the
Authguard first-party cookie. Users authenticate in Hosted Login; password/TOTP endpoints remain
private ceremony APIs and are never exposed as a password grant or client credentials.

Register each workload independently with `grantTypes: [client_credentials]`,
`tokenEndpointAuthMethod: private_key_jwt`, its own active WORKLOAD `principalId`, audience,
short `tokenTtl`, `scopes: [api]`, and trusted `claims` (`tenant_id`, `env`, `component`).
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
Use HTTPS and mounted credentials. A 401 may conditionally invalidate the token used; a 403 does
not trigger reauthentication, and the SDK never replays business writes.

Configure `AuthguardAuthzClient.fromEnv()` (language-equivalent `from_env` or
`NewAuthguardAuthzClientFromEnv`) once for inbound authorization. Use its Spring interceptor,
HTTP/WSGI adapter and action-bound scope entry points; keep SQL values in driver-bound
parameters. SDK protocol models are independent of Authguard server packages.

Production OIDC/TOTP challenges require shared Redis. An in-process cache is accepted only for
an issuer on literal loopback/localhost development. Principal-owned `authn.totp` factors
apply equally to local and LDAP user passwords, using the single `authn.totp.credentialEncryptionKey` Secret value. All internal IAM IDs
and configured workload `principalId` values must be UUID v7, obtained from Principal creation/materialization. Do not create a second credential store or compatibility aliases. Validate discovery, PKCE/nonce/single-use
codes, SDK TLS/cache/rotation, disabled Principals and absence of browser cookies on workload
responses through the unified E2E runner (scenario 04); retain the deployed workload/notification (23) and user row-policy (31) cases as well.

Capability discovery uses metadata v2: `bizApp`, `federation.{ldap,oauth2,oidc,saml}.{enabled,providers}`,
and the leaf `enabled` flags in `standalone.{password,webauthn,wallet,oidc}`. UI integrations must
honor both protocol and provider flags. Native RP settings live in `standalone.oidc`; no flat
`methods` or provider aliases exist. Service CLI accepts only `--config` / `-c` for configuration;
AuthN's socket comes from `server.host` / `server.authn_port`.

For SAML, configure a `type: saml` provider with expected `issuer`, `entityId`, exact `callbackUrl`,
and trusted HTTPS `metadataUrl` or local `metadataFile`. Register its `/metadata` SP descriptor
with the IdP; `/connect` and `/link` start Redirect Web SSO, `/callback` receives POST assertions.
Inject paired SP `privateKeyB64`/`certificateB64` (or file sources) through existing recursive Secret
paths; request signing is required when the IdP requests it. Signed assertions, original-request
and browser binding, lifetime, audience/recipient and shared-cache replay checks are mandatory.
SAML also establishes only an AS session; business tokens still come from `/auth/oidc/token`.
Publish overlapping IdP certificates and roll AuthN before removing the old key. Artifact/ECP,
unsolicited login, encrypted/multiple assertions and SLO are not advertised or accepted.
