---
name: authguard-integrator
description: >-
  Integrate AuthGuard into a business service and its React application: discover and vendor
  the latest stable Helm Chart from GHCR, add an opt-in authguard-middleware.enabled lifecycle,
  configure AuthN/AuthZ/Web/Gateway/Application values and secrets, wire OIDC user and
  workload-identity (private_key_jwt) clients and email-domain enterprise SSO, register
  business policy URNs, optionally add a Hosted Login theme,
  validate disabled and enabled renders, and run an authorized Kubernetes deployment smoke test.
---

# AuthGuard Integrator

Integrate the complete AuthGuard release lifecycle into a business service and its React
application, including OIDC user/workload identity and resource entitlements. Treat Hosted Login
theme customization as an optional extension, not the purpose of the integration.

## React UI integration (default)

When a business React UI exists, complete [references/federation.md](references/federation.md):
install dependencies, configure the ESM remote, mount Access Management under the left first-level
menu, compose the host profile dropdown from the independently exposed Language/Theme/Access
Management/Profile items (respect any requested subset), mount the employee Profile in a host-owned route, synchronize language/theme, and verify return to workspace.
This is part of the default integration, not an optional snippet or a replacement for Hosted Login.
If no React UI exists, report that fact and complete the applicable Chart work.

For fine data access, follow [references/contract.md](references/contract.md) section 9 to register
project boundaries and import business policies through the authenticated JSON API. Compile effective bindings into driver-bound row predicates with
the AuthZ SDK entitlement scope entry points (`currentScopeForTable`/`compileEntitlementScope` and
language equivalents); never concatenate URN values into SQL.

For native user/workload authentication, also follow the OIDC section of
[references/contract.md](references/contract.md): register UI and workload clients separately,
use Authorization Code + S256 PKCE for users, and configure the existing four-language SDK's
`AUTHGUARD__SDK__AUTHN__*` token provider for workload client credentials authenticated with `private_key_jwt`; register public JWKs and mount private keys only in business Pods.
Business workloads mint and cache that token through `forWorkloadIdentity()` and send it as
`Authorization: Bearer`; grant permissions only through RoleBindings on that WORKLOAD Principal.

## Workflow

1. Read [references/contract.md](references/contract.md) completely before editing.
2. Locate the business service Helm Chart from its `Chart.yaml`; never assume a fixed repository
   path. Inspect its values hierarchy, workload gates, Gateway ownership, secrets conventions,
   application hosts, and existing dependencies before editing.
3. Establish the Chart root, enabled components, infrastructure ownership, image registry policy,
   secret sources, and target test environment. Find the real public business service domain(s),
   allowed return paths, and workload gate in the request or repository. If any domain is unknown,
   stop and ask the developer for it; never substitute a reserved documentation domain, another
   invented domain, or a localhost value intended only for tests.
4. Query `oci://ghcr.io/wl4g/authguard-charts` for its latest stable version, fetch that version
   into the discovered Chart's `charts/` directory with `helm pull` (Helm 3's replacement for
   legacy `helm fetch`), then pin the resolved version in `Chart.yaml`. Alias the dependency as
   `authguard-middleware`, gate it with `authguard-middleware.enabled`, and run
   `helm dependency update` to generate `Chart.lock`; never hand-edit the lock or leave a floating
   dependency.
5. Use exactly one top-level `authguard-middleware:` map in business `values.yaml`. Put
   `enabled: false`, the AuthGuard Chart values unchanged, and business integration fields under
   that map; never add a parallel AuthGuard root. Configure only required components and runtime
   dependencies, reuse separate AuthN/AuthZ credential sources, and never commit secret values.
   Use the shared `certmanager.pki` infrastructure issuer, per-component `certs`, and role-owned
   `dns` and `serviceAccount` settings. Prefix
   child overrides accordingly, for example `authguard-middleware.authguard.authz.enabled`.
6. Follow the TLS transport contract: HTTPS-only application routes plus HTTP-to-HTTPS redirects, verified TLS to all application backends,
   backend certificate/CA mounts, and TLS for gRPC ext_authz/scope resolution; no mTLS.
   Configure host-derived `backend-apps`, safe HTTPS return URIs, Gateway routes, protected
   route labels, and namespace grants from the actual service topology. Route the browser-facing
   business Web workload through the same Gateway origin as `/auth/*`; never validate UI behavior
   through its NodePort, port-forward, or direct Service address. Keep the normal service release
   independent from the explicit AuthGuard middleware release.
7. Only when a custom Hosted Login theme is requested, create `files/authguard-theme/`, add the optional
   ConfigMap template, and apply the rules below. Use [assets/theme.css](assets/theme.css) and
   [assets/authguard-theme.yaml](assets/authguard-theme.yaml) as starting points without changing
   AuthGuard Web source.
8. Run `scripts/validate.py` to verify the pinned GHCR dependency, lock/tgz, opt-in values, lint,
   and both disabled/enabled renders. Add `--application-id` for Application validation. Use its
   explicit deployment arguments only for an authorized disposable or designated test namespace.
9. For deployment validation, first prepare chart-owned Issuer/Certificate resources and wait for
   readiness before workloads and Envoy certgen start; a platform cert-manager controller must
   already be ready. Then wait atomically for the explicit middleware release, inspect Helm
   status and workload readiness, then exercise the relevant metadata, Hosted Login, AuthN, and
   protected-route smoke paths. Follow the repository's unified E2E runner for functional tests;
   in Authguard this is `use-cases/customer-growth-analysis-platform/runner.py`. Remove the test
   release only when cleanup is authorized.
10. Complete the React integration above and its build/browser validation when a business UI exists.
11. Report dependency/version/digest, values and ownership decisions, render and deployment
    evidence, optional theme files, and any operator-supplied secrets still required. Do not publish
    or deploy to an unspecified cluster.

## Optional theme rules

- Scope every rule under `.authguard-root[data-application-theme='<application_id>']`.
- Preserve all authentication controls and focus/disabled/error states.
- Define light and dark tokens; keep mobile behavior below 900px and respect reduced motion.
- Forbid `@import`, remote URLs, JavaScript, HTML, `foreignObject`, tracking pixels, and executable SVG.
- Keep the ConfigMap safely below 1 MiB and asset basenames unique.
- Verify that an Application without theme assets uses AuthGuard's built-in cyan fallback.

## Validation

Fetch the latest stable release before editing the dependency:

```bash
helm show chart oci://ghcr.io/wl4g/authguard-charts
helm pull oci://ghcr.io/wl4g/authguard-charts \
  --version <version-reported-by-helm-show> \
  --destination <path-to-business-service-helm-chart>/charts
# On Helm installations retaining the legacy alias, `helm fetch` accepts the same arguments.
helm dependency update <path-to-business-service-helm-chart>
```

Render-only validation:

```bash
python3 .agents/skills/authguard-integrator/scripts/validate.py \
  --chart <path-to-business-service-helm-chart> \
  --application-id <application-id> \
  --application-host <developer-provided-business-service-domain> \
  --set <business-workload-gate>=false
```

Authorized deployment validation:

```bash
python3 .agents/skills/authguard-integrator/scripts/validate.py \
  --chart <path-to-business-service-helm-chart> \
  --application-id <application-id> \
  --application-host <developer-provided-business-service-domain> \
  --set <business-workload-gate>=false \
  --deploy-release <authguard-test-release> \
  --deploy-namespace <authguard-test-namespace> \
  --cleanup-deployment
```

Repeat `--values` and `--set` for service-specific prerequisites. Deployment arguments mutate the
current Kubernetes context; use them only after confirming the target cluster and namespace.
