---
name: authguard-integrator
description: >-
  Integrate AuthGuard into a business backend and React UI once so the same application
  supports standalone use, IAM bundled with its Helm release, and an existing shared IAM.
  Wire OIDC, the SDK, Gateway authorization, policies and federated UI.
---

# AuthGuard Integrator

Inspect the target service, Helm Chart, Gateway, existing authentication, SDK language and React
host. Implement all three deployment modes in one integration. The operator selects a mode
through environment values when deploying. Implement standalone (`standalone`) as the default,
along with IAM bundled with the app (`bundled-iam`) and shared IAM (`shared-iam`).

## Workflow

1. Follow [the Chart contract](references/contract.md#1-topology-and-values). Keep both gates
   false in the base values. Provide overlays for bundled IAM and shared IAM using the target
   project's values conventions. Preserve the original standalone routes, login and menus.
2. [Vendor and pin the AuthGuard Chart](references/contract.md#2-bundled-iam-helm-dependency)
   for environments that deploy IAM with the app. Configure bundled Application registration,
   TLS, Gateway and role Secret references. For [shared IAM](references/contract.md#shared-iam-onboarding),
   expose the connection settings and document Application/client/policy onboarding for the operator.
   Fill only known environment inputs. Leave unknown hosts, issuer, redirects, trust and Secret
   references for the operator to supply. Require them only in the mode that consumes them.
3. Use the same [OIDC and SDK integration](references/contract.md#6-unified-oidc-userworkload-authentication)
   for both IAM modes. Read the issuer and endpoints from configuration. Use Authorization Code
   with S256 PKCE for users and a separate `private_key_jwt` client for each participating workload.
   Keep workload keys in business Pods. Follow [the policy contract](references/contract.md#9-enterprise-resource-policy)
   for policy URNs, RoleBindings and parameterized row scopes when required. Configure email-domain
   SSO only when requested.
4. For a React host, complete [federated UI integration](references/federation.md), including
   Access Management, selected profile items, employee Profile, locale/theme and workspace return.
   Gate remote registration and mounting, business-side AuthGuard routes, SDK initialization,
   injected credentials and protected business route labels on `authguard.integration.enabled`.
   Use public runtime configuration when the same image is deployed across modes. Add
   [a Hosted Login theme](references/contract.md#4-optional-hosted-login-theme) only when requested.
5. Validate the base values and both IAM overlays using the commands below. Run the target project's
   build and standard E2E entry point. In AuthGuard use `use-cases/customer-growth-analysis-platform/runner.py`.
   In standalone mode verify the app works without remote or SDK calls. In each available IAM
   environment check issuer discovery, login/callback, protected routes, workload identity if
   configured and actual remote loading if present. Use temporary fixtures for render checks when
   real deployment settings are unavailable. Report live checks and onboarding still pending.
6. Report all three configurations, the bundled Chart version and registry digest, and render
   and live-test evidence separately. Ask for missing target details only for a requested live
   deployment or onboarding operation. Confirm authorization, cluster context and namespace before
   deployment, and coordinate shared IAM mutations with its operator.

## Render validation

Run from the installed skill directory with Helm and Python 3.10+ with PyYAML. Run the validator
for each mode with its corresponding values. Use the same business Chart in all three commands.

```bash
python3 <skill-dir>/scripts/validate.py --chart <business-chart> --mode standalone
python3 <skill-dir>/scripts/validate.py --chart <business-chart> --mode bundled-iam \
  --values <bundled-values> --application-id <application-id> --application-host <business-domain>
python3 <skill-dir>/scripts/validate.py --chart <business-chart> --mode shared-iam \
  --values <shared-values>
```

Repeat `--values`, `--set` and `--application-host` as needed. The validator applies the selected
mode's gates explicitly. For an authorized test release add `--deploy-context`, `--deploy-release`
and `--deploy-namespace`. Use an isolated namespace with ready platform prerequisites. Add
`--cleanup-deployment` only when cleanup of that disposable release is authorized. Follow Helm
readiness with the functional checks above.
