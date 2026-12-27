# Open-source IAM comparison

[中文](IAM-Comparison_ZH.md)

AuthGuard, Casdoor, Keycloak, and authentik provide enterprise SSO and application authorization. **AuthGuard carries the decision from Envoy through the application SDK to SQL reads and writes.** Employees, partners, and workloads can share one API and table with different row permissions.

## Capability comparison

✅ Built-in or officially documented integration · ◐ Separate enforcement component required · ❌ No equivalent built-in workflow found in the official docs reviewed.

| Capability | AuthGuard | Casdoor | Keycloak | Authentik |
| --- | :---: | :---: | :---: | :---: |
| **Route-to-URN policy (AWS-like)** | ✅ Hierarchical URNs + conditions | ❌ | ❌ | ❌ |
| **Request-bound allow/deny row scope** | ✅ Signed context or short-lived token | ❌ | ❌ | ❌ |
| **SQL list scope from child URNs** | ✅ Merge allows, exclude denies | ❌ | ❌ | ❌ |
| **Row-level SQL enforcement** | ✅ Parameterized SDK predicates | ❌ | ❌ | ❌ |
| **Approval grants SQL row access** | ✅ URN-scoped Binding | ❌ | ❌ | ❌ |
| OIDC server (downstream) | ✅ | ✅ | ✅ | ✅ |
| SAML 2.0 IdP (downstream) | ✅ | ✅ | ✅ | ✅ |
| OIDC client (upstream federation) | ✅ | ✅ | ✅ | ✅ |
| SAML 2.0 SP (upstream federation) | ✅ | ✅ | ✅ | ✅ |
| LDAP, password, TOTP, passkeys | ✅ | ✅ | ✅ | ✅ |
| SCIM 2.0 user and group ingestion | ✅ Subset | ✅ | ✅ Realm API | ✅ SCIM source |
| OAuth 2.0 client credentials | ✅ | ✅ | ✅ | ✅ |
| Application authorization | ✅ Policy / Binding | ✅ Casbin / AuthZEN | ✅ Authorization Services / UMA | ✅ Policies / entitlements |
| Gateway integration | ✅ Envoy gRPC `ext_authz` | ✅ Forward Auth | ◐ External PEP | ✅ Proxy outpost |
| Open-source license | Apache 2.0 | Apache 2.0 | Apache 2.0 | MIT core |

<details>
<summary>Sources and protocol profiles</summary>

Reviewed on 2026-12-27. The five ❌ rows compare specific stages of a route-to-SQL workflow. Casdoor's own comparisons were starting points for the shared protocols and deployment integrations. [Casdoor vs. Keycloak](https://casdoor.ai/docs/comparison/casdoor-vs-keycloak/) · [Casdoor vs. authentik](https://casdoor.ai/docs/comparison/casdoor-vs-authentik/)

- AuthGuard identity and federation. [OIDC server](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#native-oidc) · [SAML IdP](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#native-saml) · [Upstream federation](../../etc/authguard.yaml) · [Local credentials](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#identity-protocols) · [SCIM limits](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#reference-implementation) · [Workload SDK](../../src/sdk/README.md#workload-authentication)
- AuthGuard authorization. Child URN grants determine the list scope, and delegated approval can create a version-pinned Binding scoped to a business resource. [Policy](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#resource-policy) · [Scope delivery](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#scope-enforcement) · [SQL scope SDK](../../src/sdk/README.md#authorization) · [Envoy SecurityPolicy](../../deploy/helm/authguard/templates/gateway/security-policy.yaml) · [Scenario 31](../../use-cases/customer-growth-analysis-platform/verifier/authz/s31_gateway_authorization.py) · [Scenario 33](../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py)
- Casdoor identity and federation. [OIDC server](https://casdoor.ai/docs/how-to-connect/oidc-client/) · [SAML IdP](https://casdoor.ai/docs/how-to-connect/saml/overview/) · [OIDC federation](https://casdoor.ai/docs/provider/oauth/oidc/) · [SAML federation](https://casdoor.ai/docs/provider/saml/custom/) · [LDAP](https://casdoor.ai/docs/ldap/overview/) · [Sign-in methods](https://casdoor.ai/docs/application/signin-methods/) · [SCIM](https://casdoor.ai/docs/scim/overview/) · [Client credentials](https://casdoor.ai/docs/how-to-connect/oauth/)
- Casdoor authorization. Casbin supports custom resource identifiers and decisions, and AuthZEN supports resource search. [Permissions](https://casdoor.ai/docs/permission/overview/) · [Casbin APIs](https://casdoor.ai/docs/permission/exposed-casbin-apis/) · [AuthZEN](https://casdoor.ai/docs/agent/authzen/) · [Python SDK](https://github.com/casdoor/casdoor-python-sdk#permissions-and-enforcement) · [Envoy integration](https://casdoor.ai/docs/integration/C%2B%2B/Envoy/) · [Forward Auth](https://casdoor.ai/docs/site/overview/)
- Keycloak supports resource and scope permissions, permission tokens (RPTs), and UMA resource-owner approval. The resource-server policy enforcer or another PEP enforces access. Current Keycloak documentation covers native realm SCIM. [Server administration](https://www.keycloak.org/docs/latest/server_admin/index.html) · [Authorization Services and UMA](https://www.keycloak.org/docs/latest/authorization_services/index.html) · [SCIM release notes](https://www.keycloak.org/docs/latest/release_notes/)
- authentik provides app-scoped entitlements and proxy outposts with an official Envoy integration. Its app and entitlement access-request workflow is an Enterprise preview. [OIDC](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/) · [SAML](https://docs.goauthentik.io/add-secure-apps/providers/saml/) · [Sources](https://docs.goauthentik.io/users-sources/sources/) · [SCIM source](https://docs.goauthentik.io/users-sources/sources/protocols/scim/) · [Entitlements](https://docs.goauthentik.io/add-secure-apps/applications/manage_apps/) · [Envoy](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_envoy) · [Access requests](https://docs.goauthentik.io/add-secure-apps/access-requests/)
- License files. [AuthGuard](../../LICENSE) · [Casdoor](https://github.com/casdoor/casdoor/blob/master/LICENSE) · [Keycloak](https://github.com/keycloak/keycloak/blob/main/LICENSE.txt) · [authentik](https://github.com/goauthentik/authentik/blob/main/LICENSE)

</details>

## From a resource policy to the rows a caller can change

1. **Name the resource.** A Policy maps a protected route to an action and a resource such as `urn:iam:default:crm:customer:stores/nyc/customers/123`. Bind grants to users, groups, or workloads and evaluate conditions such as source CIDR, time windows, HTTP attributes, or verified claims. RFC 8141 defines the general URN syntax. AuthGuard defines its resource hierarchy, wildcards, and policy conditions. [URN standard](https://www.rfc-editor.org/rfc/rfc8141.html) · [Policy and Binding examples](../../README.md#protect-a-business-service)
2. **Deliver the authorized range.** Envoy stops denied requests. For an allowed project list, AuthZ limits the scope to effective child grants under that project and excludes explicitly denied resources. [Resource policy](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#resource-policy) · [Scope delivery](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#scope-enforcement)
3. **Apply it at the database.** The application uses approved column mappings to combine its query with the scope's bound SQL parameters. It applies the predicate to existing rows for reads, updates, and deletes, and validates the proposed tenant, owner, and parent when creating a row. [SDK integration](../../src/sdk/README.md#protect-one-route)

The Customer Growth example asserts that the same list API returns jobs `1, 2, 6` for a reader and `1, 6` for an editor subject to a VIP-job deny. The reader's attempt to update job `1` returns HTTP 403 and the record stays `READY`. Scenario 31 exercises deployed Envoy, AuthZ, SDKs, and PostgreSQL. Direct database and cloud access uses each platform's native permissions. [Business case and verification](../../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)

The employee access workflow gives a delegated reviewer authority over a specific Policy or Role and resource URN. Approval creates a version-pinned Binding for the requested scope. Scenario 33 follows that grant through to scoped reads in all five reference service implementations. [Employee resource requests](../architecture/Authguard-AuthN-AuthZ-Whitepaper.md#enterprise-onboarding-and-resource-requests) · [Scenario 33](../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py)
