# AuthGuard Unified Authentication and Resource Authorization Specification

| Metadata | Value |
|---|---|
| Status | Initial |
| Version | 1.0 |
| Updated | 2026-12-27 |
| Type | Architecture / Interface Specification |
| Scope | AuthGuard AuthN, AuthZ, Envoy integration, and business SDK boundaries |
| Companion | [中文](Authguard-AuthN-AuthZ-Whitepaper_ZH.md) |

Contents: [Abstract](#abstract) · [Motivation](#motivation) · [Specification](#specification) · [Rationale](#rationale) · [Backwards Compatibility](#backwards-compatibility) · [Reference Implementation](#reference-implementation) · [Security Considerations](#security-considerations) · [Test Cases](#test-cases) · [References](#references)

<a id="abstract"></a>
## Abstract

AuthGuard is a general-purpose IAM platform for unified authentication and row-level resource authorization (RFC 8141 URN syntax).

AuthN maps identities from local, federated, and workload authentication to a canonical Principal and provides OIDC and SAML 2.0 authentication to client applications. For each protected request, **Envoy Gateway(PEP)** calls **AuthZ (PDP)** to evaluate policy conditions and enforces its decision as the policy enforcement point (PEP). The business SDK applies the authorized scope to SQL reads and writes. [Request flow and responsibility boundaries](../index.md#architecture)

In the Customer Growth reference application, a reader and an editor get different rows from the same API and PostgreSQL table. The editor's grants exclude the VIP audit job, and the reader's attempt to update a job returns HTTP 403 and leaves the row unchanged. [Reference case](../../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)

AuthN supports standalone sign-in and can also reuse an enterprise IdP. The enterprise reference design leaves account authority and central admission with corporate identity systems. Direct access to databases, brokers, and cloud resources uses the target platform's native policies.

<a id="motivation"></a>
## Motivation

Take a large global technology company as an example. A new platform serves B2C customers and B2B employees in retail, operations, and customer service. It comprises business microservices, databases, messaging, compute, and storage. Corporate DSP manages human accounts and workload SAs; employees request LDAP/AD login and module access through an enterprise service and asset management platform.

The Group's Central AD/LDAP service serves multiple distinct business lines and is not suitable for carrying fine-grained controls such as **API-level functional permissions** and **Row-level data permissions** that govern access to different modules based on staff accounts across different businesses. Departments maintain those finer permissions in the business platform UI and publish them online to AuthGuard, within corporate admission limits. B2C usually needs owner/tenant rules; B2B adds job roles, functions, and data scopes. Both require resource checks beyond page or URL access.

The same SA follows two access paths. Business API calls pass through AuthGuard, as user calls do. Direct database, Kafka topic, or bucket/object access uses native product authentication and authorization. Such grants usually follow service deployment, migration, and retirement, making DBA tickets or reviewed Git fulfillment appropriate. Account authority, request validation, and permission administration are separate responsibilities.

B2C and B2B deploy independent DSP, LDAP/AD, and AuthGuard stacks to isolate trust, data, and runtime capacity. Requests are evaluated within the application domain rather than querying corporate approval or directory services on each call.

<a id="specification"></a>
## Specification

### 1. Requirement language and deployment profiles

Uppercase MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY carry the requirement levels specified by [BCP 14](https://www.rfc-editor.org/rfc/rfc8174.html). Code identifiers, URIs, and enum values are identical in both language versions.

| Profile | Account and credential authority | Authorization responsibility |
|---|---|---|
| Standalone / general internet | Explicitly enabled AuthGuard credentials, external providers, or wallets | Application owner checks or the full AuthZ model |
| Enterprise delegated / this scenario | DSP and approved corporate authentication interfaces; local Principals are projections | Corporate admission ceiling AND departmental fine policy |

Profiles define integration and governance boundaries; there is no corresponding `profile:` configuration switch. The general profile supports standalone credentials. Shipped standalone and wallet configuration requires explicit enablement.

An enterprise profile MUST prohibit independently created accounts, credentials, or alternative login paths that corporate policy has not approved. AuthGuard MAY create a canonical local projection after corporate identity verification; this does not make it a second account authority. General-purpose account linking and corporate account governance require separate configuration and acceptance checks.

### 2. Roles and trust boundaries

<a id="terminology"></a>
| Term | Expansion | Meaning |
|---|---|---|
| AuthN / AuthZ | Authentication / Authorization | Prove identity / decide resource permission |
| PEP | Policy Enforcement Point | Enforces allow/deny; Envoy and business resource entry points |
| PDP | Policy Decision Point | Evaluates policy; AuthZ derives API/scope decisions and SDKs evaluate data scope |
| PAP | Policy Administration Point | Policy administration API/UI |
| JIT | Just-in-Time provisioning | Create one new independent local Principal and binding at first verified USER login |
| SCIM | System for Cross-domain Identity Management | Synchronize user/group lifecycle changes |
| SSO / IdP | Single Sign-On / Identity Provider | Federated login / identity authority |

<a id="access-matrix"></a>
#### 2.1 Responsibility matrix

B2C/B2B identifies the business domain, USER/WORKLOAD the caller, and business API/native resource the target. These are separate dimensions; the workload rules below apply independently in both domains. Implementation status appears in [Reference Implementation](#reference-implementation).

| Caller | Target | Authentication (AuthN) | Authorization (AuthZ) | Permission administration |
|---|---|---|---|---|
| B2C user | Business API | AuthGuard integrates corporate DSP | AuthGuard required; business enforces owner/tenant scope | Corporate registration/admission and business rules |
| B2B user | Business API | AuthGuard integrates DSP/approved LDAP login | AuthGuard required; corporate module admission ∩ domain function/resource grants | Enterprise approval platform/AD for coarse grants; business UI for fine grants |
| Workload SA | Business API | AuthGuard validates/translates a DSP machine token | AuthGuard required; that SA's action/resource scope | Business UI / AuthZ management API |
| Workload SA | Self-hosted database, Kafka, storage, or other native resource | Native product authentication; no AuthGuard | DB grants, broker ACLs, etc.; no AuthGuard | Tickets → DBA / platform team |
| Workload SA | Cloud-managed database, bucket/object, or other native resource | Cloud federation/product credentials; no AuthGuard | Cloud IAM / native product policy; no AuthGuard | `workload-iam-sot` PR → Terraform |

**The target determines AuthGuard's responsibility; SA callers are not categorically excluded.** An SA used only for native resources needs no AuthGuard Principal. Both USER and WORKLOAD callers of business APIs need canonical identity and per-request authorization. They remain separate identity types; GROUP aggregates grants rather than authenticating.

#### 2.2 Service roles

<a id="enterprise-governance"></a>
An enterprise IT service and asset management (ITSM/ITAM) platform records assets and handles LDAP/AD access requests and approvals. Examples include [ServiceNow](https://www.servicenow.com/products/itsm.html), [Atlassian Jira Service Management](https://www.atlassian.com/software/jira/service-management/features/asset-and-configuration-management), [Freshworks Freshservice](https://www.freshworks.com/freshservice/), and [ManageEngine ServiceDesk Plus](https://www.manageengine.com/products/service-desk/). These names illustrate the role. Enterprises configure the directory integration, with fulfillment connectors applying approved changes to LDAP/AD; AuthGuard does not depend on a particular vendor product.

| Role | Examples | Responsibility and boundary |
|---|---|---|
| Requester | Browser, human user, Kubernetes workload/SA | Submits a proof or canonical JWT; cannot assert trusted identity, groups, or scope |
| Upstream AuthN provider / SSO | Corporate DSP, Keycloak OIDC, Entra, Okta; GitHub/WeChat in general-purpose deployments | Proves a stable external identity; its actual protocol selects OIDC, OAuth2-like, or a custom adapter |
| Corporate identity directory | LDAP/AD, Keycloak Admin API, DSP directory API | Supplies accounts, workloads, groups, status, and approved coarse access; a search API is not a login protocol |
| Approval and fulfillment | ITSM/ITAM platforms, tickets/DBAs, `workload-iam-sot`/Terraform, synchronization agents | Separately govern corporate admission, native grants, and directory synchronization; stay outside per-request decisions |
| AuthN authority / token issuer | `authguard-authn` | Protocol verification, normalization, linking, and canonical JWT issuance; does not proxy business requests |
| Edge PEP | Envoy Gateway | TLS, routing, canonical JWT verification, `ext_authz`, and removal of forged context |
| API/resource-policy PDP | `authguard-authz` | Evaluates local canonical identity/admission projections and policy; returns ALLOW/DENY and bounded scope |
| Policy administration / PAP | AuthZ product API, Dashboard, console | Manages domain Action/Role/RoleBinding and source mappings without exceeding corporate ceilings |
| Resource-scope PDP | AuthGuard SDK | Validates and refines issued scope into bounded SQL/object predicates; cannot widen upstream grants |
| Resource PEP | Business service execution points | Applies SDK predicates and guards to actual SQL/object operations |
| Native resource PEP | Database, broker, cloud resource service, and their IAM | Enforces DB grants, topic ACLs, bucket/prefix permissions, and other native rules |

A product name does not determine its role. One Keycloak installation may expose SSO, federated LDAP/AD directory access, and its own [Authorization Services](https://www.keycloak.org/docs/latest/authorization_services/index.html). This architecture integrates the first two interfaces separately. AuthGuard AuthZ remains the API/resource-policy PDP; there is no implicit call to Keycloak's PDP. LDAP role attributes do not themselves constitute AuthGuard RoleBindings.

Keycloak is an optional upstream. Deployments that select it configure their own Keycloak instance and its SSO or directory endpoints.

OAuth2 **authorization server** is a token-protocol role; the AuthGuard **resource PDP** is a business-policy role. DSP names an enterprise platform, not a protocol or a mandatory extra hop between AuthN and AuthZ.

### 3. Topology and call phases

Read the logical view for responsibilities and main flows, then the physical view for interfaces, data types, and background synchronization. Both use call numbers 1–14. All call IDs, including alternatives 6a–6d, use circular badges; ranges or comma-separated IDs in the logical view summarize related physical calls.

The shared color legend is **AuthGuard Control (gateway enforcement & SDK scope decisions)**, **AuthGuard Related External Interaction (corporate central auth source)**, and **Outside AuthGuard (independent native control)**. A business host is external, while its embedded SDK is marked as an AuthGuard resource-scope decision component. Native middleware authentication/authorization does not integrate with AuthN/AuthZ.

<a id="logical-view"></a>
#### 3.1 Logical overview

![AuthGuard logical overview](assets/authguard-authn-authz-logical.jpg)

The logical view summarizes authentication, API decisions, data-scope enforcement, and corporate synchronization. State groups IAM DB/Redis responsibilities conceptually rather than colocating them in one process.

<a id="physical-view"></a>
#### 3.2 Physical calls

![AuthGuard physical calls](assets/authguard-authn-authz-architecture.jpg)

JPGs are the published renderings; editable SVG sources are retained alongside them.

Each component type is drawn once; replicas are omitted. AuthN and AuthZ are stateless pods, with persistence/shared transient state in IAM DB and Redis. Management and PDP are interfaces of one AuthZ component. Typed connectors distinguish credential reads, JIT, materialization, role grants, status reads, and SCIM writes. Solid/dashed/dotted lines mean runtime/management/state access. B2C and B2B deploy independently; step 14 is background corporate permission-fact synchronization.

#### 3.3 Numbered calls

| Step | Call and result |
|---|---|
| 1 Deploy | Initialize Gateway, AuthN, AuthZ, Web, IAM DB, and Redis; configure issuer, signing keys, providers, and routes. Standalone password login also requires credential registration. |
| 2 Discover | An administrator calls `POST /api/v1/principal-discovery/search` through a controlled administration entry point. AuthZ queries LDAP, DSP directory, or Keycloak Admin live and returns candidates without persisting them. |
| 3 Materialize | Select a candidate and call `POST /api/v1/principal-discovery/materialize`. The server re-resolves the source and saves the canonical Principal and identity binding in local IAM DB. |
| 4 Pre-authorize | Configure Action, Role, and RoleBinding through policy APIs, persist and publish policy, referencing the canonical ID from step 3. R3 still applies to replica publication. |
| 5 Login entry | USER uses Hosted Login/authentication APIs; WORKLOAD uses native client credentials or external token exchange. Gateway routes authentication to AuthN. Web serves login UI; business `ext_authz` is not called here. |
| 6 Verify proof | Select one configured protocol: local credential verification, LDAP user bind, OIDC/OAuth2-like, or DSP machine-token introspection. Figure branches 6a–6d are alternatives. |
| 7 Resolve / JIT | Every successful method resolves local identity bindings. Reuse an existing `(provider, issuer, subject)` binding, or JIT-create one new independent USER Principal for an unbound identity. Email is never a correlation key. JIT grants no resource permissions. |
| 8 Return JWT | AuthN issues the common JWT with `sub=principal_id` and returns it through Gateway as cookie or bearer. Upstream ID/access tokens do not go directly to AuthZ. |
| 9 Verify API identity | Each protected API request carries the canonical JWT. Gateway validates signature, issuer, audience, and lifetime without repeating AuthN/IdP login. |
| 10 Check | Gateway calls AuthZ `ext_authz`. AuthZ reads local Principal status/policy, maps the request to Action/URN, and evaluates it. |
| 11 Enforce decision | AuthZ returns allow/deny, attaching bounded scope on allow. Gateway stops a denial or installs trusted context for an allowed request. |
| 12 Forward business traffic | Gateway forwards the HTTP request directly to the microservice. AuthZ neither receives nor proxies CUD business traffic. |
| 13 Constrain data | SDKs validate scope and compile URNs into SQL/object predicates. R filters rows, U/D constrains affected rows, and C validates owner/tenant/parent. Only opaque scopes require gRPC resolution through AuthZ. |
| 14 Corporate changes (policies) | Central LDAP/DSP offboarding, disablement, or group/project changes reach a native SCIM client or synchronization agent through events/reconciliation, then SCIM Users/Groups updates AuthZ projections. New Checks use committed local status; R1/R2 remain for admission/membership evaluation. |

**Current code runs API-level `ext_authz` for protected reads and CUD, not CUD alone.** SDKs/handlers still enforce read scope and mutation targets/rows; allowing a URL is insufficient. See the [Gateway policy](../../deploy/helm/authguard/templates/gateway/security-policy.yaml), [AuthZ Check](../../src/authz/src/handler/authorization.rs#L751), and [SQL scope compiler](../../src/sdk/rust/src/sdk/authz/model/sql.rs#L87).

Local password verification uses local credentials; LDAP requires directory search and user bind. OIDC verifies an ID Token and may query UserInfo; OAuth2-like follows its token/identity contract. Every method then resolves AuthGuard identity projections in step 7. Login availability depends on its selected upstream; authenticated business requests and directory synchronization follow separate paths.

### 4. Identity model and account linking

```text
protocol proof -> AuthenticationResult(ExternalIdentity, amr, acr, authenticated_at)
               -> identity binding / Account Linking
               -> canonical Principal -> AuthGuard JWT(sub = principal_id)
```

The unique `ExternalIdentity` key MUST be `(provider, issuer, subject)`. AuthGuard generates an immutable UUIDv7 `principal_id`; all roles and permissions reference that ID. A Principal has kind `USER`, `WORKLOAD`, or `GROUP` and MAY bind several external identities and credentials. Source labels identify provenance; directory discovery and login protocols need not have a one-to-one relationship.

| Source | Stable external identity within its authority | Unsuitable permanent identity keys |
|---|---|---|
| LDAP / OpenLDAP | Directory-assigned `entryUUID` (RFC 4530) | DN, `uid`, staff/employee number, email |
| Microsoft Active Directory | Directory-assigned `objectGUID`; use a vendor `objectUUID` only with documented immutable semantics | UPN, DN, `sAMAccountName`, employee number |
| Keycloak Admin API | Realm scope + user/group resource `id` | Username, email, display name |
| SCIM | Service-provider scope + resource `id`; `externalId` is a client-scoped correlation value | Email, `userName`, unscoped `externalId` |
| OIDC | Verified `(iss, sub)` pair, sometimes displayed as `iss:sub`; store a structured pair or unambiguous encoding | Email, `preferred_username`, raw access token |
| SAML 2.0 | Trusted IdP entity ID + persistent, scoped NameID | Transient NameID, email-format NameID without a stability contract |
| OAuth2 / custom IdP | Provider scope + documented immutable user/object ID | Profile names, email, temporary session/token IDs |
| Workload / Group | Authority-scoped service-principal/client or group object ID | Human email or mutable group name |

Every row maps to the same internal `principal_id`; external identifiers never replace the primary key. Email and employee number remain mutable account attributes. Corporate correlation requires an authority/organization scope and an external guarantee of uniqueness and lifecycle semantics. See [LDAP UUID semantics](https://www.rfc-editor.org/rfc/rfc4530), [SCIM resource identity](https://www.rfc-editor.org/rfc/rfc7643#section-3.1), and [OIDC claim stability](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability).

Authguard never correlates accounts by email. On first login, a verified USER identity is JIT-provisioned as one new independent local Principal keyed by `(provider, issuer, subject)`; email is unverified profile data and is never used to merge with or take over an existing account. Subsequent logins reuse that stable binding. Because the key is provider-scoped, the same email seen through different providers or issuers produces independent primary accounts until a user or administrator explicitly combines them. Identity combinations are allowed only through explicit proofs of control:

- **Administrator pre-binding** through principal discovery: the administrator searches the configured trusted central federation providers by email/identifier and binds the selected `(provider, issuer, subject)` to an existing local primary account (standalone password+TOTP+email) or to a reserved canonical ID. This fits group-internal deployments where every platform must use the group's central LDAP/DSP/OIDC SSO, and it can pre-provision before the first login.
- **User self-service linking** on Profile → Account and Security: the signed-in user selects a binding option. An OAuth2-like/OIDC/SAML redirect returns a verified `userinfo`/`openid` result, an LDAP popup forwards username/password to a directory user-bind, and a mobile option verifies a rate-limited SMS OTP. Only after the provider confirms the proof does AuthN write the binding. Repeating the same proof is idempotent; an identity already owned by an unclaimed JIT account merges into the authenticated account, while a locally claimed account is never taken over. Both paths write structured audit events.

`authn.canonical.account_linking.support_providers` lists only which configured federation providers appear as binding options (`ldap`, `oidc`, `saml2`, `oauth2:<provider>`); it never enables login by itself and never creates accounts. Explicit linking never grants permissions. The Account and Security page shows a non-blocking profile-completion banner explaining that the first login method/identifier became the primary account, and that equal emails across methods remain independent until explicitly linked.

<a id="identity-lifecycle"></a>
#### 4.1 JIT provisioning, explicit linking, and subsequent synchronization

| Phase | Entry point | Local behavior |
|---|---|---|
| Login | AuthN verifies an LDAP/OIDC or another identity proof | Look up `(provider, issuer, subject)`. Reuse an existing Principal, or JIT-create one new active USER Principal and its binding atomically. Never correlate by email. Login does not grant resource permissions. |
| Pre-binding before login | Administrator uses the AuthZ API to search LDAP, DSP directory, Keycloak Admin, or another controlled directory interface | Re-resolve the candidate, materialize Principal + binding, then assign Role/RoleBinding. Use a newly reserved or existing canonical ID; the user need not have logged in. The first login reuses that pre-authorized binding. |
| Self-service linking | The signed-in user proves control of an OAuth2-like/OIDC/SAML, LDAP, or mobile identity | An OAuth redirect, directory user-bind, or SMS OTP must succeed; only then is the identity bound to the current Principal, subject to global uniqueness. |
| Later lifecycle changes | Central LDAP/DSP changes reach a native SCIM client or an event/reconciliation agent that pushes Users/Groups | Update local user status, groups, and admission facts by stable identifiers. Effective authorization depends on membership evaluation, revision propagation, and TTL bounds. |

These sources expose controlled directory interfaces rather than browser tokens. AuthN and AuthZ normally share one logical IAM DB, so login can reuse a pre-authorized Principal/binding. SCIM synchronizes account/group facts; departmental Action/Role/RoleBinding changes still use management APIs. R2 records the remaining gap in PDP consumption of SCIM membership.

Creating a Principal and its first identity binding MUST be atomic, and uniqueness constraints MUST prevent double binding. First login JIT-creates only a brand-new independent Principal; it never merges into an existing one. An explicit link by an authenticated user or a pre-binding by an administrator is the only way to combine identities, and both are audited. Account governance belongs under `authn.canonical.account_linking`, separate from protocol endpoints, and only selects which providers are offered for explicit linking.

LDAP `uid`, AD object ID, Keycloak UUID, and OIDC `sub` MUST NOT be assumed interchangeable. Directory, SCIM, and login require a managed stable-ID crosswalk to the same canonical Principal. The Provider/issuer/subject convention for SCIM `externalId` must agree with that mapping.

`AuthenticatedPrincipalContext` carries only canonical `principalId`, `kind`, internal `stableGroupIds`, approved `trustedClaims`, `acr`, and `amr`. Provider tokens, authorization codes, passwords, raw signatures, and raw provider responses MUST NOT enter AuthZ.

The unified JWT MUST bind domain `iss`, `aud`, `sub = principal_id`, `principal_id`, `principal_kind`, `authguard_group_ids`, `amr`, `auth_time`, `iat`, and `exp`; optional `acr` may be included when trusted assurance information exists. Authentication method/time come from the verified `AuthenticationResult`. Group claims must satisfy the membership authority and revocation requirements; their field name does not establish trust. Canonical JWTs and downstream access contexts are credentials with different purposes.

<a id="central-lifecycle-sync"></a>
#### 4.2 Corporate revocation and project migration

SCIM facts originate in corporate LDAP/AD, DSP, or their identity-governance platform. A source with SCIM support may push directly; otherwise a connector consumes events or reconciles periodically and calls AuthZ `/scim/v2/Users` and `/scim/v2/Groups`. LDAP itself need not implement SCIM. The externalId, Provider/issuer, and canonical-ID mapping must agree with login/pre-authorization so changes update the original Principal rather than leave an authorized stale projection.

| Corporate or business change | Synchronization/management path | Local effect and implementation status |
|---|---|---|
| Employee departure, account disablement/deletion | SCIM User `active=false` or DELETE | Projection becomes `DISABLED`; after commit, new logins and `ext_authz` Checks deny even with an unexpired old JWT. |
| Employee transfer, group membership, or project affiliation change | SCIM Group `members` and other identity/group facts | Save projections with the goal of re-evaluating admission/data scope. Persisting `members` alone does not revoke access; PDP consumption remains R2 and the corporate gate remains R1. |
| Department role, project URN, or fine grant change | AuthZ policy API updates Role/RoleBinding and publishes a revision | Not a generic SCIM policy payload; activation follows R3 publication constraints. |
| Workload native cloud resources move projects | `workload-iam-sot` PR → Terraform → Cloud IAM Grant/revoke | Cloud/product IAM enforces the change outside AuthGuard, as shown in the figure. |

The revocation window starts at the corporate change and includes event detection/reconciliation, SCIM delivery, transactional projection, membership/policy evaluation, and cache propagation. Already issued in-flight scopes converge through invalidation or TTL; receiving a SCIM request does not instantaneously invalidate every in-flight access. See [SCIM projection](../../src/authz/src/handler/scim.rs#L12) and [Principal status checks](../../src/authz/src/handler/principal.rs#L80).

<a id="identity-protocols"></a>
### 5. Authentication protocols

Use `standalone` for local proofs and AuthGuard's own OIDC or SAML endpoints. Use `federation` to obtain identity from an upstream provider.

| AuthGuard's role | Supported profile |
| --- | --- |
| Downstream OAuth 2.0/OIDC server | Discovery, Authorization Code with S256 PKCE, and registered workload `client_credentials` with `private_key_jwt`. [Native OIDC](#native-oidc) |
| Downstream SAML 2.0 IdP | SP-initiated SSO with HTTP-Redirect requests and signed HTTP-POST responses. Enable `authn.standalone.saml2_server` and register each SP. [SAML IdP profile](#native-saml) |
| Upstream federation | OIDC, OAuth2-like providers, SAML 2.0 SP, and LDAP user bind. [Provider configuration](../../etc/authguard.yaml) |
| Local credentials | Password with optional TOTP, WebAuthn/passkeys, and CAIP/SIWX wallets for EVM, Solana, and Bitcoin with the optional `web3` build feature. |

Authentication inputs fall into three verification families, separate from subsequent identity processing:

| Family | Methods | Verification responsibility |
|---|---|---|
| Credential checks | Local password, LDAP password | Verify local credentials or the LDAP user-bind result |
| IdP protocol interaction | OIDC, OAuth2-like, SAML 2.0, corporate DSP, machine tokens | Validate the upstream event/token and stable identity under its protocol |
| Signing proofs | Web3 wallets, WebAuthn | Verify client signatures bound to challenge/domain |

Only after verification does AuthN resolve the canonical Principal. JIT provisioning and explicit account linking (administrator pre-binding or user self-service) belong to this identity-processing stage; JWT issuance follows Principal resolution. They are not a fourth authentication method.

#### 5.1 OIDC, OAuth2-like, and corporate DSP

OIDC browser login MUST use trusted issuer discovery, Authorization Code + PKCE, state, nonce, and ID Token signature/issuer/audience/lifetime validation. Optional UserInfo MUST match the verified ID Token subject.

An OAuth2-like adapter MUST validate tokens and stable identity APIs according to its actual protocol. GitHub `/user` is not OIDC UserInfo, and an access token alone is not a verified user identity. Configuration MAY express bounded GET/POST, credential-placement, JSON-path, and identity-API differences. Proprietary DSP signatures or token translation that cannot be configured belong in a Provider SPI. An adapter MUST NOT change RoleBindings or issue a parallel Principal token.

The built-in WeCom adapter uses the corporate web authorization code, `agentid`, GET `/cgi-bin/gettoken` (`corpid`/`corpsecret`), and code-bound GET `/cgi-bin/auth/getuserinfo`. Nonzero `errcode` and missing stable identity fail closed. Configure its bounded provider fields as in the [platform fixture](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/authguard.yaml); it remains an upstream OAuth2-like client. Workload notification authorization is a separate PDP action/resource grant constrained to canonical WORKLOAD kind and OAuth scope, while user row access continues through URN-to-SQL scopes.

USER uses interactive login; WORKLOAD uses machine identity. An SA uses native client credentials or exchanges a DSP/approved federation token for canonical `WORKLOAD` identity before calling business APIs. It does not use browser SSO or standalone user-password/TOTP flows. User delegation must be explicit; USER and SA must not be merged into one Principal.

Workload translation MUST validate trusted issuer, audience, active status/lifetime, and service-subject type. A Kubernetes SA token is usable only through explicit DSP or configured issuer/audience federation. Being inside a cluster, or selecting `kind=WORKLOAD` in a request body, is not authentication evidence. The current AuthGuard translation endpoint is a product JSON API, not a complete RFC 8693 server.

<a id="native-oidc"></a>
#### 5.1.1 Unified OIDC authentication

With `authn.standalone.oidc_server.enabled`, Authguard also acts as a downstream OIDC server. Upstream IdP adapters remain independent; both grants issue the same canonical identity consumed by Envoy/AuthZ.

Deployments can set public browser cookie names, one-time interaction cookie prefixes, and bearer challenge realms in `authn.canonical.http_params`. AuthN and AuthZ share the configured access cookie name, and the managed Gateway reads it from the rendered runtime YAML.

| Caller | Grant / client authentication | Identity and response |
|---|---|---|
| UI user (`biz-app`, public) | Authorization Code + S256 PKCE; RP verifies state/nonce and ID Token | USER access token; ID Token only with `openid` |
| Workload SA (`browser` or a component-specific confidential client) | `client_credentials` + `private_key_jwt` | WORKLOAD access token; no browser cookie, ID Token or refresh token |

Client IDs do not infer identity type. Each workload registration binds its own active WORKLOAD Principal, audience, TTL and optional trusted `tenant_id`/`env`/`component`; caller fields cannot override them. Registration grants no roles. Local/LDAP password APIs implement the Hosted Login credential ceremony; relying clients use the OIDC endpoints.

Example shared-runtime configuration; merge the existing Application, Redis and secret settings:

```yaml
authn:
  canonical:
    token:
      issuer: https://app.example.com
      audience: business-api
      private_key_base64: ${AG_AUTHN_RESIGN_PRIVATE_KEY_BASE64}
  standalone:
    oidc_server:
      enabled: true
      clients:
        biz-app:
          grant_types: [authorization_code]
          token_endpoint_auth_method: none
          redirect_uris: [https://app.example.com/auth/oidc/callback]
          scopes: [openid, profile, api]
          browser_session: true
        browser:
          grant_types: [client_credentials]
          token_endpoint_auth_method: private_key_jwt
          jwks: { keys: [] } # Register public RSA or P-256 JWKs with distinct kid values.
          principal_id: 019c3a51-0000-7000-8000-000000000001
          audience: tenant-api
          token_ttl: 10m
          scopes: [api]
          claims: {tenant_id: tenant-a, env: prod, component: worker}
cache:
  provider: Redis
```

The issuer is the public HTTPS origin (literal loopback HTTP is supported for local development only); protected Gateway policies must trust its JWKS and intended audiences. Native OIDC/TOTP challenges require shared Redis except literal-loopback/localhost development. Codes default to 60s, are one-use and bind client/redirect/S256 verifier. AS sessions default to 1h with a separate audience/purpose and absolute authentication lifetime; ID/session tokens cannot become API identity. Token requests use RFC 6749 form encoding; responses use snake_case JSON and no-store. UserInfo requires a current USER access token with `openid`; `profile` adds the display name.

The shipped UI selects the public client through the resolved Application ID. `browser_session` requires the issuer origin; Web owns `/auth/oidc/callback`, validates state/nonce/signature/claims, and retains only a short-lived PKCE transaction in sessionStorage. Hosted Login resumes through opaque `interaction_id`, bound to its flow cookie and one-use cache record. A separate-origin RP registers its exact callback, omits `browser_session`, and owns its callback/session. Standalone and MF modes coexist.

Unsupported OIDC parameters, response/grant types, authentication methods and endpoints are rejected with protocol errors and `warn` logs; credential values are never logged. UserInfo accepts Authorization bearer authentication, not query/body tokens.

Both `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` publish the same metadata for the issuer. The supported profile is code/query, RS256 ID tokens, S256 PKCE, static trusted clients, and `openid`/`profile`/`api`; business permissions remain in AuthZ. CORS permits registered origins for discovery/JWKS/token/UserInfo, never `/auth/oidc/authorize`, without wildcard or credentialed CORS. `prompt=none` returns `login_required` when interaction is needed; `login`/`select_account`/expired `max_age` require fresh primary proof. Upstream SSO cannot establish freshness in this profile and fails closed for such requests. Password/implicit/refresh grants, dynamic registration, arbitrary third-party consent, RFC 8693, mTLS client authentication and upstream/RP-initiated logout are not implemented; `/auth/logout` clears local cookies.

Register each workload public key in `authn.standalone.oidc_server.clients.<id>.jwks.keys` (distinct `kid`, at most eight public keys). Client assertions support `RS256` and `PS256` with RSA keys of at least 2048 bits, and `ES256` with P-256 keys. Specify `alg: PS256` on a PS256 key. RSA JWKs that omit `alg` use RS256. The workload sends `grant_type=client_credentials`, `client_id`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a signed `client_assertion` to `/auth/oidc/token`. Require `iss=sub=client_id`, audience exactly the token endpoint, `iat`, `exp` (at most 120s) and one-use `jti` in shared Redis. SDK assertions expire in 60s. Register both keys for overlap, roll the mounted PKCS#8 key/ID, then remove the old public key; existing access tokens remain bounded by expiry. Password secrets and LDAP password binds are not workload client authentication. LDAP/OIDC federation verifies user identity separately and establishes only the AS session. Every credential ceremony returns identity and the `authguard_sso` cookie, never a business access token; only the native token endpoint issues business tokens.

The [four SDKs](../../src/sdk/README.md#workload-authentication) create total authentication entries via `AuthguardAuthnClient.fromEnv()` (language equivalents), matching the AuthZ entry; instance `forWorkloadIdentity()` calls select one reusable `WorkloadIdentityClient` per identity under `authn/workloadidentity/`; Java serves JDBC/JPA. `AUTHGUARD__SDK__AUTHN__*` maps `sdk.authn.*` (for example `TOKEN_ENDPOINT`, `CLIENT_ID`, `PRIVATE_KEY_FILE` / `KEY_ID`, `SCOPE`, `TLS_CA_FILE`; PKCS#8 private keys remain only in workload Pods). SDKs verify TLS, reread secret files at refresh, cache at most the configured 600s default, refresh `min(60s, TTL/10)` early and merge concurrent refreshes. Failed refreshes do not return old tokens; delayed 401s cannot invalidate a newer token, 403 does not trigger reauthentication, and business requests are never replayed automatically. Runner scenario 04 exercises the real AuthN/AuthZ, SQLite/PostgreSQL, TLS, SPA and SDK paths; it complements deployed Envoy/PDP scenarios 00/30/31 rather than replacing them.

#### 5.2 LDAP/AD user authentication

`POST /auth/federation/ldap/verify` returns USER sessions only and accepts `login`, `password`, and optional `totp`/`returnTo`, through separate `LdapFederationRouter` / `LdapFederationHandler` structs. A read-only SA searches for one user; a bind as that user verifies the password. The shared Principal-owned TOTP layer (shared by linked identities) produces an `amr=["pwd"]` or `["pwd","otp"]` proof, which requires an existing or pre-bound identity and then establishes the AS session; business access tokens still come only from `/auth/oidc/token`. User passwords are not persisted, and failure does not fall back to standalone credentials.

`POST /auth/federation/ldap/link` accepts `login`/`password` for an already authenticated Principal when `ldap` is listed in `account_linking.support_providers`. The backend forwards the credentials as an LDAP user bind, persists no password, and rejects an identity already bound to another Principal.

LDAPS or certificate-validated StartTLS is required by default; `allow_insecure` is an explicit test setting. Empty passwords, unknown/ambiguous users, missing stable subjects, failed binds, timeouts, and disabled local Principals fail closed. Example:

```yaml
authn:
  canonical:
    account_linking:
      support_providers: [ldap]
  federation:
    ldap:
      enabled: true

      issuer: ldaps://directory.example.com
      url: ldaps://directory.example.com:636
      base_dn: dc=example,dc=com
      bind_dn: cn=authguard-readonly,ou=service,dc=example,dc=com
      bind_password: ${AG_AUTHN_LDAP_BIND_PASSWORD}
      user_filter: "(uid={login})"
      subject_attribute: entryUUID
      tls:
        trust_ca_cert_base64: ${AG_AUTHZ_LDAP_TLS_CA}
```

LDAPS uses the system trust store unless explicit provider trust is configured under `tls.enabled` / `tls.trust_ca_cert_base64`. The search credential uses its role-specific ENV placeholder; see [`etc/authguard.yaml`](../../etc/authguard.yaml) for all fields. Discovery and login use the fixed `ldap` protocol identity; their `issuer`, immutable ID attribute and subject attribute must agree. OpenLDAP can use `entryUUID`; AD can use `objectGUID`, with binary subjects encoded as unpadded base64url. LDAP group names do not become canonical Group IDs directly.

Hosted Login discovers LDAP through public metadata and offers explicit source selection when standalone is also enabled. LDAP-only login does not require local registration or stored user passwords.

#### 5.2.1 Mobile-number OTP linking

`authn.standalone.mobile` adds a self-service binding option for a phone number; it is not a login method. `POST /auth/mobile/link/challenge` accepts `{phone}` for an authenticated Principal, normalizes it to E.164, throttles both phone and client IP before contacting the SMS gateway, stores a one-use OTP challenge bound to the Principal, and sends the code through a single configured HTTPS webhook. `POST /auth/mobile/link/verify` consumes `{challengeId, code}`, enforces a bounded attempt count, and binds `provider=mobile` only after the code matches. Phone/IP attempt windows and OTP TTL prevent the gateway from being used as an amplification or operator-blacklisting vector. Example:

```yaml
authn:
  standalone:
    mobile:
      enabled: true
      otp: {digits: 6, ttl: 5m, max_attempts: 5}
      rate_limit: {phone_attempts: 5, ip_attempts: 20, window: 1h}
      sms:
        endpoint: https://sms-gateway.example.com/send
        payload: '{"to":"{{phone}}","text":"Authguard verification code: {{code}}"}'
        headers: {authorization: "${AG_AUTHN_MOBILE_SMS_AUTHORIZATION}"}
        tls: {enabled: true, trust_ca_cert_base64: "${AG_AUTHN_MOBILE_SMS_TLS_CA}"}
        request_timeout: 5s
```

#### 5.3 SAML 2.0 federation

AuthN acts as a SAML Service Provider. The IdP receives an AuthnRequest through HTTP Redirect and sends a signed assertion to the HTTP POST callback. Register the SP descriptor from `GET /auth/federation/saml2/{id}/metadata` with the IdP. Configure `entity_id`, `callback_url`, and trusted `idp_metadata_url` or explicit `idp_issuer`, `sso_url`, and `signing_certificates_base64`. IdP-requested SP signing uses the matching `signing.secret_ref` and `signing.certificate_base64`. A successful callback establishes a canonical AS session. The RP still obtains business tokens from `/auth/oidc/token`.

<a id="native-saml"></a>
##### Downstream SAML 2.0 identity provider

`authn.standalone.saml2_server` connects downstream browser applications using
SAML 2.0. Its public URLs are discoverable through `/.well-known/authn.json` under
`standalone.saml2Server`. AuthGuard publishes IdP metadata and its X.509 signing certificate at
`GET /auth/saml2/metadata` and receives SP-initiated HTTP-Redirect AuthnRequests at
`GET /auth/saml2/sso`. Set an IdP `entity_id` and register each SP under `clients`
with its own `entity_id` and an exact `assertion_consumer_service_url`. A client's
`signing_certificates_base64` pins the RSA certificates required to verify its requests.
Supply the IdP signing key and certificate through the AuthN role environment.

The browser reuses a canonical USER session or completes Hosted Login. AuthGuard
checks the current Principal and sends a signed Response and Assertion by HTTP-POST
to the registered ACS. The assertion carries the canonical ID as an unspecified NameID
and binds the SP audience, recipient, request ID, and expiry. The SP validates the
assertion and owns its application session.

##### Federation provider registration and discovery

Deployment-owned providers live under `authn.federation.{oidc,saml2,oauth2}.static_providers`. Each enabled provider has a stable ID. Its optional `display_name` labels the Hosted Login button. Static providers are selected by protocol and ID in the route. Their configuration has no `email_domain`. Static OIDC requires `issuer`, `authorization_endpoint`, `token_endpoint`, and `jwks_uri`, with optional `userinfo_endpoint`. AuthN starts without fetching upstream OIDC discovery documents. OIDC and OAuth2 use S256 PKCE by default, with `pkce_enabled: false` available per provider when required by the IdP.

The onboarding service verifies domain ownership against customer registration and approves the IdP before writing to the private AuthN management listener. It authenticates with the Bearer credential referenced by `server.authn.federation_admin_secret_ref`. Configure `mgmt.enabled`, verified TLS, and network access for the onboarding workload. Provider credentials use `secret_ref` resolved from the AuthN role's environment or projected secret bundle.

| Request | Operation |
| --- | --- |
| `GET /api/federation/providers`, `GET /api/federation/providers/{id}` | Read registrations and their protocol configuration including issuer, where applicable |
| `POST /api/federation/providers` | Register `id`, `tenant_id`, `protocol`, `enabled`, `email_domain`, `display_name`, and the protocol settings |
| `PUT /api/federation/providers/{id}` | Replace registration settings while retaining the protocol and OIDC issuer |
| `DELETE /api/federation/providers/{id}` | Delete a registration |
| `POST /api/federation/providers/{id}/refresh` | Refresh stored IdP metadata |

SQLite and PostgreSQL persist one normalized, unique email domain per row in `iam_authn_federation_provider`. A tenant may have one enabled dynamic OIDC or SAML IdP. Disabled registrations can remain staged for a cutover. Disable the active IdP before enabling its replacement. The initial schema enforces this constraint. OIDC registration and refresh fetch `{issuer}/.well-known/openid-configuration`, verify the returned issuer, and persist validated endpoints. SAML accepts a trusted metadata URL or XML and persists the parsed SSO endpoint and signing certificates. OAuth2 uses explicitly configured endpoints. Updates take effect on the next request. A callback started against a superseded registration must restart sign-in.

Hosted Login sends the business email's domain to `POST /auth/federation/discover`. This public endpoint accepts `{"email":"alice@customer.example"}` or `{"domain":"customer.example"}` in at most 1024 bytes. It searches enabled database registrations by exact lowercase domain and returns `protocol`, `provider`, `displayName`, and the same-origin `endpoint` for the matching registration. Responses are non-cacheable. Malformed input returns `400 invalid_email`. Unknown or disabled domains return `404 sso_not_enabled`, and Hosted Login offers the available sign-in methods, preferring standalone password and TOTP when enabled. Discovery uses local storage and never contacts an IdP. Public metadata v3 lists only enabled static providers and publishes `discoverEndpoint`. Redirecting to `/auth/federation/{protocol}/{id}/connect` starts the existing federation proof. Domain selection grants no account linkage or authorization.

#### 5.4 Kerberos / SPNEGO enterprise SSO

The preferred integration lets the existing DSP/SSO terminate HTTP Negotiate, with AuthGuard consuming its OIDC/OAuth2-like contract. In the flow described by [RFC 4559](https://www.rfc-editor.org/rfc/rfc4559.html), `WWW-Authenticate: Negotiate` prompts browser SPNEGO exchanges. When Kerberos is selected, OS credentials obtain a ticket for the target service; **the TGT is not sent to an AuthGuard/DSP HTTP API**.

The browser must actually visit and trust the SSO origin. OS Kerberos, SPN/DNS, server credentials, and browser integrated-authentication policy must be configured. [Chromium's integration conditions](https://www.chromium.org/developers/design-documents/http-authentication/) do not mean that any DSP API call automatically carries the desktop identity. AuthN's backend HTTP client does not inherit browser credentials, and an OAuth redirect is not itself Kerberos.

Direct SPNEGO termination in AuthN is a separate optional extension and is not implemented. LDAP bind, Kerberos SSO, and OAuth2/OIDC MUST retain separate protocol boundaries.

#### 5.5 Standalone, MFA, WebAuthn, and wallets

General-purpose deployments support Argon2id passwords, RFC 6238 TOTP, WebAuthn/FIDO2 and CAIP/SIWX. A single `iam_authn_credential` table stores password hashes, encrypted TOTP seeds/replay counters and WebAuthn credentials; there is no second store or old-format fallback. Entity IDs in the eleven IAM tables are UUID v7, generated by one code path and stored as PostgreSQL UUID / SQLite 16-byte BLOB. Business identifiers (`client_id`, scope, provider/issuer/subject) remain separate unique fields; they are never hashed into fake v7 IDs. New Principals/roles/bindings can omit their ID and receive the generated ID; external identity bindings preserve it across logins and materialization.

`authn.standalone.password.registration` offers public registration and administrator
invitations, both enabled by default beneath the opt-in password feature. Public requests
must pass server-verified Cloudflare Turnstile (hostname and action bound), then prove email
ownership through TLS SMTP. Administrator invitations target an explicit active USER
Principal and cannot reset credentials or reactivate disabled users. Both flows use random
32-byte proofs in URL fragments, hashed one-use Redis records and a one-hour default expiry.
Reading a link does not consume it. Password hashing and encrypted TOTP enrollment stay in
short-lived pending state; only successful TOTP verification atomically persists the
Principal/identity/password/factor and establishes an AS session. The OIDC token endpoint
remains the only business-token issuer. Email is a verified login/correlation attribute,
never the canonical key or permission grant. Normalized-email and trusted client-IP request
limits lock registration attempts for 72 hours by default; blocked requests do not extend
the deadline. An existing password or TOTP factor is never overwritten by activation.

Local and LDAP password proofs use one Principal-owned TOTP verifier before token issuance. `authn.standalone.password.totp` controls the RFC 6238 policy and a 32-byte AES-GCM key from `credential_encryption_key_base64`; it encrypts the seed with the credential UUID as AAD. The short secret reference is `${AG_AUTHN_PASSWORD_TOTP_KEY_BASE64}`; the dynamic override is `AUTHGUARD__AUTHN__STANDALONE__PASSWORD__TOTP__CREDENTIAL_ENCRYPTION_KEY_BASE64`. `POST /auth/totp/enroll/challenge` requires a USER AS session with local/LDAP password proof within five minutes and OTP when a factor exists. Submit `challengeId`/`code` to `/auth/totp/enroll/verify` for that same Principal; a successful proof returns 204 and consumes the counter. Upstream SSO cannot substitute for password step-up, and removal/recovery APIs are outside this change.

OAuth state, MFA enrollment, WebAuthn ceremonies, and SIWX nonces MUST have short TTLs, atomic one-time consumption, and protocol/domain binding. EOA, Solana, and Bitcoin proofs verify locally. Only ERC-1271/6492 contract verification needs configured trusted RPC. Clients cannot supply RPC endpoints or assert `signatureValid`. Cargo's `web3` feature controls wallet dependencies. Reown/WalletConnect remains browser discovery/signing transport.

Gateway forwards application traffic only on HTTPS; HTTP receives a 308 redirect with
Host/path/query preserved. All application HTTPRoutes attach to the HTTPS listener. AuthN HTTPS, AuthZ HTTPS/gRPC (including
ext_authz and scope resolution), Web, and business backends terminate TLS natively.
BackendTLSPolicy validates each Service DNS SAN against its configured issuing CA;
Compose uses equivalent Envoy UpstreamTlsContext validation. Product listeners load
`server.tls.certificate_base64` and `private_key_base64` from the role env bundle. Client certificates are
not required. Unrouted health/metrics also use TLS on dedicated internal management listeners.
Scenario 05 verifies wrong CA/SAN and plaintext rejection, upstream failures and recovery.

TLS issuance reuses the platform cert-manager controller; `certmanager.enabled=false` keeps that controller external. `certmanager.pki` owns the shared issuer policy: a private CA is the default for clean local/cloud installations, or `issuerRef` selects an existing platform Issuer/ClusterIssuer. Optional ACME uses DNS01 and public Gateway DNS names; it cannot issue internal `.svc` or localhost identities. Internal services continue sharing the private Root CA.

`authguard.authn.certs` and `authguard.authz.certs` configure their own service identities; bundled middleware follows the same issuance policy. Business Charts own their business `Certificate` resources and reference the common platform issuer. Authguard knows the relevant DNS/URI, not business private keys. The same service identity covers its ports and replicas. CA signing keys never mount in application Pods. cert-manager renews Secrets; file-loading workloads need rollout to load renewed identities, and CA rollover needs overlapping trust.

Non-generated credentials use separate role payloads through `secrets.<provider>.authnSecretName` / `authzSecretName` for Kubernetes, GCP, AWS, Azure, Alibaba Cloud, or Vault. Each process reads its assembled payload with `--env-file` (`-E`). Role-specific external CA references, DNS credential references, and ServiceAccount settings live under `authguard.authn` / `authguard.authz`. JWT signing/re-signing material is distinct from cert-manager-managed TLS keys.

### 6. Corporate ceilings and departmental fine policy

The target enterprise decision for each protected operation is:

```text
Permit(p, a, r, c) = DomainValid(p)
                 AND PrincipalActive(p)
                 AND CentralEligibility(p, module(a), current_projection)
                 AND LocalFinePolicyAllows(p, Groups(p), a, r, c)
                 AND NOT ExplicitDeny(p, Groups(p), a, r, c)
```

`CentralEligibility` includes corporate login/module admission. A departmental ALLOW MUST NOT override missing approval, revocation, disablement, or a failed freshness requirement. Central approval can activate a module once, while domain policy controls customer, branch, tenant, and operation scopes inside it. An AD group cannot merely become another ordinary RoleBinding whose absence a local ALLOW can bypass.

The control plane MUST define explicit group-to-module gates, stable-ID crosswalks, source authority, versions, freshness, and revocation rules. Changes SHOULD reach local projections through SCIM or an independent reconciliation agent. AuthZ MUST NOT synchronously query enterprise approval platforms, LDAP, or Keycloak Admin for every business request. An agent can perform synchronization; the LDAP server need not implement SCIM itself.

Group membership MUST be trusted and revocable. Checking that a Group Principal named in a JWT etc/authz/manifests/s not prove that the user still belongs to that group. Saving SCIM `members` as JSON does not estaetc/authz/manifests/on. Old JWTs, caches, scope TTLs, and replica propagation MUST be included in the revocation budget. Each domain/permission class must define and verify how long a last trusted projection remains usable during synchronization failure and when evaluation fails closed.

#### Enterprise onboarding and resource requests

HR/Central IAM creates the employee in the corporate directory; ServiceNow approval updates AD groups for login/module/function eligibility. Authguard does not replace that onboarding system. LDAP authentication binds the immutable directory subject to a canonical `principal_id`, reads current group membership, and projects only pre-materialized active GROUP Principal IDs. An LDAP password bind is not itself browser SSO: Authguard's OIDC Authorization Code + PKCE session supplies the application SSO boundary. Public registration and invitations remain available for non-enterprise deployments and can be independently disabled.

The business header's **Profile** item opens `authguard/Profile`. Enable requests for individual policies with `authz.policy.request_config`. For Roles, the published version provides its own `request_config`. The fields `max_duration_seconds` and `allow_permanent` control permitted lifetimes. Employees submit or withdraw requests with their canonical USER sessions. Eligible reviewers see pending requests in the approval queue.

The management API lists and grants approval delegations through `GET/POST /api/v1/policy/approvers`. A delegation names a `principal_id` and may narrow approval to a `policy_id` or `role_id`, a `resource_urn`, and an expiry in UTC epoch milliseconds. Revoke a specific delegation with `DELETE /api/v1/policy/approvers/{principal_id}?delegation_id=<id>`. The decision transaction rechecks the delegation, prevents self-approval, and inserts a version-pinned Binding on approval. Revoke existing Bindings independently.

At startup, AuthZ reconciles the reserved `authguard` service from its [Policy manifest](../../etc/authz/manifests/authguard-authz.v1.policy.yaml). A deployment can opt in to the [built-in Binding manifest](../../etc/authz/manifests/authguard-authz.v1.binding.yaml) using `authz.system_binding_manifest` after provisioning the named service account. The business policy contract uses authenticated `PUT /api/v1/policy` with JSON. The Policy record declares a service-unique scope, a canonical URN, and an optional HTTP method. Omitted statements mean one unconditional ALLOW. A request still requires a live Binding.

Policy and Binding resources both declare `schemaVersion`, `kind`, `metadata`, and `data`. A Policy resource also declares `policyVersion` and carries `data.policies`. A Binding resource carries `data.bindings`, which names one policy scope and the members per entry, with optional conditions. AuthGuard's own policies are defined by its private startup manifest. Business policies live in the database and are normally registered through the authenticated API. Trusted operators may provision them with controlled DML. The [Policy schema](../../etc/authz/schema/policy.v1.schema.json) and [Binding schema](../../etc/authz/schema/binding.v1.schema.json) define the resource formats. The customer-growth use case keeps separate business [Policy](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.policy.json) and [Binding](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.binding.yaml) examples.

A policy's optional `resource_filter.selector` is a single application key for a query target such as a child-resource view. The SDK uses `resource_type` when the selector is omitted. `key_map` maps named path parameters to allowlisted logical fields. Selector and field names are identifier keys. The SDK resolves them through the application's approved mapping and binds the resource values as SQL parameters.

A canonical resource uses `urn:iam:<partition>:<service>:<resource_type>:<resource_path>`. AuthZ maps the verified gateway host to the service in `backend-apps` and checks the signed partition claim. Path and method select the operation. Paths reuse the case-sensitive router-relative path without its leading slash, query, or fragment. `{jobId}` and `*` match one segment. Terminal `**` matches zero or more. Exact paths win first, then more specific patterns and explicit methods. AuthZ evaluates current Bindings, applies policy and Binding conditions together, and gives explicit DENY precedence. Business `project_id`, `tenant_id`, and `region` are optional Binding conditions evaluated against verified claims. Authentication verifies the token and its audience. Operation scopes come from the policy lookup.

A GET policy can end with a mapped collection marker and `/**`. A request to the exact collection root receives the signed union of its effective child grants. When the policy has wildcards before the marker, AuthZ first intersects each grant with the concrete collection path in the request. A project-scoped list can therefore return rows from only the workspace and project named in its path. The SDK turns the mapped path values into bound SQL predicates. Denied child ranges are excluded. When a broader allowed range overlaps a denial and cannot be represented without it, that alternative is discarded.

<a id="resource-policy"></a>
### 7. HTTP and resource policy

R denotes reads; CUD denotes create, update, and delete.

Authorization input includes canonical `principal_id`, trusted group Principal IDs, `action`, `resource_urn`, `parent_urns`, and bounded condition context. Controlled mappings MUST resolve HTTP method/host/path into Action and Resource URN. Unknown routes, unknown/disabled Principals, missing required conditions, and policy errors MUST fail closed. A tenant/resource ID submitted by a client is not proof of permission.

A published Role references fixed Policy IDs. Administrators can look up IDs at `GET /api/v1/policy?published=true`, publish a version with `POST /api/v1/roles`, and bind it with `POST /api/v1/role-bindings`. Direct, role-based, and approved grants share the Binding store. A Binding can target a USER, WORKLOAD, or group. Bulk Binding import uses authenticated `PUT /api/v1/bindings?service=<service>` and resolves `group:<name>` through `iam_group`. AuthZ reads the corresponding `iam_group_member` rows. JWT group claims are a fallback for groups outside the local membership registry.

Reads and writes use layered decisions rather than changing identity authority by HTTP method:

| Decision/enforcement stage | Component | Read/write responsibility |
|---|---|---|
| API/resource policy PDP | AuthZ | Evaluates query admission and CUD action/resource policy and derives allow/deny scope |
| Resource-scope PDP / local scope refinement | Business AuthGuard SDK | Compiles issued URN scope into SQL WHERE/object predicates; this is a data-decision stage without authority to widen upstream grants |
| Edge PEP | Envoy `ext_authz` filter | Sends Check, enforces ALLOW/DENY, and forwards business traffic to the business service |
| Data/object PEP | Business handler and SQL/resource execution point | Applies SDK predicates to actual reads and updates/deletes, and checks owner/tenant/parent on creation |

AuthZ returns Check decisions for Envoy to enforce; CUD business traffic continues to the business service. Current code runs `ext_authz` for both reads and CUD. SDKs evaluate issued data scope rather than loading a separate complete policy catalog.

```text
urn:iam:<partition>:<service>:<resource_type>:<resource_path>
urn:iam:default:crm:customer:stores/{storeId}/customers/{customerId}
```

AuthGuard defines this hierarchy and its parent/wildcard semantics; RFC 8141 defines general URN syntax only. Exact URNs have no wildcard. A pattern `*` matches one segment; `**` is allowed only at the end of the resource path. Arbitrary regex is unsupported. Parent inheritance and collection authorization MUST agree on scope semantics.

Conditions support source IP CIDRs, environment, time windows, verified HTTP attributes, and verified principal claims. The same checks apply when evaluating a DENY. Missing required trusted context closes access.

<a id="scope-enforcement"></a>
### 8. Scope delivery and SQL/object enforcement

AuthZ MUST bind allow/deny Resource URN scope to the canonical Principal, action, resource, policy revision, and validity period. Small contexts use a signed direct header. Large contexts use a short-lived Redis-backed opaque token resolved by SDKs through a separate gRPC listener. Direct context currently uses HMAC-SHA256; verification does not use a public-key-only business credential.

Existing access-context payloads share these fields:

```text
version, principal_id, action, resource_urn,
allow_resource_urns, deny_resource_urns, policies, policy_revision,
issued_at_epoch_seconds, expires_at_epoch_seconds
```

Envoy MUST remove or overwrite forged identity/scope headers and stop DENY requests. SDKs MUST check signatures, versions, and lifetimes. Applications must consume context for the expected action/resource, rather than treating any valid scope as a general permission.

Business services MUST define enforcement for lists, individual objects, creates, updates, deletes, batch processing, and background tasks. SQL compilation uses server-controlled column mappings and bound parameters. The result is `business predicates AND (allowed scope) AND NOT (denied scope)`. Parenthesize the SDK predicate before combining it with business filters so those filters apply to every authorized alternative. Empty allows produce deny-all. Mappings that cannot be safely expressed MUST fail. SDKs do not transparently rewrite arbitrary ORM/SQL or cover every database dialect. Creates must also validate the new owner, tenant and parent.

When service A uses its SA to access B, a database, or a queue, its workload permission and the initiating user's permission are distinct constraints. User scope must not become unlimited delegation through a shared privileged SA. Delegated calls need explicit propagation, target audiences, and downstream decisions. The current product does not provide a complete generic on-behalf-of orchestration layer.

### 9. Workload access to business APIs and native resources

SA calls to business APIs MUST pass the applicable Envoy, AuthN/AuthZ, and business SDK checks, using the same Action/URN model as USER. Even a stable SA grant requires token, Principal-state, and action/resource validation on each call. Database or cloud IAM permissions do not grant business API access.

For direct native-resource access, AuthGuard takes over neither AuthN nor AuthZ:

| Resource | Authentication and authorization enforcement | Permission administration |
|---|---|---|
| Self-hosted PostgreSQL/ClickHouse, Kafka, Hadoop/HBase, Flink/Airflow, etc. | Native credentials/federation, DB grants, ACLs, or configured security plugins | Enterprise tickets fulfilled by DBA / platform teams |
| Cloud-managed databases, S3/GCS bucket/object prefixes, etc. | Cloud federation, cloud IAM, and native product policy | Project IAM policy JSON in corporate `workload-iam-sot`; reviewed PR merge triggers Terraform fulfillment through AWS/GCP/Azure IAM APIs |

The cloud workflow is `project IAM policy JSON → PR review/merge → Terraform plan/apply → cloud IAM`. Teams may change only their authorized project directories; the corporate platform governs review and Terraform execution permissions. Employee module admission approval and LDAP/AD changes use a separate workflow. SA grants generally follow service lifecycle changes and suit versioned review; credential rotation and native runtime checks remain necessary.

The boundary follows the target resource and its security interfaces, not transport alone. [ClickHouse supports HTTP/native TCP](https://clickhouse.com/docs/concepts/features/interfaces/overview), and [Airflow exposes HTTP APIs](https://airflow.apache.org/docs/apache-airflow/stable/security/api.html); their native endpoints remain in this table's scope. A management UI may reuse corporate SSO while retaining product permissions. PostgreSQL [LDAP authentication likewise does not replace database authorization](https://www.postgresql.org/docs/current/auth-ldap.html).

DSP-to-native credential mappings, database roles, SASL/GSSAPI, and cloud federation require product-specific configuration. Native products need not accept AuthGuard JWTs. Native IAM fulfillment belongs to external platforms, not AuthGuard's feature-gap list.

### 10. State, configuration, and service contracts

AuthN and AuthZ share one logical IAM schema. AuthN links identities, credentials and federation providers to the canonical Principal. AuthZ stores projects, published Policy and Role versions, role memberships, approver delegations, requests and Bindings. Foreign keys preserve identity and grant history when a Principal is disabled. The Actions and RoleBinding APIs read and write through Policy and Binding. Business data stays in the business application. Transient proofs and challenges remain outside the durable IAM schema. Enterprise admission and membership projections are target contracts requiring the data-model work identified below.

Service CLI configuration uses only `--config` / `-c`. `server.authn` defines `service_name` and `api_http_bind`; `server.authz` defines `service_name`, `api_http_bind`, `ext_auth_grpc_bind`, `scope_grpc_bind`, and `api_key`. A null AuthZ HTTP bind disables its administration listener. The console executes administration handlers in the AuthZ pod process context using its role configuration.

Runtime keys are snake_case. `authn` is ordered as `canonical`, `resign`, `standalone`, and `federation`. `authz` groups `principal_discovery`, `policy`, and `scope_delivery`. Employee access APIs verify canonical USER access tokens locally with the AuthN signing public key in `authz.policy.public_key_base64`. AuthZ checks active Principals and approval delegations in IAM storage. Explicit secret placeholders use `${AG_<MODULE>_<DOMAIN>_...}`; recursive overrides retain `AUTHGUARD__<SECTION>__<FIELD>`. Certificate and private-key inputs use only `*_base64: ${AG_...}` from the owning role env bundle. File fallbacks are unsupported. Only the selected discovery `auth.type` credentials are loaded; singleton protocol identities are derived internally.

`GET /.well-known/authn.json` is AuthGuard's capability JSON v3 for public authentication routes. It includes the session and logout endpoints under `session`, bound-identity discovery at `accountLinking.bindingsEndpoint`, and configured linking options under `accountLinking.providers`. The `standalone` entries describe local credential ceremonies, including TOTP enrollment, and the native OIDC and SAML services. `standalone.oidcServer` publishes standard discovery, authorization, token, UserInfo and JWKS URLs whenever native OIDC is enabled. Its `enabled` flag and client settings describe first-party Hosted Login for the resolved `bizApp` at the issuer origin. `standalone.saml2Server` publishes the IdP entity ID, metadata URL and SSO URL when enabled.

The `federation.{ldap,oauth2,oidc,saml2}` arrays describe enabled static providers and their local endpoints. Use `federation.discoverEndpoint` to look up dynamic providers by email domain. When dynamic federation is available, `federation.dynamicRoutes` provides path templates that use the discovered provider ID. The document exposes public client capabilities without listing private management routes or tenant registrations.

Each `authz.principal_discovery` protocol has one configuration: `ldap`, `scim`, `keycloak`, and `custom`. HTTP discovery defaults to a bearer `auth.api_key`; `auth.private_key_jwt` instead uses `client_credentials` with a signed RS256 assertion, `client_id`, `key_id`, `private_key_base64`, token endpoint, and optional scope. It never treats a client secret as a private key. The provider reuses a bounded per-identity token cache, coalesces refreshes and conditionally invalidates only the token used by a 401; requests are not replayed. Optional provider `tls.enabled` / `tls.trust_ca_cert_base64` adds explicit trust. Custom clients define `endpoint`, `request_params`, and `response_extractor`; LDAP query values are RFC 4515 escaped before `{0}` interpolation.

`authn.resign` owns the re-signing configuration and key-source convention. In this deployment AuthZ executes the signer only after an allowed Check, bounds expiry by the source token, and removes the original token when replacement is disabled. The AuthZ role receives only the key required for that operation; AuthN does not acquire AuthZ policy logic. Gateway API `SecurityPolicy.extAuth` integrates an external access-control service; [Envoy external authorization](https://www.envoyproxy.io/docs/envoy/v1.36.0/configuration/http/http_filters/ext_authz_filter) can handle authentication and authorization, and its gRPC filter/protocol is named `ext_authz`. Moving configuration does not require moving the resource-decision endpoint away from AuthZ.

Canonical login tokens identify the client/authorized API audience; they do not carry a snapshot of all permissions. The shared root `backend-apps` registry owns application IDs, trusted hosts and Hosted Login presentation. Its Helm source is `authguard.backend-apps`; the Web reads its public projection from AuthN metadata. AuthN normalizes HTTP/2 `:authority` to the same application-resolution input as HTTP/1 `Host`, without trusting `X-Forwarded-Host`. After a per-request allow, AuthZ resolves the original request host against that same registry and re-signs the internal JWT with the application ID as `aud`, current Principal and `authguardOrigin: true`. A business declares its own fixed application ID in SDK initialization, for example `AuthguardAuthzClient.fromEnv().forApplication("business-app")`. No audience-specific Gateway annotation or duplicate AuthN/AuthZ configuration is required. SDKs verify signature, issuer, expiry, origin, audience and scope-Principal consistency. Per-request scopes remain separately signed headers or bounded opaque references resolved over TLS gRPC.


Both processes read one `authguard.yaml` and consume their own responsibilities. Precedence is `defaults < optional base YAML < selected YAML < AUTHGUARD__... environment`. The Docker configuration uses `extends` to load one shared base file. Shared `authguard-common` must not make AuthN depend on AuthZ policy implementation. All SDKs own their protocol models independently; Rust has no service path dependency. `AuthguardAuthzClient` provides inbound framework adapters and action-bound SQL scopes from the `authz/{access,filter,model,util}` packages. PostgreSQL supports shared persistence and Redis shared transient state; configuring them does not itself provide policy consistency.

| Existing contract | Purpose |
|---|---|
| `GET /auth/oidc/authorize`, `POST /auth/oidc/token`, `GET/POST /auth/oidc/userinfo` | Opt-in native USER/WORKLOAD OIDC; see [5.1.1](#native-oidc) |
| `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server` | Opt-in native protocol discovery |
| `GET /auth/saml2/metadata` | Downstream SAML IdP metadata, including the entity ID, signing certificate and SSO URL |
| `GET /auth/saml2/sso` | SAML IdP Web SSO. Receives an HTTP-Redirect AuthnRequest or resumes Hosted Login with `interaction_id`. The browser posts the signed response to the registered SP ACS. |
| `POST /auth/totp/enroll/challenge`, `/verify` | Principal-owned TOTP enrollment |
| `/auth/federation/oauth2/{id}/{connect,callback,link,token-exchange}` | OAuth2/OAuth2-like federation and explicit linking |
| `/auth/federation/oidc/{id}/{connect,callback,link,token-exchange}` | External OIDC client; independent of the native OIDC server |
| `/auth/federation/saml2/{id}/{metadata,connect,callback,link}` | SAML SP Web SSO; callback uses POST |
| `POST /auth/federation/ldap/{verify,link}` | LDAP password authentication and explicit linking |
| `POST /auth/password/{register,verify,link}` | Email-proven registration, password and MFA login |
| `POST /auth/password/activation/{info,challenge,verify}` | One-use email/invitation proof and mandatory TOTP activation |
| `POST /api/v1/principal-invitations`, `DELETE /api/v1/principal-invitations/{challenge_id}` | Administrator invitation issuance/revocation behind the existing management API authentication |
| `POST /auth/webauthn/{register,authenticate}/{challenge,verify}` | WebAuthn enrollment and authentication |
| `POST /auth/wallet/challenge`, `/verify`, `/link` | Opt-in wallet authentication |
| `GET /.well-known/authn.json`, `POST /auth/federation/discover` | Public capabilities and email-domain federation discovery |
| `GET /auth/session`, `GET /auth/account/bindings`, `POST /auth/logout` | Session, bound identities, and logout |
| `POST /auth/mobile/link/{challenge,verify}` | Mobile OTP linking |
| `GET /auth/oidc/jwks` | Canonical JWT public keys |
| `GET/POST /api/federation/providers`, `GET/PUT/DELETE /api/federation/providers/{id}`, `POST /api/federation/providers/{id}/refresh` | Private AuthN provider administration |
| Envoy v3 `ext_authz`; separate access-context gRPC resolver | Resource decisions; opaque scope resolution |
| AuthZ `/api/v1/*`, `/scim/v2/Users`, `/scim/v2/Groups` | Policy/Principal administration; SCIM subset ingestion |

Here `...` and `*` describe route families, not new endpoints. LDAP login is implemented; direct SPNEGO termination remains unimplemented. SCIM retains its bounded Users/Groups push provisioning profile. A configured `authz.principal_discovery.scim.endpoint` additionally enables outbound Users/Groups search; Bulk and unrestricted filter/PATCH profiles remain unsupported.

Hosted Login Web serves `GET /auth/login`, `GET /auth/register`, `GET /auth/activate`, `GET /auth/oidc/callback`, `GET /auth/account/security`, `GET /auth/profile`, and `GET /auth/assets/*`. `/.well-known/*` and other `/auth/*` routes reach AuthN. Gateway preserves the trusted Host; `backend-apps` selects branding and allow-listed `return_to`. The token returns in an `HttpOnly; Secure; SameSite=Lax` cookie. Themes contain same-origin CSS/static assets only. Account-security operations need an existing canonical session and step-up for the same Principal; unauthenticated login must not expose Passkey enrollment.

Public login routes do not receive business `ext_authz`. The private AuthN management listener serves authenticated federation registration alongside operational endpoints. It MUST NOT become a business Gateway route. Enterprise administration MUST identify and authorize administrators/synchronization agents and record audit evidence, rather than treating every bearer caller as a full administrator.

### 11. Policy administration, activation, and isolation

The business platform UI SHOULD call the AuthZ API through an authorized backend or administration entry point to maintain USER/WORKLOAD fine grants online. The service validates references and admission ceilings, writes transactionally, and publishes a new revision, without per-grant corporate approval or application redeployment. UI operations do not directly edit AuthN credentials or database tables.

Immediate effect means that the new revision is visible to serving PDPs. A successful API receipt MUST identify the published revision. Asynchronous publication must report pending activation and a propagation bound. Subsequent decisions use the active revision; in-flight scopes follow invalidation or TTL rules. Direct SQL writes do not publish policy. R3 records the current replica-consistency gap.

Policy updates MUST use durable monotonic revisions, database-level conflict detection, and bounded publication/invalidation across PDP replicas. Shared persistence, a process-local lock, and atomic installation on one replica solve different problems. An old replica must not retain revoked ALLOW indefinitely. Directory detection, projection, JWT, policy, and scope delays must jointly meet the revocation SLO.

Separate B2C/B2B deployments MUST use distinct trusted issuers/audiences, signing/HMAC keys, DSP client credentials, directory projections, IAM data, Redis namespaces, Gateway/policies, and capacity boundaries. Strong failure isolation also requires avoiding shared databases, Redis, cluster resources, and upstream failure domains that can fail together. Any cross-domain federation needs explicit design; copied credentials or default issuers do not establish isolation.

<a id="rationale"></a>
## Rationale

Corporate governance and departmental autonomy meet through an admission ceiling and delegation within it. Central approval stays auditable and revocable; fine changes track business releases. Importing AD groups as ordinary roles does not guarantee this ceiling. Moving all authority to a departmental database does not satisfy corporate governance either.

Protocol adaptation and canonical linking isolate DSP, OIDC, LDAP, and wallet differences from resource policy. Integrating Keycloak by interface reuses existing infrastructure without conflating authentication, directory data, and a second PDP into a mandatory chain.

Local projections remove central directory/approval latency from high-volume requests, but introduce synchronization and revocation budgets. Source versions, freshness, failure handling, and replica publication therefore belong in the specification. Business SDKs and native product PEPs have complementary responsibilities: unified identity does not make an HTTP Gateway a universal data-protocol enforcer.

<a id="backwards-compatibility"></a>
## Backwards Compatibility

Architecture documentation is consolidated into this specification and its Chinese counterpart; obsolete documents and references are removed. Canonical Principal, URN, HTTP routes, tokens, SCIM subset behavior, and SDK wire contracts remain unchanged. The next section identifies target capabilities not yet implemented.

Direct LDAP login adds an opt-in path to the existing pipeline. Corporate ceilings and freshness/consistency requirements still need implementation. Upgrades must explicitly reconcile group-ID mappings, policy revisions, existing RoleBindings, and local credentials with the selected enterprise profile. Renaming old configuration cannot establish conformance.

<a id="reference-implementation"></a>
## Reference Implementation

The **2026-12-27 source review** checked the native OIDC issuer, federation providers, Principal resolution, policy persistence/publication, management authentication, gateway configuration, SDKs, and their vertical scenarios. User Authorization Code + PKCE and workload `client_credentials` with `private_key_jwt` share `/auth/oidc/token`; passwords and federation establish AS sessions first. R1, R2, R4, and R6 remain open. R3 describes the remaining multi-replica validation after the move to per-request database reads.

### Implemented boundaries that match the design

| Source | Existing behavior |
|---|---|
| [AuthN](../../src/authn/src/handler/) | Canonical identity linking, OIDC issuance, opt-in SAML IdP, OIDC/OAuth2-like/SAML/LDAP federation, and local credentials |
| [`migration`](../../migration/) | PostgreSQL/SQLite DDL and DML for canonical Principal/identity uniqueness, separate credentials and resource-policy catalog |
| [`Envoy SecurityPolicy`](../../deploy/helm/authguard/templates/gateway/security-policy.yaml) | Canonical JWT + `ext_authz` on protected business routes; `failOpen: false` |
| [`AuthZ evaluator`](../../src/authz/src/handler/policy/mod.rs) | URL-to-URN, RoleBindings, explicit DENY, and default denial |
| [SDK authorization](../../src/sdk/README.md#authorization) | Signed/opaque scopes and allow/deny SQL compilation with explicit column mapping |
| [`Principal connectors`](../../src/authz/src/handler/principal.rs) | Keycloak/LDAP/HTTP discovery and SCIM subset control-plane projection |

### Material gaps and priorities

P1 identifies work needed to uphold this scenario's governance, revocation, or consistency requirements. P2 identifies missing capabilities or integrations. These are architecture-review priorities, not verified external exploitability ratings.

| ID | Priority/status | Source evidence and impact | Required convergence |
|---|---|---|---|
| R1 | P1 | [`evaluate_request`](../../src/authz/src/handler/authorization.rs#L751) evaluates local RoleBindings directly; [`AuthorizationEvaluator`](../../src/authz/src/handler/policy/mod.rs#L69) has no independent corporate gate. A local ALLOW need not depend on corporate module approval. | Authoritative admission projection, module mapping, and an intersection that local ALLOW cannot override; constrain the control plane too. |
| R2 | P1 · partly addressed | AuthZ checks live membership in `iam_group_member` for registered groups. Unregistered groups can use verified JWT membership. SCIM `members` are not yet projected to the membership table. | Synchronize registered groups and verify the JWT fallback revocation window. |
| R3 | P1 · partly addressed | [The authorization handler](../../src/authz/src/handler/policy_access.rs) reads published Policy and active Binding records from the shared database for each check. Issued access scopes remain usable until their configured TTL. | Verify concurrent publication, failover and bounded revocation across PDP replicas. |
| R4 | P1 | [`ApiAuthenticator`](../../src/authz/src/router/mod.rs#L50) protects combined policy, Principal, and SCIM APIs with one static bearer. The [`router`](../../src/authz/src/router/mod.rs#L111) does not separate administrator/provisioner authorization. Dashboard also uses the management token. | Separate administrators, provisioners, and domain scopes; trusted identities, approval constraints, and durable auditing. A DSP workload token is not currently a drop-in API credential. |
| R5 | Implemented | [`LdapFederationRouter`](../../src/authn/src/router/federation/ldap.rs) / [`LdapFederationHandler`](../../src/authn/src/handler/federation/ldap.rs) provide search-and-user-bind, canonical Principals, AS sessions, metadata, and Hosted Login. | [`LDAP tests`](../../src/authn/tests/handler/federation/ldap.rs) verify real directory and pre-binding/explicit-linking reuse; AuthZ discovery remains separately configured. |
| R6 | P2 | [`IProviderAdapter`](../../src/authn/src/provider/oauth2/mod.rs) is a compiled extension contract, not a runtime proprietary-protocol plugin registry. OAuth2-like configuration supports compatible endpoints; direct SPNEGO is absent. | Use existing OAuth2-like configuration where adequate; otherwise implement explicit adapter composition and real contract tests. Upstream SSO can terminate Kerberos; direct termination is separate work. |
| R7 | Implemented; DSP integration remains deployment-specific | [`token_exchange`](../../src/authn/src/handler/federation/oauth2.rs) requires an existing trusted identity binding and matching Principal kind. Native OIDC workload registrations bind a fixed active WORKLOAD; caller-supplied kind cannot create or promote a Principal. | Validate each external DSP identity contract and its pre-provisioned bindings. Native IAM/Terraform fulfillment belongs to the external platform. |

### Executable coverage and limits

All E2E verification, including API fixtures, runs through [`runner.py`](../../use-cases/customer-growth-analysis-platform/runner.py); evidence follows `reports/round-XX/evidence/NN/`. The following maps implemented behavior to its owning scenarios, without treating open architecture requirements as passing tests.

| Boundary | Vertical scenario evidence | Limit |
|---|---|---|
| User/workload OIDC issuance | `authn/standalone/s04_oidc_login.py`: discovery, code/PKCE, private-key assertions, replay/rejection, credential rotation, disabled Principals, SQLite/PostgreSQL restart, real TLS Envoy/PDP and four SDKs | No password grant, shared-secret workload login, implicit flow or refresh tokens |
| Downstream SAML browser SSO | [Scenario 07](../../use-cases/customer-growth-analysis-platform/verifier/authn/standalone/s07_saml2_login.py): OneLogin `python3-saml` SP and Chromium over TLS, Hosted Login, SSO reuse, signed assertions, request rejection and replay protection | Requires `authn.standalone.saml2_server` and a registered SP. SP-initiated HTTP-Redirect requests and HTTP-POST responses. |
| Dynamic tenant federation | [Scenario 08](../../use-cases/customer-growth-analysis-platform/verifier/authn/federation/s08_dynamic_federation_login.py): exact email-domain routing through real Keycloak into the native OIDC and SAML servers, one active IdP per tenant, switching and restart persistence | SQLite and PostgreSQL with independent browser and SP verification |
| External authentication | `authn/federation/s10`–`s18`, `authn/standalone/s19`–`s25`, plus `s04`: real Keycloak OIDC/SAML, LDAP user bind, password/TOTP, WebAuthn, wallets; provider-specific OAuth2 APIs use the explicit mock IdP | Proprietary DSP/custom SPI registration and direct SPNEGO remain R6 |
| Identity pre-authorization / SCIM | `authz/s30_principal_preauthorization.py`: exact identity convergence, idempotent materialization, disable/reactivate and persisted grants | SCIM storage does not prove membership revocation or corporate admission (R1/R2) |
| API/data enforcement | [Scenario 31](../../use-cases/customer-growth-analysis-platform/verifier/authz/s31_gateway_authorization.py): real Envoy JWT/ext_authz, separate USER/WORKLOAD access, all five stacks, SQL scopes, CRUD denial, header/token tampering and unchanged seed data | Does not certify every external application's batch/background/object-store paths |
| Employee resource requests | [Scenario 33](../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py): real LDAP, Profile UI, scoped approver delegation, one-step approval, five-stack scoped reads, and persistence across AuthZ restart | Requires configured employee policy requests and eligible reviewers. Corporate admission and multi-replica behavior retain the R1/R3 acceptance requirements. |
| Management and UI | `web/s40_authguard_ui.py`, `s41_hosted_login.py`, `s42_module_federation.py`: revision-aware edits, hosted return-target safety, browser navigation, isolated standalone/MF pages and optional menu imports | `s32` uses explicit management API fixtures; single-process revision checks do not establish R3/R4 |
| Runtime evidence | `otel/s50_metrics.py`, `s51_tracing.py`, `s52_logs.py` | Telemetry is evidence of the exercised topology, not replica-consistency proof |
| Artifact lifecycle | `infra/s03_release_lifecycle.py`: real Git/Helm with explicit GitHub/GHCR API fixtures; Release verifies actual promoted platform descriptors and pulled charts | Fixtures do not substitute for the real merged Release run |

Corporate-gate bypass, current-membership revocation across old JWTs, concurrent multi-PDP policy updates/restarts, and provisioner/admin separation still require implementations plus acceptance scenarios before the enterprise profile can be called complete. Native Kafka/cloud IAM/Terraform and direct Kerberos belong to their deployment-specific acceptance environments.

### Corrections to the former architecture descriptions

1. LDAP user bind belongs in AuthN; pull discovery/materialization belongs in the AuthZ control plane. Both now exist and reuse a Principal through the same identity key.
2. Calling all resource policy local omits the corporate admission ceiling; calling all permissions LDAP-managed omits delegated departmental fine policy. This specification distinguishes the levels.
3. SCIM Group updates do not establish effective membership lifecycle, PostgreSQL replicas do not establish policy synchronization, and configurable `custom` does not establish proprietary DSP support.
4. External IdPs are not categorically free of runtime dependencies: configured login and directory synchronization have different availability requirements.
5. B2C still needs authorization, native middleware is not uniformly non-HTTP, and two deployments do not alone guarantee isolation. Ownership, native enforcement, and actual failure domains must be specified.
6. Workload-to-business-API calls require AuthGuard; workload-to-native-resource calls use product authentication and authorization. SA callers cannot be categorically excluded. SDK data-scope evaluation and AuthZ API decisions are separate stages; AuthZ does not proxy CUD.
7. Business UI saves need runtime publication after management API persistence. Direct DB writes do not guarantee immediate activation across current replicas.

<a id="security-considerations"></a>
## Security Considerations

- Credential authority, admission facts, fine policy, and enforcement points MUST be explicit. Enterprise deployments cannot bypass corporate identity/admission through local signup, secondary login, or management APIs.
- Canonical identity on Envoy → AuthZ requires a verifiable ingress/internal-network boundary. Decoding an already verified JWT is not provider-token verification. Public access to business services or gRPC listeners must not bypass ingress.
- Membership removal, account disablement, module revocation, and DENY require bounded propagation. Synchronization failure cannot preserve last-known permissions indefinitely. JWTs and short-lived scopes are not instantaneous revocation protocols.
- Scope keys, HMAC secrets, and native workload credentials need domain/purpose separation. HMAC verifiers can also sign; distributing that key is not publishing JWKS.
- URLs, SQL, object prefixes, and background tasks need consistent identity/resource semantics to prevent IDOR, unfiltered batch operations, and privileged-SA confused deputies. UI visibility is not authorization evidence.
- State/nonce, return destinations, step-up, credential storage, and RPC allow lists retain protocol-specific checks. Logs/traces must exclude passwords, OTPs, provider tokens, raw signatures, and scope secrets.

<a id="test-cases"></a>
## Test Cases

| Scenario | Required result |
|---|---|
| One USER uses browser login and restricted USER token translation | Same USER Principal; wrong issuer/audience rejected |
| A USER and the application SA call business APIs separately | Distinct types and Principals; SA cannot impersonate USER, and a user token cannot declare a service identity |
| SA lacks business API action/resource permission | API denies even if the SA holds database/cloud IAM permissions |
| Directory SA bind succeeds, but user password is wrong or empty | Login fails without token issuance or password persistence |
| OS Kerberos credentials and a trusted SSO origin exist | Browser and SSO perform Negotiate; backend clients do not inherit desktop identity |
| Departmental ALLOW exists without corporate module admission | Denied; neither RoleBinding edits nor UI changes bypass the gate |
| User removed from an approved group while Group remains ACTIVE | Old JWTs, every PDP replica, and subsequent scopes stop permitting access within the declared revocation window |
| User logs in after SCIM members change | Canonical membership matches the authority; storing JSON is insufficient |
| Business UI changes a fine grant online | Management API persists and publishes; subsequent requests use the active revision in its receipt |
| Two PDPs update policy while another replica serves requests | Stale revision writes fail, revocation propagates within budget, and restart does not reset revisions |
| B2C user changes URL/SQL identifiers to another user's record | Owner/tenant checks deny across lists, writes, batches, and background paths |
| SA accesses Kafka/DB/bucket directly without its permission | Native authentication/authorization denies; AuthGuard is not called and business API grants are not reused |
| Project IAM policy PR merges in `workload-iam-sot` | Terraform fulfills authorized project IAM without changing AuthGuard business API policy |
| B2C token reaches B2B, or one domain's DSP/DB/Redis fails | Cross-domain token rejected; impact follows the declared isolation boundary |
| Provisioning-only caller attempts a RoleBinding change | Denied with auditable evidence |

Existing contracts live under [`src/authn/tests`](../../src/authn/tests), [`src/authz/tests`](../../src/authz/tests), [`src/sdk`](../../src/sdk), and the [`customer-growth reference`](../../use-cases/customer-growth-analysis-platform). R5 real-directory tests have been executed. Enterprise conformance still requires the remaining open items and cross-component cases.

<a id="references"></a>
## References

- Structure: [ERC-3009](https://eips.ethereum.org/EIPS/eip-3009). Requirement language: [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html).
- OAuth/OIDC: [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html), [PKCE / RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [Introspection / RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html), [Token Exchange / RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html), [Security BCP / RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html).
- Directories and enterprise SSO: [LDAP / RFC 4511](https://www.rfc-editor.org/rfc/rfc4511.html), [Kerberos / RFC 4120](https://www.rfc-editor.org/rfc/rfc4120.html), [HTTP Negotiate / RFC 4559](https://www.rfc-editor.org/rfc/rfc4559.html), [SCIM Schema / RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html), [SCIM Protocol / RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html).
- Authenticators: [TOTP / RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html), [WebAuthn](https://www.w3.org/TR/webauthn-3/), [CAIP-122](https://standards.chainagnostic.org/CAIPs/caip-122), [ERC-4361](https://eips.ethereum.org/EIPS/eip-4361), [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271), [ERC-6492](https://eips.ethereum.org/EIPS/eip-6492), [BIP-322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki).
- Resources and enforcement: [URN / RFC 8141](https://www.rfc-editor.org/rfc/rfc8141.html), [Envoy External Authorization](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto).

## Copyright

This design document follows the repository's [Apache License 2.0](../../LICENSE).
