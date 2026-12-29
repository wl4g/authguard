# AuthGuard Documentation

[Project README](../README.md) · [中文](index_ZH.md)

**AuthGuard is a universal IAM platform for unified Authentication and Row-Level resources Authorization (Based [RFC-8141](https://www.rfc-editor.org/info/rfc8141/) URNs).**

AuthN maps identities from local, federated, and workload authentication to a canonical Principal and provides OIDC and SAML 2.0 authentication to client applications. For each protected request, Envoy Gateway calls AuthZ to evaluate policy conditions and enforces its decision as the policy enforcement point (PEP). The business SDK applies the authorized scope to SQL reads and writes.

## Get started

| I want to… | Start here |
| --- | --- |
| See different users get different rows from one API | [Case: Customer Growth Analysis Platform](../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows) |
| Try a local login and protected route | [Docker Compose guide](../deploy/docker/README.md) |
| Protect one business route and its SQL queries | [SDK integration](../src/sdk/README.md#protect-one-route) |
| Keep an existing enterprise IdP | [AuthGuard identity protocols](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#identity-protocols) |
| Deploy or reuse an AuthGuard instance | [Helm deployment and configuration](../deploy/helm/authguard/README.md) |
| Compare IAM and authorization workflows | [Open-source IAM comparison](advantages/IAM-Comparison.md) |

Choose standalone AuthGuard for OIDC or SAML sign-in, or deploy AuthZ and integrate Envoy and the business SDK for API and row-level enforcement. An existing enterprise IdP can supply upstream identity in either configuration. [Deployment profiles](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#specification)

<a id="architecture"></a>
## Architecture and verification

1. **Authenticate.** AuthN resolves local, federated, and workload identities to a canonical Principal. It issues tokens for downstream OIDC clients and signed assertions for downstream SAML SPs. [Identity protocols](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#identity-protocols)
2. **Authorize the API request.** Envoy Gateway verifies the JWT and calls AuthZ. AuthZ maps the host, method, and path to an action and a resource URN, then evaluates Policy and Binding conditions. Envoy stops denied requests. [Resource policy](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#resource-policy)
3. **Enforce the data scope.** The business SDK verifies signed context or resolves a short-lived scope token. The application intersects the authorized scope with its filters and applies the result to SQL reads and writes. An allowed list can return no matching rows. [Scope enforcement](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#scope-enforcement)

Direct access to databases, message brokers, and cloud resources uses the target platform's native credentials and permissions. [Responsibility matrix](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#access-matrix)

[Logical diagram](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#logical-view) · [Physical call diagram](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#physical-view) · [Implementation status](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#reference-implementation) · [Verification cases](architecture/Authguard-AuthN-AuthZ-Whitepaper.md#test-cases)

For agent access to business APIs, see the generated MCP server capability diagram and the native and virtual tool specifications. [MCPFather](https://github.com/flowgent-labs/mcpfather#readme)

## Development plans and history

- [README discoverability](development/plan/readme-discoverability-refactoring_ZH.md) · [Onboarding](development/plan/documentation-onboarding-refactoring_ZH.md) · [Architecture documentation](development/plan/architecture-whitepaper-refactoring_ZH.md)
- [IAM gap review](development/draft/iam-implementation-gaps_ZH.md) · [Envoy integration](development/draft/envoy-gateway-integration-implementation-plan_ZH.md) · [Request access lifecycle](development/draft/request-access-lifecycle-implementation-plan_ZH.md)
- [IAM design discussion](development/draft/iam-design-discussion-summary_ZH.md) · [Early authorization rationale](development/draft/iam-authorization-rationale-draft_ZH.md)
