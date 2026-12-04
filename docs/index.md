# Authguard Documentation

Authguard is a generic, standalone, high-performance AuthN/AuthZ product built for deep Envoy Gateway integration. Envoy owns ingress, canonical JWT enforcement, routing, and traffic policy; AuthN owns external OIDC/OAuth-like protocols and account linking, while AuthZ owns stable-Principal resource authorization.

It is especially useful in B2B/B2B2C systems where multiple users or workloads collaborate with different roles and resource scopes. B2C systems can use the same model; simple owner filtering may use a smaller policy plane, but ownership and tenant checks remain authorization. Business adapters consume trusted access context and compile allow/deny Resource URNs into database query scopes through explicit mappings.

The index below is organized by document purpose. The whitepaper is the canonical architecture reference; plan and archive documents record design evolution, implementation gaps, and follow-up work.

## Subdocument Index

### Architecture

- [Architecture overview](architecture/overview.md): project boundaries, core components, and integration entry points.
- [Unified AuthN/AuthZ design specification](architecture/Authguard-AuthN-AuthZ-Whitepaper.md): enterprise motivation, caller/target responsibility matrix, identity/resource contracts, and implementation review.
- [Unified AuthN/AuthZ specification (ZH)](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md): Chinese counterpart with the same requirements and review IDs.

### Plans

- [Current IAM capability boundaries and gaps (ZH)](plans/iam-implementation-gaps_ZH.md): capabilities not yet implemented or awaiting a product decision.
- [Envoy Gateway integration implementation plan (ZH)](plans/envoy-gateway-integration-implementation-plan_ZH.md): current deployment position, APIs, configuration, observability, Helm, and adapter acceptance criteria.
- [Request-access lifecycle implementation plan (ZH)](plans/request-access-lifecycle-implementation-plan_ZH.md): v3 direct context, opaque scope-token resolution, immutable policy runtime, SDK, and workload lifecycle.

### Archive

- [IAM design discussion summary (ZH)](plans/archive/iam-design-discussion-summary_ZH.md): early discussion and decision background.
- [Early IAM authorization-model rationale draft (ZH)](plans/archive/iam-authorization-rationale-draft_ZH.md): historical draft superseded by the current Principal/Action/Role/RoleBinding model.

### Use cases

- [Customer growth job authorization](../use-cases/customer-growth-analysis-platform/README.md): one enterprise growth-team scenario implemented as independent Go, Rust, Python, Spring JDBC, and Spring JPA services with a shared 53-case authorization contract and full Kubernetes deployment verifier.
