# Authguard Development Specifications

**IMPORTANT & MANDATORY:** For every feature addition or improvement, you **MUST** first understand the overall code structure and naming and style, then implement the requirement correctly with the **smallest necessary scope of change** and full alignment with existing conventions. You **MUST split and decouple responsibilities** where appropriate, **merge and consolidate code** where appropriate, and maintain **high cohesion and low coupling**. You **MUST NOT** add unnecessary defensive or compatibility code. Every code change **MUST**, without exception, serve one overriding goal: satisfy the **human engineering aesthetics** expected by senior architects—**simplicity, cleanliness, consistency, and alignment**—so they find the code comfortable to review.

All further development must follow this file and the existing architecture and protocol contracts. Keep changes minimal, maintain high cohesion and low coupling, and remove redundancy.

## Core Structure and Source Boundaries
- `Cargo.toml`: service Rust workspace containing only `src/{cmd,common,authn,authz}`; keep all SDKs as independent projects.
- `src/cmd/src/{main.rs,console.rs}`: unified CLI, AuthN/AuthZ startup, and administration console.
- `src/common/src/{config,model,storage,cache,apm,utils,principal,route}`: shared contracts and infrastructure.
- `src/common/src/config/{config,discovery,oidc,registration,request,saml2,tls}.rs` and `etc/authguard.yaml`: runtime schema/defaults; `utils/{tls,key_material}.rs` owns transport trust and base64-only material decoding; keep consumers synchronized.
- `src/authn/src/{server.rs,router,handler,provider}`: router -> handler -> provider; providers group by protocol (`ldap/oauth2/oidc/password/saml2/webauthn/wallet`), native OIDC issuance/state belong in `handler/standalone/oidc/`.
- `src/authz/src/{server.rs,router,handler,principal}`: authorization decisions, policies, scopes, principal discovery, and SCIM.
- `src/sdk/{rust,golang,java,python}`: independent SDK manifests/dependencies/tests with separate authn/authz packages; Rust owns Cargo.toml/Cargo.lock and must not inherit service workspace settings. Preserve workload OIDC and scope protocol parity.
- `web/src/{main.tsx,App.tsx,core}`: React entry points, routing, authentication, and API contexts.
- `web/src/{login,account,dashboard}`: login, credential management, and administration pages; `shared/` owns themes, localization, and isolated styles.
- `web/src/federation/` and `web/vite.config.ts`: standalone/embedded modes, page-level remotes, React singletons, and federation builds.
- `deploy/helm/authguard` and `deploy/docker`: production deployment definitions; business use cases must reuse them without duplicating implementations.
- `use-cases/customer-growth-analysis-platform/{deploy,verifier,util}`: business topology, vertical scenarios, and shared execution/reporting mechanisms.
- `docs/architecture/`: architecture and protocol specifications; `.agents/skills/authguard-integrator/`: Chart, React, OIDC and entitlement integration contracts.

## Implementation Requirements
- Follow entry/router -> handler -> provider/domain/storage; protocol files use their specific *Router/*Handler names. AuthnServer owns startup, AuthnRoutes owns composition. Shared layers must not depend on specific providers.
- AuthN produces a canonical Principal; AuthZ consumes protocol-neutral identity. Passwords, wallet proofs, and upstream tokens must not cross into authorization.
- Keep the delta from the task baseline minimal and converged; reuse existing models/configuration and remove compatibility branches or aliases.
- Match existing language style: camelCase TS/JS functions and variables, PascalCase React components/types, snake_case Rust/Python internals; do not repeat type/module prefixes in fields. Preserve public SDK/MF namespacing and authguard- UI styles; use protocol terms for wire parameters. Do not pollute host globals.
- Federated modules must reuse existing feature pages, isolate styles and routing, and preserve the host header, environment synchronization, and return-to-workspace behavior.
- Build plugins belong in `devDependencies`; directly used runtime libraries require direct dependencies. Static deployments must contain complete build artifacts.
- Synchronize feature changes with configuration, documentation, translations, deployment templates, and affected integration skills; vendored Chart archives must match their source.
- Runtime configuration keys are snake_case; root `applications` is shared by Web/AuthN/AuthZ: component binds live under `server.authn/authz`; AuthN groups canonical/resign/standalone/federation, AuthZ groups principal_discovery/identity/entitlement/scope_delivery. Cryptographic material uses only `*_base64: ${AG_...}`; each service consumes one role env bundle, and file fallbacks are forbidden; hardcoded short ENV uses `AG_<MODULE>_<DOMAIN>_...`, structural overrides use `AUTHGUARD__...`.

## Mandatory Vertical Scenarios and Unified E2E Entry Point
- Every new or changed feature must have sufficient vertical scenario cases in `use-cases/customer-growth-analysis-platform/verifier/*/sNN_xx.py`.
- Organize cases around complete business flows. Cover all applicable success, failure, boundary, permission, state-transition, persistence, cleanup, and regression branches without omissions.
- UI cases must also cover real interactions, standalone/embedded modes, navigation round trips, language/theme synchronization, responsive layouts, and style isolation.
- Scenarios must implement the `E2ESNNXxVerifier` lifecycle (`deploy/init/verifier`) and register in `util/constant.py`.
- **Every end-to-end test, including browser, federated UI, fixture-based, and focused diagnostic tests, must run through `use-cases/customer-growth-analysis-platform/runner.py`.**
- Never execute `sNN_xx.py` directly, use standalone Playwright/pytest scripts, or add alternative entry points to bypass the runner; Make entry points must ultimately invoke it.
- Use `runner.py --scenario <ids>` for focused verification; let the runner schedule the complete matrix. Never report a partial pass as a complete E2E pass.
- Use `BaseVerifier.step/execute/evidence_path/record_evidence`; the shared reporter owns archival, report generation, and evidence links.
- Follow `reports/00_summary.md`, `reports/round-XX/`, and `reports/round-XX/evidence/NN/`; do not create alternative output roots.
- Explicitly distinguish real-backend verification from API fixtures; never mock federation loading instead of importing and rendering actual remotes.

## Execution and Resource Constraints
- Monitor host CPU, memory, and I/O; investigate processes and Docker/K8s containers during anomalies. Intervene only in confirmed low-priority, resource-heavy tasks threatening host health.
- Local deployment must use the existing Colima `default` VM (`DOCKER_CONTEXT=colima`, Kubernetes context `colima`) with project namespace isolation; never create or start another VM. Remote CI uses its isolated native K3s.
- Check `target/` before every Rust build; run `cargo clean` first if it exceeds 20 GiB. Never remove formally named images.
- For GFW network failures, use `HTTPS_PROXY=http://127.0.0.1:8800`; pull new build images through `~/mirror-pull.sh`.
- Test secrets may be loaded by sourcing `~/.wl4gshrc.sec`; never read, print, or commit secret contents.
- Use standard Git commit prefixes such as `feat:`, `fix:`, `refactor:`, `docs:`, or `chore:`; never include `Co-Authored-By`.
