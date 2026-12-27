# AuthGuard SDKs

The SDKs consume AuthGuard's signed access context for scope enforcement and provide
an independent OIDC server workload token provider for outbound service calls. They do not
import an AuthN/AuthZ server implementation or interpret external IdP protocols.
Each SDK owns its protocol models, signature verification and scope compiler.
The Rust SDK has no path dependencies or imports from the service workspace.

## Protect one route

1. **Register the route and grant access.** Map the business host in `backend-apps`, enable Envoy external authorization on the route, and register a Policy with its HTTP method, action scope, and resource URN. Publish the corresponding Binding for a Principal or grant it through a role. [Helm configuration](../../deploy/helm/authguard/README.md#employee-resource-policy) · [Example Policy](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.policy.json) · [Example Binding](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.binding.yaml)
2. **Resolve the trusted context.** Bind the [inbound SDK adapter](#authorization) to the registered application ID. Map URN fields to the columns your application permits. [Python resource mapping](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-python/source/app/authorization/customer_growth_job_resource_filter.py)
3. **Apply the action-bound scope.** In the Python growth service, `current_scope_for_table(action, "jobs", mapping)` yields the predicate for the requested action. The repository combines it with business filters and binds the values for reads, updates, and deletes. For creates, validate the candidate's tenant, owner, and parent against the application rules and the authorized scope. [Python service](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-python/source/app/service/customer_growth_job_service.py) · [SQLAlchemy repository](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-python/source/app/repository/sqlalchemy_customer_growth_job_repository.py)

[Expected read and write results](../../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows) · [TLS identities and trust](../../deploy/helm/authguard/README.md#tls-identities-and-trust) · [Inspect a local deployment](../../deploy/docker/README.md#4-inspect-or-stop)

## SDK projects

All four SDKs are independent projects. Rust owns `src/sdk/rust/Cargo.toml` and
`Cargo.lock`, with explicit package/dependency/lint settings and its own workspace root.
The server workspace does not reference it. Run `cargo test --locked` inside `src/sdk/rust`, or
`make test-sdk-rust` from the repository root. The root Makefile orchestrates
the SDKs separately, just as it invokes Go, Python and Java builds/tests.

### Source layout

```text
src/sdk/
  golang/pkg/sdk/{authn,authz}/    SDK packages
  golang/tests/               Go unit tests
  python/sdk/{authn,authz}/
  python/tests/               Python unit tests
  rust/src/sdk/{authn,authz}/
  rust/tests/                 Rust integration tests
  java/src/main/java/com/wl4g/authguard/sdk/{authn,authz}/
  java/src/test/java/          standard Maven test layout
```

Authentication clients live in `authn`; access contexts, SQL filters and models live in `authz`:

| Language | Authentication entry | Authorization entry |
| --- | --- | --- |
| Go | `authn.AuthguardAuthnClient` (`authguard/sdk/golang/pkg/sdk/authn`) | `authz.AuthguardAuthzClient` (`authguard/sdk/golang/pkg/sdk/authz`) |
| Java | `com.wl4g.authguard.sdk.authn.AuthguardAuthnClient` | `com.wl4g.authguard.sdk.authz.AuthguardAuthzClient` |
| Python | `sdk.authn.AuthguardAuthnClient` | `sdk.authz.AuthguardAuthzClient` |
| Rust | `authguard_sdk_rust::sdk::authn::AuthguardAuthnClient` | `authguard_sdk_rust::sdk::authz::AuthguardAuthzClient` |

Java's Maven artifact remains `com.wl4g:authguard-sdk-java`.
`make test-go`, `make test-python`, `make test-java`, and `make test-sdk-rust` run
SDK/product unit tests. Use-case verifiers only call deployed APIs and databases.


## Workload authentication

`AuthguardAuthnClient.fromEnv()` (language equivalents below) creates the authentication
entry, matching `AuthguardAuthzClient.fromEnv()`. Call its instance feature methods to
select a component. Repeated default `forWorkloadIdentity()` calls reuse the same
`WorkloadIdentityClient` and token cache. The feature owns
workload signing, token acquisition and the memory cache. The feature implementation lives
in `authn/workloadidentity/` in all four languages. Related options, builders and
errors use the `WorkloadIdentity` prefix. All four languages read the same environment:

SDK token-provider options belong to `sdk.authn.*`. Use the product's
`AUTHGUARD__` prefix and `__` between configuration levels; underscores inside
leaf names such as `token_endpoint` remain single underscores. The SDK factories
read these SDK-owned options; AuthN/AuthZ server configuration continues to use
the existing recursive defaults/YAML/environment loader.

```text
AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT=https://<issuer>/auth/oidc/token
AUTHGUARD__SDK__AUTHN__CLIENT_ID=<registered-workload-client>
AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE=/run/secrets/workload-key.pem
AUTHGUARD__SDK__AUTHN__KEY_ID=<registered-public-key-id>
AUTHGUARD__SDK__AUTHN__SCOPE=api
AUTHGUARD__SDK__AUTHN__TLS_CA_FILE=/run/secrets/corporate-ca.pem   # optional; public roots remain trusted
```

The client signs a fresh RS256 assertion from the mounted PKCS#8 private key and uses
`client_credentials` with `client_id`, `client_assertion_type` and `client_assertion`.
Assertions bind `iss=sub=client_id`, `aud=TOKEN_ENDPOINT`, a one-use `jti`, and a 60s lifetime.
Register only the public RSA JWK with AuthN; no client secret or private key crosses the wire.
HTTPS is required, redirects are rejected, responses/timeouts are bounded, and errors never
include credentials or assertions. Explicit constructors allow loopback HTTP only for unit tests.

| Language | Construct once | Acquire | Invalidate after a 401 for token `used` |
| --- | --- | --- | --- |
| Rust | `AuthguardAuthnClient::from_env()?.for_workload_identity()` | `client.get_access_token().await?` | `client.invalidate_access_token(Some(&used)).await` |
| Go | `entry, err := authn.NewAuthguardAuthnClientFromEnv(); client, err := entry.ForWorkloadIdentity()` | `client.AccessToken(ctx)` | `client.InvalidateAccessToken(used)` |
| Java (JDBC/JPA) | `AuthguardAuthnClient.fromEnv().forWorkloadIdentity()` | `client.getAccessToken()` | `client.invalidateAccessToken(used)` |
| Python | `AuthguardAuthnClient.from_env().for_workload_identity()` | `client.get_access_token()` | `client.invalidate_access_token(used)` |

Python also supports `await client.async_get_access_token()`. Explicit configuration uses
Java `forWorkloadIdentity(builder)`, Go `ForWorkloadIdentity(options)`, Python
`for_workload_identity(**options)`, or Rust `for_workload_identity_with(options)` (Rust has
no method overloading). These are instance methods: explicit options create an independent
feature without replacing the default feature. `fromEnv()` / `from_env()` / Go
`NewAuthguardAuthnClientFromEnv()` return the total entry, not a feature client. Entry
instances never share token state globally.

The cache is private to the immutable endpoint/client/scope identity; it never enters
the authorization access-context cache. It caps `expires_in` at the configurable 600s
default, refreshes on demand `min(60s, TTL/10)` early, and merges concurrent refreshes.
A failed refresh clears old credentials and briefly coalesces failures for one second.
Private key files are reread at refresh. When the registered key ID changes, recreate the provider with the new ID as part of the workload configuration rollout.
Conditional invalidation cannot let a delayed 401 erase a newer token. A 403 does not
trigger reauthentication. Acquisition does not automatically retry or replay business requests.

Executable examples are ordinary SDK test functions: Go
`tests/authn/authn_test.go::TestAuthguardAuthnClientExample`, Java
`src/test/java/com/wl4g/authguard/sdk/authn/AuthnClientTest.java::testAuthguardAuthnClientExample`,
Python `tests/test_authn_client.py::test_authguard_authn_client_example`, and Rust
`tests/authn/authn_client.rs::test_authguard_authn_client_example`. Normal unit runs skip
these live-server examples. The unified runner's scenario 04 invokes them explicitly,
checks single-flight/cache/invalidation against the real token endpoint, and verifies
SQLite/PostgreSQL persistence through TLS Envoy. Scenario 24 runs all five growth service
profiles through their own SDK client into the protected notification API. Workload access
token `sub` is the canonical WORKLOAD Principal UUID; assertion `sub` is the registered
`client_id`. API invocation policy and user URN/SQL row policy remain separate decisions.

## Authorization

`AuthguardAuthzClient` configures trusted request-context resolution once and exposes
framework adapters and action-bound SQL scopes. Every language keeps the implementation
in `authz/{access,filter,model,util}` packages; business code uses the unified entry.


A business binds the entry to its own fixed application ID before creating an
inbound adapter: Java `AuthguardAuthzClient.fromEnv().forApplication("business-app")`,
Python `AuthguardAuthzClient.from_env().for_application("business-app")`,
Rust `AuthguardAuthzClient::from_env()?.for_application("business-app")?`, and
Go `entry.ForApplication("business-app")`. The returned adapter verifies the
internal JWT against that ID; deployment supplies only
`AUTHGUARD__SDK__AUTHZ__TOKEN_PUBLIC_KEY_BASE64`. The shared AuthGuard runtime
`backend-apps` registry uses the same application ID, owns its trusted hosts and
Hosted Login presentation, and is exposed by Helm as `authguard.backend-apps`.
Scope-only adapters without application selection remain usable for callers that
already enforce the internal JWT boundary outside the SDK.

| Language | Construct once | Framework adapter | Action-bound SQL scope |
| --- | --- | --- | --- |
| Rust | `AuthguardAuthzClient::from_env()?` | `client.for_http_filter()` | `AuthguardAuthzClient::scope_for_action(&access, action, &mapping)?` |
| Go | `authz.NewAuthguardAuthzClientFromEnv()` | `client.ForHTTPMiddleware()` | `client.CurrentScopeForAction(ctx, action, mapping)` |
| Java | `AuthguardAuthzClient.fromEnv()` | `client.forSpringInterceptor()` | `AuthguardAuthzClient.currentScopeForAction(action, mapping)` |
| Python | `AuthguardAuthzClient.from_env()` | `client.for_wsgi_middleware(app)` | `AuthguardAuthzClient.current_scope_for_action(action, mapping)` |

The factory requires `AUTHGUARD__AUTHZ__SCOPE_DELIVERY__DIRECT_CONTEXT_HMAC_KEY`
and enables opaque scope resolution when `AUTHGUARD_GRPC_TARGET` is configured.
`forAccessFilter` / `for_access_filter` expose the same request filter for custom frameworks.
Close Java/Go/Python clients or their owning adapters on application shutdown. Rust drops
its shared transports when their last owner is dropped. Rust async services use the explicit
request access value with `scope_for_action`, avoiding thread-local context across awaits.

Only SDK-compiled scope structure and application-owned column names enter SQL strings.
Bind scope parameters and all business values separately through JDBC/JPA parameters,
Go sqlx arguments, Rust sqlx binds, or SQLAlchemy driver parameters. Never interpolate
request values into SQL. Scenario 31 exercises malicious filter/create/update values through
TLS Envoy and all five stacks, verifies exact persisted values, and preserves row isolation.

## Observability

SDKs are libraries inside a business service, so they must not install a second
global OpenTelemetry SDK or exporter. They emit safe, bounded structured events
through the host application's telemetry stack:

- Rust uses `tracing`; the application's `tracing-opentelemetry` layer exports
  the events and their current trace context.
- Go authentication uses `slog`; authorization additionally exposes `util.ConfigureTelemetryObserver`.
- Python authentication uses `logging`; authorization additionally exposes `configure_telemetry_observer`.
- Java authentication uses `System.Logger`; authorization uses `IAuthguardLogger` and `configureTelemetryObserver`.

The observer callbacks receive event name, outcome/duration, resolver mode,
allow/deny expression counts, and SQL parameter count. Applications should map
the bounded event/outcome values to counters and `duration_ms` to a histogram.
Callbacks are isolated: observer failures never change fail-closed authorization
behavior. Tokens, HMAC keys, JWTs, SQL arguments, and raw resource URNs are not
logged or passed as metric labels.

Critical event families are consistent across SDKs:

| Flow | Start | Terminal |
|---|---|---|
| signed header resolution | `authguard.access_context.header.started` | `authguard.access_context.verify.succeeded/failed` |
| opaque gRPC resolution | `authguard.scope_token.grpc.started` | `authguard.scope_token.grpc.succeeded/failed` |
| access-context binding | `authguard.access_filter.started` | `authguard.access_filter.authenticated/rejected/unauthenticated` |
| URN expression to SQL WHERE | `authguard.sql_scope.compile.started` | `authguard.sql_scope.compile.succeeded/failed` |
| workload token refresh | — | `authguard.authn.token.succeeded/failed` |

AuthZ gRPC scope resolution uses `AUTHGUARD_GRPC_TLS=true`. For a private issuing CA,
mount its PEM bundle and set `AUTHGUARD_GRPC_TLS_CA_FILE`; hostname validation remains enabled.
