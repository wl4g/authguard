# AuthGuard workload SDK boundary

The SDKs consume AuthGuard's signed access context for scope enforcement and provide
an independent OIDC server workload token provider for outbound service calls. They do not
import an AuthN/AuthZ server implementation or interpret external IdP protocols.
The Rust SDK depends on `authguard-common` for the
wire model and generated scope-resolution client; it does not depend on
`authguard-authz`.

All four SDKs are independent projects. Rust owns `src/sdk/rust/Cargo.toml` and
`Cargo.lock`, with explicit package/dependency/lint settings; it is excluded from
the service workspace. Run `cargo test --locked` inside `src/sdk/rust`, or
`make test-sdk-rust` from the repository root. The root Makefile orchestrates
the SDKs separately, just as it invokes Go, Python and Java builds/tests.

## Source layout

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

| Language | Authentication entry | Authorization packages |
| --- | --- | --- |
| Go | `authn.AuthnClient` (`authguard/sdk/golang/pkg/sdk/authn`) | `authguard/sdk/golang/pkg/sdk/authz/{access,filter,model,util}` |
| Java | `com.wl4g.authguard.sdk.authn.AuthnClient` | `com.wl4g.authguard.sdk.authz.{access,filter,model,util}` |
| Python | `sdk.authn.AuthnClient` | `sdk.authz.{access,filter,model,util}` |
| Rust | `authguard_sdk_rust::sdk::authn::AuthnClient` | `authguard_sdk_rust::sdk::authz` |

Java's Maven artifact remains `com.wl4g:authguard-sdk-java`.
`make test-go`, `make test-python`, `make test-java`, and `make test-sdk-rust` run
SDK/product unit tests. Use-case verifiers only call deployed APIs and databases.

## Workload authentication

Reuse one `AuthnClient` per configured identity. Its `WorkloadIdentityClient` feature owns
workload signing, token acquisition and the memory cache. Related options, builders and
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
| Rust | `AuthnClient::from_env()?` | `client.workload_identity.get_access_token().await?` | `client.workload_identity.invalidate_access_token(Some(&used)).await` |
| Go | `authn.NewAuthnClientFromEnv()` | `client.WorkloadIdentity.AccessToken(ctx)` | `client.WorkloadIdentity.InvalidateAccessToken(used)` |
| Java (JDBC/JPA) | `AuthnClient.fromEnvironment()` | `client.workloadIdentity().getAccessToken()` | `client.workloadIdentity().invalidateAccessToken(used)` |
| Python | `AuthnClient.from_env()` | `client.workload_identity.get_access_token()` | `client.workload_identity.invalidate_access_token(used)` |

Python also supports `await client.workload_identity.async_get_access_token()`. Programmatic
configuration constructs a `WorkloadIdentityClient` with its language's options/builder,
then passes that feature to the `AuthnClient` constructor.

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
SQLite/PostgreSQL persistence through TLS Envoy. Scenario 23 runs all five growth service
profiles through their own SDK client into the protected notification API. Workload access
token `sub` is the canonical WORKLOAD Principal UUID; assertion `sub` is the registered
`client_id`. API invocation policy and user URN/SQL row policy remain separate decisions.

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

