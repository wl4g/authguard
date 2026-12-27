# AuthGuard Docker Compose

Local single-node deployment: PostgreSQL, Redis Cluster, Jaeger, AuthN, AuthZ, Web,
and Envoy. Runtime settings and secrets use the same `AUTHGUARD__...` keys as Helm.

## 1. Prepare the local Secret file

```bash
cp deploy/docker/.env.example deploy/docker/.env && \
${EDITOR:-vi} deploy/docker/.env
```

Replace every active placeholder. [`config/authguard.yaml`](config/authguard.yaml)
extends the shared [`etc/authguard.yaml`](../../etc/authguard.yaml). It contains
Docker-specific settings and examples. Shared defaults and documentation live in
the base file. Compose mounts both files read-only. A replacement YAML selected
with `AUTHGUARD_CONFIG_FILE` can be self-contained or name its own base using
`extends`. Use an AuthGuard image built with support for layered YAML.

Prepare the separate AuthN/AuthZ env bundles referenced by
`AUTHGUARD_AUTHN_ENV_FILE` and `AUTHGUARD_AUTHZ_ENV_FILE`. Mount them read-only with
ownership that lets the image's non-root user read them; keep private bundles at `0600`.

## 2. Start

```bash
docker compose --env-file deploy/docker/.env \
  -f deploy/docker/docker-compose.yaml up -d
```

`make docker-up` is equivalent.

The example enables `postgresql,redis,jaeger,envoy` through `COMPOSE_PROFILES`.
AuthN, AuthZ and Web run independently of those profiles. To use existing
middleware, omit its profile and configure the corresponding connection:

| Profile | External connection |
| --- | --- |
| `postgresql` | `storage.postgres` in `config/authguard.yaml` or its `AUTHGUARD__STORAGE__POSTGRES__...` overrides |
| `redis` | `cache.redis` and its credentials in the same runtime configuration |
| `jaeger` | `AUTHGUARD_OTEL_ENDPOINT`, or `AUTHGUARD_OTEL_ENABLED=false` |
| `envoy` | An existing gateway configured with canonical JWT verification and AuthZ `ext_authz` |

Compose uses native Envoy; the Envoy Gateway controller belongs to Kubernetes.
Configure business routes in `config/envoy.yaml`. Image and configuration-file
overrides are declared beside their defaults in `docker-compose.yaml`.

The local Redis service creates a single-node development cluster, matching the
AuthGuard client protocol. Kubernetes uses the bundled multi-node Redis Cluster
Chart. Jaeger stores bounded traces in memory.


## 3. Use

- Same-origin Dashboard/Hosted Login/AuthN/AuthZ API and protected demonstrator: `https://localhost:8080`

Hosted Login is available at `https://localhost:8080/auth/login`; authenticated
credential enrollment is at `/auth/account/security`. For a real
application host, add its `backend-apps` entry to
[`config/authguard.yaml`](config/authguard.yaml) and route only
`GET /auth/login`, `GET /auth/register`, `GET /auth/activate`, `GET /auth/oidc/callback`,
`GET /auth/account/security`, `GET /auth/profile`, and `GET /auth/assets/*` to Web.
Rewrite `/auth/management/api/*` to `/api/*` on AuthZ. Route `/.well-known/*`
and the remaining `/auth/*` paths to AuthN. Keep the application's `/` and
`/api/*` routes in its own Gateway. Mount custom theme files read-only at
`/usr/share/nginx/html/assets/themes/custom` through a Compose override.

Envoy obtains AuthN's public key from `/auth/oidc/jwks`; no script,
init image, or private-key mount is required.

Choose public cookie names and bearer realms in
`authn.canonical.http_params` in `config/authguard.yaml`. When changing
`access_cookie`, set the same name in the Envoy JWT provider's
`from_cookies` list in `config/envoy.yaml` or its Compose override.

## 4. Inspect or stop

```bash
docker compose --env-file deploy/docker/.env \
  -f deploy/docker/docker-compose.yaml logs -f
docker compose --env-file deploy/docker/.env \
  -f deploy/docker/docker-compose.yaml down
```

The `/` catch-all enforces `jwt_authn → ext_authz`; it routes to Web only as a
small demonstrator upstream. Replace that upstream in
[`config/envoy.yaml`](config/envoy.yaml) for application integration.

The Customer Growth E2E includes this Compose file and merges test credentials,
SQL initialization data, builds, themes and temporary ports. It uses the same middleware
definitions as this stack.

Native OIDC user/workload configuration is documented in
[the protocol guide](../../docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md#native-oidc).

All application hops use server-authenticated TLS. Set `AUTHGUARD_TLS_DIR` to a directory
containing `gateway/`, `authn/`, `authz/` and `web/` identity directories before starting
Compose. Each contains `tls.crt`, `tls.key` and `ca.crt`. Use one issuing CA and independent
server keys. Gateway SANs cover the public route hostnames; backend SANs cover their Docker
Service DNS names. Protected business services follow the same pattern. Both the gateway and native product listeners require this
identity; Envoy verifies every upstream against `ca.crt` and its expected DNS SAN. A wrong CA
or hostname fails closed. This enables TLS on the gRPC ext_authz and scope listeners as well;
set `AUTHGUARD_GRPC_TLS=true` and `AUTHGUARD_GRPC_TLS_CA_FILE` in scope-token clients.
No client certificates are required. Internal, unrouted health/metrics also use TLS on separate ports.

The additional HTTP listener (localhost:8081 by default) only returns 308 redirects to
HTTPS on localhost:8080. It preserves the requested host/path/query and POST method; it
has no upstream routes or authentication filters. Configure `AUTHGUARD_GATEWAY_HTTP_BIND`
and `AUTHGUARD_GATEWAY_HTTP_PORT` when changing its published/internal port.
