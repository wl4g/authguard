# AuthGuard

> - AuthGuard 是一个通用的身份认证与访问管理（IAM）平台，提供统一的认证与行级资源鉴权（基于 [RFC-8141](https://www.rfc-editor.org/info/rfc8141/) URNs）。
> - AuthN 服务将本地认证、联邦认证和 Workload 机器认证得到的身份归一为 Canonical Principal，并向客户端应用提供 OIDC 与 SAML 2.0 认证。Envoy Gateway 作为策略执行点（PEP），对每个受保护请求调用 AuthZ 服务，并执行 AuthZ 根据策略条件返回的授权判定。业务 SDK 将获准范围应用到 SQL 查询与写入。

[体验行级鉴权](use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows) · [快速开始](#快速开始) · [保护业务 API](#保护业务-api) · [开源 IAM 对比](docs/advantages/IAM-Comparison_ZH.md) · [English](README.md)

[![Build & Test](https://github.com/wl4g/authguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wl4g/authguard/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.99.1-000000?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)
[![OAuth 2.0](https://img.shields.io/badge/auth-OAuth%202.0-EB5424)](https://www.rfc-editor.org/rfc/rfc6749)
[![OpenID Connect](https://img.shields.io/badge/auth-OpenID%20Connect-F78C40?logo=openid)](https://openid.net/specs/openid-connect-core-1_0.html)
[![WebAuthn](https://img.shields.io/badge/auth-WebAuthn-2496ED)](https://www.w3.org/TR/webauthn-3/)
[![CAIP](https://img.shields.io/badge/wallet-CAIP%20%2F%20SIWX-6C5CE7)](https://standards.chainagnostic.org/CAIPs/caip-122)
[![Helm](https://img.shields.io/badge/deploy-Helm-0F1689?logo=helm)](https://helm.sh/)

## 架构

[![AuthGuard 请求架构，涵盖身份联邦、API 授权和 SQL 行级访问控制](docs/architecture/assets/authguard-authn-authz-overview.svg)](docs/architecture/assets/authguard-authn-authz-overview.svg)

- AuthZ 将可信主机、HTTP 方法和路径映射到操作与层级资源，例如 `urn:iam:default:crm:customer:stores/nyc/customers/123`；Policy 与 Binding 可以叠加来源 IP、时间窗口和已验证的身份声明等条件；业务 SDK 验证请求绑定的授权范围，并通过应用定义的列映射将允许与拒绝的范围编译为参数化 SQL 谓词。

[URN 语法（RFC 8141）](https://www.rfc-editor.org/rfc/rfc8141.html#section-2) · [资源策略](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#resource-policy) · [Scope 交付与执行](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#scope-enforcement)

- [架构与验证](docs/index_ZH.md#architecture)
    - [逻辑图](docs/architecture/assets/authguard-authn-authz-logical.jpg)
    - [物理调用图](docs/architecture/assets/authguard-authn-authz-architecture.jpg)

- [Real E2E Case · customer-growth-analysis-platform](use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)

## 核心能力

| 接入方式 | 支持范围 |
| --- | --- |
| **下游 OAuth 2.0/OIDC 服务端** | Discovery、用户 Authorization Code 与 S256 PKCE、已注册工作负载的 `client_credentials` 与 `private_key_jwt`. [`authn.standalone.oidc_server`](etc/authguard.yaml#L206) |
| **下游 SAML 2.0 IdP** | SP 发起的浏览器单点登录、IdP 元数据与签名断言。需启用 [`authn.standalone.saml2_server`](etc/authguard.yaml#L250) 并注册各 SP。 |
| **上游身份联邦** | 作为 OIDC/OAuth 2.0 客户端或 SAML 2.0 SP 接入企业 IdP，也可通过 LDAP 用户 bind 验证身份。已验证的身份映射到稳定的 Principal。 |
| **本地认证** | 密码、可选 TOTP、WebAuthn/Passkey，以及通过 `web3` 构建选项启用的 EVM、Solana、Bitcoin CAIP/SIWX 钱包登录 |

- **资源授权与审批。** 通过 Policy 和 Binding 直接授予资源或角色权限，支持显式拒绝、员工权限申请、限定范围的审批委派及限时授权。
- **身份生命周期。** 关联获准身份，从目录发现用户并预授权，接收受支持的 SCIM 用户与组数据。
- **应用集成。** 定制 Hosted Login，独立使用 Dashboard 或嵌入 React 页面，通过 Rust、Go、Java 和 Python SDK 执行数据范围。
- **部署与运维。** 支持 Docker Compose、Helm、PostgreSQL、SQLite、Redis、Prometheus 和 OpenTelemetry。

[协议和配置条件](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#identity-protocols)

## 快速开始

- 查看行级鉴权结果，并通过现有场景验证从网关到数据库的请求链路。[业务案例](use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)
- 用 Docker Compose 配置登录并验证一条受保护路由。指南包含凭据配置和环境清理。[本地体验](deploy/docker/README.md)
- 选择独立部署、共享 AuthGuard 实例或复用已有企业 IdP。[接入模式](docs/index_ZH.md#开始使用)

## 从源码开发与测试

### 环境要求

- 本地开发、CI 与容器使用固定版本的 Rust 1.99.1。启用可选的 `web3` 功能时，工作区最低支持 Rust 1.91。
- 完整测试矩阵需要 Node.js 22+、Go 1.24+、JDK 21 和 Python 3.12。
- 构建部署产物需要 Helm 3.17+ 和兼容 Docker 的构建工具。

### 构建与运行

```bash
git clone https://github.com/wl4g/authguard.git
cd authguard

# 构建后端、React UI 和各语言模块。
make build

# 按需启用 CAIP/SIWX 钱包验证及 Web3 依赖。
cargo build -p authguard-cmd --features web3

# AuthN 和 AuthZ 读取同一份配置文件。
./target/debug/authguard --config etc/authguard.yaml authn
./target/debug/authguard --config etc/authguard.yaml authz
```

客户端可访问公开元数据端点，只展示已启用的登录方式。

```bash
curl --cacert /etc/authguard/tls/ca.crt -fsS https://127.0.0.1:8082/.well-known/authn.json | jq
```

### 测试

```bash
# 检查自动选用的依赖镜像源。中国大陆网络环境使用阿里云，其他环境使用固定版本的官方镜像。
# 可用 IN_CN_GFW=true|false 手动覆盖。
make image-source

# 运行 Rust、React、SDK、业务用例和 Helm 检查。
make test

# 运行可清理的 Kubernetes 全量测试，覆盖基础设施、AuthN、AuthZ、SDK、Chromium UI、
# PostgreSQL、日志、指标和 Jaeger 证据。
HTTPS_PROXY=http://127.0.0.1:8800 make e2e-k8s

# 无 Kubernetes 时，使用原生 Envoy 运行等效的 Docker Compose 测试矩阵。
HTTPS_PROXY=http://127.0.0.1:8800 make e2e-docker
```

端到端验证由客户增长分析平台的 runner 统一调度。[示例应用与验证场景](use-cases/customer-growth-analysis-platform/README.md)

## 部署

### 发布产物

| 产物 | OCI 引用 | 用途 |
| --- | --- | --- |
| 服务镜像 | `ghcr.io/wl4g/authguard:<version>` | 提供 `authn`、`authz` 和 `api` 命令 |
| Web UI 镜像 | `ghcr.io/wl4g/authguard-web:<version>` | 静态 React Dashboard 与 Hosted Login |
| Helm Chart | `oci://ghcr.io/wl4g/authguard-charts:<version>` | 部署 Envoy Gateway、AuthGuard、Redis Cluster、PostgreSQL、Jaeger，以及路由和策略 |

CI 根据整个 PR 的改动选择检查。纯文档改动只走轻量规划，CI 和工程维护改动运行发布契约验证。产品或 E2E 套件改动使用带 `dirty-pr<PR>-<sha8>` 标签的镜像和版本为 `<chart-version>-dirty.pr<PR>.g<sha8>` 的 Chart，运行完整的 Kubernetes 与 Docker Compose 测试矩阵。

产品改动合并后，Release 将通过验证的镜像和 Chart 提升到同一 `MAJOR.MINOR.PATCH` 正式版本。多个影响本次产品改动的提交取最高升级级别，`fix` 及其他产品维护升 PATCH，`feat` 升 MINOR，`refactor` 或显式破坏性变更升 MAJOR。合并后的清理只处理该 PR 的临时产物，包括强制推送前的版本。`make release` 可手动构建、发布并校验拉取。

已合并的 PR 如尚未发布，可从 `main` 手动运行 [Release workflow](.github/workflows/release.yml) 并传入 `pr_number`。恢复发布要求对应的 CI Chart 产物仍保留。若已有更新的正式版本包含该 PR，流程会停止。

### 使用 Helm 安装

安装前分别准备 AuthN 和 AuthZ 的凭据文件。凭据示例及提供方选项见 Helm Chart 指南。[准备角色凭据](deploy/helm/authguard/README.md#2-initialise-credential-sources)

```bash
export AUTHGUARD_NAMESPACE=authguard
kubectl create namespace "$AUTHGUARD_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
for AUTHGUARD_COMPONENT in authn authz; do
  cp "deploy/helm/authguard/bootstrap/authguard-${AUTHGUARD_COMPONENT}.env.example" \
    "authguard-${AUTHGUARD_COMPONENT}.env"
done
# 填写各角色的凭据文件，再创建对应的 Kubernetes Secret。
for AUTHGUARD_COMPONENT in authn authz; do
  deploy/helm/authguard/bootstrap/secret-setup.sh \
    --component "$AUTHGUARD_COMPONENT" --env-file "$PWD/authguard-${AUTHGUARD_COMPONENT}.env" \
    kubernetes --namespace "$AUTHGUARD_NAMESPACE" | kubectl apply --server-side -f -
done
```

使用固定的 Chart 版本安装。

```bash
AUTHGUARD_VERSION=$(helm show chart oci://ghcr.io/wl4g/authguard-charts | awk '/^version:/ { print $2; exit }')
helm upgrade --install authguard oci://ghcr.io/wl4g/authguard-charts \
  --version "$AUTHGUARD_VERSION" \
  --namespace "$AUTHGUARD_NAMESPACE" \
  --set authguard.authn.image.repository=ghcr.io/wl4g/authguard \
  --set authguard.authz.image.repository=ghcr.io/wl4g/authguard \
  --set authguard.web.image.repository=ghcr.io/wl4g/authguard-web \
  --set secrets.kubernetes.authnSecretName=authguard-authn-secrets \
  --set secrets.kubernetes.authzSecretName=authguard-authz-secrets
```

单机环境可使用 Docker Compose，凭据同样按角色配置。[Docker Compose 部署](deploy/docker/README.md)

如只需要认证，可关闭 AuthZ 和 Envoy 外部授权。

```bash
AUTHGUARD_VERSION=$(helm show chart oci://ghcr.io/wl4g/authguard-charts | awk '/^version:/ { print $2; exit }')
helm upgrade --install authguard oci://ghcr.io/wl4g/authguard-charts \
  --version "$AUTHGUARD_VERSION" --namespace authguard --create-namespace \
  --set authguard.authz.enabled=false \
  --set envoy_gateway.ext_authz.enabled=false
```

[独立认证与完整授权的部署模式](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#specification)

### 配置与凭据

AuthN 和 AuthZ 挂载同一份 `authguard.authguard-config`。用 `--set-file authguard.authguard-config=authguard.yaml` 提供生产配置，嵌套值可通过 `AUTHGUARD__...` 环境变量覆盖。

运行时配置采用 snake_case。`server.authn` 和 `server.authz` 管理监听器。`authn` 下包含 `canonical`、`resign`、`standalone` 和 `federation`。`authz` 下包含 `principal_discovery`、`policy` 和 `scope_delivery`。证书和密钥通过各服务的角色凭据包提供，配置字段使用 `*_base64`。`${AG_<MODULE>_<DOMAIN>_...}` 占位符用于引用短环境变量名。

通过 `secrets.<provider>.authnSecretName` 与 `authzSecretName` 分别指定 AuthN 和 AuthZ Secret。[运行时配置](etc/authguard.yaml) · [Chart 配置与凭据初始化](deploy/helm/authguard/README.md)

## 管理与集成

### 主体预授权与策略管理

可用 Dashboard 或控制台管理 Principal 和资源策略。控制台在 AuthZ Pod 中使用该角色的配置运行，借助 Pod 的存储凭据直接调用进程内的管理处理器。AuthZ 还提供 `ext_auth_grpc_bind` 和 `scope_grpc_bind`。`--config` 或 `-c` 是指定配置文件的参数。

```bash
agctl() {
  kubectl exec -n <namespace> deploy/<authz-deployment> -- authguard --config /etc/authguard/authguard.yaml console "$@"
}

# 分配策略前先发现并物化联邦身份。
agctl discover --file principal-search.json
agctl materialize --file principal-materialization.json
agctl create action --file action.json
agctl create role --file role.json
agctl create role-binding --file role-binding.json

authguard console list principals
authguard console policy get
authguard console status
```

### 保护业务 API

1. 注册业务主机和路由，为需要保护的路由启用 Envoy 外部授权。[路由和策略配置](deploy/helm/authguard/README.md#employee-resource-policy)
2. 用 Policy 定义操作和资源 URN，再用 Binding 为 Principal 或角色授予权限。[Policy 示例](use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.policy.json) · [Binding 示例](use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.binding.yaml)
3. 在业务服务中验证上下文，将 SDK 生成的授权范围应用到查询和写入。创建记录时，应用还需验证租户、所有者和父资源。[SDK 接入](src/sdk/README.md#protect-one-route)

从 `/.well-known/openid-configuration` 发现 `/auth/oidc/authorize` 和 `/auth/oidc/token`。用户使用 Authorization Code 与 S256 PKCE。已注册的工作负载使用 `client_credentials` 和签名客户端断言。[原生 OIDC 配置与密钥轮换](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#native-oidc)

也可先绑定 WORKLOAD 身份，再交换企业 OAuth 2.0 令牌。

```bash
EXTERNAL_TOKEN=$(curl -fsS https://idp.example.com/oauth2/token \
  -u "${CLIENT_ID}:${CLIENT_SECRET}" \
  -d grant_type=client_credentials \
  -d audience=customer-growth-analysis-platform | jq -r .access_token)

WORKLOAD_TOKEN=$(curl -fsS \
  https://app.example.com/auth/oauth2/corporate-oidc/token-exchange \
  -H 'content-type: application/json' \
  -d "{\"subjectToken\":\"${EXTERNAL_TOKEN}\",\"kind\":\"WORKLOAD\"}" \
  | jq -r .accessToken)

curl -fsS https://jobs.example.com/api/v1/customer-growth/jobs \
  -H "Authorization: Bearer ${WORKLOAD_TOKEN}"
```

### Hosted Login

使用 Helm 集成指南配置应用主机和登录品牌，Web 指南包含本地开发与主题设置。接入 Chart、React 管理界面、OIDC 用户与工作负载身份或资源策略时，可参考仓库中的集成技能。[Helm 集成](deploy/helm/authguard/README.md#4-verify-and-configure) · [Web 指南](web/README.md) · [authguard-integrator 技能](.agents/skills/authguard-integrator/SKILL.md)

## 文档

- [中文文档索引](docs/index_ZH.md) · [English](docs/index.md)
- [AuthN/AuthZ 中文白皮书](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md) · [English](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper.md)
- [Helm 部署](deploy/helm/authguard/README.md) · [Docker Compose](deploy/docker/README.md)
- [SDK 集成](src/sdk/README.md)
- [客户增长分析平台参考应用](use-cases/customer-growth-analysis-platform/README.md)
- [协议参考](docs/architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#references)

## 许可证

AuthGuard 采用 [Apache License 2.0](LICENSE)。

## 联系方式

- [问题反馈](https://github.com/wl4g/authguard/issues)
- [提案与讨论](https://github.com/wl4g/authguard/discussions)
- [私密安全报告](https://github.com/wl4g/authguard/security/advisories/new)
- 邮件 <jameswong1376@gmail.com>

## 致谢

AuthGuard 使用以下开源项目与标准。

- [Envoy](https://www.envoyproxy.io/) · [Envoy Gateway](https://gateway.envoyproxy.io/)
- [Tokio](https://tokio.rs/) · [Axum](https://github.com/tokio-rs/axum)
- [webauthn-rs](https://github.com/kanidm/webauthn-rs) · [Chain Agnostic Standards Alliance](https://chainagnostic.org/)
- [Alloy](https://github.com/alloy-rs/alloy) · [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin)
- [SQLx](https://github.com/launchbadge/sqlx) · [Redis](https://redis.io/)
- [React](https://react.dev/) · [Vite](https://vite.dev/) · [Reown AppKit](https://docs.reown.com/appkit/overview)
- [OpenTelemetry](https://opentelemetry.io/) · [Prometheus](https://prometheus.io/)
