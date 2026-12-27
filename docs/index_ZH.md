# AuthGuard 文档

[项目首页](../README_ZH.md) · [English](index.md)

**AuthGuard 是一个通用的身份与访问管理（IAM）平台，提供统一的认证与行级的资源鉴权（RFC 8141 URN）。**

AuthN 服务将本地认证、联邦认证和 Workload 机器认证得到的身份归一为 Canonical Principal，并向客户端应用提供 OIDC 与 SAML 2.0 认证。Envoy Gateway 作为策略执行点（PEP），对每个受保护请求调用 AuthZ 服务，并执行 AuthZ 根据策略条件返回的授权判定。业务 SDK 将获准范围应用到 SQL 查询与写入。

## 开始使用

| 我想做什么 | 从这里开始 |
| --- | --- |
| 看同一个 API 如何为不同用户返回不同记录 | [案例:客户增长分析平台](../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows) |
| 本地体验登录和受保护路由 | [Docker Compose 指南](../deploy/docker/README.md) |
| 保护一条业务 API 和实际 SQL 查询 | [SDK 接入指南](../src/sdk/README.md#protect-one-route) |
| 继续使用已有的企业 IdP | [AuthGuard 身份协议](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#identity-protocols) |
| 部署或复用 AuthGuard 实例 | [Helm 部署与配置](../deploy/helm/authguard/README.md) |
| 对比开源 IAM 的认证和授权能力 | [开源 IAM 能力对比](advantages/IAM-Comparison_ZH.md) |

独立使用 AuthGuard 可为应用提供 OIDC 或 SAML 登录。部署 AuthZ、接入 Envoy 和业务 SDK 后，可进一步执行 API 与数据行级授权。两种接入都可以复用现有企业 IdP。[部署模式](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#specification)

<a id="architecture"></a>
## 架构与验证

1. **确认身份。** AuthN 将本地、联邦和工作负载身份归一为 Canonical Principal，为下游 OIDC 客户端签发令牌，为下游 SAML SP 签发签名断言。[身份协议](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#identity-protocols)
2. **判定接口权限。** Envoy Gateway 校验 JWT 并调用 AuthZ。AuthZ 将主机、方法和路径映射到操作与资源 URN，评估 Policy 和 Binding 的条件。Envoy 拦截被拒绝的请求。[资源策略](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#resource-policy)
3. **约束数据操作。** 业务 SDK 验证签名上下文或解析短期 scope token。应用将获准范围与业务过滤条件求交，并用于 SQL 查询与写入。获准的列表查询仍可能返回空集合。[Scope 执行](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#scope-enforcement)

直连数据库、消息中间件和云资源时，由目标平台执行原生凭据校验和资源权限。[责任矩阵](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#access-matrix)

[逻辑图](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#logical-view) · [物理调用图](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#physical-view) · [实现状态](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#reference-implementation) · [符合性用例](architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#test-cases)

面向 Agent 暴露业务 API 时，可查看生成 MCP Server 的能力图及原生、虚拟工具规范。[MCPFather](https://github.com/flowgent-labs/mcpfather#readme)

## 开发计划与历史

- [README 发现体验](development/plan/readme-discoverability-refactoring_ZH.md) · [文档导航与接入](development/plan/documentation-onboarding-refactoring_ZH.md) · [架构文档](development/plan/architecture-whitepaper-refactoring_ZH.md)
- [IAM 缺口历史评审](development/draft/iam-implementation-gaps_ZH.md) · [Envoy 集成](development/draft/envoy-gateway-integration-implementation-plan_ZH.md) · [请求访问生命周期](development/draft/request-access-lifecycle-implementation-plan_ZH.md)
- [IAM 设计讨论](development/draft/iam-design-discussion-summary_ZH.md) · [授权模型早期决策稿](development/draft/iam-authorization-rationale-draft_ZH.md)
