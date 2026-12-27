# AuthGuard 根 README 重构计划

**状态** 待评审 · **审查日期** 2026-12-21

首页能力口径已随实现更新。下游 SAML 2.0 IdP 与上游 SAML SP 分开呈现，开源 IAM 对比收录 AuthGuard、Casdoor、Keycloak 和 authentik 的共同能力与授权执行差异。[当前 README](../../../README.md) · [对比页](../../advantages/IAM-Comparison_ZH.md)

首次打开仓库的开发者应当很快看懂三件事：AuthGuard 能接入哪些身份，权限能管到哪些 API 和数据行，去哪里看到实际效果。README 的主线选用现有客户增长案例，让读者先理解业务结果，再决定试用、接入或查看设计。

## 现状与整改

| 优先级 | 问题 | 整改方案 | 验收标准 |
| --- | --- | --- | --- |
| P0 | [README 开头](../../../README.md#authguard) 提到微服务认证与资源授权。最有差异的 Envoy、API policy 和 SQL scope 在普通功能列表里只有一行。 | 首段同时说清统一用户与工作负载身份、逐请求 API 授权，以及由业务 SDK 落实到 SQL 的数据范围。Rust 和组件名留在后续架构说明。 | 只看首段和案例摘要，就能说出网关准入与业务数据权限各解决什么问题。 |
| P0 | [协议功能列表](../../../README.md#features) 把签发协议、上游联邦、登录凭据放在一起。SAML SP、原生 OIDC 服务端和 Web3 可选条件容易被忽略。 | 用短表区分三种角色：对下游提供 OAuth 2.0/OIDC 与 SAML 2.0 IdP，向上游接入 OIDC、OAuth2-like、SAML 2.0 SP 和 LDAP，本地支持密码＋TOTP、Passkey 和可选 Web3 钱包。钱包明确列 EVM、Solana、Bitcoin，并标出 `web3` 启用条件。 | 评估者能直接判断下游如何接入、现有企业身份源如何复用、钱包是否需启用。SAML IdP 明确标注启用与 SP 注册条件，服务端 OAuth 2.0/OIDC 按实际授权流程呈现。 |
| P0 | [客户增长案例](../../../use-cases/customer-growth-analysis-platform/README.md) 主要经测试章节与底部链接触达。读者先看到测试框架和部署信息，接触不到权限的业务效果。 | 在功能表前放一张三行结果表。沿用同一客户增长 API 和同一业务表，展示两个已授权主体在同一个操作上看到不同记录，以及越权更新被拒绝、数据保持原样。将结果映射到现有用例的角色、记录和断言。 | 同一项权限结果能追溯到[授权场景 31](../../../use-cases/customer-growth-analysis-platform/verifier/authz/s31_gateway_authorization.py)。示意值和实际运行结果有明确标注。 |
| P0 | [README 架构段](../../../README.md#architecture) 直接给全量图，读者要同时理解目录同步、管理面、网关和中间件边界。 | 首页只画两条短链路，分别解释如何得到令牌，以及持令牌的请求如何受保护。保留现有完整逻辑图和物理图的链接。 | 图中可辨认 AuthN、Envoy、AuthZ 与业务服务各自的职责，且能看出 SQL 由业务服务执行。 |
| P0 | [接入示例](../../../README.md#protect-a-business-service) 把服务端端点写成 `/auth/authorize` 和 `/auth/token`。与[路由定义](../../../src/authn/src/router/standalone/oidc.rs)不一致。 | 将示例改为 `/auth/oidc/authorize` 和 `/auth/oidc/token`，并优先让标准客户端从 OIDC discovery 读取服务端地址。外部令牌交换仍作为独立接入路径说明。 | 首页示例、发现文档、架构白皮书和 SDK 指南使用相同的路径及协议角色。 |
| P1 | [Quick Start](../../../README.md#quick-start) 先列出多语言构建要求，成功标志是读取已启用登录方式的元数据。 | 把可复现试用放在开发环境之前。提供「看授权效果」「本地体验」「接入我的服务」三个入口，分别连接业务结果、体验指南、接入索引。保留构建、完整 E2E 和运行环境文档的现有入口。 | 每个入口都说明读者会得到什么。只有在用发行产物复跑成功后，才发布可复制的试用命令或耗时说明。 |

## 拟议首段和图

> AuthGuard gives users and workloads one way to authenticate to your microservices, then enforces which API actions they can take and which business records they can read or change. It can issue OAuth 2.0/OIDC tokens using your existing enterprise identity provider or its own login methods. Envoy and AuthGuard decide each protected API request, and the application SDK applies the authorized data scope to the query or write.

```mermaid
flowchart LR
    Login[用户登录或服务取令牌] --> AuthN[AuthN 统一身份与签发]
    AuthN --> Token[业务访问令牌]
    Token --> Gateway[Envoy 验证受保护请求]
    Gateway <-->|请求判定与资源范围| AuthZ[AuthZ]
    Gateway -->|允许的请求与范围| App[业务服务和 SDK]
    App -->|按范围执行查询或写入| Data[(业务数据)]
```

案例下面补一句接入边界。企业可以保留原有 IdP，按路由接入 AuthGuard。网关在受保护路由执行判定，业务服务用 SDK 约束实际数据操作。数据库账号、直连 SQL、消息系统和云资源继续使用各自的原生权限。

Casdoor 的做法可用来整理顺序。仓库首页让读者先看到产品和试用入口，官网比较页用短表回答决策问题。AuthGuard 的首页可采用同样的阅读节奏，把重点放到完全可复现的 API 与数据行授权上。核心对比项保留两边已有的授权能力，明确 AuthGuard 的差异是 Envoy、逐请求资源范围和业务 SDK 数据执行的联动。 [Casdoor README](https://github.com/casdoor/casdoor#readme) · [Casdoor 与 Keycloak 对比](https://www.casdoor.com/compare/keycloak)

## 实施 TODO

- [ ] 评审首段、首页三个入口及功能表，以已有实现为能力口径。
- [x] 从客户增长案例选出同一 API 的两次读取和一次拒绝写入，整理可审查的示例结果与证据入口。
- [x] 放入首页简图，补齐角色、实际 OIDC 路径和 Web3 可选说明。
- [ ] 重排试用、接入、部署、开发与验证入口，接入路径按[文档导航与接入计划](documentation-onboarding-refactoring_ZH.md)落地。
- [ ] 请未参与项目的开发者做一次 60 秒首读，记录能否复述产品定位、API 与行级权限差异，以及是否能找到对应试用或接入入口。依反馈收敛首屏内容。

涉及安全性、当前能力边界和版本证据的口径统一参照[白皮书重构计划](architecture-whitepaper-refactoring_ZH.md)。
