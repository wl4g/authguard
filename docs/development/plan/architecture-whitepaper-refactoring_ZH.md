# AuthGuard 架构总览与白皮书重构计划

**状态** 待评审 · **审查日期** 2026-12-21

本计划记录 12 月 21 日的评审基线。当前文档已同步下游 SAML IdP 实现及其与上游 SAML SP 的角色区别。[SAML IdP 能力范围](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#native-saml) · [场景 07](../../../use-cases/customer-growth-analysis-platform/verifier/authn/standalone/s07_saml2_login.py)

架构文档要帮助开发者判断方案能否在自己的企业环境运行。读者应当能沿一条受保护请求追踪身份来源、接口权限判定、数据范围生成和业务执行，也能找到每个检查由谁负责、何时拒绝、哪些功能需要启用，以及哪些结论有可复现证据。

**范围** [中文文档首页的架构与验证](../../index_ZH.md#architecture) · [英文文档首页的架构与验证](../../index.md#architecture) · [中文白皮书](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md) · [英文白皮书](../../architecture/Authguard-AuthN-AuthZ-Whitepaper.md)

## 现状与整改

| 优先级 | 问题 | 整改方案 | 验收标准 |
| --- | --- | --- | --- |
| P0 | [摘要](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#abstract) 已写到 SQL 与对象操作，但很快进入集团 DSP、AD 准入与中间件。通用微服务价值与企业治理参考拓扑同时出现。 | 摘要先用客户增长的同表分权问题解释架构，再画出两段流程：身份进入统一 OAuth 2.0/OIDC 服务，业务请求经 Envoy/AuthZ/SDK 落实权限。单独说明独立模式和复用企业 IdP 的部署选择，再引入完整企业治理。 | 评估者能从开头找到一条完整链路和各接入模式。读者知道 Keycloak、企业 DSP 与单一厂商的审批系统都是可选来源或参考组件。 |
| P0 | [Scope 交付与执行规范](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md) 位于第 8 节。读者需跨拓扑、策略、SDK 多节，才能理解 API 获准与实际可访问行之间的联系。 | 在架构概览加一个完整请求的解说，从 URL 和操作映射到资源与策略，由 AuthZ 得到允许或拒绝以及有界 scope，再由 SDK 按映射约束实际查询与更新。用同一客户增长案例展示显式拒绝、查不到范围外数据和拒绝写入的结果，详细契约保留在白皮书。 | 能跟随请求说出网关、服务端 AuthZ、SDK 和业务数据执行点各自的输入与输出。读者能区分接口拒绝和范围内结果为空，并知道创建操作仍需业务校验。 |
| P0 | [调用责任矩阵](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#access-matrix) 涉及业务 API、直连数据库和云资源，但对应解释分布在多个章节。接入者也难集中核对默认拒绝、scope 校验、撤权及有效期。 | 在概览提供边界表，覆盖身份来源、用户与服务调用业务 API、接入 SDK 的 SQL 路径、直连存储和云 IAM。白皮书按运行时、管理面和原生资源责任解释默认拒绝、可信上下文交付、SDK 验证与有效期、策略和目录变更的生效范围。 | 接入者能指出在哪配置、在哪执行、怎样观察授权结果，以及既有令牌、scope TTL 和多副本条件如何影响撤权时效。任何完整覆盖或实时生效结论均有证据与适用前提。 |
| P0 | [协议章节](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#native-oidc) 将原生签发、联邦消费、凭据验证和账户绑定放在不同小节。入门读者容易将 SAML SP 当成下游签发能力，或把可选钱包当成默认登录方式。 | 添加一张协议角色表，区分下游 OAuth 2.0/OIDC 服务端与 SAML IdP、上游 SAML SP/OIDC/OAuth2-like/LDAP、密码与 TOTP/Passkey/可选钱包。另列用户与工作负载的签发方式，标出外部令牌交换的独立入口与原生 token endpoint 的协议边界。 | 矩阵、路由、SDK、安装说明和实际构建开关一致。分别标注 SAML SP、SAML IdP 的角色与启用条件。Web3 需显式启用，SCIM 接收范围以当前实现为准。 |
| P0 | [实现状态](../../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#reference-implementation) 仍以 2026-12-27 复核为题，企业资源申请及审批已在规范和用例指南另有描述。旧 [IAM 缺口计划](../draft/iam-implementation-gaps_ZH.md) 与现行白皮书的策略持久化模型也有表述差异。 | 按能力逐项复核当前代码、配置及用例，记录状态、所需开关、证据和限制。优先核对集团准入、SCIM 组投影、跨副本生效、控制面授权与资源申请/审批的覆盖交集。用案例 33 能证明的结果更新对应条目，保留证据尚未覆盖的设计要求。旧计划标明历史基线，链接到新的权威结论。 | 矩阵能分清已实现、需显式启用、部分覆盖和设计目标。架构目标用规范语气，当前行为可追溯到真实运行、fixture 或静态检查。日期仅随实际复核更新。 |
| P1 | 中英文白皮书同为正式参考。手动同步时，协议路径、标识符、图、R 编号及案例映射容易漂移。 | 保留两种语言版本和已有锚点。先确定共同信息结构及参考依据，再同步标题、状态、配置术语、关键 API 和证据。配套索引跳到对应语言的同一语义位置。 | `#access-matrix`、`#native-oidc`、`#reference-implementation`、`#test-cases` 等既有锚点仍可用。两种语言的义务级别、已有能力和限制等价。 |

## 建议的阅读层次

1. **架构概览** 用一个真实业务问题和两段调用流程解释价值。读者从此处进入身份协议、资源授权、企业部署或证据。
2. **规范主线** 按身份与协议、接口判定、数据范围执行、策略管理和原生资源责任读下去。完整逻辑图和物理图解释部署与信任边界，术语、协议字段和配置参考保留稳定锚点。
3. **实现状态** 用「能力｜条件｜当前行为｜依据｜尚未覆盖」呈现实际支持窗口。链接 [OIDC 场景 04](../../../use-cases/customer-growth-analysis-platform/verifier/authn/standalone/s04_oidc_login.py)、[API 和数据场景 31](../../../use-cases/customer-growth-analysis-platform/verifier/authz/s31_gateway_authorization.py) 与 [企业权限场景 33](../../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py) 时注明各自验证的边界。
4. **设计约束** 保留原生资源权限、策略生效、目录新鲜度、多副本以及未接入 SDK 的写入路径等说明。完整的企业治理仍由规范约束，产品页发布口径以可验证状态为依据。

## 实施 TODO

- [ ] 对照现有代码、示例数据和场景登记，复核能力状态与默认配置，尤其记录真实后端与 fixture 的区别。
- [x] 用同一个客户增长案例重写概览与摘要的阅读顺序，明确调用方、API 判定与行范围执行。
- [x] 补齐协议角色表和责任边界表，检查示例路由、术语及默认开关，引导读者访问唯一的技术契约来源。
- [ ] 核对企业治理和审批证据，按实际覆盖更新中英文实现状态和旧计划跳转。保留尚待验收的准入、撤权与多副本条件。
- [ ] 检查中英文锚点、引用和图的阅读顺序，以「请求在哪里被拒绝」「范围在哪里生效」「这个结论怎么验证」作为架构审查问题。

首次发现和动手接入的内容由[根 README 重构计划](readme-discoverability-refactoring_ZH.md)与[文档导航和接入计划](documentation-onboarding-refactoring_ZH.md)承接。
