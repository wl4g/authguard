# AuthGuard 统一认证与资源级鉴权设计规范

| 元数据 | 内容 |
|---|---|
| 状态 | Initial |
| 版本 | 1.0 |
| 更新日期 | 2026-12-27 |
| 类型 | Architecture / Interface Specification |
| 范围 | AuthGuard AuthN、AuthZ、Envoy 集成与业务 SDK 边界 |
| 对照版本 | [English](Authguard-AuthN-AuthZ-Whitepaper.md) |

目录：[Abstract](#abstract) · [Motivation](#motivation) · [Specification](#specification) · [Rationale](#rationale) · [Backwards Compatibility](#backwards-compatibility) · [Reference Implementation](#reference-implementation) · [Security Considerations](#security-considerations) · [Test Cases](#test-cases) · [References](#references)

<a id="abstract"></a>
## Abstract（摘要）

AuthGuard 是一个通用的身份与访问管理（IAM）平台，提供统一的认证与行级的资源鉴权（RFC 8141 URN）。

AuthN 服务将本地认证、联邦认证和 Workload 机器认证得到的身份归一为 Canonical Principal，并向客户端应用提供 OIDC 与 SAML 2.0 认证。Envoy Gateway 作为策略执行点（PEP），对每个受保护请求调用 AuthZ 服务（PDP），并执行 AuthZ 根据策略条件返回的授权判定。业务 SDK 将获准范围应用到 SQL 查询与写入。[请求链路与执行责任](../index_ZH.md#architecture)

在客户增长示例中，读者和编辑者访问同一个任务 API，却从 PostgreSQL 的同一张表看到不同记录。编辑者的读取范围排除了 VIP 审计任务，读者尝试更新任务时收到 HTTP 403，记录保持原样。[参考案例](../../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)

AuthN 可独立提供登录，也可复用企业 IdP。企业参考设计将账号权威与中央准入保留在集团身份系统。直连数据库、消息系统和云资源使用目标平台的原生策略。

<a id="motivation"></a>
## Motivation（动机）

以一家全球级大型科技公司为例，新平台既服务大量 2C 用户，也供门店、运营和客户服务等 2B 人员使用。平台包含业务微服务及数据库、消息、计算和存储中间件。用户账号和 workload SA 由集团 DSP 统一管理，员工通过企业服务与资产管理平台申请 LDAP/AD 中的登录和模块开通权限。

集团的 Central AD/LDAP 服务于多条不同的业务线，不适合承载按不同业务员工账户访问不同模块的 **API 级功能权限** 和 **Rows 级数据权限**这种细粒度控制。这些权限由部门在业务平台 UI 中维护，受集团准入约束，并在线发布到 AuthGuard。2C 通常只需 Owner 规则；2B 则需按不同岗位职级划分功能和数据权限，且两者都需按具体资源过滤，不仅只是控制页面或 HTTP URL。

同一个 SA 有两条不同的访问链路：调用业务 API 时，和用户一样经过 AuthGuard；访问数据库、Kafka topic 或 bucket/object prefix 时，由产品原生机制认证鉴权。后者的授权通常随服务部署、迁移和下线调整，适合 DBA 工单或 Git 审阅后履约。账号由谁管理、请求由谁校验、权限在哪里配置，需要分别确定。

2C 与 2B 分别部署 DSP、LDAP/AD 和 AuthGuard，隔离身份信任、数据与运行容量。业务请求在域内完成判定，不逐次访问集团审批或目录系统。

<a id="specification"></a>
## Specification（规范）

### 1. 规范用语与适用模式

大写 MUST、MUST NOT、SHOULD、SHOULD NOT、MAY 使用 [BCP 14](https://www.rfc-editor.org/rfc/rfc8174.html) 定义的要求等级。代码标识、URI 和枚举值在两个语言版本中保持一致。

| 模式 | 身份与凭据权威 | 授权责任 |
|---|---|---|
| Standalone / 通用互联网模式 | 显式启用的 AuthGuard 本地凭据、外部 Provider 或钱包 | 业务自身 owner 检查，或完整 AuthZ 模型 |
| Enterprise delegated / 本文企业场景 | DSP 与获准的企业认证接口；本地 Principal 是投影 | 集团粗粒度准入上限 AND 部门细粒度策略 |

模式定义接入与治理边界，当前没有对应的 `profile:` 配置开关。通用模式支持 standalone；发行配置中的 standalone 和 wallet 均需显式启用。

企业模式 MUST 禁止独立创建或使用未经集团认可的本地账号、登录凭据或替代认证路径。AuthGuard 可以为已经由集团验证的账号创建内部 canonical Principal 投影，但不得因此成为第二套账号权威。通用模式下的账号关联与企业账号治理需要分别配置和验收。

### 2. 角色与信任边界

<a id="terminology"></a>
| 术语 | 全称 | 含义 |
|---|---|---|
| AuthN / AuthZ | Authentication / Authorization | 认证身份 / 判定资源权限 |
| PEP | Policy Enforcement Point | 执行允许/拒绝；本系统包括 Envoy 和业务资源入口 |
| PDP | Policy Decision Point | 计算策略结果；AuthZ 判定接口与范围，SDK 求值数据范围 |
| PAP | Policy Administration Point | 管理策略的 API/UI |
| JIT | Just-in-Time provisioning | 首次验证 USER 登录时创建一个全新的独立本地 Principal 与 identity binding |
| SCIM | System for Cross-domain Identity Management | 同步用户、组及生命周期变化 |
| SSO / IdP | Single Sign-On / Identity Provider | 单点登录 / 身份提供方 |

<a id="access-matrix"></a>
#### 2.1 接入责任矩阵

2C/2B 是业务域，USER/WORKLOAD 是调用主体，业务 API/原生资源是访问目标。三个维度分别处理；下表的 workload 规则在两个域分别适用。实现状态见 [Reference Implementation](#reference-implementation)。

| 调用主体 | 访问目标 | 认证（AuthN） | 鉴权（AuthZ） | 授权管理 |
|---|---|---|---|---|
| 2C 用户 | 业务 API | 经 AuthGuard 接入集团 DSP | AuthGuard 必经；业务执行 owner/tenant 范围 | 集团注册/准入规则、业务规则 |
| 2B 用户 | 业务 API | 经 AuthGuard 接入 DSP/获准的 LDAP 登录 | AuthGuard 必经；集团模块准入 ∩ 部门功能/资源权限 | 企业审批平台/AD 管粗权限，业务 UI 管细权限 |
| Workload SA | 业务 API | AuthGuard 验证/转换 DSP 机器令牌 | AuthGuard 必经；校验该 SA 的 action/resource 范围 | 业务 UI / AuthZ 管理 API |
| Workload SA | 自建数据库、Kafka、存储等原生资源 | 产品原生认证；AuthGuard 不参与 | DB grants、broker ACL 等；AuthGuard 不参与 | 工单 → DBA / 平台团队 |
| Workload SA | 云托管数据库、bucket/object 等原生资源 | 云身份联邦/产品凭据；AuthGuard 不参与 | 云 IAM / 产品原生策略；AuthGuard 不参与 | `workload-iam-sot` PR → Terraform |

**是否接入 AuthGuard 由访问目标决定，不能按“用户接入、SA 排除”划分。** 仅访问原生资源的 SA 无需建立 AuthGuard Principal；访问业务 API 的 USER 和 WORKLOAD 都需要 canonical 身份与逐请求授权。两类身份分别建模，GROUP 仅用于授权归组。

#### 2.2 服务角色

<a id="enterprise-governance"></a>
企业服务与资产管理（ITSM/ITAM）平台在此负责集中记录资产、受理 LDAP/AD 权限申请与审批。例如 [ServiceNow](https://www.servicenow.com/products/itsm.html)、[Atlassian Jira Service Management](https://www.atlassian.com/software/jira/service-management/features/asset-and-configuration-management)、[Freshworks Freshservice](https://www.freshworks.com/freshservice/) 和 [ManageEngine ServiceDesk Plus](https://www.manageengine.com/products/service-desk/)。这些名称仅作角色示例；具体目录集成由企业配置，获批变更经履约连接器写入 LDAP/AD，AuthGuard 不依赖某一厂商产品。

| 角色 | 示例 | 职责与边界 |
|---|---|---|
| 请求者 | 浏览器、人类用户、Kubernetes workload/SA | 提交证明或 canonical JWT；不能自报受信身份、组或授权范围 |
| 上游 AuthN Provider / SSO | 企业 DSP、Keycloak OIDC、Entra、Okta；通用模式下的 GitHub/WeChat | 证明稳定外部身份；实际协议决定使用 OIDC、OAuth2-like 或自定义 Adapter |
| 企业身份目录 | LDAP/AD、Keycloak Admin API、DSP 目录 API | 提供用户、工作负载、组、状态与经批准的粗粒度权限事实；查询接口不是登录协议 |
| 审批与履约系统 | ITSM/ITAM 平台、工单/DBA、`workload-iam-sot`/Terraform、同步代理 | 分别管理集团准入、原生资源授权与目录同步；不参与逐请求判定 |
| AuthN authority / token issuer | `authguard-authn` | 协议验证、身份规范化、账号绑定、canonical JWT 签发；不代理业务请求 |
| 入口 PEP | Envoy Gateway | TLS、路由、canonical JWT 验证、`ext_authz`、移除伪造上下文 |
| API/资源策略 PDP | `authguard-authz` | 根据本地 canonical 身份/准入投影与策略判定，返回 ALLOW/DENY 和 bounded scope |
| 策略管理面 / PAP | AuthZ 产品 API、Dashboard、console | 管理域内 Action/Role/RoleBinding 与来源映射；企业模式下不得突破集团权限上限 |
| 资源范围 PDP | AuthGuard SDK | 验证并细化已签发的 scope，生成有界 SQL/对象谓词；不能扩大上游授权范围 |
| 资源 PEP | 业务服务执行点 | 将 SDK 谓词和守卫应用到实际 SQL/对象操作 |
| 原生资源 PEP | 数据库、broker、云资源服务及其 IAM | 执行 DB grants、topic ACL、bucket/prefix 权限等原生规则 |

产品名称不决定角色。同一 Keycloak 可以提供 SSO、联邦 LDAP/AD 查询与自己的 [Authorization Services](https://www.keycloak.org/docs/latest/authorization_services/index.html)；本架构分别接入前两种接口，API/资源策略 PDP 仍为 AuthGuard AuthZ，不隐式调用 Keycloak 的 PDP。LDAP 中的角色属性也不等于已经存在 AuthGuard RoleBinding。

Keycloak 是可选的上游组件。选用 Keycloak 的部署需自行提供实例并配置对应的 SSO 或目录接入端点。

OAuth2 **authorization server** 是令牌协议角色；AuthGuard **resource PDP** 是业务资源判定角色。DSP 是企业平台名称，不是协议，也不是 AuthN 与 AuthZ 之间必须增加的一跳。

### 3. 总体拓扑与调用阶段

先看逻辑图中的职责与主调用，再用物理图追踪接口、数据类型及后台同步。两图沿用 1–14 的调用编号。所有调用编号（包括 6a–6d 可选分支）统一使用圆圈；逻辑图中范围或逗号分隔的编号表示相关物理调用的合并。

三色图例统一为 **AuthGuard Control (gateway enforcement & SDK scope decisions)**、**AuthGuard Related External Interaction (corporate central auth source)** 和 **Outside AuthGuard (independent native control)**。业务宿主属于交互方，其内嵌 SDK 单独标为 AuthGuard 资源范围判定组件；原生中间件的认证鉴权不与 AuthN/AuthZ 集成。

<a id="logical-view"></a>
#### 3.1 逻辑概览

![AuthGuard 逻辑概览](assets/authguard-authn-authz-logical.jpg)

逻辑图归纳认证、接口决策、数据范围执行与集团同步；State 合并表示 IAM DB/Redis 的职责，不表示它们部署在同一进程。

<a id="physical-view"></a>
#### 3.2 物理调用

![AuthGuard 物理调用图](assets/authguard-authn-authz-architecture.jpg)

JPG 用于文档展示；同目录 SVG 仅保留为可编辑源文件。

物理图每种组件只画一次，多副本省略。AuthN 与 AuthZ 均为 stateless Pod，持久化/共享瞬态状态外置到 IAM DB 与 Redis；AuthZ 管理 API 和 PDP 是同一组件的不同接口。连线分别标识凭据读取、JIT、预授权物化、角色绑定、状态读取及 SCIM 写入。实线/虚线/点线表示运行时/管理/状态访问。2C、2B 独立部署；第 14 步是后台集团权限事实同步。

#### 3.3 编号调用说明

| 步骤 | 调用与结果 |
|---|---|
| 1 部署 | 初始化 Gateway、AuthN、AuthZ、Web、IAM DB 与 Redis，配置 issuer、签名密钥、Provider 和路由；standalone 密码登录还需先注册凭据。 |
| 2 Discover | 管理员经受控管理入口调用 `POST /api/v1/principal-discovery/search`，AuthZ 联机查询 LDAP、DSP 目录或 Keycloak Admin API，返回候选；查询不写库。 |
| 3 Materialize | 管理员选中候选并调用 `POST /api/v1/principal-discovery/materialize`；服务端重新解析来源，在本地 IAM DB 保存 canonical Principal 与 identity binding。 |
| 4 预授权 | 通过策略 API 配置 Action、Role、RoleBinding，并持久化/发布策略；绑定引用第 3 步的 canonical ID。跨副本发布仍有 R3 差距。 |
| 5 登录入口 | USER 经 Hosted Login/认证 API，WORKLOAD 经原生 client_credentials 或外部 token-exchange；Gateway 将认证请求路由到 AuthN。登录 UI 由 Web 提供，此阶段不调用业务 `ext_authz`。 |
| 6 验证证明 | 按配置选择一种协议：本地凭据查询/验签、LDAP 用户 bind、OIDC/OAuth2-like 协议，或 DSP 机器令牌 introspection。图中的 6a–6d 是可选分支。 |
| 7 解析 / JIT | 所有成功认证都解析本地 identity binding：存在则复用 Principal，不存在则为未绑定的 USER 身份原子 JIT 创建一个新的独立 Principal。绝不按 email 关联。JIT 不授予资源权限。 |
| 8 返回 JWT | AuthN 签发 `sub=principal_id` 的统一 JWT，经 Gateway 返回客户端，使用 cookie 或 bearer。上游 ID Token/access token 不直接交给 AuthZ。 |
| 9 业务入口校验 | 每次受保护 API 请求携带统一 JWT；Gateway 校验签名、issuer、audience 和有效期。此时不重新登录 AuthN/IdP。 |
| 10 Check | Gateway 调用 AuthZ `ext_authz`。AuthZ 读取本地 Principal 状态与策略，把请求映射到 Action/URN 并判定。 |
| 11 执行判定 | AuthZ 返回允许/拒绝，允许时附带有界 scope；Gateway 拒绝则终止，允许则装入受信上下文。 |
| 12 转发业务请求 | Gateway 把业务 HTTP 请求直接交给微服务；AuthZ 不接收或代理 CUD 业务流量。 |
| 13 数据约束 | 业务 SDK 验证 scope，将 URN 范围转换为 SQL/对象谓词。R 过滤读取范围，U/D 限制受影响行，C 验证新对象 owner/tenant/parent；opaque scope 才经 gRPC 向 AuthZ 解析。 |
| 14 集团策略变更同步 | 集团 LDAP/DSP 的离职、禁用或组/项目归属变化，由原生 SCIM client 或同步代理读取事件/对账，经 SCIM Users/Groups 写入 AuthZ 的本地投影。落库后新 Check 使用本地状态；组/准入事实参与判定仍有 R1/R2 差距。 |

**当前实现对受保护的 R 和 CUD 都执行接口级 `ext_authz`，不是仅检查 CUD。** R 的行范围及 CUD 的目标/行约束仍需业务 SDK/处理器落实，URL 放行不能替代它们。接口契约见 [Gateway 策略](../../deploy/helm/authguard/templates/gateway/security-policy.yaml)、[AuthZ Check](../../src/authz/src/handler/authorization.rs#L751) 与 [SQL scope 编译](../../src/sdk/rust/src/sdk/authz/model/sql.rs#L87)。

本地密码校验只使用本地 credential 数据；LDAP 校验需要目录查询和用户 bind；OIDC 验证 ID Token 并可查询 UserInfo，OAuth2-like 按实际 token/identity 契约取稳定身份。无论来源如何，第 7 步都要回到 AuthGuard 身份投影。登录依赖所选上游的可用性；已认证业务请求与目录同步分属不同路径。

### 4. 身份模型与账号绑定

```text
protocol proof -> AuthenticationResult(ExternalIdentity, amr, acr, authenticated_at)
               -> identity binding / Account Linking
               -> canonical Principal -> AuthGuard JWT(sub = principal_id)
```

`ExternalIdentity` 的唯一键 MUST 是 `(provider, issuer, subject)`。AuthGuard 生成不可变的 UUIDv7 `principal_id`，角色与权限始终引用它。Principal 类别为 `USER`、`WORKLOAD` 或 `GROUP`，可绑定多个外部身份和认证凭据。来源标签记录身份出处，目录发现类型与登录协议无需一一对应。

| 来源 | 来源范围内的稳定唯一标识 | 不适合充当永久身份键的属性 |
|---|---|---|
| LDAP / OpenLDAP | 目录分配的 `entryUUID`（RFC 4530） | DN、`uid`、工号、email |
| Microsoft Active Directory | 目录分配的 `objectGUID`；厂商 `objectUUID` 必须有不可变语义保证 | UPN、DN、`sAMAccountName`、工号 |
| Keycloak Admin API | Realm 范围 + 用户/组资源 `id` | 用户名、email、显示名称 |
| SCIM | 服务提供方范围 + 资源 `id`；`externalId` 是客户端范围内的关联值 | email、`userName`、没有来源范围的 `externalId` |
| OIDC | 已验证的 `(iss, sub)`，展示可写为 `iss:sub`；存储保留元组或无歧义编码 | email、`preferred_username`、原始 access token |
| SAML 2.0 | 可信 IdP entity ID + 带作用域的 persistent NameID | transient NameID、没有稳定性保证的 email 格式 NameID |
| OAuth2 / 自研 IdP | 提供方范围 + 有稳定性约定的用户/对象 ID | 显示名称、email、临时会话/token ID |
| Workload / Group | 权威来源范围内的服务主体/client 或组对象 ID | 人员 email、可变组名 |

所有来源最终映射到同一个内部 `principal_id`，外部标识不替代主键。email、工号属于可变账号属性；企业关联规则必须明确权威系统/组织范围，并由外部系统担保唯一性和生命周期语义。参考 [LDAP UUID](https://www.rfc-editor.org/rfc/rfc4530)、[SCIM 资源标识](https://www.rfc-editor.org/rfc/rfc7643#section-3.1) 和 [OIDC 标识稳定性](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)。

Authguard 绝不按 email 关联账号。首次登录时，已验证的 USER 身份会以 `(provider, issuer, subject)` 为唯一键 JIT 创建为一个全新的独立本地 Principal；email 仅作为未经验证的资料属性，绝不用于合并或接管已有账号。后续登录复用同一稳定 binding。由于键按 provider 隔离，同一 email 经不同 provider/issuer 出现时会形成相互独立的主账号，直到用户或管理员显式合并。身份合并只能通过可证明控制权的显式流程：

- **管理员预绑定**（principal discovery）：管理员按 email/标识搜索已配置的可信集团 central federation providers，将选中的 `(provider, issuer, subject)` 绑定到已存在的本地主账号（standalone password+TOTP+email）或预分配的 canonical ID。适合所有平台都必须走集团 central LDAP/DSP/OIDC SSO 的内部部署，也可在首次登录前预置。
- **用户自助关联**（Profile → Account and Security）：已登录用户选择绑定方式。OAuth2-like/OIDC/SAML 跳转返回已验证的 `userinfo`/`openid`；LDAP 弹窗将 username/password 透传为目录 user-bind；mobile 方式校验有限流的短信 OTP。只有提供方确认控制权后，AuthN 才写入 binding。重复同一证明幂等；已属于未认领 JIT 账号的身份会合并到当前账号，但已被本地认领的账号绝不被接管。两种路径均写入结构化审计事件。

`authn.canonical.account_linking.support_providers` 只列出哪些已配置 federation provider 作为绑定选项出现（`ldap`、`oidc`、`saml2`、`oauth2:<provider>`），本身绝不启用登录、也不创建账号。显式关联不授予任何权限。Account and Security 页面会显示非强制的“完善资料”提示，说明首次登录的方式/标识已成为主账号，并提示不同方式的相同 email 在显式绑定前彼此独立。

<a id="identity-lifecycle"></a>
#### 4.1 JIT 建号、显式关联与后续同步

| 时点 | 入口 | 本地处理 |
|---|---|---|
| 登录 | AuthN 验证 LDAP/OIDC 等身份证明 | 按 `(provider, issuer, subject)` 查找；存在则复用 Principal，不存在则原子 JIT 创建一个新的 active USER Principal 及其 binding。绝不按 email 关联。登录不授予资源权限。 |
| 登录前预绑定 | 管理员在 UI 中经 AuthZ 管理 API 搜索 LDAP、DSP 目录或 Keycloak Admin 等接口 | 服务端重新解析候选并物化为本地 Principal + binding，再配置 Role/RoleBinding。使用新预分配或已存在的 canonical ID；不要求用户已经登录。首次登录按同一 binding 复用预授权主体。 |
| 用户自助关联 | 已登录用户证明对 OAuth2-like/OIDC/SAML、LDAP 或 mobile 身份的控制权 | OAuth 跳转、目录 user-bind 或短信 OTP 任一成功后才绑定到当前 Principal，并受全局唯一约束限制。 |
| 后续生命周期变化 | 集团 LDAP/DSP 变更，经原生 SCIM client 或独立代理读取事件/对账并 push Users/Groups | 按稳定标识更新用户状态、组和准入事实的本地投影，供授权使用；生效时效受成员关系实现、版本传播与 TTL 约束。 |

LDAP/AD、DSP、Keycloak 在这里暴露的是受控目录接口，而非浏览器 token。AuthN 与 AuthZ 默认使用同一逻辑 IAM DB，预授权写入的 Principal/binding 可直接被登录链路复用。SCIM 同步账号与组事实，部门 Action/Role/RoleBinding 仍通过管理 API 更新；SCIM 成员关系参与 PDP 判定的差距见 R2。

首次创建 Principal 与 identity binding MUST 原子提交，唯一约束 MUST 防止同一外部身份绑定多个 Principal。首次登录只 JIT 创建一个全新的独立 Principal，绝不合并到既有账号；只有已登录用户显式关联或管理员预绑定才能合并身份，且二者均保留审计。账号绑定策略属于 `authn.canonical.account_linking`，不得混入协议端点配置，并且只选择哪些 provider 作为显式关联选项。

LDAP `uid`、AD object ID、Keycloak UUID 与 OIDC `sub` MUST NOT 默认视为同一标识。目录、SCIM 与登录链路需要经管理的稳定标识映射，最终指向相同 canonical Principal；SCIM `externalId` 的 Provider/issuer/subject 约定必须与该映射一致。

`AuthenticatedPrincipalContext` 只携带 canonical `principalId`、`kind`、内部 `stableGroupIds`、受信 `trustedClaims`、`acr` 与 `amr`。外部 token、authorization code、密码、签名原文和原始 Provider JSON MUST NOT 进入 AuthZ。

统一 JWT MUST 绑定域内 `iss`、`aud`、`sub = principal_id`、`principal_id`、`principal_kind`、`authguard_group_ids`、`amr`、`auth_time`、`iat` 与 `exp`；有可信 assurance 信息时可包含可选的 `acr`。认证方式和时间来自已验证的 `AuthenticationResult`；group claim 必须满足本规范的成员关系权威与撤销要求，不能仅凭字段名称获得信任。Canonical JWT 和下游 access context 是不同用途的凭据。

<a id="central-lifecycle-sync"></a>
#### 4.2 集团撤权与项目迁移

SCIM 的来源是集团维护的 LDAP/AD、DSP 或其身份治理平台。源平台支持 SCIM 时可直接 push；否则由连接器读取变更事件或定期对账，再调用 AuthZ 的 `/scim/v2/Users`、`/scim/v2/Groups`。LDAP 服务器本身无需实现 SCIM。外部 `externalId`、Provider/issuer 与 canonical ID 的映射必须和登录/预授权一致，才能更新原主体而非留下仍有权限的旧投影。

| 集团或业务变更 | 同步/管理路径 | 本地效果与实现状态 |
|---|---|---|
| 员工离职、账号禁用/删除 | SCIM User `active=false` 或 DELETE | 投影成为 `DISABLED`；落库后的新登录和 `ext_authz` Check 拒绝，即使旧 JWT 仍在有效期内。 |
| 员工调岗、组成员或项目归属变化 | SCIM Group `members` 等身份/组事实更新 | 保存本地投影，目标是重新计算准入与数据范围；当前仅存下 `members` 不足以撤权，PDP 消费仍需 R2，集团准入 gate 仍需 R1。 |
| 部门角色、项目 URN 或细粒度授权变化 | AuthZ 策略管理 API 更新 Role/RoleBinding 并发布 revision | 不作为通用 SCIM policy payload；生效受 R3 所述策略发布约束。 |
| Workload 原生云资源随项目迁移 | `workload-iam-sot` PR → Terraform → Cloud IAM Grant/revoke | 由云平台/产品 IAM 执行，属于图中 AuthGuard 之外的路径。 |

撤权窗口从集团变更产生开始计算，包含事件检测/对账、SCIM 交付、事务落库、成员/策略求值及缓存传播。已签发且在途的 scope 按失效机制或 TTL 收敛；不能把“收到 SCIM 请求”写成所有在途访问瞬时失效。上述禁用检查代码见 [SCIM 投影](../../src/authz/src/handler/scim.rs#L12)与 [Principal 状态检查](../../src/authz/src/handler/principal.rs#L80)。

<a id="identity-protocols"></a>
### 5. 认证协议

本地凭据及 AuthGuard 自身的 OIDC、SAML 服务端配置在 `standalone`，从上游获取身份的接入方式配置在 `federation`。

| AuthGuard 的角色 | 已支持范围 |
| --- | --- |
| 下游 OAuth 2.0/OIDC 服务端 | Discovery、Authorization Code 与 S256 PKCE、已注册工作负载的 `client_credentials` 与 `private_key_jwt`。[原生 OIDC](#native-oidc) |
| 下游 SAML 2.0 IdP | SP 发起的单点登录，HTTP-Redirect 请求及签名的 HTTP-POST 响应。需启用 `authn.standalone.saml2_server` 并注册 SP。[SAML IdP 能力范围](#native-saml) |
| 上游身份联邦 | OIDC、OAuth2-like、SAML 2.0 SP 与 LDAP 用户 bind。[身份源配置](../../etc/authguard.yaml) |
| 本地凭据 | 密码与可选 TOTP、WebAuthn/Passkey，以及通过 `web3` 构建选项启用的 EVM、Solana、Bitcoin CAIP/SIWX 钱包登录。 |

认证输入按验证方式分为三类，与后续身份处理分开：

| 类别 | 方法 | 验证职责 |
|---|---|---|
| 凭据校验 | local password、LDAP password | 验证本地密码或 LDAP 用户 bind 结果 |
| IdP 协议交互 | OIDC、OAuth2-like、SAML 2.0、企业 DSP、机器令牌 | 按协议验证上游认证事件、令牌与稳定身份 |
| Signing 证明交互 | Web3 wallet、WebAuthn | 验证 challenge/domain 绑定的客户端签名证明 |

验证成功后才解析 canonical Principal；JIT 建号与显式 account linking（管理员预绑定或用户自助关联）是这一身份处理阶段的操作，JWT 在 Principal 解析后签发。它们不是第四类认证方法。

#### 5.1 OIDC、OAuth2-like 与企业 DSP

OIDC 浏览器登录 MUST 使用发现的受信 issuer、Authorization Code + PKCE、state、nonce，以及 ID Token 签名、issuer、audience 和时效校验；可选 UserInfo 的 subject MUST 与已验证的 ID Token 一致。

OAuth2-like Adapter MUST 按实际协议校验 token 和稳定身份接口；GitHub `/user` 不是 OIDC UserInfo，access token 本身也不能被当成已验证的用户身份。配置可以覆盖有限的 GET/POST、credential placement、JSON 字段路径与 identity API 差异；不能表达的 DSP 签名或 token translation 通过 Provider SPI 实现。Adapter MUST NOT 修改 RoleBinding 或自行签发旁路 Principal token。

企业微信内置 Adapter 使用网页授权 code 和 `agentid`，先 GET `/cgi-bin/gettoken`（`corpid`/`corpsecret`），再 GET `/cgi-bin/auth/getuserinfo` 交换绑定 code 的稳定身份；非零 `errcode` 或缺失身份必须拒绝。完整字段见[平台配置](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/authguard.yaml)，其角色仍为上游 OAuth2-like client。通知接口在 PDP 中使用独立 Action/Resource grant，并要求 canonical WORKLOAD 类别与 OAuth scope；用户数据仍走 URN→SQL 行权限。

USER 使用交互登录，WORKLOAD 使用机器身份：SA 使用原生 client_credentials，或经 DSP/获准的身份联邦取得令牌后由 AuthN 转换为 `WORKLOAD` canonical token，不走浏览器 SSO 或 standalone 用户密码/TOTP 流程。用户委托需显式传递，不能把 USER 与 SA 合并为一个 Principal。

工作负载令牌转换 MUST 验证受信 issuer、audience、有效状态/期限及服务主体类型。Kubernetes SA token 只有在 DSP 或已配置的身份联邦明确信任其 issuer/audience 后才能使用；“来自集群”或请求体中的 `kind=WORKLOAD` 不是认证证据。当前 AuthGuard 转换 API 是产品 JSON 接口，不得宣称是完整 RFC 8693 Server。

<a id="native-oidc"></a>
#### 5.1.1 统一 USER/WORKLOAD OIDC

启用 `authn.standalone.oidc_server.enabled` 后，Authguard 同时作为下游 OIDC Server；上游 IdP Adapter 保持独立，两种 grant 均输出 Envoy/AuthZ 消费的 canonical 身份。

部署可通过 `authn.canonical.http_params` 配置浏览器 Cookie 名、一次性状态 Cookie 前缀及 Bearer challenge 的 realm。AuthN 和 AuthZ 使用同一个 access Cookie 名，托管 Gateway 从同一份渲染后的运行配置读取。

| 调用者 | Grant / client 认证 | 身份与输出 |
|---|---|---|
| UI 用户（public `biz-app`） | Authorization Code + S256 PKCE；RP 校验 state/nonce、ID Token | USER access token；仅 `openid` 返回 ID Token |
| Workload SA（confidential `browser` 或按组件命名） | `client_credentials` + `private_key_jwt` | WORKLOAD access token；不发浏览器 cookie、ID Token 或 refresh token |

client_id 名称不决定身份类型。每个 workload 独立绑定 active WORKLOAD Principal、audience、TTL 及可选可信 `tenant_id`/`env`/`component`，请求字段不能覆盖这些绑定；注册不授予角色。本地/LDAP 密码接口实现 Hosted Login 的凭据验证步骤，业务客户端统一使用 OIDC 端点。

共享运行配置示例；Application、Redis 与 Secret 配置复用现有设置：

```yaml
authn:
  canonical:
    token:
      issuer: https://app.example.com
      audience: business-api
      private_key_base64: ${AG_AUTHN_RESIGN_PRIVATE_KEY_BASE64}
  standalone:
    oidc_server:
      enabled: true
      clients:
        biz-app:
          grant_types: [authorization_code]
          token_endpoint_auth_method: none
          redirect_uris: [https://app.example.com/auth/oidc/callback]
          scopes: [openid, profile, api]
          browser_session: true
        browser:
          grant_types: [client_credentials]
          token_endpoint_auth_method: private_key_jwt
          jwks: { keys: [] } # 注册具有不同 kid 的 RSA 或 P-256 公钥 JWK。
          principal_id: 019c3a51-0000-7000-8000-000000000001
          audience: tenant-api
          token_ttl: 10m
          scopes: [api]
          claims: {tenant_id: tenant-a, env: prod, component: worker}
cache:
  provider: Redis
```

issuer 必须是公开 HTTPS origin；Gateway 策略另行配置可信 JWKS 与目标 audience。除 literal-loopback/localhost 开发环境外，原生 OIDC/TOTP challenge 必须使用共享 Redis。code 默认 60s、单次使用并绑定 client/redirect/S256 verifier；AS session 默认 1h，使用独立 audience/purpose 和绝对认证期限，ID/session token 不能作为 API 身份。token 请求使用 RFC 6749 form，返回 snake_case JSON 和 no-store。UserInfo 仅接受携带 `openid` 的有效 USER access token，`profile` 再提供显示名。

内置 UI 按解析出的 Application ID 选择 public client。`browser_session` 要求 issuer 同源，Web 的 `/auth/oidc/callback` 校验 state/nonce/签名/claims，仅将短期 PKCE 事务放入 sessionStorage。Hosted Login 通过 opaque `interaction_id` 续接，绑定 flow cookie 和一次性缓存记录。不同 origin 的 RP 注册自身精确 callback、关闭 `browser_session`，自行管理 callback/session；独立与 MF 模式并存。

`/.well-known/openid-configuration` 和 `/.well-known/oauth-authorization-server` 为同一个 issuer 返回字节一致的元数据。当前协议范围为 code/query、RS256 ID token、S256 PKCE、静态受信 client 及 `openid`/`profile`/`api`，业务权限仍由 AuthZ 决定。CORS 只允许已注册 origin 访问 discovery/JWKS/token/UserInfo，`/auth/oidc/authorize` 不开 CORS，也不启用 wildcard/credentialed CORS。`prompt=none` 需要交互时返回 `login_required`；`login`/`select_account`/过期 `max_age` 要求新鲜 primary proof。当前上游 SSO 无法证明此新鲜度，相关请求 fail closed。尚未实现 password/implicit/refresh grants、动态注册、任意第三方 consent、RFC 8693、mTLS client 认证及上游/RP-initiated logout；`/auth/logout` 仅清除本地 cookie。

在 `authn.standalone.oidc_server.clients.<id>.jwks.keys` 注册 workload 公钥，每个 `kid` 不同，最多八个公钥。客户端断言支持至少 2048 位 RSA 的 `RS256` 和 `PS256`，以及 P-256 公钥的 `ES256`。PS256 公钥须声明 `alg: PS256`。未声明 `alg` 的 RSA 公钥使用 RS256。workload 向 `/auth/oidc/token` 提交 `grant_type=client_credentials`、`client_id`、`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` 与签名后的 `client_assertion`。服务端校验 `iss=sub=client_id`、audience 精确匹配 token endpoint、`iat/exp`（最多 120s）及共享 Redis 中一次性 `jti`；SDK assertion 有效期为 60s。轮换时先注册双公钥，再切换挂载的 PKCS#8 私钥和 key ID，最后移除旧公钥；已签发 access token 仍受 expiry 限制。workload 不使用密码 secret 或 LDAP bind 认证；LDAP/OIDC 联邦验证用户并建立 AS session。所有凭据验证仅返回身份和 `authguard_sso` cookie，业务 access token 只能由标准 token endpoint 签发。

[四语言 SDK](../../src/sdk/README.md#workload-authentication) 按身份复用一个 token provider，Java 共用于 JDBC/JPA。`AUTHGUARD__SDK__AUTHN__*` 对应 `sdk.authn.*`（如 `TOKEN_ENDPOINT`、`CLIENT_ID`、`PRIVATE_KEY_FILE` / `KEY_ID`、`SCOPE`、`TLS_CA_FILE`；PKCS#8 私钥仅保存在 workload Pod）。SDK 校验 TLS、刷新时重读 secret file、以可配置的 600s 默认为缓存上限、提前 `min(60s, TTL/10)` 刷新并合并并发请求；失败不返回旧 token，迟到的 401 不能清除新 token，403 不触发重认证，不自动重放业务请求。runner 场景 04 验证真实 AuthN/AuthZ、SQLite/PostgreSQL、TLS、SPA 与 SDK 链路，与部署的 Envoy/PDP 场景 00/30/31 互补。

#### 5.2 LDAP/AD 用户认证

`POST /auth/federation/ldap/verify` 只返回 USER 会话，接收 `login`、`password` 和可选 `totp`/`returnTo`，使用独立的 `LdapFederationRouter` / `LdapFederationHandler`。流程为只读 SA 搜索唯一用户、以用户 DN/password bind，再统一校验该 Principal 已绑定的 TOTP（`authn.standalone.password.registration` 提供公开注册和管理员邀请，两个子开关默认开启，父级密码功能仍为可选。公开注册先通过服务端 Cloudflare Turnstile 校验（绑定 hostname/action），再经强制 TLS 的 SMTP 邮件确认邮箱归属。管理员邀请明确绑定 active USER Principal，不能重置已有凭据或重新启用停用账号。两者使用 URL fragment 携带 32 字节随机证明，Redis 仅存摘要键和一次性记录，默认一小时失效；读取链接不消耗证明。密码哈希和加密 TOTP 暂存于短期挑战中，最终 TOTP 验证成功后才原子保存 Principal、身份、密码和因子并建立 AS session；业务 token 仍仅由标准 OIDC token endpoint 签发。邮箱是已验证的登录／关联属性，不是主键或权限来源。归一化邮箱和可信来源 IP 的注册请求频控默认锁定 72 小时，受限请求不延长截止时间；激活不能覆盖已有密码或 TOTP。

本地与 LDAP 关联身份共用），产生 `amr=["pwd"]` 或 `["pwd","otp"]` 的认证结果，要求已存在或已预绑定的身份，随后建立 AS session；业务 access token 仍统一由 `/auth/oidc/token` 签发。用户密码不写入本地凭据库，失败不回退到 standalone。

`POST /auth/federation/ldap/link` 供已认证 Principal 在 `account_linking.support_providers` 包含 `ldap` 时提交 `login`/`password`：后端透传为 LDAP user bind，不保存密码，并拒绝已绑定到其他 Principal 的身份。

默认要求 LDAPS 或验证证书的 StartTLS；`allow_insecure` 只用于显式测试环境。空密码、未知/重复用户、缺少稳定 subject、bind 失败、超时及本地 disabled Principal 均拒绝。配置示例：

```yaml
authn:
  canonical:
    account_linking:
      support_providers: [ldap]
  federation:
    ldap:
      enabled: true

      issuer: ldaps://directory.example.com
      url: ldaps://directory.example.com:636
      base_dn: dc=example,dc=com
      bind_dn: cn=authguard-readonly,ou=service,dc=example,dc=com
      bind_password: ${AG_AUTHN_LDAP_BIND_PASSWORD}
      user_filter: "(uid={login})"
      subject_attribute: entryUUID
      tls:
        trust_ca_cert_base64: ${AG_AUTHZ_LDAP_TLS_CA}
```

LDAPS 默认使用系统信任库；显式信任通过 `tls.enabled` / `tls.trust_ca_cert_base64` 配置，Base64 优先。查询凭据通过所属角色的 ENV 占位符提供；完整字段见 [`etc/authguard.yaml`](../../etc/authguard.yaml)。LDAP 登录和发现使用固定协议身份 `ldap`；`issuer`、不可变用户 ID 属性和 `subject_attribute` 必须一致。OpenLDAP 可用 `entryUUID`；AD 可用 `objectGUID`，二进制 subject 统一编码为无 padding 的 base64url。LDAP 组名不会直接作为 canonical Group ID 写入 JWT。

Hosted Login 通过公开 metadata 发现 LDAP；同时启用 standalone 时，用户显式选择来源。只有 LDAP 时不需要启用本地注册或保存用户密码。

#### 5.2.1 手机号 OTP 关联

`authn.standalone.mobile` 为已登录用户增加手机号自助绑定选项，它不是登录方式。`POST /auth/mobile/link/challenge` 接收 `{phone}`，归一化为 E.164，在调用短信网关前同时按手机号与客户端 IP 限流，保存绑定到该 Principal 的一次性 OTP 挑战，并通过单个受信 HTTPS webhook 发送验证码。`POST /auth/mobile/link/verify` 消费 `{challengeId, code}`，限制尝试次数，仅在验证码匹配后绑定 `provider=mobile`。手机号/IP 频控窗口与 OTP TTL 可防止短信网关被放大利用或触发运营商封禁。示例：

```yaml
authn:
  standalone:
    mobile:
      enabled: true
      otp: {digits: 6, ttl: 5m, max_attempts: 5}
      rate_limit: {phone_attempts: 5, ip_attempts: 20, window: 1h}
      sms:
        endpoint: https://sms-gateway.example.com/send
        payload: '{"to":"{{phone}}","text":"Authguard verification code: {{code}}"}'
        headers: {authorization: "${AG_AUTHN_MOBILE_SMS_AUTHORIZATION}"}
        tls: {enabled: true, trust_ca_cert_base64: "${AG_AUTHN_MOBILE_SMS_TLS_CA}"}
        request_timeout: 5s
```

#### 5.3 SAML 2.0 联邦认证

AuthN 作为 SAML SP，通过 HTTP Redirect 发送 AuthnRequest，并在 HTTP POST 回调验证签名断言。通过 `GET /auth/federation/saml2/{id}/metadata` 向 IdP 注册 SP 描述。配置 `entity_id`、`callback_url`，以及可信 `idp_metadata_url` 或显式的 `idp_issuer`、`sso_url`、`signing_certificates_base64`。IdP 要求签名时，使用配对的 `signing.secret_ref` 与 `signing.certificate_base64`。回调建立 canonical AS 会话，业务令牌由 RP 通过 `/auth/oidc/token` 获取。

<a id="native-saml"></a>
##### 下游 SAML 2.0 IdP

`authn.standalone.saml2_server` 用于接入实现 SAML 2.0 的下游浏览器应用。
公开 URL 可从 `/.well-known/authn.json` 的 `standalone.saml2Server` 发现。
AuthGuard 通过 `GET /auth/saml2/metadata` 发布 IdP 元数据和 X.509 签名证书，
通过 `GET /auth/saml2/sso` 接收 SP 发起的 HTTP-Redirect AuthnRequest。
设置 IdP 的 `entity_id`，并在 `clients` 中登记每个 SP 的
`entity_id` 和精确的 `assertion_consumer_service_url`。
为 SP 配置 `signing_certificates_base64` 后，AuthGuard 会用登记的 RSA 证书
验证请求签名。IdP 签名密钥和证书由 AuthN 角色凭据文件提供。

浏览器复用已有的 canonical USER 会话或进入 Hosted Login。AuthGuard 检查
Principal 当前状态，通过 HTTP-POST 将签名的 Response 和 Assertion 送到登记的 ACS。
断言以 unspecified NameID 携带 canonical ID，并绑定 SP audience、接收方、请求 ID
与有效期。SP 验证断言后维护自己的应用会话。

##### 联邦提供方注册与发现

部署方在 `authn.federation.{oidc,saml2,oauth2}.static_providers` 定义静态 provider，以稳定 ID 通过 path 选择，`display_name` 用作 Hosted Login 按钮文案。静态 provider 无 `email_domain`。静态 OIDC 必须明确配置 `issuer`、`authorization_endpoint`、`token_endpoint`、`jwks_uri`，可按需配置 `userinfo_endpoint`。AuthN 启动时不拉取上游 OIDC discovery。OIDC 和 OAuth2 默认使用 S256 PKCE，可对单个 provider 设置 `pkce_enabled: false`。

可信的机构注册服务先验证域名归属并审核 IdP，再使用 `server.authn.federation_admin_secret_ref` 对应的 Bearer 凭据访问 AuthN 私有管理监听器。凭据使用 AuthN 环境或投影密钥中的 `secret_ref`。SQLite/PostgreSQL 的 `iam_authn_federation_provider` 每行保存一个唯一的小写邮箱域名。同一租户最多启用一个动态 OIDC 或 SAML IdP。可提前保存禁用的候选配置，切换时先停用原 IdP。该约束由初始数据库结构执行。OIDC 仅在注册或刷新时拉取 `{issuer}/.well-known/openid-configuration`，校验 issuer 并固化端点。SAML2 固化 metadata 中的 SSO 地址与签名证书。OAuth2 使用显式端点。更新即时生效，旧配置发起的登录需要重试。

Hosted Login 通过 `POST /auth/federation/discover` 提交邮箱域名。接口接受 `{"email":"alice@customer.example"}` 或 `{"domain":"customer.example"}`，请求体最多 1024 字节，只读本地库，按域名精确匹配已启用的动态 provider。成功后返回命中记录的 `protocol`、`provider`、`displayName` 与同源 `endpoint`，浏览器跳转到对应的 `/auth/federation/{protocol}/{id}/connect`。格式错误返回 `400 invalid_email`，未命中返回 `404 sso_not_enabled`，页面回到可用的登录方式，优先选择已启用的 standalone 密码和 TOTP。响应不可缓存。公共元数据 v3 仅公开启用的静态 provider 数组与 `discoverEndpoint`。选择域名不授予账户关联或资源权限。

#### 5.4 Kerberos / SPNEGO 企业免密 SSO

推荐由现有 DSP/SSO 端点终止 HTTP Negotiate，AuthGuard 通过其 OIDC/OAuth2-like 契约消费认证结果。[RFC 4559](https://www.rfc-editor.org/rfc/rfc4559.html) 描述的 `WWW-Authenticate: Negotiate` 使浏览器交换 SPNEGO token；选择 Kerberos 时，系统凭据用于取得针对目标服务的票据，**TGT 不发送给 AuthGuard/DSP 的 HTTP API**。

浏览器必须实际访问并信任该 SSO origin，且 OS Kerberos、SPN/DNS、服务凭据和浏览器集成认证策略必须配置正确；[Chromium 的集成认证条件](https://www.chromium.org/developers/design-documents/http-authentication/) 不能被概括为“任意 DSP API 调用都会自动带上当前桌面身份”。AuthN 后端的 HTTP client 不会继承浏览器登录态，OAuth redirect 也不是 Kerberos 协议本身。

直接由 AuthN 终止 SPNEGO 是另一项可选扩展，当前未实现。LDAP bind、Kerberos SSO、OAuth2/OIDC 三者 MUST 保持独立协议边界。

#### 5.5 Standalone、MFA、WebAuthn 与钱包

通用模式支持 Argon2id password、RFC 6238 TOTP、WebAuthn/FIDO2 与 CAIP/SIWX。统一的 `iam_authn_credential` 存储 password hash、加密 TOTP seed/replay counter 与 WebAuthn 凭据，不设第二套存储或旧格式 fallback。十一张 IAM 表的实体主键由代码生成 UUID v7，PostgreSQL 使用原生 UUID、SQLite 使用 16-byte BLOB。`client_id`、scope、provider/issuer/subject 等业务标识保留为独立唯一字段，不哈希伪装为 v7 ID。新建 Principal/role/binding 可省略 ID，由服务端生成返回；身份绑定确保重复登录/物化保持同一 ID。

本地与 LDAP 密码在 token 签发前使用同一个 Principal 级 TOTP verifier。`authn.standalone.password.totp` 配置 RFC 6238 策略，通过 `credential_encryption_key_base64` 提供 32-byte AES-GCM 密钥，以凭据 UUID 为 AAD 加密 seed。短环境引用为 `${AG_AUTHN_PASSWORD_TOTP_KEY_BASE64}`，递归覆盖为 `AUTHGUARD__AUTHN__STANDALONE__PASSWORD__TOTP__CREDENTIAL_ENCRYPTION_KEY_BASE64`。`POST /auth/totp/enroll/challenge` 要求五分钟内本地/LDAP 密码验证的 USER AS session，已有因子还须 OTP；同一 Principal 以 `challengeId`/`code` 调用 `/auth/totp/enroll/verify`，成功返回 204 并消费 counter。上游 SSO 不能代替本地/LDAP 密码 step-up，本次不增加因子移除/恢复接口。

OAuth state、MFA enrollment、WebAuthn ceremony 与 SIWX nonce MUST 有短 TTL、原子单次消费与协议/domain 绑定。EOA、Solana、Bitcoin 证明本地验证；只有 ERC-1271/6492 合约验证按需使用服务端受信 RPC。客户端不得指定 RPC 或声明 `signatureValid`。Wallet 依赖由 Cargo `web3` feature 控制；Reown/WalletConnect 只属于浏览器发现与签名传输。

网关仅通过 HTTPS 转发业务请求，HTTP 入口统一返回保留 Host/路径/查询参数的 308
重定向；所有业务 HTTPRoute 仅绑定 HTTPS listener。AuthN HTTPS、AuthZ HTTPS/gRPC（含 ext_authz 与 scope
解析）、Web 和业务后端均原生终止 TLS。BackendTLSPolicy 按配置的 CA 校验 Service DNS
SAN，Compose 使用等价的 Envoy UpstreamTlsContext。产品监听器从
`server.tls.certificate_base64` 与 `private_key_base64` 加载身份，仅支持 Base64，不要求客户端证书。
不经网关路由的进程健康检查与指标也使用 TLS，继续隔离在独立内网管理监听器。场景 05 验证错误 CA/SAN、
明文拒绝、上游证书错误时拒绝转发及配置恢复。

证书签发复用平台的 cert-manager 控制器，`certmanager.enabled=false` 保持控制器由平台管理。共享签发策略位于 `certmanager.pki`：干净的本地/云环境默认使用私有 CA，也可通过 `issuerRef` 引用既有平台 Issuer/ClusterIssuer。公网入口可选 ACME DNS01；公信 CA 不能签发 `.svc`、localhost 等内部身份，内部组件继续共享私有 Root CA。

`authguard.authn.certs`、`authguard.authz.certs` 各自定义服务身份，附带中间件遵循同一签发策略。业务 Chart 自行管理业务 `Certificate` 并引用公共平台签发方；Authguard 只使用 DNS/URI，不管理业务私钥。同服务的端口与副本复用服务身份，CA 签名私钥不挂载到应用 Pod。cert-manager 续签更新 Secret；文件加载型服务需要滚动重启，CA 轮换需要重叠信任。

非自动生成的凭据通过 `secrets.<provider>.authnSecretName` / `authzSecretName` 按角色隔离，支持 Kubernetes、GCP、AWS、Azure、阿里云和 Vault。应用通过 `--env-file`（`-E`）读取角色凭据文件。角色自己的外部 CA、DNS 凭据引用与 ServiceAccount 配置位于 `authguard.authn` / `authguard.authz`；JWT 签发/re-sign 材料与自动签发的 TLS 私钥分开。

### 6. 集团准入上限与部门细粒度策略

企业模式下，对每个受保护操作，PDP 的目标判定为：

```text
Permit(p, a, r, c) = DomainValid(p)
                 AND PrincipalActive(p)
                 AND CentralEligibility(p, module(a), current_projection)
                 AND LocalFinePolicyAllows(p, Groups(p), a, r, c)
                 AND NOT ExplicitDeny(p, Groups(p), a, r, c)
```

`CentralEligibility` 包括集团控制的登录/模块准入。域内 ALLOW MUST NOT 覆盖准入缺失、撤销、禁用或该模式要求的新鲜度校验失败。集团审批应能一次开通模块，模块内的客户、门店、租户和操作范围仍由域内策略管理；不能仅把 AD group 当成另一个可被本地 ALLOW 绕过的普通 RoleBinding。

管理面 MUST 定义 group → module gate 的显式映射、稳定 ID crosswalk、来源权威、版本、新鲜度与撤销规则。来源变更 SHOULD 经 SCIM 或独立 reconciliation 代理进入本地投影；AuthZ MUST NOT 在每个业务请求上同步查询企业审批平台、LDAP 或 Keycloak Admin API。目录服务器本身不必实现 SCIM，由受管代理完成同步即可。

组成员关系 MUST 来源可信且可撤销。只检查“JWT 中的 Group Principal 仍为 ACTIVE”不能证明当前用户仍属于该组；SCIM `members` 已存入 JSON 也不能证明 PDP 已消费该关系。旧 JWT、缓存、scope TTL 与跨副本传播时延 MUST 纳入撤权预算。同步不可用时，允许多久使用最近可信投影、何时 fail closed，需要按域和权限等级明确配置与验收。

#### 企业入职与资源权限申请

HR/Central IAM 在集团目录创建员工，ServiceNow 审批更新 AD Group，负责登录、模块和功能等粗粒度准入；Authguard 不替代集团人事开户。LDAP 认证将不可变的目录标识绑定到规范 `principal_id`，读取当前组成员关系，仅投影已物化且有效的 GROUP Principal ID。LDAP 密码 bind 本身不是浏览器 SSO；应用 SSO 由 Authguard 的 OIDC Authorization Code + PKCE 会话提供。公开注册和管理员邀请保留给非企业场景，可分别关闭。

业务顶栏的 **Profile** 菜单加载 `authguard/Profile`。使用 `authz.policy.request_config` 控制直接 Policy 的申请期限和永久授权选项。Role 申请沿用发布版本的 `request_config`。员工凭已有的 USER 会话提交或撤回申请，有效审批人通过待办队列查看申请。

使用 `GET/POST /api/v1/policy/approvers` 查询和委派审批权。委派指定 `principal_id`，可选 `policy_id` 或 `role_id`、`resource_urn` 与 UTC 毫秒级过期时间。使用 `DELETE /api/v1/policy/approvers/{principal_id}?delegation_id=<id>` 撤销指定委派。审批事务检查有效委派、禁止自批，并在批准时创建绑定固定版本的 Binding。已有 Binding 可独立撤销。

AuthZ 启动时从 [系统 Policy 清单](../../etc/authz/manifests/authguard-authz.v1.policy.yaml) 同步保留的 `authguard` 服务定义。部署方预置清单中指定的服务账号后，可通过 `authz.system_binding_manifest` 显式加载 [内置 Binding 清单](../../etc/authz/manifests/authguard-authz.v1.binding.yaml)。业务管理员通过认证后的 `PUT /api/v1/policy` 导入 JSON。每条策略声明服务内唯一的 scope、规范 URN 与可选 HTTP method。省略 statements 表示一条无条件 ALLOW，访问仍需有效 Binding。

清单外层使用 `schemaVersion`、`kind`、`metadata` 和 `data`。Policy 另有 `policyVersion`，策略列表放在 `data.policies`。Binding 使用 `data.bindings` 为单个策略 scope 指定成员与可选条件。AuthGuard 自身定义来自私有启动清单。业务 Policy 存入数据库，通常由认证后的 Policy API 注册，受信运维可用受控 DML 初始化。[Policy Schema](../../etc/authz/schema/policy.v1.schema.json) 与 [Binding Schema](../../etc/authz/schema/binding.v1.schema.json) 定义各自格式。customer-growth 的 [Policy](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.policy.json) 与 [Binding](../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/customer-growth.v1.binding.yaml) 示例随业务部署维护。

`resource_filter.selector` 是可选的单值查询目标，可用于子表或视图，省略时使用 `resource_type`。`key_map` 把 `{jobId}` 等路径变量映射为逻辑字段。SDK 按业务代码提供的白名单解析目标和字段，资源值始终用驱动参数绑定。

资源格式为 `urn:iam:<partition>:<service>:<resource_type>:<resource_path>`。AuthZ 通过 `backend-apps` 将可信网关主机映射到服务，并读取已验证的 partition 声明。路径和 method 选择操作。路径复用区分大小写的路由相对路径，去掉首个斜杠、查询和片段。`{jobId}` 和 `*` 匹配一段，末尾 `**` 匹配零至多段。优先精确路径，再比较通配路径的具体程度和 method。AuthZ 实时读取 Binding，将 Policy 与 Binding 条件取交集，显式 DENY 优先。`project_id`、`tenant_id` 和 `region` 是可选业务条件，根据已认证的 token 声明检查。JWT 验证身份及 audience，操作 scope 来自 Policy 查找。

GET 策略以已配置字段映射的集合标记和 `/**` 结尾时，集合根路径会收到有效子资源授权的签名并集。集合标记之前可以含有通配段，AuthZ 会先将每条授权与请求中的具体集合路径求交。项目级列表只返回该路径所指定工作区和项目的行。SDK 将路径字段值转换为绑定参数的 SQL 条件。显式拒绝的子资源会被排除。允许范围与拒绝范围部分重叠且无法安全表达时，丢弃该允许项。

<a id="resource-policy"></a>
### 7. HTTP 与资源授权模型

R 表示读取，CUD 表示 Create/Update/Delete（创建、更新、删除）。

授权输入包含 canonical `principal_id`、可信 group Principal IDs、`action`、`resource_urn`、`parent_urns` 与有界条件上下文。HTTP method/host/path MUST 通过受控映射解析为 Action 和 Resource URN；未知路由、未知/disabled Principal、缺少必要条件或策略错误 MUST fail closed。用户输入的 tenant/resource ID 不构成被授权的证明。

已发布的 Role 引用固定 Policy ID。管理员经 `GET /api/v1/policy?published=true` 查询 ID，通过 `POST /api/v1/roles` 发布 Role 版本，再用 `POST /api/v1/role-bindings` 授权。直接授权、Role 授权和审批授权共用 Binding 存储。通过认证后的 `PUT /api/v1/bindings?service=<service>` 批量导入时，`group:<name>` 对应 `iam_group`。AuthZ 实时检查 `iam_group_member`，仅在组未纳入本地成员管理时采用已验证的 JWT group 声明。

读写职责采用分层判定，而不是按 HTTP 方法更换身份权威：

| 判定/执行阶段 | 所在组件 | 读写职责 |
|---|---|---|
| 接口/资源策略 PDP | AuthZ | 对查询入口及 CUD 的 action/resource 做判定，并计算允许和拒绝范围 |
| 资源范围 PDP / 本地 scope 细化 | 业务 AuthGuard SDK | 将已签发的 URN 范围编译为 SQL WHERE/对象谓词；可视为数据判定阶段，但不能自行扩大上游授权 |
| 入口 PEP | Envoy 的 `ext_authz` filter | 发出 Check、执行 ALLOW/DENY，再将业务请求交给业务服务 |
| 数据/对象 PEP | 业务处理器、SQL/资源执行位置 | 把 SDK 谓词用于真实查询及更新/删除，并校验创建对象的 owner/tenant/parent |

AuthZ 通过 Check 决策驱动 Envoy 拦截，CUD 业务请求仍转发给业务服务。当前实现对查询和 CUD 均执行 `ext_authz`；SDK 根据已签发的 scope 求值数据范围，不另行加载完整策略目录。

```text
urn:iam:<partition>:<service>:<resource_type>:<resource_path>
urn:iam:default:crm:customer:stores/{storeId}/customers/{customerId}
```

该格式与 parent/wildcard 语义属于 AuthGuard，RFC 8141 仅定义通用 URN 语法。exact URN 不含 wildcard；pattern 的 `*` 匹配单段，`**` 仅允许出现在资源路径末段；不支持任意 regex。父资源继承与集合列表授权 MUST 使用一致的范围语义。

条件支持源 IP CIDR、环境、时间窗、可信 HTTP 属性及身份声明。DENY 执行同样的条件校验，缺少必要可信上下文时拒绝访问。

<a id="scope-enforcement"></a>
### 8. Scope 交付与 SQL/对象执行

AuthZ MUST 把判定所得的 allow/deny Resource URN 范围与 canonical Principal、action、resource、policy revision 和时效绑定。较小上下文使用签名 direct header；较大上下文使用 Redis 中的短期 opaque scope token，由 SDK 经独立 gRPC resolver 获取。直接上下文当前采用 HMAC-SHA256，不能表述为业务服务只拿公开验签密钥。

现有 access-context payload 的共同字段为：

```text
version, principal_id, action, resource_urn,
allow_resource_urns, deny_resource_urns, policies, policy_revision,
issued_at_epoch_seconds, expires_at_epoch_seconds
```

Envoy MUST 移除或覆盖外部伪造的身份/scope header，并在 DENY 时阻断请求。SDK MUST 验证签名、版本与期限；业务必须按预期 action/resource 消费上下文，而不是把任意有效 scope 当成通用权限。

业务服务 MUST 为列表、单对象、创建、更新、删除、批量处理和后台任务明确资源约束。SQL 编译使用服务端列映射与绑定参数，结果为 `业务谓词 AND (允许范围) AND NOT (拒绝范围)`。SDK 生成的整个授权谓词必须先用括号包住，再与业务过滤条件相交，保证过滤条件对所有授权分支生效。无允许范围时结果为 deny-all。不支持安全表达的映射 MUST 返回错误。SDK 不会自动改写任意 ORM/SQL，也不自动覆盖全部数据库方言。创建操作还必须验证新记录的 owner、tenant 和 parent。

服务 A 使用自身 SA 访问服务 B、数据库或队列时，自身 workload 权限与发起用户权限是两个约束。不得把用户的 scope 变成共享高权限 SA 的无限代理权；需要用户委托的链路应明确传播、目标 audience 与再次授权规则，当前产品不提供完整的通用 on-behalf-of 编排。

### 9. Workload 访问业务 API 与原生资源

SA 调用业务 API 时 MUST 经过 Envoy、AuthN/AuthZ 与业务 SDK 的相应检查，适用与 USER 相同的 Action/URN 模型。SA 的授权关系即使长期稳定，每次调用仍需验证令牌、主体状态及 action/resource；拥有数据库或云 IAM 权限不等于获准调用业务 API。

SA 直接访问原生资源时，AuthGuard 不接管 AuthN 或 AuthZ：

| 资源 | 认证与鉴权执行 | 授权管理 |
|---|---|---|
| 自建 PostgreSQL/ClickHouse、Kafka、Hadoop/HBase、Flink/Airflow 等 | 产品原生凭据/联邦认证、DB grants、ACL 或配置的安全插件 | 企业工单，由 DBA / 平台团队履约 |
| 云托管数据库、S3/GCS bucket/object prefix 等 | 云身份联邦、云 IAM 与产品原生策略 | 集团 `workload-iam-sot` 仓库中的项目 IAM policy JSON，经 PR 审阅合并后由 Terraform 调用 AWS/GCP/Azure IAM API 履约 |

云权限流程为：`项目 IAM policy JSON → PR review/merge → Terraform plan/apply → 云 IAM`。业务团队只能修改获授权的项目目录；仓库审阅与 Terraform 执行权限由集团平台管理。员工模块的准入审批及 LDAP/AD 变更与此流程分开。SA 授权一般随服务生命周期调整，适合版本化审阅；凭据轮换和产品的运行时校验照常执行。

边界取决于目标资源及其认证授权接口，而不只取决于传输协议。[ClickHouse 支持 HTTP/native TCP](https://clickhouse.com/docs/concepts/features/interfaces/overview)，[Airflow 提供 HTTP API](https://airflow.apache.org/docs/apache-airflow/stable/security/api.html)，这些产品的原生接口仍属于本表范围。管理 UI 可以复用企业 SSO，但不能据此省略产品权限；PostgreSQL 的 [LDAP 认证也不替代数据库授权](https://www.postgresql.org/docs/current/auth-ldap.html)。

原生凭据与 DSP 账号的映射、数据库角色、SASL/GSSAPI 和云身份联邦需逐产品配置，不要求这些产品接受 AuthGuard JWT。原生 IAM 履约在 AuthGuard 范围之外，不作为其功能缺口。

### 10. 状态、配置与服务接口

AuthN 与 AuthZ 共享一个 IAM schema。AuthN 将身份关联、凭据和联邦提供方纳入规范 Principal 模型。AuthZ 保存项目、已发布的 Policy 和 Role 版本、角色成员关系、审批委派、申请和 Binding。外键保护身份关联与授权历史，禁用 Principal 时保留记录。Actions 和 RoleBinding API 通过 Policy 和 Binding 读写。业务数据留在业务应用，瞬态证明和 challenge 留在 IAM 持久模型之外。企业准入与成员关系投影是目标契约，需要实现差距中说明的数据模型补齐。

`authz.principal_discovery` 的 LDAP、SCIM、Keycloak、Custom 均为单配置。HTTP discovery 默认使用 `auth.api_key` bearer；高级方式 `auth.private_key_jwt` 使用 `client_credentials` 和 RS256 assertion，配置 `client_id`、`key_id`、`private_key_base64`、token endpoint 与可选 scope，不把 client secret 当作私钥。按身份独立缓存 Token、合并刷新、刷新时重读密钥文件，迟到的 401 只清理实际使用的 Token，不自动重放请求。可选 `tls.enabled` / `tls.trust_ca_cert_base64` 配置显式信任；Custom 使用 `endpoint`、`request_params`、`response_extractor`，LDAP 查询先执行 RFC 4515 转义再替换 `{0}`。

`authn.resign` 定义 re-sign 配置与密钥来源。本部署仍由 AuthZ 在 Check 允许后执行共享签名器，按源 Token 剩余寿命限制 TTL，关闭替换时移除原 Token。AuthZ 角色仅取得执行该操作所需的密钥，AuthN 不依赖 AuthZ 策略实现。`SecurityPolicy.extAuth` 接入外部访问控制服务，[Envoy 外部授权接口](https://www.envoyproxy.io/docs/envoy/v1.36.0/configuration/http/http_filters/ext_authz_filter)可承载认证和授权，gRPC filter/协议名为 `ext_authz`；配置归属调整不要求把资源决策端点迁出 AuthZ。

Canonical 登录令牌标识客户端及获准访问的 API audience，不携带全部权限快照。根级共享 `backend-apps` 定义应用 ID、可信 Host 与 Hosted Login 展示信息，Helm 对应入口为 `authguard.backend-apps`；Web 从 AuthN metadata 读取其公共投影。AuthN 在入口将 HTTP/2 `:authority` 归一为与 HTTP/1 `Host` 相同的应用解析输入，不信任 `X-Forwarded-Host`。AuthZ 在本次请求放行后，使用同一份定义解析原始请求 Host，将应用 ID 写入内部 JWT 的 `aud`，同时携带当前 Principal 与 `authguardOrigin: true`。业务代码通过 SDK 声明固定应用名，例如 `AuthguardAuthzClient.fromEnv().forApplication("business-app")`；无需 audience 专用的 Gateway 注解，也不重复配置 AuthN/AuthZ 应用表。SDK 校验签名、issuer、有效期、来源标记、audience 及 scope 与令牌的 Principal 一致性。每请求权限仍使用独立签名 Header 或有界 opaque reference，后者经 TLS gRPC 解析。


两个进程读取同一份 `authguard.yaml`，各自解析职责范围；配置优先级为 `defaults < 可选基础 YAML < 当前 YAML < AUTHGUARD__... environment`。Docker 配置用 `extends` 引用一份共享基础配置。共享 `authguard-common` 不得造成 AuthN 依赖 AuthZ 策略实现。四语言 SDK 独立定义协议模型，Rust SDK 不依赖服务端包。`AuthguardAuthnClient.fromEnv()` 创建认证总入口，与 AuthZ 入口一致；再通过实例方法 `forWorkloadIdentity()` 获取并复用 `authn/workloadidentity/` 下的 `WorkloadIdentityClient`；`AuthguardAuthzClient` 统一提供框架适配与 action 绑定的 SQL scope，内部按 `authz/{access,filter,model,util}` 分包。PostgreSQL 用于多副本持久化，Redis 用于跨副本瞬态数据；仅配置这两者不等于已经具备策略一致性。

服务 CLI 仅以 `--config` / `-c` 指定配置。`server.authn` 定义 `service_name`、`api_http_bind`；`server.authz` 定义 `service_name`、`api_http_bind`、`ext_auth_grpc_bind`、`scope_grpc_bind` 和 `api_key`，HTTP bind 为 null 时关闭管理 API。console 在 AuthZ Pod 内读取该角色配置，在进程内调用管理 handler。运行配置统一 snake_case，`authn` 按 `canonical`、`resign`、`standalone`、`federation` 排列，`authz` 按 `principal_discovery`、`policy`、`scope_delivery` 排列。员工权限 API 使用 `authz.policy.public_key_base64` 提供的 AuthN 签发公钥，在 AuthZ 本地验证 canonical USER access token。AuthZ 在 IAM 存储中检查 Principal 状态与项目审批委派。短环境引用使用 `${AG_<MODULE>_<DOMAIN>_...}`，递归覆盖继续使用 `AUTHGUARD__<SECTION>__<FIELD>`。证书和私钥只通过所属角色 env 文件中的 `*_base64: ${AG_...}` 配置，不支持文件回退；`auth.type` 明确选择发现认证方式。OIDC 不支持的参数、类型、认证方式和端点均明确拒绝并记录 `warn`，不记录凭据值；UserInfo 仅支持 Authorization bearer。

`GET /.well-known/authn.json` 是 AuthGuard 的公开认证能力发现接口，返回 v3 JSON。`session` 提供会话和退出路径，`accountLinking.bindingsEndpoint` 提供已绑定身份的查询路径，`accountLinking.providers` 列出已配置的关联方式。`standalone` 描述本地凭据流程（含 TOTP 登记）及原生协议服务。启用原生 OIDC 后，`standalone.oidcServer` 返回标准发现、授权、令牌、UserInfo 和 JWKS URL。`enabled` 与客户端字段表示 issuer 同源、匹配 `bizApp` 的第一方 Hosted Login 能力。启用 SAML IdP 后，`standalone.saml2Server` 返回 entity ID、元数据和 SSO URL。

`federation.{ldap,oauth2,oidc,saml2}` 列出已启用的静态 provider 和本地端点。动态 provider 通过 `federation.discoverEndpoint` 按邮箱域名发现。动态联邦可用时，`federation.dynamicRoutes` 提供路径模板，客户端使用发现结果中的 provider ID 填充模板。公共文档仅暴露客户端能力。

| 已有接口 | 职责 |
|---|---|
| `GET /auth/oidc/authorize`、`POST /auth/oidc/token`、`GET/POST /auth/oidc/userinfo` | opt-in 统一 USER/WORKLOAD OIDC，见 [5.1.1](#native-oidc) |
| `GET /.well-known/openid-configuration`、`GET /.well-known/oauth-authorization-server` | opt-in 原生协议发现 |
| `GET /auth/saml2/metadata` | 下游 SAML IdP 元数据，包含 entity ID、签名证书和 SSO URL |
| `GET /auth/saml2/sso` | SAML IdP Web SSO。接收 HTTP-Redirect AuthnRequest，或以 `interaction_id` 续接 Hosted Login。浏览器将签名响应 POST 到已登记的 SP ACS。 |
| `POST /auth/totp/enroll/challenge`、`/verify` | Principal 级 TOTP enrollment |
| `/auth/federation/oauth2/{id}/{connect,callback,link,token-exchange}` | OAuth2/OAuth2-like 联邦与显式 linking |
| `/auth/federation/oidc/{id}/{connect,callback,link,token-exchange}` | 外部 OIDC client，与原生 OIDC server 分离 |
| `/auth/federation/saml2/{id}/{metadata,connect,callback,link}` | SAML SP Web SSO；callback 使用 POST |
| `POST /auth/federation/ldap/{verify,link}` | LDAP 密码认证与显式关联 |
| `POST /auth/password/{register,verify,link}` | 邮箱证明注册、密码与 MFA 登录 |
| `POST /auth/password/activation/{info,challenge,verify}` | 一次性邮箱／邀请证明及强制 TOTP 激活 |
| `POST /api/v1/principal-invitations`、`DELETE /api/v1/principal-invitations/{challenge_id}` | 管理员签发／撤销邀请，沿用管理 API 认证 |
| `POST /auth/webauthn/{register,authenticate}/{challenge,verify}` | WebAuthn enrollment/assertion |
| `POST /auth/wallet/challenge`、`/verify`、`/link` | opt-in 钱包认证 |
| `GET /.well-known/authn.json`、`POST /auth/federation/discover` | 公开能力与邮箱域名发现 |
| `GET /auth/session`、`GET /auth/account/bindings`、`POST /auth/logout` | 会话、关联身份与退出 |
| `POST /auth/mobile/link/{challenge,verify}` | 手机 OTP 关联 |
| `GET /auth/oidc/jwks` | canonical JWT 公钥 |
| `GET/POST /api/federation/providers`、`GET/PUT/DELETE /api/federation/providers/{id}`、`POST /api/federation/providers/{id}/refresh` | AuthN 私有 provider 管理 |
| Envoy v3 `ext_authz`；独立 access-context gRPC resolver | 资源判定；opaque scope 解析 |
| AuthZ `/api/v1/*`、`/scim/v2/Users`、`/scim/v2/Groups` | 策略/Principal 管理；SCIM subset ingestion |

表中的 `...`、`*` 仅为路径族说明，不表示新增路由。LDAP 登录入口已实现；直接 SPNEGO 终止尚未实现。SCIM 保留有界 Users/Groups push provisioning；配置 `authz.principal_discovery.scim.endpoint` 后另行启用出站 Users/Groups discovery。不支持 Bulk 和任意 filter/PATCH profile。

Hosted Login Web 路由为 `GET /auth/login`、`GET /auth/register`、`GET /auth/activate`、`GET /auth/oidc/callback`、`GET /auth/account/security`、`GET /auth/profile` 与 `GET /auth/assets/*`；`/.well-known/*` 和其余 `/auth/*` 路由到 AuthN。网关保留可信 Host，`backend-apps` 解析品牌与 allow-listed `return_to`。token 通过 `HttpOnly; Secure; SameSite=Lax` cookie 返回，主题只允许同源 CSS/静态资源。账户安全操作需要已有 canonical session 与同一 Principal 的 step-up；不得把未认证登录页变成 Passkey 注册入口。

公开登录路径不挂业务 `ext_authz`。AuthN 私有管理监听器提供经鉴权的 federation 注册和运维端点，禁止通过业务网关暴露。控制面须对管理员与同步代理授权，记录注册和变更审计。

### 11. 策略管理、生效与隔离

业务平台 UI SHOULD 通过受控后端或管理入口调用 AuthZ API，在线维护 USER/WORKLOAD 的细粒度授权。服务端校验引用与权限上限，事务写库并发布新 revision；无需逐项走集团审批，也无需重新部署应用。UI 操作不直接修改 AuthN 凭据或数据库表。

“立即生效”以新 revision 对服务中的 PDP 可见为准。API 的成功回执 MUST 明确已发布版本；采用异步发布时，应报告待生效状态和传播上限。后续新判定使用生效版本，在途 scope 按失效机制或 TTL 撤销。直接 SQL 改库不能代替策略发布；当前多副本能力差距见 R3。

策略更新 MUST 使用持久化的单调 revision、数据库级并发冲突检测和各 PDP 副本有界的发布/失效机制。共享数据库、进程内锁和本副本原子切换分别解决不同问题，不可相互替代。旧副本不得无限期保留已撤销的 ALLOW；源目录、投影、JWT、策略和 scope 的延迟须共同计入撤权 SLO。

2C/2B 隔离部署 MUST 使用独立的信任 issuer/audience、签名与 HMAC 密钥、DSP client 凭据、目录投影、IAM 数据、Redis 空间、Gateway/策略与容量边界。需要强故障隔离时，还必须避免共享会导致同时失效的数据库、Redis、集群资源和上游故障域。跨域联邦若需要存在，须显式设计，不得共享默认 issuer 或复制凭据后宣称隔离。

<a id="rationale"></a>
## Rationale（设计理由）

集团治理与部门自治通过权限上限与范围内委派共同满足：集中审批保持可审计与可撤销，细粒度变更保持与业务发布一致。仅将 AD group 导入为普通角色不能保证这个上限；仅把所有授权放到部门数据库同样不能满足集团治理要求。

协议适配与 canonical linking 隔离了 DSP、OIDC、LDAP、钱包差异；资源模型无需知道账户来自哪里。Keycloak 按接口集成，可复用现有基础设施，同时避免把认证、目录和另一个 PDP 混成必经链路。

本地投影让高频请求不依赖中心审批/目录延迟，但会产生同步与撤权预算；规范因此要求来源版本、新鲜度、失效处理和跨副本策略发布。业务 SDK 与原生产品 PEP 分工，使统一身份不会被误解为一个 HTTP Gateway 能覆盖全部数据协议。

<a id="backwards-compatibility"></a>
## Backwards Compatibility（向后兼容）

架构文档统一为本规范的中英文版本，旧文档及引用已移除。既有 canonical Principal、URN、HTTP route、token、SCIM subset 与 SDK wire contract 保持不变；目标能力与当前实现的差距见下节。

直接 LDAP 登录作为 opt-in 能力加入现有认证链路；企业准入、新鲜度和一致性要求仍需补齐。升级必须明确现有 group ID 映射、策略 revision、存量 RoleBinding 和本地凭据是否符合企业模式，不能通过无声改名把旧配置当成已经合规。

<a id="reference-implementation"></a>
## Reference Implementation（参考实现与差距审查）

**2026-12-27 源码复核**涵盖原生 OIDC issuer、联邦 Provider、Principal 解析、策略持久化/发布、管理面认证、Gateway、SDK 及对应纵向场景。用户 Authorization Code + PKCE 与 workload `client_credentials` + `private_key_jwt` 共用 `/auth/oidc/token`；密码和联邦验证先建立 AS session。R1、R2、R4 和 R6 仍待补齐。R3 记录授权改为逐请求读库后仍需验证的多副本行为。

### 已实现且方向一致的边界

| 代码 | 已有能力 |
|---|---|
| [AuthN](../../src/authn/src/handler/) | 统一身份绑定、OIDC 签发、可选 SAML IdP、OIDC/OAuth2-like/SAML/LDAP 联邦与本地凭据 |
| [`migration`](../../migration/) | PostgreSQL/SQLite DDL 与 DML：canonical Principal/identity 唯一约束、独立 credential 与资源授权目录 |
| [`Envoy SecurityPolicy`](../../deploy/helm/authguard/templates/gateway/security-policy.yaml) | 受保护业务路由 canonical JWT + `ext_authz`，`failOpen: false` |
| [`AuthZ evaluator`](../../src/authz/src/handler/policy/mod.rs) | URL-to-URN、RoleBinding、显式 DENY 与默认拒绝 |
| [SDK 授权](../../src/sdk/README.md#authorization) | 签名/opaque scope 与显式列映射的 allow/deny SQL 编译 |
| [`Principal connectors`](../../src/authz/src/handler/principal.rs) | Keycloak/LDAP/HTTP discovery 与 SCIM subset 管理面投影 |

### 重要差距与修复优先级

P1 表示会破坏本企业治理/撤权/一致性要求的优先事项；P2 表示所要求能力缺失或集成需要补齐。排序是设计审查优先级，不是已验证的外部可利用性评级。

| ID | 优先级/状态 | 源码证据与影响 | 所需收敛 |
|---|---|---|---|
| R1 | P1 | [`evaluate_request`](../../src/authz/src/handler/authorization.rs#L751) 直接做本地 RoleBinding 判定；[`AuthorizationEvaluator`](../../src/authz/src/handler/policy/mod.rs#L69) 没有独立集团准入 gate。单纯添加本地 ALLOW 可以不依赖集团模块批准。 | 增加权威准入投影、module 映射及无法被本地 ALLOW 覆盖的交集判定；同时约束管理面。 |
| R2 | P1 · 部分解决 | AuthZ 实时检查 `iam_group_member` 中已登记组的成员。未登记组仍可使用已验证的 JWT group 声明。SCIM `members` 尚未自动投影到成员表。 | 同步组成员记录，并按实际令牌时效验证未登记组的撤权窗口。 |
| R3 | P1 · 部分解决 | [授权处理器](../../src/authz/src/handler/policy_access.rs) 在每次判定时从共享数据库读取 Policy 和有效 Binding。已签发的访问范围受配置的 TTL 约束。 | 专项验收多副本并发发布、故障切换和撤权传播时效。 |
| R4 | P1 | [`ApiAuthenticator`](../../src/authz/src/router/mod.rs#L50) 以单一静态 bearer 保护合并后的 policy、Principal 与 SCIM API；[`router`](../../src/authz/src/router/mod.rs#L111) 没有管理员/同步代理细分授权。Dashboard 同样使用管理 token。 | 分离管理者、provisioner 与域内权限范围，接入受信身份和审批约束，建立持久审计。DSP workload token 不是当前 API token 的即插即用替代品。 |
| R5 | 已实现 | [`LdapFederationRouter`](../../src/authn/src/router/federation/ldap.rs) / [`LdapFederationHandler`](../../src/authn/src/handler/federation/ldap.rs) 已接入 search-and-user-bind、AS session、metadata 和 Hosted Login；业务 token 统一经 `/auth/oidc/token` 签发。 | [`LDAP 专项测试`](../../src/authn/tests/handler/federation/ldap.rs) 覆盖真实目录与预绑定/显式关联复用；AuthZ discovery 继续独立配置。 |
| R6 | P2 | [`IProviderAdapter`](../../src/authn/src/provider/oauth2/mod.rs) 是编译期扩展契约，不是运行时专有协议插件注册机制。OAuth2-like 配置可接入同类端点；无直接 SPNEGO 实现。 | 对可配置 DSP 优先用现有 OAuth2-like；对专有协议补齐显式 Adapter 组装与真实契约测试。Kerberos 可由上游 SSO 终止，是否直接支持需单独实现。 |
| R7 | 已实现；DSP 集成仍需按部署验证 | [`token_exchange`](../../src/authn/src/handler/federation/oauth2.rs) 要求已有受信身份绑定且 Principal kind 一致。原生 OIDC workload 注册绑定固定 active WORKLOAD，请求者不能通过 kind 创建或提升 Principal 类型。 | 验证外部 DSP 身份契约及预置绑定；原生 IAM/Terraform 履约归外部平台。 |

### 可执行覆盖与边界

全部 E2E（包括 API fixture 场景）均从 [`runner.py`](../../use-cases/customer-growth-analysis-platform/runner.py) 执行，证据遵循 `reports/round-XX/evidence/NN/`。以下按已实现能力映射纵向场景，未完成的架构要求不得标记为已通过。

| 边界 | 纵向场景证据 | 限制 |
|---|---|---|
| User/workload OIDC 签发 | `authn/standalone/s04_oidc_login.py`：发现、code/PKCE、私钥断言、重放/非法参数、密钥轮换、禁用 Principal、SQLite/PostgreSQL 重启、真实 TLS Envoy/PDP 与四语言 SDK | 不提供 password grant、共享密码 workload 登录、implicit 或 refresh token |
| 下游 SAML 浏览器 SSO | [场景 07](../../use-cases/customer-growth-analysis-platform/verifier/authn/standalone/s07_saml2_login.py)通过 OneLogin `python3-saml` SP 与 Chromium 经 TLS 验证 Hosted Login、会话复用、签名断言及非法请求和重放拒绝 | 需启用 `authn.standalone.saml2_server` 并注册 SP。支持 SP 发起、HTTP-Redirect 请求与 HTTP-POST 响应。 |
| 动态企业联邦 | [场景 08](../../use-cases/customer-growth-analysis-platform/verifier/authn/federation/s08_dynamic_federation_login.py) 经真实 Keycloak 按邮箱域名路由，分别完成原生 OIDC 和 SAML 服务端登录，并验证租户 IdP 互斥、切换及重启持久化 | SQLite、PostgreSQL 与独立 SP 验证 |
| 外部认证 | `authn/federation/s10`–`s18`、`authn/standalone/s19`–`s25` 及 `s04`：真实 Keycloak OIDC/SAML、LDAP user bind、密码/TOTP、WebAuthn、钱包；各 OAuth2 Provider 使用明确的 mock IdP | 专有 DSP/custom SPI 注册和直接 SPNEGO 仍属 R6 |
| 身份预授权 / SCIM | `authz/s30_principal_preauthorization.py`：精确身份收敛、幂等物化、禁用/恢复与授权持久化 | SCIM 存储不能证明组成员撤权或集团准入已生效（R1/R2） |
| API/数据执行 | [场景 31](../../use-cases/customer-growth-analysis-platform/verifier/authz/s31_gateway_authorization.py)验证真实 Envoy JWT/ext_authz、USER/WORKLOAD 区分、五个栈、SQL scope、CRUD 拒绝、header/token 篡改与种子数据不变 | 未验收所有外部业务的批量/后台/对象存储路径 |
| 员工资源申请 | [场景 33](../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py)验证真实 LDAP、Profile UI、有界审批委派、单步审批、五栈行范围读取和 AuthZ 重启后的持久化 | 需要配置员工权限申请与符合条件的审批人。集团准入和多副本行为仍按 R1/R3 验收。 |
| 管理与 UI | `web/s40_authguard_ui.py`、`s41_hosted_login.py`、`s42_module_federation.py`：revision 感知编辑、安全回跳、浏览器导航、独立/MF 页面隔离及菜单按需导入 | `s32` 明确使用管理 API fixture；单进程 revision 检查不等于 R3/R4 已完成 |
| 运行证据 | `otel/s50_metrics.py`、`s51_tracing.py`、`s52_logs.py` | 证明所执行拓扑的可观测性，不证明多副本一致性 |
| 产物生命周期 | `infra/s03_release_lifecycle.py`：真实 Git/Helm 配合明确的 GitHub/GHCR API fixture；Release 校验真实发布的 platform descriptor 和 Chart 拉取 | fixture 不代替真实合并后的 Release 执行 |

集团 gate 绕过防护、旧 JWT 的当前组成员撤权、并发多 PDP 策略更新/重启、provisioner/admin 隔离，仍需先补实现，再增加验收场景，才能称企业模式完整。原生 Kafka/云 IAM/Terraform 和直接 Kerberos 的验收由对应部署环境承载。

### 原文档需要纠正的关键描述

1. LDAP 用户 bind 登录属于 AuthN，目录 pull/materialization 属于 AuthZ 管理面；两者现已分别实现，使用同一身份键复用 Principal。
2. “资源权限本地管理”遗漏了集团模块准入必须构成授权上限；另一方面“所有权限全放 LDAP”也遗漏了部门内细粒度委派。本规范明确两个层级。
3. “SCIM 更新 Group 即完成生命周期管理”“PostgreSQL 支持多副本即等于策略同步”“可配置 custom 即支持 DSP 专有协议”均超出了代码证据。
4. “外部 IdP 无运行时依赖”过于绝对；登录依赖所选 Provider，业务热路径与目录同步应分别讨论。
5. “2C 不需要鉴权”“原生中间件均非 HTTP”“部署两套即完全隔离”均不是准确的通用结论，必须分别补上 owner/tenant、产品原生权限和真实故障域条件。
6. workload → 业务 API 必须接入 AuthGuard；workload → 原生资源由产品认证鉴权，不能笼统排除所有 SA。SDK 的数据范围求值和 AuthZ 的接口判定是不同阶段，AuthZ 不代理 CUD。
7. 业务 UI 经管理 API 写库后还需发布运行时策略；“直接改 DB 所以立即生效”不符合当前多副本实现。

<a id="security-considerations"></a>
## Security Considerations（安全考虑）

- 凭据权威、准入事实、细粒度策略与实际执行点 MUST 分别指定。企业模式下不得通过本地注册、隐式 federation 登录或管理 API 绕过集团身份与准入。
- Envoy → AuthZ 的 canonical identity 信任依赖可验证的入口与内部网络边界；AuthZ 解码已由入口验证的 JWT 不是通用 Provider token 验证器。业务服务和 gRPC listener 不得暴露可绕过入口的公共路径。
- 组移除、账号禁用、模块撤销与显式 DENY 都需有界传播；同步失败不得无期限使用“最后一次成功”的权限。JWT 与短期 scope 不是瞬时撤权协议。
- SDK scope、HMAC 密钥与 native workload 凭据需要域/用途隔离。HMAC 验证者持有签名能力，密钥分发不能被当成公开 JWKS。
- URL、SQL、对象存储前缀及后台任务必须使用同一身份/资源语义，防止 IDOR、批量操作漏过滤和高权限 SA 的 confused deputy。UI 可见性不构成授权证据。
- 登录 state/nonce、回跳目标、step-up、凭据存储和服务端 RPC allow list 必须保留各自协议约束。日志/trace 不得记录密码、OTP、Provider token、签名原文或 scope secret。

<a id="test-cases"></a>
## Test Cases（符合性验收）

| 场景 | 必须得到的结果 |
|---|---|
| 同一 USER 经浏览器和受限 USER token exchange 登录 | 解析到相同 USER Principal，错误 issuer/audience 被拒绝 |
| USER 与其应用的 SA 分别访问业务 API | 保持不同类型和 Principal；SA 不能冒用用户，用户令牌不能声明为服务身份 |
| SA 未获业务 API 的 action/resource 权限 | 即使已获数据库或云 IAM 权限，业务 API 仍拒绝 |
| LDAP 搜索 SA bind 成功、用户密码错误或为空 | 用户登录失败；不得产生 token 或持久化用户密码 |
| 已有 OS Kerberos 凭据、可信 SSO origin | 由浏览器与 SSO 完成 Negotiate；后端不会凭空继承桌面身份 |
| 有部门 ALLOW、没有集团模块准入 | 拒绝；修改本地 RoleBinding 或 UI 不能绕过 gate |
| 从批准组移除用户，但保留该 Group ACTIVE | 在声明的撤权窗口内，旧 JWT、所有 PDP 副本及后续 scope 不再允许访问 |
| SCIM members 更新后用户重新登录 | canonical group membership 与来源一致，不能仅验证 JSON 已保存 |
| 业务 UI 在线修改细权限 | 经管理 API 写库与发布，后续请求采用回执中的生效 revision |
| 两个 PDP 副本并发改策略，另一个副本服务请求 | stale revision 写入被拒绝；撤销在窗口内传播；重启 revision 不回退 |
| 2C 用户替换 URL/SQL 参数访问其他用户记录 | owner/tenant 检查拒绝，包含列表、写入、批量与后台路径 |
| SA 直接访问 Kafka/DB/bucket，未获对应权限 | 原生认证授权拒绝；不调用 AuthGuard，也不复用业务 API grant |
| `workload-iam-sot` 的项目 IAM policy PR 合并 | Terraform 按项目权限履约云 IAM；不修改 AuthGuard 业务 API 策略 |
| 2C token 进入 2B 栈，或单域 DSP/DB/Redis 故障 | 跨域 token 被拒绝；故障影响符合已定义的隔离边界 |
| 仅有 SCIM provisioning 权限的调用者修改 RoleBinding | 拒绝并记录可审计事件 |

现有契约位于 [`src/authn/tests`](../../src/authn/tests)、[`src/authz/tests`](../../src/authz/tests)、[`src/sdk`](../../src/sdk) 与 [`customer-growth reference`](../../use-cases/customer-growth-analysis-platform)。R5 的真实目录测试已执行；企业符合性仍需补齐其余未完成项和跨组件用例。

<a id="references"></a>
## References（参考资料）

- 结构参考：[ERC-3009](https://eips.ethereum.org/EIPS/eip-3009)；规范用语：[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html)、[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)。
- OAuth/OIDC：[RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html)、[PKCE / RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html)、[Introspection / RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)、[Token Exchange / RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html)、[Security BCP / RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)、[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)。
- 目录与企业 SSO：[LDAP / RFC 4511](https://www.rfc-editor.org/rfc/rfc4511.html)、[Kerberos / RFC 4120](https://www.rfc-editor.org/rfc/rfc4120.html)、[HTTP Negotiate / RFC 4559](https://www.rfc-editor.org/rfc/rfc4559.html)、[SCIM Schema / RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html)、[SCIM Protocol / RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html)。
- 认证器：[TOTP / RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)、[WebAuthn](https://www.w3.org/TR/webauthn-3/)、[CAIP-122](https://standards.chainagnostic.org/CAIPs/caip-122)、[ERC-4361](https://eips.ethereum.org/EIPS/eip-4361)、[ERC-1271](https://eips.ethereum.org/EIPS/eip-1271)、[ERC-6492](https://eips.ethereum.org/EIPS/eip-6492)、[BIP-322](https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki)。
- 资源与执行：[URN / RFC 8141](https://www.rfc-editor.org/rfc/rfc8141.html)、[Envoy External Authorization](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto)。

## Copyright（版权）

本设计文档遵循本仓库的 [Apache License 2.0](../../LICENSE)。
