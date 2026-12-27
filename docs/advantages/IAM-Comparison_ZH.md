# 开源 IAM 能力对比

[English](IAM-Comparison.md)

AuthGuard、Casdoor、Keycloak 和 authentik 都提供企业 SSO 与应用授权。**AuthGuard 将 Envoy 的请求判定经业务 SDK 落实到 SQL 查询和写入。** 员工、合作方与工作负载可以共用 API 和业务表，按各自权限访问数据行。

## 能力对比

✅ 内置支持或有官方集成 · ◐ 需独立执行组件 · ❌ 所查官方文档未见等价的内置流程。

| 能力 | AuthGuard | Casdoor | Keycloak | Authentik |
| --- | :---: | :---: | :---: | :---: |
| **路由到资源 URN 的策略 (AWS-like)** | ✅ 层级 URN + 条件 | ❌ | ❌ | ❌ |
| **请求绑定的行级允许与拒绝范围** | ✅ 签名上下文或短期令牌 | ❌ | ❌ | ❌ |
| **从子资源 URN 汇总 SQL 列表范围** | ✅ 合并允许范围、排除拒绝项 | ❌ | ❌ | ❌ |
| **SQL 行级鉴权** | ✅ SDK 生成参数化谓词 | ❌ | ❌ | ❌ |
| **审批后授予 SQL 行级权限** | ✅ 绑定资源 URN 的 Binding | ❌ | ❌ | ❌ |
| OIDC 服务端（下游） | ✅ | ✅ | ✅ | ✅ |
| SAML 2.0 IdP（下游） | ✅ | ✅ | ✅ | ✅ |
| OIDC 客户端（上游联邦） | ✅ | ✅ | ✅ | ✅ |
| SAML 2.0 SP（上游联邦） | ✅ | ✅ | ✅ | ✅ |
| LDAP、密码、TOTP、Passkey | ✅ | ✅ | ✅ | ✅ |
| SCIM 2.0 用户与组接收 | ✅ 部分接口 | ✅ | ✅ Realm API | ✅ SCIM Source |
| OAuth 2.0 Client Credentials | ✅ | ✅ | ✅ | ✅ |
| 应用授权 | ✅ Policy / Binding | ✅ Casbin / AuthZEN | ✅ Authorization Services / UMA | ✅ 策略 / Entitlements |
| 网关接入 | ✅ Envoy gRPC `ext_authz` | ✅ Forward Auth | ◐ 独立 PEP | ✅ Proxy Outpost |
| 开源许可证 | Apache 2.0 | Apache 2.0 | Apache 2.0 | 核心 MIT |

<details>
<summary>对比依据与协议细节</summary>

对比复核于 2026-12-27。表中五项 ❌ 对应从路由策略到 SQL 的具体内置流程。共同协议与部署集成以 Casdoor 的对比文档为起点，并查阅各项目的官方资料。[Casdoor 与 Keycloak](https://casdoor.ai/docs/comparison/casdoor-vs-keycloak/) · [Casdoor 与 authentik](https://casdoor.ai/docs/comparison/casdoor-vs-authentik/)

- AuthGuard 认证与联邦。[OIDC 服务端](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#native-oidc) · [SAML IdP](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#native-saml) · [上游联邦](../../etc/authguard.yaml) · [本地凭据](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#identity-protocols) · [SCIM 实现边界](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#reference-implementation) · [工作负载 SDK](../../src/sdk/README.md#workload-authentication)
- AuthGuard 授权。集合列表范围由子资源 URN 授权汇总，委派审批可生成固定版本、限定业务资源的 Binding。[资源策略](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#resource-policy) · [Scope 交付](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#scope-enforcement) · [SQL 范围 SDK](../../src/sdk/README.md#authorization) · [Envoy SecurityPolicy](../../deploy/helm/authguard/templates/gateway/security-policy.yaml) · [场景 31](../../use-cases/customer-growth-analysis-platform/verifier/authz/s31_gateway_authorization.py) · [场景 33](../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py)
- Casdoor 认证与联邦。[OIDC 服务端](https://casdoor.ai/docs/how-to-connect/oidc-client/) · [SAML IdP](https://casdoor.ai/docs/how-to-connect/saml/overview/) · [OIDC 联邦](https://casdoor.ai/docs/provider/oauth/oidc/) · [SAML 联邦](https://casdoor.ai/docs/provider/saml/custom/) · [LDAP](https://casdoor.ai/docs/ldap/overview/) · [登录方式](https://casdoor.ai/docs/application/signin-methods/) · [SCIM](https://casdoor.ai/docs/scim/overview/) · [Client Credentials](https://casdoor.ai/docs/how-to-connect/oauth/)
- Casdoor 授权。Casbin 支持自定义资源标识和判定，AuthZEN 支持资源搜索。[权限模型](https://casdoor.ai/docs/permission/overview/) · [Casbin API](https://casdoor.ai/docs/permission/exposed-casbin-apis/) · [AuthZEN](https://casdoor.ai/docs/agent/authzen/) · [Python SDK](https://github.com/casdoor/casdoor-python-sdk#permissions-and-enforcement) · [Envoy 接入](https://casdoor.ai/docs/integration/C%2B%2B/Envoy/) · [Forward Auth](https://casdoor.ai/docs/site/overview/)
- Keycloak 支持资源和 scope 权限、权限令牌（RPT）和 UMA 资源所有者审批，由资源服务的策略执行器或其他 PEP 执行。当前官方文档已包含 Realm 原生 SCIM。[服务管理](https://www.keycloak.org/docs/latest/server_admin/index.html) · [Authorization Services 与 UMA](https://www.keycloak.org/docs/latest/authorization_services/index.html) · [SCIM 发布说明](https://www.keycloak.org/docs/latest/release_notes/)
- authentik 提供应用内 Entitlements 和 Proxy Outpost，并有官方 Envoy 接入文档。应用与 Entitlement 的访问申请属于 Enterprise 预览功能。[OIDC](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/) · [SAML](https://docs.goauthentik.io/add-secure-apps/providers/saml/) · [身份源](https://docs.goauthentik.io/users-sources/sources/) · [SCIM Source](https://docs.goauthentik.io/users-sources/sources/protocols/scim/) · [Entitlements](https://docs.goauthentik.io/add-secure-apps/applications/manage_apps/) · [Envoy](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_envoy) · [访问申请](https://docs.goauthentik.io/add-secure-apps/access-requests/)
- 许可证文件。[AuthGuard](../../LICENSE) · [Casdoor](https://github.com/casdoor/casdoor/blob/master/LICENSE) · [Keycloak](https://github.com/keycloak/keycloak/blob/main/LICENSE.txt) · [authentik](https://github.com/goauthentik/authentik/blob/main/LICENSE)

</details>

## 一条资源策略如何约束实际数据行

1. **定义业务资源。** Policy 将受保护路由映射到操作和资源，例如 `urn:iam:default:crm:customer:stores/nyc/customers/123`。授权可以绑定到用户、组或工作负载，并叠加来源 CIDR、时间窗口、HTTP 属性或已验证的身份声明。RFC 8141 定义通用 URN 语法。资源层级、通配符和策略条件由 AuthGuard 定义。[URN 标准](https://www.rfc-editor.org/rfc/rfc8141.html) · [Policy 和 Binding 示例](../../README_ZH.md#保护业务-api)
2. **把有效范围交给业务。** Envoy 拒绝未获准的请求。获准查询项目列表时，AuthZ 将授权与当前项目的子资源求交，排除显式拒绝的资源。[资源策略](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#resource-policy) · [Scope 交付](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#scope-enforcement)
3. **在实际 SQL 中落实权限。** 业务通过允许的列映射，将业务过滤和 SDK 生成的参数化范围谓词组合起来。读取、更新和删除都使用这一范围，创建时还要校验新记录的租户、所有者和父资源。[SDK 接入](../../src/sdk/README.md#protect-one-route)

客户增长示例对同一个列表接口断言两组结果。读者看到任务 `1、2、6`，受 VIP 任务显式拒绝约束的编辑者只看到 `1、6`。读者更新任务 `1` 得到 HTTP 403，记录保持 `READY`。场景 31 经过实际部署的 Envoy、AuthZ、SDK 和 PostgreSQL。直接访问数据库和云资源由平台原生权限控制。[业务示例与验证](../../use-cases/customer-growth-analysis-platform/README.md#same-api-different-rows)

员工资源申请支持按 Policy 或 Role 与资源 URN 委派审批。审批通过后，系统为申请范围创建固定版本的 Binding。场景 33 验证该授权如何落实到五种业务实现的 SQL 行级读取。[员工资源权限申请](../architecture/Authguard-AuthN-AuthZ-Whitepaper_ZH.md#企业入职与资源权限申请) · [场景 33](../../use-cases/customer-growth-analysis-platform/verifier/authz/s33_resource_policy.py)
