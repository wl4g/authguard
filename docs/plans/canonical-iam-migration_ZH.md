# IAM 模型迁移计划

## 影响范围

- `migration/` 和 `src/common/src/storage/migration/` 管理 PostgreSQL、SQLite 的版本化 DDL 和 DML。两个服务读取同一版本历史。初始版本随二进制打包，两个数据库分别使用自己的执行锁和事务。
- `src/common/src/storage/authn/` 管理身份绑定、凭据和联邦注册。联邦注册保留 API 使用的字符串 provider key。持久化 ID 使用 UUIDv7，时间使用 UTC epoch milliseconds。
- `src/common/src/storage/authz/`、`src/authz/src/handler/policy/`、`src/authz/src/router/` 负责项目、Policy 版本、Role 版本、授权与审批记录。管理 API、PEP 和 employee API 应读取同一套授权记录。
- `src/common/src/utils/policy_urn.rs`、各 SDK 和 `web/src/` 对齐 URN、资源约束和公开 API。部署配置、白皮书和集成契约使用 `backend-apps`。
- E2E 场景 00–06、10–26、30–33、40–42、50–52 分别检查初始化、配置、协议、授权、界面和可观测性。所有场景通过统一 runner 运行。

## 新库初始化与验证

1. PostgreSQL 和 SQLite 各保留一个初始版本。服务在同一事务中执行 DDL、DML 并更新 `_migration`。后续版本按时间戳追加，已执行版本的校验和随账本保存。
2. 先在隔离数据库校验表、约束、索引和初始化记录，再运行服务启动与重启场景。两个服务共享迁移历史。SQLite 每个连接开启外键约束。
3. 校对全部 103 条系统策略的方法、路径与 scope，验证启动和重启均保持策略 ID。业务策略通过管理 API 导入，测试权限边界、语义版本、批次回滚和快照更新。
4. 在空库创建项目、角色、委派和绑定，按新模型验证授权。获批请求产生指向等价目标和范围的 Binding，功能权限与 SDK 行级约束均从生效 Binding 计算。
5. 生产部署前备份数据库，记录当前程序版本和迁移账本，演练恢复。应用下一版本遇到迁移错误时退出启动并回滚本次事务。恢复已发布的数据库版本时先停写并保全审计数据，再恢复程序及其对应的备份。

## 实现与验收

- PostgreSQL 与 SQLite 的初始版本各包含十一张 IAM 表。Role 与 Policy 使用固定版本 ID，直接授权、角色与审批都通过 iam_authz_binding 生效。网关只使用按已登记服务与 host 解析的规范 URN。
- 场景 30 通过版本化 Policy、Role 和 Binding API 发布项目权限。场景 31 分别校验两个项目列表与单任务权限，审批场景继续验证授权有效期、撤权和重启。
- 管理 API 保留 Actions 和 RoleBinding 路径。Actions 展示 Policy scope 并通过规范定义发布版本，RoleBinding 使用统一 Binding。停用或撤销保留历史记录。
- 开发库若已记录旧版初始脚本校验和，先备份需保留的数据，再用本版本初始化独立的新库。迁移器会拒绝已登记版本的校验和变化。
