# 贡献与协作指南

Argus 面向合法授权的安全测试、分布式扫描、规则治理、云资源调度和 AI Copilot。贡献者与代码代理共同遵守本文、[AGENTS.md](AGENTS.md) 与 [SECURITY.md](SECURITY.md)。

## 核心原则

- `main` 保持可构建、可发布；日常改动通过短生命周期分支与 PR 合并（推荐 Squash and merge，合并后清理任务分支）。
- 不提交真实凭据、Token、Cookie、API Key、连接串、真实目标、客户数据、未脱敏日志或本地配置/运行产物。
- 不削弱认证、RBAC、租户隔离、对象级授权、CORS、危险操作确认、审计或安全默认值；涉及对象标识的接口必须校验用户对目标对象的访问权限。
- AI Copilot、POC/EXP、Workflow、Dir 字典、云资源、OSS 分发与 Agent 执行链路默认保持草稿优先、人工确认、审计留痕与最小权限。

## 分支、Issue 与 PR

- **Issue（不强制前置）**：若已有对应 Issue，在 PR 中通过 `Fixes #n` / `Closes #n` / `Resolves #n` 关联；无关联 Issue 时直接在 PR 中说明变更背景与原因即可。
- **分支命名**：按功能语义命名（如 `feat/*`、`fix/*`、`refactor/*`、`docs/*`、`test/*`、`chore/*`）；紧急线上修复用 `hotfix/*`（先 PR 回 `main`，有活跃 `release/*` 时同步）；版本冻结用 `release/*`。不强制要求分支名携带 Issue 编号。
- **Commit 规范**：使用 Conventional Commits（`type(scope): summary`，支持 `feat` / `fix` / `refactor` / `perf` / `test` / `docs` / `build` / `ci` / `chore` / `style`），一个提交聚焦一件事。
- **PR 要求**：标题遵循 Conventional Commits，正文按 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) 写清**为什么改、改了什么、变更前后对比（Before / After，前端尽量附脱敏对比图、后端说明逻辑变化）、怎么验证、提交前轻量自查及风险回滚**；完整安全审查在 PR Review 阶段完成。

## 验证与合并底线

- 按改动范围执行对应验证（各模块验证矩阵见 [AGENTS.md](AGENTS.md)），跨模块或合并前推荐运行 `make ci`。
- 改动数据库 schema 时遵循 [deploy/db/README.md](deploy/db/README.md) 并运行 `make db-verify`；部署与发布见 [deploy/README.md](deploy/README.md)。
- **不可合并情形**：未通过必要 CI/验证且无合理说明、破坏安全边界或泄露敏感信息、安全敏感改动未完成安全 review（或未说明权限/确认/审计/失败与回滚）、未解决评审意见，或涉及 schema/部署/配置变更未同步说明与回滚方式。
