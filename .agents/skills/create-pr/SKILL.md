---
name: create-pr
description: >-
  Open an Argus pull request: verify the branch and tests, push, fill the PR
  template with changes, Before/After diffs, verification evidence, and issue links.
  Use when the user asks to push a branch or open/update a pull request.
user-invocable: true
---

# 开 PR

用户明确要求 push / 开 PR 时才用。完整闭环默认流程：`(issue ->) branch -> code -> test -> commit -> push -> PR -> review -> merge -> close`（Issue 非强制前置；完整安全审查留在 PR 后的 `review` 阶段进行）。开 PR 前必须有已提交的改动（没提交先走 `.agents/skills/git-commit/SKILL.md`）。

## 1. 前提检查

```bash
git status -sb              # 有无未提交改动；不在 main 上直接提交（除非维护者明确要求）
git log --oneline main..HEAD
git diff --stat main...HEAD
```

- 分支只包含本次任务的 commit，无夹带的无关改动。
- 如有直接提交到 `main` 的特殊维护者指令，说明原因、范围与验证情况。
- 验证跑过，并留下可复制的证据：命令 + 结果摘要。
- 行为、CLI、API、Schema、配置模板、弹药库或协作规范变化时 → 同步对应测试与文档（`CLI.md`、`CONTRIBUTING.md`、`AGENTS.md`、`docs/` 等）。

## 2. 跑验证

按改动范围选，不要为小改跑无关耗时项（完整列表见 `AGENTS.md` 验证矩阵）：

```bash
# 按需选择对应模块测试
go test ./scanner/... ./tools/...
make nuclei-embed-test
cd shared/proto && go test ./...
cd server && go test ./...
cd mcp && go test ./...
cd yaksha && GOWORK=off go test ./...
npm --prefix server-ui run lint && npm --prefix server-ui run test -- --run && npm --prefix server-ui run build
npm --prefix server-ui run test:smoke
make db-verify
make cloud-smoke

# 仓库静态门禁
make source-size-check && make brand-check
```

跨模块或合并前推荐跑完整 `make ci`。失败就修或如实说明，不要用重试、加长超时、弱断言藏起来。

## 3. Push

```bash
git push -u origin <branch>
```

不要 force push 到已推送并被 review 的分支；不要在没被要求时动 `main`、发 tag 或发版。

## 4. 写 PR

严格按 `.github/PULL_REQUEST_TEMPLATE.md` 的结构填写：

- **关联 Issue** — 使用 `Fixes #n` / `Closes #n` / `Resolves #n`；无关联时直接说明变更背景与原因。
- **为什么改（Why）** — 说明改动动机、背景问题或维护目标。
- **改了什么（What Changed）** — 简明列出核心变更点，并勾选影响范围。
- **变更前后对比（Before / After）** — 必须明确拆分为 `Before（Change 之前）` 与 `After（Change 之后）` 两部分：
  - 前端改动尽量贴脱敏后的前后对比截图/GIF（勿暴露真实目标、客户数据或凭据）；
  - 后端/Agent/Scanner/DB 逻辑改动说明关键接口、状态流转、权限/锁序或调用链的前后对比。
- **怎么验证（How to Verify）** — 贴真实命令与结果摘要；未跑部分写明原因与替代证据。
- **提交前自查** — 轻量自查即可：确认无密钥、`.env`、私人配置、真实目标或真实会话数据；未删减或弱化测试；未夹带顺手重构；未削弱认证/RBAC/租户隔离/对象归属校验或安全默认值。
- **风险与回滚 & 文档同步** — 交代潜在风险、回滚方式及文档同步情况。

标题与 commit 同格式（Conventional Commits）。

## 5. 之后

- 完整安全审查留在 PR 创建后的 `review` 阶段进行；不擅自 merge、不擅自关 issue。
- Review 提出改动时：新 commit 追加，不要 force push 覆盖已被 review 的历史。
- 大改动（新依赖、public API、数据模型、权限/安全模型）先在对齐阶段讨论过再开 PR。
