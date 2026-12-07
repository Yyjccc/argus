---
name: git-commit
description: >-
  Write an Argus commit: check the working tree, stage only task-relevant files,
  and produce one Conventional Commit with a module/area scope. Use when the
  user asks to commit, amend, or split staged changes into commits.
user-invocable: true
---

# 提交改动

用户明确要求 commit 时才用这条流程。**不要**在没被要求时自行提交。

## 1. 看状态

```bash
git status -sb
git branch --show-current
git log --oneline -10        # 对齐现有 scope 与用词
git diff                     # 未 staged
git diff --staged            # 已 staged
```

- 非平凡改动不要直接提交 `main`（除非维护者明确要求；若直接在当前分支提交，需说明原因、范围与验证情况）。
- 工作区里有与本次任务无关的改动或未跟踪运行目录（如 `datas/`、`bin/`、`release/`、`runtime/`）时跳过它们，不要顺手清理、不要 `git stash`、不要 `reset --hard`。

## 2. 检查内容

- 没有密钥、`.env`、私人配置、真实目标、客户数据、真实会话数据、未脱敏日志或截图。
- 没有删减测试、弱化断言或加长超时来换绿灯。
- 没有夹带格式化 / 顺手重构产生的无关 diff。
- 行为、CLI 参数、API、Schema、配置模板、规则或代理规范变化时 → 同步对应测试与文档（`CLI.md`、`CONTRIBUTING.md`、`AGENTS.md`、`docs/` 等）。
- 按改动范围跑过对应测试与门禁（见 `AGENTS.md` 验证矩阵与 `CONTRIBUTING.md`）。

## 3. Stage

```bash
git add <只加本次任务的文件>
git diff --staged
```

需要拆成多个 commit 时按主题拆（一个 commit 一件事），不要用 `git add -A` 或 `git commit -a` 一把梭。

## 4. 写信息

Conventional Commits，scope 用模块或产品面短名，与 `git log` 里的历史一致（如 `server`、`scanner`、`agent`、`ui`、`cloud`、`mcp`、`yaksha`、`proto`、`arch`、`docs`、`ci`、`arsenal`）：

```text
fix(agent): give shutdown priority over expired reconnect backoff
refactor(server): decompose oversized db, grpc, cloud, and api files into cohesive modules
test(ui): wait for credential table loading before clicking reveal
docs(agents): update architecture map and PR workflow
```

规则：

- 类型：`feat` `fix` `refactor` `perf` `test` `docs` `build` `ci` `chore` `style`。
- 标题说清行为变化，不写「update code」「fix bug」。
- 标题与正文语言保持一致（中文或英文均可，但同一次提交别混）。
- 破坏性改动：`feat(api)!: …`，并在正文写迁移方式。
- 不写「已验证」，除非正文附了实际命令与结果。

多行：

```bash
git commit -m "fix(agent): give shutdown priority over expired reconnect backoff" -m "原因：重连退避到期时优先响应退出信号，避免阻塞进程关闭。"
```

## 5. 收尾

```bash
git status -sb
git show --stat HEAD
```

`push` 与开 PR 是独立动作，用户没要求就不做（开 PR 见 `.agents/skills/create-pr/SKILL.md`）。
