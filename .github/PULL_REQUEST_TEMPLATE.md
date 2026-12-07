## 关联 Issue

<!-- 如有对应 Issue，请保留并填写编号（如 Fixes #123）；无关联 Issue 请简述变更背景与原因 -->

Fixes #

若无关联 Issue，请简述变更背景与原因：

-

## 为什么改（Why）

<!-- 说明本 PR 要解决的问题、背景痛点或维护目标 -->

## 改了什么（What Changed）

<!-- 简明列出核心变更点 -->

-
-

### 影响范围

- [ ] scanner / CLI
- [ ] server / API
- [ ] agent / gRPC
- [ ] mcp
- [ ] yaksha
- [ ] server-ui
- [ ] database / migration
- [ ] POC / EXP / Workflow / rules
- [ ] AI Copilot
- [ ] cloud / OSS / deployment
- [ ] CI / release
- [ ] docs only
- [ ] other:

## 变更前后对比（Before / After）

### Before（Change 之前）

-

### After（Change 之后）

-

### 前端变化对比图（涉及前端时尽量提供；截图前请先脱敏）

| Before（Change 之前） | After（Change 之后） |
| :---: | :---: |
| <!-- 粘贴变更前截图 / GIF，或填写“不涉及前端” --> | <!-- 粘贴变更后截图 / GIF，或填写“不涉及前端” --> |

### 后端逻辑对比（涉及后端 / Agent / Scanner / DB 时提供）

<!-- 说明接口契约、状态流转、权限校验、SQL/锁序或调用链在变更前后的差异 -->

- **Before**：
- **After**：

## 怎么验证（How to Verify）

已执行的验证命令与结果摘要：

```bash
# 粘贴实际执行的测试、lint、build 或 smoke 命令及结果
```

未执行的检查及原因（若无可写“无”）：

-

## 提交前自查

<!-- 提交 PR 前做轻量自查即可；完整安全审查在 PR 创建后的 review 阶段完成 -->

- [ ] **无敏感信息与私人配置**：已确认不含密钥、`.env`、私人配置、真实目标或未脱敏会话数据/截图
- [ ] **未弱化测试或夹带无关改动**：未删减测试、未弱化断言、未夹带顺手重构
- [ ] **安全边界未被削弱**：未放宽认证、RBAC、租户隔离、对象归属校验、高危链路人工确认/审计或安全默认值

## 风险与回滚

- **潜在风险**：
- **回滚方式**：

## 文档同步

- [ ] README 已同步
- [ ] CONTRIBUTING / AGENTS / SECURITY 已同步
- [ ] docs 已同步
- [ ] 配置模板或部署文档已同步
- [ ] 不需要文档更新，原因：
