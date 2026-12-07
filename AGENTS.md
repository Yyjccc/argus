# AGENTS.md

本文是 Argus 仓库的唯一完整代理指令（Codex、Claude Code、Grok 等均遵守）。执行任务前可结合 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [SECURITY.md](SECURITY.md) 了解协作流程与授权边界；其余相关约束文件：

- `CLAUDE.md` 只作为 Claude Code 入口引用本文件，不要维护第二套规则。
- 修改 `config/` 或 `scanner/common/config/` 弹药库时，同时遵守 [scanner/common/config/AGENTS.md](scanner/common/config/AGENTS.md)（以更深目录规则为准）。
- 本仓库是公开发布的上游副本，不随仓库分发维护者私有的远端主机、路径或身份配置。

---

## 1. 项目定位与全局架构

Argus 是面向**合法授权**安全测试、分布式攻击面管理（ASM）、漏洞巡航、规则治理、云资源调度与 AI Copilot 辅助运营的平台，同时保留开箱即用的单机 CLI 模式。

### 1.1 五域分离架构与模块布局

```text
server-ui/ (React 19 + TypeScript + AntD 5)
    │  /api/v1 (REST + SSE + WebSocket)
    ▼
server/ (控制面：API GW / gRPC Service / Scheduler / DB / AI Copilot / Cloud / Storage)
    ├── 依赖 ──▶ shared/proto/ (gRPC PB + ScanPlan + ScanPolicy + TargetUtil + ActiveFingerprint)
    ├── 内嵌宿主 ──▶ mcp/ (独立 MCP 协议代理 & 类型化客户端)
    │                  └── Loopback HTTP ──▶ yaksha/ (独立 Go Module 的 Yaklang EXP 沙箱运行时)
    ▲
    │ gRPC (Register / Heartbeat / Subscribe / ClaimTask / StreamResult / TaskComplete / Egress)
    │ + 内部规则接口 (/api/v1/arsenals/db*)
scanner/ (数据面：CLI + Agent + 扫描引擎内核)
    ├── cmd/cli & cmd/agent    # 可执行入口与信号收敛
    ├── internal/agent         # Agent 生命周期、gRPC 会话、容量上报、规则包同步、Egress
    ├── internal/engine        # 任务级 ScanContext、多阶段 DAG 流水线与快照复用
    ├── gopocs/ & lib/         # Go 原生 PoC 与 Nuclei / httpx / subfinder 等引擎
    └── common/                # 兼容层与内嵌规则基线（需与 config/ 保持双副本同步）
```

辅助目录：
- `deploy/`：PostgreSQL 纯 SQL 初始化/升级脚本（`deploy/db/init/*.sql`）、Compose、生产配置模板与发行包脚本（非运行时业务逻辑来源）。
- `tools/` & `scripts/`：静态门禁（`source-size-check`、`brand-check`）、弹药库同步及本地启动脚本。

详细架构与状态设计见：
- 架构地图与状态所有权：[docs/architecture/architecture-map.md](docs/architecture/architecture-map.md)
- 目录与组件职责：[docs/project-structure.md](docs/project-structure.md)
- 分布式扫描架构：[docs/distributed-scan-architecture.md](docs/distributed-scan-architecture.md)
- 租户与权限矩阵：[docs/tenant-rbac.md](docs/tenant-rbac.md)
- 数据库设计总览：[docs/db_schema.md](docs/db_schema.md)

### 1.2 核心架构与状态边界（防回归红线）

- **单向依赖拓扑**：
  - `shared/proto/` 不得反向依赖 `server/`、`scanner/`、`mcp/`、`yaksha/`。
  - `scanner/internal/engine` 不得反向依赖 `scanner/internal/agent`；`scanner/internal/agent` 不得读写网络空间测绘 Provider 凭据。
  - `server/internal/api` 不得跳过 `server/internal/cloud` 接口直接耦合具体云厂商实现；`server` 不得直接导入 `scanner`（SQLite 传输模型除外）。
  - `yaksha/` 保持独立 Go Module，不得并入 `go.work` 或嵌入 `server` 进程。
  - `server-ui/` 仅通过 `src/services/` 访问 `/api/v1`，禁止组件裸调 `axios`/`fetch`、生产源码出现显式 `any` 或外网阻塞字体加载。
- **单一权威状态（SSoT）与锁序**：
  - **数据库 Schema**：以 `deploy/db/init/*.sql` 和 `server/internal/db/schema_version.go` 为准，启动时执行 `VerifyDatabaseReady`，严禁业务路径运行期 `AutoMigrate`。
  - **PostgreSQL 悲观锁序**：跨表 `FOR UPDATE` 必须自顶向下单向加锁：`Node -> RootTask -> TaskBatch (sequence ASC) -> SubTask (id ASC) -> Project -> ScanCoverage -> ScanObservation -> ScanWorkClaim (work_key_hash ASC)`，严禁反向加锁。
  - **弹药库规则**：控制面以 PostgreSQL 规则表为准，源码基线 `config/` 与 `scanner/common/config/` 须保持同步；Agent 仅同步经 SHA-256 校验的 `arsenal.db` 并物化为本地 `config/` 目录。
  - **任务三层状态机**：`RootTask`、`TaskBatch`、`SubTask`（Attempt）由控制面统一派生与收敛，重扫结果不得覆盖人工已处置的漏洞状态（`ignored` / `fixed`）。

---

## 2. 必要安全与工程规范

### 2.1 不可妥协的安全红线

- **授权与隔离**：不得削弱认证（JWT / OAuth / Agent PSK & Session Token）、RBAC、租户隔离、对象级授权、CORS、危险操作确认、审计日志或安全默认值；禁止为了联调绕过租户过滤、对象归属检查或审核流程。
- **对象级归属校验**：凡涉及 `tenant_id`、`project_id`、`task_id`、`agent_id`、`user_id`、`role_id`、规则 ID、云账号 ID、构建任务 ID、日志或导出文件等对象标识的接口，必须验证当前用户拥有或被授权访问该对象。
- **敏感信息保护**：严禁在代码、测试、文档、日志、截图或提交中写入真实凭据、Token、Cookie、API Key、连接串、真实目标、客户数据、未脱敏日志或本地配置。
- **高风险链路约束**：涉及 AI Copilot、POC/EXP、Workflow、Dir 字典、云资源、OSS 分发与 Agent 执行链路时，默认保持**草稿优先、人工确认、审计留痕、最小权限**。
- **最小影响验证**：若使用用户提供的授权测试目标做验证，仅执行完成任务所需的最小验证（如指纹验证优先 `-nopoc`，需关闭 GoPoc 时加 `-nogpoc`）。

### 2.2 工程自律与充分自由度

除上述安全与架构边界外，**不限制模型的技术方案选择、排查方式、重构思路与表述形式**：

- 改前先核实相关代码、真实运行时调用链与上下游依赖，避免根据元数据、注释或字面命名猜测触发逻辑。
- 保持改动聚焦，不触碰无关格式化、依赖升级、运行生成物（`bin/`、`release/`、`datas/`、`runtime/`）或用户已有的未提交变更（除非明确要求）。
- 不确定意图或存在多个合理方向时先简短澄清；能独立推理与验证的问题直接推进到底。

---

## 3. 提交与 PR 协作

仅在用户明确要求时执行 Git 提交或创建/更新 PR，具体流程、自查要求与 PR 模板填写规范见以下 Skill（完整安全审查留在 PR 创建后的 `review` 阶段）：

- 提交改动：[.agents/skills/git-commit/SKILL.md](.agents/skills/git-commit/SKILL.md)
- 创建/更新 PR：[.agents/skills/create-pr/SKILL.md](.agents/skills/create-pr/SKILL.md)（模板见 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)）

---

## 4. 验证矩阵与完成标准

按改动范围运行最小充分验证（跨模块或合并前推荐 `make ci`）：

| 改动范围 | 验证命令 |
| :--- | :--- |
| 根模块 Go / `scanner` / `tools` | `go test ./scanner/... ./tools/...`（或 `go test ./...`） |
| `scanner/lib/nuclei` | `make nuclei-embed-test` |
| `shared/proto` | `cd shared/proto && go test ./...` |
| `server` 后端 | `cd server && go test ./...` |
| `mcp` 代理 | `cd mcp && go test ./...` |
| `yaksha`（独立 module） | `cd yaksha && GOWORK=off go test ./...` |
| `server-ui` 前端 | `npm --prefix server-ui run lint && npm --prefix server-ui run test -- --run && npm --prefix server-ui run build` |
| 前端 smoke | `npm --prefix server-ui run test:smoke` |
| 数据库 Schema / 初始化脚本 | `make db-verify` |
| 云资源调度 | `make cloud-smoke` |
| 发布脚本 / 发行包 / 部署脚本 | `make release-artifacts`、`make deploy-test` |
| 静态门禁（体积与品牌） | `make source-size-check && make brand-check` |
| 仅文档改动 | 检查链接、路径、命令与索引一致性 |

**完成底线**：满足需求与核心边界；相关验证已完成（无法执行项需说明客观原因与替代证据）；工作区无无关改动与敏感信息；行为、Schema、配置或文档变更已同步，且交代清楚风险与回滚方式。
