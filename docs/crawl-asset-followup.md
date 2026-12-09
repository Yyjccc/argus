# 关联资产：主机去重、扫描追加与溯源

## 已核实的根因

原 `promoteConfirmedCrawlSites` 只 upsert `assets(protocol=crawl)` 后标记
`asset_promoted=true`，没有任何 enqueue/append 调用。`Asset.Source` 也没有赋值。
此外，worker 在缺少 LLM 配置时提前返回，已确认（包括不需要 AI 的）候选也无法回流。
所以“已入库”既不代表已扫描，也不是覆盖率去重把新资产误判成已扫描。

本次沿用 `TaskBatch/SubTask` 的持久化 `Dispatching` outbox，由现有
`TaskRecoveryService.recoverDispatchingTasks`（默认 30s）分发，支持
`controller_push` 和 `agent_claim`，不增加另一套队列。

## 触发及权限边界

- 内容分析功能已启用，候选状态 confirmed；AI 启用时仍由已有 AI 服务研判。
- 入缓冲结果表前按 tenant/project 与现有资产主机核对：忽略 scheme、端口、路径，
  统一大小写、末尾点和 IP 表示；已在库主机不创建候选，也不调用 AI。
  即使是 path_app/hidden_path，现有主机也不重新加入候选。历史记录不删除；
  worker 会将尚未回流的既有主机候选标记 duplicate，列表隐藏该特定原因的历史行。
- promotion 再核对主机；项目/root/candidate 按既有手动追加的锁顺序串行化。
  资产、Source、审计、batch、attempt、candidate 标记在同一事务中提交。
- 每个候选最多一个确定 ID 的 batch/attempt，每 root 最多 25 个本类追加批次，
  每批仅一个已确认 URL，禁用递归发现、云 Provider、全端口扫、目录扫和 POC。
  原有请求预算、节奏、超时、selector、规则版本和 dispatch strategy 不提高。
- 目标必须属于项目现有 Scope 或 RootTask 原始输入：URL/host:port 约束端口；
  有路径的 URL 还约束路径前缀；裸主机只允许该主机；CIDR 仅允许包含的字面 IP。
  显式 wildcard 允许其子域；原始裸域名且原配置 `Subdomain=true` 时继承原有
  子域发现授权。AI 的 confirmed 不会扩大授权，项目 Scope/SeedTargets 和
  RootTask OriginalTargets 不会被自动改写。
- Running/Queued/Partial root 可追加；Paused 写入 Paused batch，等待既有恢复操作。
  已 Completed（但未归档）的 root 可按手动追加机制仅增加新工作并更新 root 聚合
  状态为 Running，历史 DONE attempt 保持 DONE，解决 AI 晚于扫描结束返回的情形。
  Cancelled/Stopping/Failed/Timeout/Archived root 不启动/重建任何任务。
- 缺少来源 attempt、来源链缺失/自循环、权限范围不足、达到上限等会明确 blocked。
  不自动替用户创建替代任务，不提高容量、不探测新外域。blocked 不自动无限重试。
- 已入库但没有 scan_status 的旧 confirmed 候选会有界修复 outbox 和空 Source；
  取消任务只记录 blocked，绝不会因旧数据回流而重新扫描。

## 溯源与用户查看

`crawl` 资产 Source 指向发现页的规范父目标；Tags 保留 candidate_id。
新增 attempt 的 ParentAttemptID 是发现任务，candidate 保存 ScanBatchID/ScanTaskID。
Server 为 Agent 配置 `InputLineageParents`，使 Web 结果接回已研判资产；同主机的
重定向/协议修正可保留同一个无歧义父节点，不会因此授权新的请求。
已存在的路径应用父节点在入库时保留路径，不再被归一化成结果自身。

在来源**根任务**的“内容分析 → 关联资产候选”看“后续扫描”：
“已追加扫描”表示 outbox 已持久化（不代表已完成）；可复制 attempt ID。
“暂停待扫描”或“未入队”会给出原因。恢复后列表会根据子任务状态消除过时的暂停标签。
在该根任务的批次/子任务列表查 `crawl-candidate-<ID>-attempt-1` 看实际调度/执行，
其新 Web/指纹结果仍归属同一 root。若页面只筛选原发现子任务，应切到根任务视图。

## 升级、验证与限制

- 需要 SQL migration **610**（新增四个 scan 状态/关联字段及索引），然后协调升级
  Server、Agent 与 UI；旧 Agent 不认识 continuation 字段，不能声称完整续链。
  本次仅修改源码/SQL，没有执行数据库升级、部署、服务重启或远端同步。
- 本地离线测试覆盖已有主机跳过、租户/项目隔离、IPv6/大小写归一、无 LLM 配置的
  已确认回流、确定 ID 幂等、旧缺队列修复、事务回滚、暂停/取消、Completed 后追加、
  原有子域授权、范围拒绝、25 批上限、路径父节点、协议修正续链、API/UI 状态。
- 未做真实客户探测、真实在线队列/Agent smoke、PostgreSQL 并发锁压测。
  `make db-verify` 会先执行 db-setup，故不在未知本地数据库上运行；SQL 静态契约测试
  随 Server suite 验证，实际 PostgreSQL migration 需在独立测试库后续验证。
- 现有 Asset 无规范化 host 索引，本次按 scope 分页核对，避免截断漏判；超大型资产库
  仍可能有查询成本，后续可加索引化 host 回填，不应通过截断资产数解决。
- Issue 豁免：用户明确指定本地 checkout 修复，禁止远端提交/PR/同步。
- 回滚只撤本次增量（已留单独基线/patch），不要回退其他未提交工作。SQL 是加法变更，
  回滚旧二进制不删除新字段、历史资产或已追加的任务记录。
