# 扫描对抗哨兵

## 目标与边界

哨兵在扫描进行中消费 Agent 流式回传的结构化证据，执行“检测 → 规则复核 / AI 复核 → 策略执行 → 审计”。它处理两类数据质量问题：

- 多端口、多域名被云反代、默认 vhost 或 WAF catch-all 伪装成大量独立 Web 站点；
- 出口 Agent 被封禁或限速后，失败和拦截页继续污染结果。

AI 只提供分类和动作建议，不参与租户授权，也不能直接删除、合并资产或任意指定重扫目标。规则证据足够时无需 AI 配置即可处置。

## Web 证据链

HTTP 探测除状态码、标题和证书摘要外，还上报：

- 正文 MD5 / SHA-256 / SimHash、响应头 SHA-256；
- favicon MMH3、TLS 证书 SHA-256、Server、Content-Type；
- 有界的归一化正文模板：去除脚本、样式和原始响应头，归一化时间、数字、UUID、长十六进制值和随机 token，最多 384 个字符。

Server 将这些字段保存在 `assets.tags`，资产冲突更新同步刷新 `source/tags`，因此无漏洞、无指纹命中时哨兵仍有输入。已有指纹命中的目标不参与自动 catch-all 隔离。

## 检测与复核规则

候选事件按 `tenant + project + 前端主机 + 状态码 + 标题` 隔离聚合：

- 同一前端至少 4 个端口且至少 4 个端点相似；
- 或同一 IP 至少 2 个域名相似。

完整正文一致、归一化模板一致和仅 SimHash 相近是不同的证据等级：

| 证据 | 处置 |
|------|------|
| ≥4 端口或 ≥3 域名，正文完全一致或归一化模板一致（包括 HTTP 200） | 规则直接生成 `shared_frontend + quarantine_assets` 事件并隔离 |
| 2xx 多端口/多域名，证书一致且完整正文或归一化模板一致 | 规则生成 `duplicate_web`，保留一个 canonical，其余标为重复观察项 |
| 仅 SimHash 相近，或证据不足 | 只生成 `pending` 事件，交 AI/人工复核 |
| AI `quarantine_assets` 置信度 < 0.80 | 保持 open，必须人工确认 |

`quarantine_assets` 不删除记录：`assets.taint_status=suspect_catchall` 或 `duplicate_web`，理由保存在 `taint_reason`。可信 Web 统计排除这些观察项，但结果页仍保留原始证据、复核标记和溯源入口。AI 给出的 canonical 必须属于检测器的 `candidate_targets`；否则执行器只从该集合内确定回退值，绝不接受任意外部 URL。

每次命中均写入 `egress_ban_events`，包含候选资产、端口/域名、匹配方式、关联 Attempt/Agent、分类、置信度和执行结果。事件页默认展示全部状态，因此自动执行的规则事件也可审计。

## Agent 封禁处置

- 失败率检测窗口为 5 分钟，至少 3 个完成 Attempt；Worker 默认每 10 秒扫描一次。
- Web 证据通过 `assets.task_id` 关联实际 Attempt 和 Agent，不根据主机名猜节点。
- 只有明确的疑似 Agent 才能执行 `rescan_other_node`；没有 Agent 证据、低置信度或跨项目候选均失败关闭。
- 默认 `sentinel_auto_execute=false`，换节点仍需人工确认。退避和结果质量污点属于收敛动作，可按策略自动执行。
- 替换运行中的 Attempt 时，旧 Attempt 原子置为 `CancelPending`，新 Attempt 在同一稳定 TaskBatch 下追加并路由到同租户干净节点。Agent 命令轮询取消旧扫描，避免长期双写；无干净节点时只记录 ban memory 和冷却，不强行重扫。

## 隔离与审计

- 检测聚合键包含 tenant/project；事件执行 API 按事件 ID + 当前 tenant 读取对象。
- 节点选择限定事件 tenant，不能使用其他租户的 Agent。
- AI 只收到有界、归一化的证据，不上传原始 Cookie/响应头；原始资产不删除。
- 隔离和换节点均写 TaskAudit。API 的 action 只接受注册枚举。

## 数据库与回滚

Migration `608_add_asset_sentinel_taint` 只新增 `assets.taint_status`、`assets.taint_reason` 和索引，历史行默认为空。

结果质量处置回滚可在对应 tenant/project 和事件候选范围内清空这两列；不要全表清空。代码回滚需要同时回退 Scanner 证据字段、哨兵检测/执行逻辑、schema 常量及 migration 依赖。换节点回滚不会自动把新 Attempt 调度回被封 Agent，应保留原 Attempt 与 ban memory 供审计。
