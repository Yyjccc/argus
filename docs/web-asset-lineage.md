# Web 资产溯源与 RootTask 原始输入

服务端在展示扫描链路时，会把链路起点与该资产所属 `RootTask.original_targets` 中的输入行核对。对不上时 UI 显示「链路不完整」和「链路起点未匹配 RootTask.original_targets 中的任何输入行」。

## 常见失败原因

Web 结果的 `Source` 通常是解析后的 `ip:port`，以便接到端口发现链。若 `IPAlive.Source` 为空、没有 PortScan 行，或只记录了派生 IP，链路会停在 IP，而任务输入往往是域名或 URL。

另一类失败来自匹配过严：只对裸域名做后缀判断，且 Web 行必须与输入 URL 在 `NormalizeTarget` 后完全一致。HTTP/HTTPS 纠正、跟随 302 到 `www`、或输入是 `http://example.com/login` 而资产是 `https://www.example.com:443` 时，即使属于同一站点也会判为不完整。

## 本次行为

读取链路时（打开资产/漏洞/指纹/关联候选的溯源接口）会：

1. 用规范化 target 或 URL 主机查找父资产；派生 IP 或 `ip:port` 在缺少父行、或 IPAlive 没有 Source 时，通过本任务（若本任务没有 RealIP 记录则回退到项目内）已有 RealIP 记录向上补全到域名，不改写已入库的 `Source` 字段。
2. 用主机身份核对原始输入：URL / host:port / 裸域名提取主机后比较，允许子域和协议/端口差异。CIDR 或 IP 段仍按地址包含关系匹配，也可从 `ip:port` 或 IP 形式 Web URL 中取地址。
3. 匹配成功后，起点节点显示为 `original_targets` 中的原始输入行。

未发现属于该输入的主机或地址证据时，仍标记不完整，不会把无关站点接到任务里的某个种子上。

新扫描会把 RealIP / IPAlive 的父节点尽量标到种子主机（包括 URL 输入的主机名），便于后续入库链路直接接上。已入库数据不靠改写历史 `Source` 修复，打开溯源接口即可按上面的规则重建展示。

不扩大扫描范围，不重启已取消任务，不需要数据库 migration。完整续链展示需要已升级的 Server（以及新扫描时的 Agent）；UI 只消费 `complete` / `message` / `nodes`，不必单独为本次改动升级。
