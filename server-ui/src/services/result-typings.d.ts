// ===========================
// 扫描结果、资产画像、AI 研判与哨兵类型定义
// ===========================
declare namespace API {
  interface Vulnerability {
    ID: number;
    TenantID: string;
    TaskID: string;
    Target: string;
    Plugin: string;
    Severity: string;
    Status?: string;
    Payload: string;
    Request: string;
    Response: string;
    Description: string;
    Reference: string;
    MatchedAt: string;
    CreatedAt: string;
    AIStatus?: string;
    AIConfidence?: number;
    AIReason?: string;
    AITriagedAt?: string;
    TaintStatus?: string;
    TaintReason?: string;
  }

  interface VulnFacetItem {
    value: string;
    count: number;
  }

  interface VulnFacets {
    plugins: VulnFacetItem[];
    statuses: VulnFacetItem[];
    ai_statuses: VulnFacetItem[];
    hosts: VulnFacetItem[];
    ports: VulnFacetItem[];
  }

  interface AssetFacets {
    services: VulnFacetItem[];
    fingerprints: VulnFacetItem[];
  }

  interface AIFindingReview {
    ID: number;
    Verdict: string;
    Confidence: number;
    Reason?: string;
    Model?: string;
    Provider?: string;
    OverrideVerdict?: string;
    OverriddenBy?: string;
    CreatedAt: string;
  }

  interface AITriageConfig {
    enabled: boolean;
    auto_suppress: boolean;
    confidence_threshold: number;
  }

  interface AIToolInvocation {
    id: number;
    user_id: string;
    module: string;
    tool_name: string;
    args_summary: string;
    agent_id?: string;
    target_url?: string;
    duration_ms: number;
    status: string;
    error_summary?: string;
    created_at: string;
  }

  interface AIToolInvocationList {
    total: number;
    items: AIToolInvocation[];
  }

  interface ContentAnalysisConfig {
    enabled: boolean;
  }

  interface SentinelEvent {
    ID: number;
    TenantID: string;
    RootTaskID: string;
    SubTaskID: string;
    ProjectID: string;
    Target: string;
    Host: string;
    AgentID: string;
    SignalType: string;
    Evidence: string;
    Classification: string;
    RecommendedAction: string;
    ActionReason: string;
    Confidence: number;
    Status: string;
    ExecutedAt?: string;
    ExecutedBy: string;
    CooldownUntil?: string;
    CreatedAt: string;
    ResolvedAt?: string;
  }

  interface SentinelConfig {
    enabled: boolean;
    auto_execute: boolean;
    cooldown_minutes: number;
  }

  interface Asset {
    ID: number;
    TenantID: string;
    TaskID: string;
    Target: string;
    Protocol: string;
    Port: number;
    URL: string;
    Title: string;
    Service: string;
    Status?: string;
    TaintStatus?: string;
    TaintReason?: string;
    UpdatedAt?: string;
    CDN?: boolean;
    Tags?: string;
    CreatedAt: string;
    Fingerprints?: AssetFingerprintMatch[];
  }

  interface AssetFingerprintMatch {
    ProductName: string;
    Source?: string;
    SourceLabel?: string;
    MatchedURL?: string;
  }

  interface AssetResolution {
    domain: string;
    ips: string[];
  }

  interface AssetKindStats {
    total: number;
    web: number;
    /** 被哨兵排除出可信 Web 计数、但保留证据的观察项数量 */
    web_observations?: number;
    host_port: number;
    domain: number;
    resolution: number;
    other: number;
    resolutions?: AssetResolution[];
  }

  interface FingerprintHit {
    ID: number;
    TenantID: string;
    TaskID: string;
    Target: string;
    ProductName: string;
    RuleName: string;
    Evidence: string;
    CreatedAt: string;
  }

  interface Domain {
    ID: number;
    TenantID: string;
    ProjectID: string;
    TaskID: string;
    Name: string;
    Tags?: string;
    Records?: string;
    ICP?: string;
    Whois?: string;
    Status?: string;
    CreatedAt: string;
    UpdatedAt: string;
  }

  interface CrawlSiteCandidate {
    ID: number;
    TenantID: string;
    ProjectID: string;
    TaskID: string;
    RootTaskID: string;
    SourceURL: string;
    URL: string;
    Scheme: string;
    Host: string;
    Port: number;
    LinkContext: string;
    SiteType: string;
    AIControl: boolean;
    AIStatus: string;
    AIConfidence: number;
    AIReason: string;
    AssetPromoted: boolean;
    ScanStatus?: string;
    ScanReason?: string;
    ScanBatchID?: string;
    ScanTaskID?: string;
    CreatedAt: string;
    UpdatedAt: string;
  }

  interface SensitiveFinding {
    ID: number;
    TenantID: string;
    ProjectID: string;
    TaskID: string;
    RootTaskID: string;
    SourceURL: string;
    Host: string;
    Kind: string;
    Value: string;
    Snippet: string;
    Context: string;
    AIControl: boolean;
    AIStatus: string;
    AIConfidence: number;
    AIReason: string;
    CreatedAt: string;
    UpdatedAt: string;
  }

  interface FingerprintGroupTarget {
    ID?: number;
    Target: string;
    MatchedURL?: string;
    RuleName: string;
    Source?: string;
    SourceLabel?: string;
    Evidence?: string;
    HasEvidence?: boolean;
    CreatedAt?: string;
    UpdatedAt?: string;
  }

  interface FingerprintGroup {
    ProductName: string;
    TargetCount: number;
    DistinctTargetCount?: number;
    Targets?: FingerprintGroupTarget[];
    Sources?: string[];
    SourceLabels?: string[];
    FirstSeen?: string;
    LastSeen?: string;
  }

  interface FingerprintTargetEvidence {
    ID: number;
    Evidence: string;
  }

  interface FingerprintGroupStats {
    total_hits: number;
    distinct_targets: number;
  }

  interface FingerprintGroupsPage extends PagedResponse<FingerprintGroup> {
    stats?: FingerprintGroupStats;
  }

  interface AssetLineageNode {
    target: string;
    stage: string;
    node_type: 'input' | 'asset' | 'fingerprint' | 'vulnerability' | string;
  }

  interface AssetLineageResponse {
    nodes: AssetLineageNode[];
    complete?: boolean;
    origin_matched?: boolean;
    message?: string;
  }

  interface PortInfo {
    port: number;
    transport: string;
    service: string;
    status_code: number;
    title: string;
    url: string;
    stages: string[];
    asset_ids: number[];
  }

  interface Profile {
    host: string;
    ports: PortInfo[];
    assets: Asset[];
    fingerprints: FingerprintHit[];
    vulns: Vulnerability[];
    asset_count: number;
    fingerprint_count: number;
    vuln_count: number;
  }

  type ProfileGroupBy = 'host' | 'vuln' | 'fingerprint' | 'web' | 'port';

  interface ProfileVulnGroup {
    key: string;
    plugin: string;
    severity: string;
    vuln_count: number;
    target_count: number;
    host_count: number;
  }

  interface ProfileFingerprintGroup {
    key: string;
    product_name: string;
    hit_count: number;
    target_count: number;
    host_count: number;
  }

  interface ProfileWebGroup {
    key: string;
    host: string;
    port: number;
    title: string;
    url: string;
    transport: string;
    service: string;
    status_code: number;
    asset_count: number;
    fingerprint_count: number;
    vuln_count: number;
  }

  interface ProfilePortGroup {
    key: string;
    port: number;
    asset_count: number;
    target_count: number;
    host_count: number;
  }

  interface ProfileMember {
    host: string;
    target: string;
    port: number;
    title?: string;
    url?: string;
    service?: string;
    protocol?: string;
    plugin?: string;
    severity?: string;
    product_name?: string;
    status?: string;
  }

  interface ProfileListResponse<T = Profile | ProfileVulnGroup | ProfileFingerprintGroup | ProfileWebGroup | ProfilePortGroup> {
    data: T[];
    page: number;
    page_size: number;
    total: number;
    group_by?: ProfileGroupBy;
  }
}
