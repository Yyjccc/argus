package db

import (
	"time"

	pb "github.com/TokEat/argus/shared/proto/go/scan"

	"gorm.io/gorm"
)

var DB *gorm.DB

// WSBroadcastHook is called to push real-time updates to connected WebSocket clients
var WSBroadcastHook func(tenantID string, msg interface{})

// DebugEventHook receives transient Agent-side POC debug events. These events
// are intentionally not persisted with scan results.
var DebugEventHook func(event *pb.DebugEvent)

type Project struct {
	ID            string `gorm:"primaryKey"`
	TenantID      string `gorm:"default:'default';index"`
	OwnerUserID   string `gorm:"index"`
	Name          string `gorm:"index"`
	Description   string `gorm:"type:text"`
	Tags          string `gorm:"type:jsonb"`
	SeedTargets   string `gorm:"type:jsonb"`
	Scope         string `gorm:"type:jsonb"`
	DefaultConfig string `gorm:"type:jsonb"`
	NodeAffinity  string `gorm:"type:jsonb"`
	Status        string `gorm:"default:'active';index"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
	DeletedAt     gorm.DeletedAt `gorm:"index"`
}

type ProjectMember struct {
	TenantID  string `gorm:"default:'default';index"`
	ProjectID string `gorm:"primaryKey"`
	UserID    string `gorm:"primaryKey"`
	Role      string `gorm:"default:'operator'"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type RootTask struct {
	ID                   string `gorm:"primaryKey"`
	TenantID             string `gorm:"default:'default';index"`
	ProjectID            string `gorm:"index"`
	UserID               string `gorm:"index"`
	Name                 string
	OriginalTargets      string  `gorm:"type:text"`
	Status               string  `gorm:"index"`
	TotalChunks          int     // 批次总数（聚合后的 SubTask 数量）
	CompletedChunks      int     // 已完成批次数
	TotalTargets         int     // 原始目标总数（用于目标维度进度）
	CompletedTargets     int     // 已完成目标数
	ProgressDone         int64   // 实时活动计数（Σ 运行中子任务 progress_done），供 UI 展示扫描未卡死
	ProgressRate         float64 // 实时总吞吐（单元/秒，Σ 运行中子任务 progress_rate）；活动信号，非完成度
	Config               string  `gorm:"type:text"`
	Priority             int
	TimeoutSec           int
	RuleVersion          string
	CurrentConfigVersion int    `gorm:"default:1"`
	DispatchStrategy     string `gorm:"size:32;index"` // ''=inherit global default; controller_push|agent_claim
	CreatedAt            time.Time
	UpdatedAt            time.Time
	ArchivedAt           *time.Time `gorm:"index"`
}

type SubTask struct {
	ID                 string `gorm:"primaryKey"`
	TenantID           string `gorm:"default:'default';index"`
	ProjectID          string `gorm:"index"`
	RootTaskID         string `gorm:"index"`
	BatchID            string `gorm:"index"`
	AttemptNo          int    `gorm:"default:1"`
	ParentAttemptID    string `gorm:"index"`
	Trigger            string `gorm:"default:'initial';index"`
	ChunkTargets       string `gorm:"type:text"`
	Status             string `gorm:"index"`
	AgentID            string `gorm:"index"`
	FailureReason      string `gorm:"type:text"`
	Config             string `gorm:"type:text"`
	StreamMsgID        string
	Priority           int    `gorm:"default:1;index"` // 0=最高, 1=普通, 2=低
	AgentSelector      string `gorm:"type:text"`       // JSON: 节点标签选择器
	AgentSelectorRules string `gorm:"type:text"`       // JSON: 扩展 selector 规则
	TimeoutSec         int
	RetryCount         int
	MaxRetry           int `gorm:"default:3"`
	ConfigVersion      int `gorm:"default:1"`
	RuleVersion        string
	StartedAt          *time.Time `gorm:"index"`
	FinishedAt         *time.Time `gorm:"index"`
	DispatchStrategy   string     `gorm:"size:32;index"` // ''=inherit global default; controller_push|agent_claim
	NextEligibleAt     *time.Time `gorm:"index"`         // exponential-retry backoff gate; NULL=eligible now
	RoutedAgentID      string     `gorm:"index"`         // controller_push: advisory target agent (bind still at claim)
	RoutedAt           *time.Time // controller_push: when the controller last routed this attempt
	ProgressPhase      string     `gorm:"size:64"` // 实时阶段标识（agent 上报），供 UI 展示未卡死
	ProgressDone       int        // 实时活动计数：发现模式=已发现结果数；单元模式=已处理单元数（同 progress_total 口径）
	ProgressTotal      int        // 本阶段输入目标总数（0=未知；>0 且为单元模式时可显示占比/ETA）
	ProgressRate       float64    // 单元模式吞吐（单元/秒）；发现模式为 0
	ProgressEtaMs      int64      // 单元模式预计剩余毫秒；发现模式/完成为 0
	ProgressUpdatedAt  *time.Time // 最近一次进度上报时间（liveness）
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

type TaskBatch struct {
	ID                 string `gorm:"primaryKey"`
	TenantID           string `gorm:"default:'default';index"`
	ProjectID          string `gorm:"index"`
	RootTaskID         string `gorm:"index;uniqueIndex:idx_task_batches_task_sequence,priority:1"`
	Sequence           int    `gorm:"uniqueIndex:idx_task_batches_task_sequence,priority:2"`
	Kind               string `gorm:"default:'asset_scan';index"`
	TargetType         string `gorm:"index"`
	Targets            string `gorm:"type:text"`
	TargetCount        int
	Status             string `gorm:"index"`
	ControlState       string `gorm:"default:'active';index"`
	ConfigVersion      int    `gorm:"default:1"`
	RuleVersion        string
	Priority           int
	TimeoutSec         int
	AgentSelector      string `gorm:"type:text"`
	AgentSelectorRules string `gorm:"type:text"`
	CurrentAttemptNo   int    `gorm:"default:1"`
	AttemptCount       int    `gorm:"default:1"`
	LatestAttemptID    string `gorm:"index"`
	DispatchStrategy   string `gorm:"size:32;index"` // ''=inherit global default; controller_push|agent_claim
	CreatedBy          string `gorm:"index"`
	CreatedAt          time.Time
	UpdatedAt          time.Time
	ArchivedAt         *time.Time `gorm:"index"`
}

type TaskConfigRevision struct {
	ID                 uint   `gorm:"primaryKey;autoIncrement"`
	TenantID           string `gorm:"default:'default';index"`
	ProjectID          string `gorm:"index"`
	RootTaskID         string `gorm:"index;uniqueIndex:idx_task_config_revisions_task_version,priority:1"`
	Version            int    `gorm:"uniqueIndex:idx_task_config_revisions_task_version,priority:2"`
	Config             string `gorm:"type:text"`
	ConfigHash         string `gorm:"size:64;index"`
	Priority           int
	TimeoutSec         int
	AgentSelector      string `gorm:"type:text"`
	AgentSelectorRules string `gorm:"type:text"`
	CreatedBy          string `gorm:"index"`
	ChangeNote         string `gorm:"type:text"`
	CreatedAt          time.Time
}

type TaskAudit struct {
	ID           uint   `gorm:"primaryKey;autoIncrement"`
	TenantID     string `gorm:"default:'default';index"`
	ProjectID    string `gorm:"index"`
	RootTaskID   string `gorm:"index"`
	BatchID      string `gorm:"index"`
	AttemptID    string `gorm:"index"`
	OperatorID   string `gorm:"index"`
	Action       string `gorm:"index"`
	BeforeStatus string
	AfterStatus  string
	Details      string    `gorm:"type:jsonb;default:'{}'"`
	CreatedAt    time.Time `gorm:"index"`
}

// AssetDiscoveryAudit records project-scoped control-plane discovery calls.
// Raw provider expressions, credentials, URLs, and response bodies are never
// stored here; QueryHash and ConfigHash are correlation-only digests.
type AssetDiscoveryAudit struct {
	ID             uint   `gorm:"primaryKey;autoIncrement"`
	TenantID       string `gorm:"default:'default';index"`
	ProjectID      string `gorm:"index"`
	NotebookItemID *uint  `gorm:"index"`
	Provider       string `gorm:"size:32;index"`
	Action         string `gorm:"size:64;index"`
	OperatorID     string `gorm:"index"`
	QueryHash      string `gorm:"size:64;index"`
	ConfigVersion  int
	ConfigHash     string `gorm:"size:64"`
	RequestedLimit int
	ProviderTotal  int
	ReturnedCount  int
	SkippedRows    int
	Truncated      bool
	Status         string `gorm:"size:32;index"`
	ErrorCode      string `gorm:"size:64;index"`
	DurationMS     int64
	CreatedAt      time.Time `gorm:"index"`
}

type Node struct {
	TenantID           string `gorm:"default:'default';index"`
	AgentID            string `gorm:"primaryKey"`
	IP                 string
	Status             string
	Token              string
	TokenExpiresAt     *time.Time
	TokenRevokedAt     *time.Time
	LastTokenRotatedAt *time.Time
	Tags               string
	Version            string
	Capacity           int    `gorm:"default:1"`
	RunningTasks       int    `gorm:"default:0"`
	RunningTaskIDs     string `gorm:"type:text"` // JSON array of task IDs
	RuleVersion        string
	OS                 string
	Arch               string
	CPUUsage           float32
	MemUsage           float32
	LastBeat           int64
	CreatedAt          time.Time
}

type AgentSessionAudit struct {
	ID         uint   `gorm:"primaryKey;autoIncrement"`
	TenantID   string `gorm:"default:'default';index"`
	AgentID    string `gorm:"index"`
	Action     string `gorm:"index"`
	Reason     string `gorm:"type:text"`
	OperatorID string `gorm:"index"`
	CreatedAt  time.Time
}

type WSEventLog struct {
	ID         uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	TenantID   string    `gorm:"default:'default';index" json:"tenant_id"`
	ProjectID  string    `gorm:"index" json:"project_id"`
	EventType  string    `gorm:"index" json:"event_type"`
	Payload    string    `gorm:"type:jsonb" json:"payload"`
	OccurredAt time.Time `gorm:"index" json:"occurred_at"`
}

// User 用户模型 - 多租户用户管理
type User struct {
	ID            uint   `gorm:"primaryKey;autoIncrement"`
	TenantID      string `gorm:"default:'default';index"`
	Username      string `gorm:"uniqueIndex"`
	PasswordHash  string
	Role          string `gorm:"default:'viewer'"` // admin, operator, viewer
	Status        string `gorm:"default:'active'"` // active, disabled
	ExpAuthorized bool   `gorm:"default:false"`    // 是否允许使用 EXP 功能
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// CustomRole 租户级自定义角色。
// BaseRole 决定后端实际权限基线；Permissions 保存前端展示/审计用的权限矩阵快照。
type CustomRole struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	TenantID    string `gorm:"default:'default';index:idx_custom_roles_tenant_name,unique"`
	Name        string `gorm:"index:idx_custom_roles_tenant_name,unique"`
	Label       string
	Description string `gorm:"type:text"`
	BaseRole    string `gorm:"default:'viewer';index"`
	Permissions string `gorm:"type:jsonb"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// TenantQuota 定义租户任务额度。
// 0 表示不限制，便于无配置租户保持历史兼容。
type TenantQuota struct {
	TenantID           string `gorm:"primaryKey;default:'default'"`
	MaxConcurrentTasks int    `gorm:"default:0"`
	MaxRunningSubTasks int    `gorm:"default:0"`
	DailyTaskLimit     int    `gorm:"default:0"`
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

func (TenantQuota) TableName() string {
	return "tenant_quotas"
}

// SystemConfig 系统配置键值存储
type SystemConfig struct {
	Key       string `gorm:"primaryKey"`
	Value     string `gorm:"type:text"`
	UpdatedAt time.Time
}

type Domain struct {
	ID        uint   `gorm:"primaryKey;autoIncrement"`
	TenantID  string `gorm:"default:'default';index:idx_domain_dedupe"`
	ProjectID string `gorm:"index:idx_domain_dedupe,unique"`
	Name      string `gorm:"index:idx_domain_dedupe,unique"`
	TaskID    string `gorm:"index"`
	Tags      string `gorm:"type:jsonb"`
	Records   string `gorm:"type:jsonb"`
	ICP       string
	Whois     string `gorm:"type:jsonb"`
	Status    string `gorm:"default:'alive';index"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type Asset struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	TenantID    string `gorm:"default:'default';index"`
	ProjectID   string `gorm:"index:idx_asset_dedupe,unique"`
	TaskID      string `gorm:"index"`
	RootTaskID  string `gorm:"index"`
	Target      string `gorm:"index:idx_asset_dedupe,unique"`
	Protocol    string `gorm:"index:idx_asset_dedupe,unique"`
	Port        int
	URL         string `gorm:"type:text"`
	Title       string
	Service     string
	CertSubject string     // TLS 证书主体
	CertExpiry  *time.Time // TLS 证书过期时间
	Source      string     // 父目标（归一化），扫描链路溯源用；空串=根/未知
	Tags        string     `gorm:"type:jsonb"`
	// CDN 标记疑似 CDN 资产：CDN-Domain 记录本身，以及来自 CDN 域名的
	// Web / Domain-Bind 探测结果。仅作展示与过滤，不影响扫描行为。
	CDN    bool   `gorm:"default:false"`
	Status string `gorm:"default:'alive';index"`
	// 哨兵复核后的结果质量标记；原始资产保留，不计入可信 Web 站点数。
	TaintStatus string `gorm:"index"`
	TaintReason string `gorm:"type:text"`
	OwnerID     string `gorm:"index"`
	CredID      string `gorm:"index"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// SubdomainPassiveCache caches Server-side passive subdomain enumeration per
// domain. CT / passive DNS data is public and append-only by nature, so the
// cache is shared globally across tenants; freshness is decided by ExpiresAt.
type SubdomainPassiveCache struct {
	Domain      string `gorm:"primaryKey"`
	Subdomains  string `gorm:"type:jsonb;not null"`
	Sources     string `gorm:"type:jsonb;not null"`
	CollectedAt time.Time
	ExpiresAt   time.Time `gorm:"index:idx_subdomain_passive_cache_expires"`
}

func (SubdomainPassiveCache) TableName() string { return "subdomain_passive_cache" }

// SubdomainPassiveJob tracks the pre-dispatch Server-side passive collection
// hold for a domain batch. The attempt stays Queued (not enqueued) until the
// collector releases it, which makes the job row the restart-recovery record.
type SubdomainPassiveJob struct {
	ID         string `gorm:"primaryKey"`
	TenantID   string `gorm:"default:'default';index:idx_subdomain_passive_jobs_tenant"`
	ProjectID  string
	RootTaskID string `gorm:"index:idx_subdomain_passive_jobs_root"`
	BatchID    string
	AttemptID  string `gorm:"index:idx_subdomain_passive_jobs_attempt"`
	Domains    string `gorm:"type:jsonb;not null"`
	// DomainsDone advances as the collector finishes each domain; it backs the
	// frontend progress projection.
	DomainsDone int    `gorm:"not null;default:0"`
	State       string `gorm:"index:idx_subdomain_passive_jobs_state"`
	Note        string `gorm:"type:text;not null;default:''"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type Credential struct {
	ID        string `gorm:"primaryKey"`
	ProjectID string `gorm:"index"`
	Name      string
	Type      string `gorm:"index"`
	Content   string `gorm:"type:text"`
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt gorm.DeletedAt `gorm:"index"`
}

type FingerprintHit struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	TenantID    string `gorm:"default:'default';index"`
	ProjectID   string `gorm:"index:idx_fp_dedupe,unique"`
	TaskID      string `gorm:"index"`
	RootTaskID  string `gorm:"index"`
	Target      string `gorm:"index:idx_fp_dedupe,unique"`
	ProductName string `gorm:"index:idx_fp_dedupe,unique"`
	RuleName    string
	Evidence    string `gorm:"type:text"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type Vulnerability struct {
	ID           uint   `gorm:"primaryKey;autoIncrement"`
	TenantID     string `gorm:"default:'default';index"`
	ProjectID    string `gorm:"index:idx_vuln_new_dedupe,unique"`
	TaskID       string `gorm:"index"`
	RootTaskID   string `gorm:"index"`
	Target       string `gorm:"index:idx_vuln_new_dedupe,unique"`
	Plugin       string `gorm:"index:idx_vuln_new_dedupe,unique"`
	Severity     string
	Host         string `gorm:"index"` // 从 target 解析出的主机（IP/域名），供按主机过滤
	Port         int    `gorm:"index"` // 从 target 解析出的端口；无端口为 0，不参与 port>0 过滤
	Status       string `gorm:"default:'open';index"`
	Assignee     string `gorm:"index"`
	IgnoreReason string `gorm:"type:text"`
	VerifyTaskID string `gorm:"index"`
	Payload      string `gorm:"type:text"`
	Request      string `gorm:"type:text"` // HTTP 请求包原文
	Response     string `gorm:"type:text"` // HTTP 响应包原文
	Description  string `gorm:"type:text"` // 漏洞描述
	Reference    string `gorm:"type:text"` // 参考链接 (JSON array)
	MatchedAt    string `gorm:"type:text"` // 匹配位置 URL
	// AI 误报研判回写列（ai.TriageAnalyzer 写入；AI 是 advisor，默认不改 Status）
	AIStatus     string `gorm:"index"`
	AIConfidence float64
	AIReason     string     `gorm:"type:text"`
	AITriagedAt  *time.Time `gorm:"index"`
	AIReviewID   uint
	// 安全设备对抗哨兵污点标记（sentinel 包写入；taint_status 如 suspect_waf）
	TaintStatus string `gorm:"index"`
	TaintReason string `gorm:"type:text"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// AIFindingReview stores one AI triage verdict for a vulnerability. Rows are
// keyed by evidence_hash (md5 of target|plugin|response) so identical evidence
// is judged once; OverrideVerdict records a human decision that wins over Verdict.
type AIFindingReview struct {
	ID              uint   `gorm:"primaryKey;autoIncrement"`
	TenantID        string `gorm:"default:'default';index"`
	VulnerabilityID uint   `gorm:"index"`
	RootTaskID      string `gorm:"index"`
	ProjectID       string `gorm:"index"`
	Plugin          string
	Severity        string
	Target          string
	EvidenceHash    string `gorm:"index"`
	Verdict         string `gorm:"index"` // confirmed / likely_false_positive / uncertain
	Confidence      float64
	Reason          string `gorm:"type:text"`
	RawResponse     string `gorm:"type:text"`
	Provider        string
	Model           string
	OverriddenBy    string
	OverrideVerdict string
	CreatedBy       string
	CreatedAt       time.Time
}

// EgressBanEvent is one sentinel detection: the rule engine spots a ban /
// interception / coverage anomaly during scanning, AI classifies it and
// recommends an action, and a policy-gated executor applies it. Evidence is
// stored as JSONB samples so the AI decision is auditable end to end.
type EgressBanEvent struct {
	ID                uint   `gorm:"primaryKey;autoIncrement"`
	TenantID          string `gorm:"default:'default';index"`
	RootTaskID        string `gorm:"index"`
	SubTaskID         string `gorm:"index"`
	BatchID           string `gorm:"index"`
	ProjectID         string
	Target            string `gorm:"index"`
	Host              string
	AgentID           string
	SignalType        string // http_streak | homogeneity | success_drop
	Evidence          string `gorm:"type:jsonb"`
	Classification    string `gorm:"default:'pending'"` // pending | banned | rate_limited | waf_challenge | target_down | scanner_bug | false_positive
	RecommendedAction string
	ActionReason      string `gorm:"type:text"`
	Confidence        float64
	Status            string `gorm:"default:'open';index"` // open | executed | dismissed | expired
	ExecutedAt        *time.Time
	ExecutedBy        string
	CooldownUntil     *time.Time
	CreatedAt         time.Time
	ResolvedAt        *time.Time
}

// NodeBan is ban memory keyed by (tenant, target, agent): which agent's egress
// got banned for which target, plus cooldown, so rescan-on-other-node never
// flip-flops back to a known-banned egress.
type NodeBan struct {
	ID            uint   `gorm:"primaryKey;autoIncrement"`
	TenantID      string `gorm:"default:'default'"`
	Target        string
	AgentID       string
	EgressIP      string
	HitCount      int `gorm:"default:1"`
	BannedAt      time.Time
	CooldownUntil *time.Time
}

func (NodeBan) TableName() string { return "node_bans" }

type Report struct {
	ID        string `gorm:"primaryKey"`
	ProjectID string `gorm:"index"`
	Name      string
	Type      string `gorm:"index"`
	Format    string
	FileURL   string `gorm:"type:text"`
	Status    string `gorm:"default:'pending'"`
	CreatedBy string `gorm:"index"`
	CreatedAt time.Time
}

// Arsenal represents dynamic rule files synced to agents.
type Arsenal struct {
	ID              string `gorm:"primaryKey"`
	TenantID        string `gorm:"default:'default';index"`
	Type            string `gorm:"index"`
	FileName        string `gorm:"index"`
	Content         string `gorm:"type:text"`
	Hash            string
	PreviousHash    string // 上一版本 Hash（用于回滚）
	PreviousContent string `gorm:"type:text"` // 上一版本内容（用于回滚）
	Version         int    `gorm:"default:1"` // 自增版本号
	State           string `gorm:"default:'Draft';index"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// ArsenalEvent is the immutable revision and governance history for one
// tenant-scoped arsenal artifact. Content is populated only for revision
// snapshots; debug events keep metadata/result summaries in Details.
type ArsenalEvent struct {
	ID         uint      `gorm:"primaryKey;autoIncrement"`
	TenantID   string    `gorm:"default:'default';index;index:idx_arsenal_event_artifact"`
	ArtifactID string    `gorm:"index;index:idx_arsenal_event_artifact"`
	Type       string    `gorm:"index"`
	FileName   string    `gorm:"index"`
	Version    int       `gorm:"index"`
	Hash       string    `gorm:"index"`
	State      string    `gorm:"index"`
	Action     string    `gorm:"index"`
	ActorID    string    `gorm:"index"`
	Content    string    `gorm:"type:text"`
	Details    string    `gorm:"type:jsonb"`
	CreatedAt  time.Time `gorm:"index"`
}

// ArsenalAIReview stores AI-assisted review evidence for one arsenal content hash.
type ArsenalAIReview struct {
	ID                  uint   `gorm:"primaryKey;autoIncrement"`
	TenantID            string `gorm:"default:'default';index"`
	Type                string `gorm:"index"`
	FileName            string `gorm:"index"`
	ContentHash         string `gorm:"index"`
	Suggestion          string `gorm:"index"`
	Confidence          float64
	Summary             string `gorm:"type:text"`
	Reason              string `gorm:"type:text"`
	Issues              string `gorm:"type:jsonb"`
	DuplicateCandidates string `gorm:"type:jsonb"`
	RawResponse         string `gorm:"type:jsonb"`
	Provider            string
	Model               string
	CreatedBy           string `gorm:"index"`
	CreatedAt           time.Time
}

// AIToolInvocation 记录 Copilot/AI 工具调用审计（ai_tool_invocations 表）。
type AIToolInvocation struct {
	ID           uint   `gorm:"primaryKey;autoIncrement"`
	TenantID     string `gorm:"default:'default';index"`
	UserID       string `gorm:"index"`
	Module       string `gorm:"index"`
	ToolName     string `gorm:"index"`
	ArgsSummary  string `gorm:"type:jsonb"`
	AgentID      string `gorm:"index"`
	TargetURL    string `gorm:"type:text"`
	DurationMS   int64
	Status       string `gorm:"index"`
	ErrorSummary string `gorm:"type:text"`
	CreatedAt    time.Time
}

// AgentLog 遥测日志模型
type AgentLog struct {
	ID        uint   `gorm:"primaryKey;autoIncrement"`
	TenantID  string `gorm:"default:'default';index"`
	AgentID   string `gorm:"index"`
	Level     string // INFO, WARN, ERROR
	Message   string `gorm:"type:text"`
	Timestamp int64  `gorm:"index"`
	CreatedAt time.Time
}

type AgentLogAlertRule struct {
	ID        uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	TenantID  string    `gorm:"default:'default';index" json:"tenant_id"`
	Name      string    `gorm:"index" json:"name"`
	AgentID   string    `gorm:"index" json:"agent_id"`
	Level     string    `gorm:"index" json:"level"`
	Keyword   string    `gorm:"type:text" json:"keyword"`
	Enabled   bool      `gorm:"default:true" json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AgentLogAlertEvent struct {
	ID        uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	TenantID  string    `gorm:"default:'default';index" json:"tenant_id"`
	RuleID    uint      `gorm:"index" json:"rule_id"`
	AgentID   string    `gorm:"index" json:"agent_id"`
	Level     string    `gorm:"index" json:"level"`
	Message   string    `gorm:"type:text" json:"message"`
	LogID     uint      `gorm:"index" json:"log_id"`
	CreatedAt time.Time `json:"created_at"`
}

type AgentLogArchive struct {
	ID         uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	TenantID   string    `gorm:"default:'default';index" json:"tenant_id"`
	Day        string    `gorm:"index" json:"day"`
	StorageKey string    `gorm:"type:text" json:"storage_key"`
	LogCount   int       `json:"log_count"`
	Status     string    `gorm:"index" json:"status"`
	Error      string    `gorm:"type:text" json:"error"`
	CreatedAt  time.Time `json:"created_at"`
}

// BuildJob records one server-side client/agent binary build request.
type BuildJob struct {
	ID         uint       `gorm:"primaryKey;autoIncrement" json:"id"`
	Platform   string     `gorm:"index" json:"platform"`
	Arch       string     `gorm:"index" json:"arch"`
	Components string     `gorm:"type:text" json:"components"`
	Pack       bool       `json:"pack"`
	Status     string     `gorm:"index" json:"status"` // queued, running, success, failed, canceled
	Artifact   string     `json:"artifact"`
	Artifacts  string     `gorm:"type:text" json:"artifacts"`
	LogTail    string     `gorm:"type:text" json:"log_tail"`
	LogText    string     `gorm:"type:text" json:"-"`
	Error      string     `gorm:"type:text" json:"error"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

func UpdateNodeHeartbeat(agentID string) error {
	return DB.Model(&Node{}).Where("agent_id = ?", agentID).
		Update("last_beat", time.Now().UnixMilli()).Error
}
