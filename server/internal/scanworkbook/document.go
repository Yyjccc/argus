package scanworkbook

import "time"

// 工作表名与表头必须与本平台已导出的扫描结果 Excel 保持一致，
// 以便别人用同一项目导出来的表可以直接再导入。
const (
	SheetAssets       = "资产总表"
	SheetFingerprints = "指纹明细"
	SheetFindings     = "扫描发现"
	SheetEvidence     = "发现证据"
	SheetTargets      = "目标完成情况"

	// EvidenceChunkUTF16 是证据单元格的分段上限。Excel 单元格约 32767 个
	// UTF-16 码元，既有导出走 30000，导入时按分段序号拼接还原。
	EvidenceChunkUTF16 = 30000

	ResultKindWeb      = "Web应用"
	ResultKindPort     = "开放端口"
	ResultKindProtocol = "协议检查"

	HitPassive  = "被动命中"
	HitDir      = "主动路径"
	HitBehavior = "行为探针"
	HitFallback = "路径推断"

	EvidenceHTTPRequest  = "HTTP请求"
	EvidenceHTTPResponse = "HTTP响应"
	EvidenceRaw          = "原始扫描证据"

	ReviewPending   = "待人工复核"
	ReviewConfirmed = "已确认"
	ReviewIgnored   = "已忽略"
)

var assetHeaders = []string{
	"应用名称（页面标题）", "访问地址 / 目标", "指纹", "主机 / IP", "端口",
	"结果类型", "服务 / HTTP状态", "证书", "跳转地址", "记录来源", "更新时间",
}

var fingerprintHeaders = []string{
	"应用名称（页面标题）", "目标地址", "指纹 / 产品", "命中地址", "命中方式",
	"规则", "HTTP状态", "补充说明", "记录来源", "更新时间",
}

var findingHeaders = []string{
	"发现编号", "应用名称（页面标题）", "目标地址", "发现名称", "等级",
	"描述", "匹配地址", "参考链接", "复核状态", "记录来源", "发现时间",
}

var evidenceHeaders = []string{
	"发现编号", "目标地址", "内容类型", "分段序号", "分段总数", "完整内容",
}

var targetHeaders = []string{
	"原始目标", "目标类型", "当前HTTP结果", "Web记录数", "原任务HTTP状态",
	"补测HTTP状态", "原任务错误", "补测错误", "说明",
}

// Document 是扫描结果工作簿的中立表示，与存储模型解耦，便于单测往返。
type Document struct {
	ProjectName  string
	SourceLine   string
	ExportedAt   time.Time
	Notes        map[string]string
	Assets       []AssetRow
	Fingerprints []FingerprintRow
	Findings     []FindingRow
	Evidence     []EvidenceRow
	Targets      []TargetRow
}

type AssetRow struct {
	Title        string
	Address      string
	Fingerprints string
	Host         string
	Port         int
	ResultKind   string
	Service      string
	Certificate  string
	Redirect     string
	Source       string
	UpdatedAt    time.Time
}

type FingerprintRow struct {
	Title      string
	Target     string
	Product    string
	MatchedURL string
	HitMode    string
	Rule       string
	HTTPStatus string
	Note       string
	Source     string
	UpdatedAt  time.Time
}

type FindingRow struct {
	ID          string
	Title       string
	Target      string
	Name        string
	Severity    string
	Description string
	MatchedAt   string
	Reference   string
	Review      string
	Source      string
	FoundAt     time.Time
}

type EvidenceRow struct {
	FindingID string
	Target    string
	Kind      string
	Seq       int
	Total     int
	Content   string
}

type TargetRow struct {
	Target        string
	Type          string
	HTTPResult    string
	WebCount      int
	OriginalHTTP  string
	RetestHTTP    string
	OriginalError string
	RetestError   string
	Note          string
}
