package scanworkbook

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/xuri/excelize/v2"
)

// Magic 识别 gzip（官方项目数据包）与 xlsx（ZIP/PK）。
const (
	MagicGzip0 = 0x1f
	MagicGzip1 = 0x8b
	MagicZIP0  = 0x50
	MagicZIP1  = 0x4b
)

func LooksLikeXLSX(head []byte) bool {
	return len(head) >= 2 && head[0] == MagicZIP0 && head[1] == MagicZIP1
}

func LooksLikeGzip(head []byte) bool {
	return len(head) >= 2 && head[0] == MagicGzip0 && head[1] == MagicGzip1
}

// Read 解析本平台导出的扫描结果工作簿。表头不固定在第 7 行，会在前 20 行内查找。
func Read(r io.Reader) (Document, error) {
	payload, err := io.ReadAll(r)
	if err != nil {
		return Document{}, err
	}
	f, err := excelize.OpenReader(bytes.NewReader(payload))
	if err != nil {
		return Document{}, fmt.Errorf("打开工作簿失败: %w", err)
	}
	defer func() { _ = f.Close() }()

	doc := Document{Notes: map[string]string{}}
	assets, title, source, notes, err := readAssetSheet(f)
	if err != nil {
		return Document{}, err
	}
	doc.Assets = assets
	doc.ProjectName = ProjectNameFromTitle(title)
	doc.SourceLine = source
	if notes != "" {
		doc.Notes[SheetAssets] = notes
	}

	if hasSheet(f, SheetFingerprints) {
		rows, _, _, note, err := readMappedSheet(f, SheetFingerprints, fingerprintHeaders, mapFingerprint)
		if err != nil {
			return Document{}, err
		}
		doc.Fingerprints = rows
		if note != "" {
			doc.Notes[SheetFingerprints] = note
		}
	}
	if hasSheet(f, SheetFindings) {
		rows, _, _, note, err := readMappedSheet(f, SheetFindings, findingHeaders, mapFinding)
		if err != nil {
			return Document{}, err
		}
		doc.Findings = rows
		if note != "" {
			doc.Notes[SheetFindings] = note
		}
	}
	if hasSheet(f, SheetEvidence) {
		rows, _, _, note, err := readMappedSheet(f, SheetEvidence, evidenceHeaders, mapEvidence)
		if err != nil {
			return Document{}, err
		}
		doc.Evidence = rows
		if note != "" {
			doc.Notes[SheetEvidence] = note
		}
	}
	if hasSheet(f, SheetTargets) {
		rows, _, _, note, err := readMappedSheet(f, SheetTargets, targetHeaders, mapTarget)
		if err != nil {
			return Document{}, err
		}
		doc.Targets = rows
		if note != "" {
			doc.Notes[SheetTargets] = note
		}
	}
	return doc, nil
}

func hasSheet(f *excelize.File, name string) bool {
	for _, s := range f.GetSheetList() {
		if s == name {
			return true
		}
	}
	return false
}

func readAssetSheet(f *excelize.File) ([]AssetRow, string, string, string, error) {
	if !hasSheet(f, SheetAssets) {
		return nil, "", "", "", fmt.Errorf("缺少工作表「%s」", SheetAssets)
	}
	rows, title, source, note, err := readMappedSheet(f, SheetAssets, assetHeaders, mapAsset)
	return rows, title, source, note, err
}

func readMappedSheet[T any](f *excelize.File, name string, expected []string, mapRow func([]string, map[string]int) (T, bool)) ([]T, string, string, string, error) {
	raw, err := f.GetRows(name)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("%s: %w", name, err)
	}
	headerIdx, col := findHeader(raw, expected)
	if headerIdx < 0 {
		return nil, "", "", "", fmt.Errorf("%s: 未找到表头", name)
	}
	title, source, note := extractMeta(raw, headerIdx)
	out := make([]T, 0, len(raw))
	for _, row := range raw[headerIdx+1:] {
		item, ok := mapRow(row, col)
		if ok {
			out = append(out, item)
		}
	}
	return out, title, source, note, nil
}

func findHeader(rows [][]string, expected []string) (int, map[string]int) {
	limit := 20
	if len(rows) < limit {
		limit = len(rows)
	}
	required := 0
	if len(expected) >= 3 {
		required = 3
	} else {
		required = len(expected)
	}
	bestIdx, bestHits, bestCol := -1, 0, map[string]int{}
	for i := 0; i < limit; i++ {
		col := map[string]int{}
		hits := 0
		for idx, cell := range rows[i] {
			name := strings.TrimSpace(cell)
			if name == "" {
				continue
			}
			col[name] = idx
		}
		for _, name := range expected {
			if _, ok := col[name]; ok {
				hits++
			}
		}
		if hits > bestHits {
			bestHits, bestIdx, bestCol = hits, i, col
		}
		if hits == len(expected) {
			return i, col
		}
	}
	if bestHits >= required {
		return bestIdx, bestCol
	}
	return -1, nil
}

func extractMeta(rows [][]string, headerIdx int) (title, source, note string) {
	// 既有布局：第 2 行标题、第 3 行来源、第 5 行说明。查找时不依赖固定行号。
	nonEmpty := make([]string, 0, 4)
	for i := 0; i < headerIdx; i++ {
		text := firstNonEmpty(rows[i])
		if text == "" {
			continue
		}
		nonEmpty = append(nonEmpty, text)
	}
	if len(nonEmpty) > 0 {
		title = nonEmpty[0]
	}
	for _, line := range nonEmpty {
		if strings.Contains(line, "来源") || strings.HasPrefix(line, "来源：") || strings.HasPrefix(line, "来源:") {
			source = line
			break
		}
	}
	if len(nonEmpty) >= 3 {
		note = nonEmpty[len(nonEmpty)-1]
	}
	return title, source, note
}

func firstNonEmpty(row []string) string {
	for _, cell := range row {
		if s := strings.TrimSpace(cell); s != "" {
			return s
		}
	}
	return ""
}

func cell(row []string, col map[string]int, name string) string {
	idx, ok := col[name]
	if !ok || idx < 0 || idx >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[idx])
}

func mapAsset(row []string, col map[string]int) (AssetRow, bool) {
	item := AssetRow{
		Title:        cell(row, col, "应用名称（页面标题）"),
		Address:      cell(row, col, "访问地址 / 目标"),
		Fingerprints: cell(row, col, "指纹"),
		Host:         cell(row, col, "主机 / IP"),
		Port:         ParsePort(cell(row, col, "端口")),
		ResultKind:   cell(row, col, "结果类型"),
		Service:      cell(row, col, "服务 / HTTP状态"),
		Certificate:  cell(row, col, "证书"),
		Redirect:     cell(row, col, "跳转地址"),
		Source:       cell(row, col, "记录来源"),
		UpdatedAt:    ParseTime(cell(row, col, "更新时间")),
	}
	if item.Address == "" && item.Host == "" {
		return AssetRow{}, false
	}
	return item, true
}

func mapFingerprint(row []string, col map[string]int) (FingerprintRow, bool) {
	item := FingerprintRow{
		Title:      cell(row, col, "应用名称（页面标题）"),
		Target:     cell(row, col, "目标地址"),
		Product:    cell(row, col, "指纹 / 产品"),
		MatchedURL: cell(row, col, "命中地址"),
		HitMode:    cell(row, col, "命中方式"),
		Rule:       cell(row, col, "规则"),
		HTTPStatus: cell(row, col, "HTTP状态"),
		Note:       cell(row, col, "补充说明"),
		Source:     cell(row, col, "记录来源"),
		UpdatedAt:  ParseTime(cell(row, col, "更新时间")),
	}
	if item.Target == "" && item.Product == "" {
		return FingerprintRow{}, false
	}
	return item, true
}

func mapFinding(row []string, col map[string]int) (FindingRow, bool) {
	item := FindingRow{
		ID:          cell(row, col, "发现编号"),
		Title:       cell(row, col, "应用名称（页面标题）"),
		Target:      cell(row, col, "目标地址"),
		Name:        cell(row, col, "发现名称"),
		Severity:    cell(row, col, "等级"),
		Description: cell(row, col, "描述"),
		MatchedAt:   cell(row, col, "匹配地址"),
		Reference:   cell(row, col, "参考链接"),
		Review:      cell(row, col, "复核状态"),
		Source:      cell(row, col, "记录来源"),
		FoundAt:     ParseTime(cell(row, col, "发现时间")),
	}
	if item.Name == "" && item.Target == "" && item.ID == "" {
		return FindingRow{}, false
	}
	return item, true
}

func mapEvidence(row []string, col map[string]int) (EvidenceRow, bool) {
	item := EvidenceRow{
		FindingID: cell(row, col, "发现编号"),
		Target:    cell(row, col, "目标地址"),
		Kind:      cell(row, col, "内容类型"),
		Seq:       atoi(cell(row, col, "分段序号")),
		Total:     atoi(cell(row, col, "分段总数")),
		Content:   cellRaw(row, col, "完整内容"),
	}
	if item.FindingID == "" && item.Content == "" {
		return EvidenceRow{}, false
	}
	return item, true
}

func mapTarget(row []string, col map[string]int) (TargetRow, bool) {
	item := TargetRow{
		Target:        cell(row, col, "原始目标"),
		Type:          cell(row, col, "目标类型"),
		HTTPResult:    cell(row, col, "当前HTTP结果"),
		WebCount:      atoi(cell(row, col, "Web记录数")),
		OriginalHTTP:  cell(row, col, "原任务HTTP状态"),
		RetestHTTP:    cell(row, col, "补测HTTP状态"),
		OriginalError: cell(row, col, "原任务错误"),
		RetestError:   cell(row, col, "补测错误"),
		Note:          cell(row, col, "说明"),
	}
	if item.Target == "" {
		return TargetRow{}, false
	}
	return item, true
}

func cellRaw(row []string, col map[string]int, name string) string {
	idx, ok := col[name]
	if !ok || idx < 0 || idx >= len(row) {
		return ""
	}
	return row[idx]
}

func atoi(v string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}
