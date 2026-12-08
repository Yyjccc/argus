package scanworkbook

import (
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/xuri/excelize/v2"
)

// Write 写出与既有平台报表相同布局的工作簿：前 6 行说明，第 7 行表头，第 8 行起数据。
func Write(w io.Writer, doc Document) error {
	if doc.ExportedAt.IsZero() {
		doc.ExportedAt = time.Now().UTC()
	}
	if doc.Notes == nil {
		doc.Notes = map[string]string{}
	}
	exported := FormatTime(doc.ExportedAt)
	title := TitleFromProjectName(doc.ProjectName)
	source := stringsOr(doc.SourceLine, "来源：Argus "+stringsOr(doc.ProjectName, "扫描结果"))

	f := excelize.NewFile()
	defer func() { _ = f.Close() }()

	first := f.GetSheetName(0)
	if first != "" && first != SheetAssets {
		if err := f.SetSheetName(first, SheetAssets); err != nil {
			return err
		}
	}
	for _, name := range []string{SheetFingerprints, SheetFindings, SheetEvidence, SheetTargets} {
		if _, err := f.NewSheet(name); err != nil {
			return err
		}
	}

	assetMeta := [][]interface{}{
		{},
		{title},
		{source},
		{"资产记录", len(doc.Assets), "指纹命中", len(doc.Fingerprints), "扫描发现", len(doc.Findings), "导出时间（北京时间）", exported},
		{noteOr(doc.Notes, SheetAssets, "应用名称取扫描页面标题。空白表示未获得标题。保留全部 Web、开放端口及协议检查记录，未按标题或超时状态过滤。")},
		{},
	}
	if err := writeSheet(f, SheetAssets, assetHeaders, assetMeta, assetCells(doc.Assets)); err != nil {
		return err
	}
	if err := writeSheet(f, SheetFingerprints, fingerprintHeaders, countMeta("全部指纹命中", source, len(doc.Fingerprints), noteOr(doc.Notes, SheetFingerprints, "一行对应一个目标的一项产品指纹。同一目标的多项指纹保留全部明细，主表按目标、协议和端口关联。")), fingerprintCells(doc.Fingerprints)); err != nil {
		return err
	}
	if err := writeSheet(f, SheetFindings, findingHeaders, countMeta("全部扫描发现", source, len(doc.Findings), noteOr(doc.Notes, SheetFindings, "这些是扫描器发现，尚未人工复核的项会标为待人工复核。请求、响应和原始证据按发现编号写在「发现证据」表，长文本已分段且未截断。")), findingCells(doc.Findings)); err != nil {
		return err
	}
	if err := writeSheet(f, SheetEvidence, evidenceHeaders, countMeta("扫描发现完整证据", source, len(doc.Evidence), noteOr(doc.Notes, SheetEvidence, "保留完整请求、响应及原始扫描证据。长文本按 30,000 个 UTF-16 单位分段，依分段序号拼接即可还原，未截断。")), evidenceCells(doc.Evidence)); err != nil {
		return err
	}
	if err := writeSheet(f, SheetTargets, targetHeaders, countMeta("全部原始目标及补测情况", source, len(doc.Targets), noteOr(doc.Notes, SheetTargets, "目标完成情况是导出时的快照。Web记录数统计当前结果；无 Web 记录不等于整机离线。")), targetCells(doc.Targets)); err != nil {
		return err
	}

	f.SetActiveSheet(0)
	return f.Write(w)
}

func writeSheet(f *excelize.File, name string, headers []string, meta [][]interface{}, rows [][]interface{}) error {
	sw, err := f.NewStreamWriter(name)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	rowIdx := 1
	for _, metaRow := range meta {
		if err := sw.SetRow(cellAddr(1, rowIdx), padRow(metaRow, 1)); err != nil {
			return err
		}
		rowIdx++
	}
	headerVals := make([]interface{}, len(headers))
	for i, h := range headers {
		headerVals[i] = h
	}
	if err := sw.SetRow(cellAddr(1, rowIdx), headerVals); err != nil {
		return err
	}
	rowIdx++
	for _, row := range rows {
		if err := sw.SetRow(cellAddr(1, rowIdx), padRow(row, len(headers))); err != nil {
			return err
		}
		rowIdx++
	}
	return sw.Flush()
}

func countMeta(title, source string, n int, note string) [][]interface{} {
	return [][]interface{}{
		{},
		{title},
		{source},
		{"记录数", n},
		{note},
		{},
	}
}

func assetCells(rows []AssetRow) [][]interface{} {
	out := make([][]interface{}, 0, len(rows))
	for _, row := range rows {
		out = append(out, []interface{}{
			row.Title, row.Address, row.Fingerprints, row.Host, formatPortValue(row.Port),
			row.ResultKind, row.Service, row.Certificate, row.Redirect, row.Source, FormatTime(row.UpdatedAt),
		})
	}
	return out
}

func fingerprintCells(rows []FingerprintRow) [][]interface{} {
	out := make([][]interface{}, 0, len(rows))
	for _, row := range rows {
		out = append(out, []interface{}{
			row.Title, row.Target, row.Product, row.MatchedURL, row.HitMode,
			row.Rule, row.HTTPStatus, row.Note, row.Source, FormatTime(row.UpdatedAt),
		})
	}
	return out
}

func findingCells(rows []FindingRow) [][]interface{} {
	out := make([][]interface{}, 0, len(rows))
	for _, row := range rows {
		out = append(out, []interface{}{
			row.ID, row.Title, row.Target, row.Name, row.Severity,
			row.Description, row.MatchedAt, row.Reference, row.Review, row.Source, FormatTime(row.FoundAt),
		})
	}
	return out
}

func evidenceCells(rows []EvidenceRow) [][]interface{} {
	out := make([][]interface{}, 0, len(rows))
	for _, row := range rows {
		seq, total := row.Seq, row.Total
		if seq <= 0 {
			seq = 1
		}
		if total <= 0 {
			total = 1
		}
		out = append(out, []interface{}{row.FindingID, row.Target, row.Kind, seq, total, row.Content})
	}
	return out
}

func targetCells(rows []TargetRow) [][]interface{} {
	out := make([][]interface{}, 0, len(rows))
	for _, row := range rows {
		web := interface{}("")
		if row.WebCount > 0 {
			web = row.WebCount
		}
		out = append(out, []interface{}{
			row.Target, row.Type, row.HTTPResult, web, row.OriginalHTTP,
			row.RetestHTTP, row.OriginalError, row.RetestError, row.Note,
		})
	}
	return out
}

func formatPortValue(port int) interface{} {
	if port <= 0 {
		return ""
	}
	return port
}

func padRow(row []interface{}, min int) []interface{} {
	if len(row) >= min {
		return row
	}
	out := make([]interface{}, min)
	copy(out, row)
	return out
}

func cellAddr(col, row int) string {
	name, err := excelize.CoordinatesToCellName(col, row)
	if err != nil {
		return "A" + strconv.Itoa(row)
	}
	return name
}

func stringsOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func noteOr(notes map[string]string, sheet, fallback string) string {
	if notes != nil {
		if v := notes[sheet]; v != "" {
			return v
		}
	}
	return fallback
}
