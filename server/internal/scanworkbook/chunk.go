package scanworkbook

import (
	"sort"
	"strings"
	"unicode/utf16"
)

// SplitUTF16 按 UTF-16 码元数分段，与既有导出走的 30,000 上限一致。
func SplitUTF16(s string, limit int) []string {
	if limit <= 0 {
		limit = EvidenceChunkUTF16
	}
	if s == "" {
		return []string{""}
	}
	units := utf16.Encode([]rune(s))
	if len(units) <= limit {
		return []string{s}
	}
	out := make([]string, 0, (len(units)+limit-1)/limit)
	for i := 0; i < len(units); i += limit {
		end := i + limit
		if end > len(units) {
			end = len(units)
		}
		// 避免把代理对拆到两段：若一段结尾是高代理，回退一个码元。
		if end < len(units) && units[end-1] >= 0xD800 && units[end-1] <= 0xDBFF {
			end--
			if end <= i {
				end = i + 1
			}
		}
		out = append(out, string(utf16.Decode(units[i:end])))
	}
	return out
}

// JoinEvidence 按发现编号、内容类型和分段序号还原完整证据。
func JoinEvidence(rows []EvidenceRow) map[string]map[string]string {
	type key struct{ id, kind string }
	grouped := map[key][]EvidenceRow{}
	for _, row := range rows {
		k := key{id: strings.TrimSpace(row.FindingID), kind: strings.TrimSpace(row.Kind)}
		if k.id == "" || k.kind == "" {
			continue
		}
		grouped[k] = append(grouped[k], row)
	}
	out := map[string]map[string]string{}
	for k, parts := range grouped {
		// 分段序号从小到大拼接；缺序号时保持原顺序。
		ordered := append([]EvidenceRow(nil), parts...)
		sort.SliceStable(ordered, func(i, j int) bool {
			if ordered[i].Seq == 0 || ordered[j].Seq == 0 {
				return ordered[i].Seq > 0 && ordered[j].Seq == 0
			}
			return ordered[i].Seq < ordered[j].Seq
		})
		var b strings.Builder
		for _, part := range ordered {
			b.WriteString(part.Content)
		}
		if out[k.id] == nil {
			out[k.id] = map[string]string{}
		}
		out[k.id][k.kind] = b.String()
	}
	return out
}

func expandEvidence(findingID, target, kind, content string) []EvidenceRow {
	parts := SplitUTF16(content, EvidenceChunkUTF16)
	if len(parts) == 1 && parts[0] == "" {
		return nil
	}
	rows := make([]EvidenceRow, 0, len(parts))
	for i, part := range parts {
		rows = append(rows, EvidenceRow{
			FindingID: findingID,
			Target:    target,
			Kind:      kind,
			Seq:       i + 1,
			Total:     len(parts),
			Content:   part,
		})
	}
	return rows
}
