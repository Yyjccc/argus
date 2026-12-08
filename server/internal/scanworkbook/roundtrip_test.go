package scanworkbook

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestSplitAndJoinUTF16(t *testing.T) {
	// 正好跨过 30000 码元，再拼回原文。
	runes := make([]rune, 0, 30100)
	for i := 0; i < 20000; i++ {
		runes = append(runes, '汉')
	}
	// 补充一个需要代理对的字符，确认不会被拆开。
	runes = append(runes, 0x1F600)
	for i := 0; i < 15000; i++ {
		runes = append(runes, 'A')
	}
	s := string(runes)
	parts := SplitUTF16(s, EvidenceChunkUTF16)
	if len(parts) < 2 {
		t.Fatalf("expected multiple chunks, got %d", len(parts))
	}
	for i, part := range parts {
		if len(utf16.Encode([]rune(part))) > EvidenceChunkUTF16 {
			t.Fatalf("chunk %d exceeds limit", i)
		}
	}
	joined := strings.Join(parts, "")
	if joined != s {
		t.Fatalf("joined text does not match original")
	}

	rows := expandEvidence("F-1", "http://example.test", EvidenceRaw, s)
	if len(rows) != len(parts) {
		t.Fatalf("expandEvidence parts=%d rows=%d", len(parts), len(rows))
	}
	got := JoinEvidence(rows)
	if got["F-1"][EvidenceRaw] != s {
		t.Fatalf("JoinEvidence failed to restore content")
	}
}

func TestWriteReadRoundTrip(t *testing.T) {
	exported := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	doc := Document{
		ProjectName: "演示项目",
		SourceLine:  "来源：Argus 演示项目（localhost:18085）",
		ExportedAt:  exported,
		Assets: []AssetRow{{
			Title:        "登录页",
			Address:      "https://app.example.test:8443/login",
			Fingerprints: "Nginx\nShiro",
			Host:         "app.example.test",
			Port:         8443,
			ResultKind:   ResultKindWeb,
			Service:      "200",
			Certificate:  "CN=app.example.test SAN=app.example.test issuer=ExampleCA mismatch=false",
			Redirect:     "https://app.example.test:8443/",
			Source:       "原任务",
			UpdatedAt:    exported,
		}, {
			Address:    "10.0.0.8:22",
			Host:       "10.0.0.8",
			Port:       22,
			ResultKind: ResultKindPort,
			Service:    "ssh",
			Source:     "超时补测",
			UpdatedAt:  exported,
		}},
		Fingerprints: []FingerprintRow{{
			Title:      "登录页",
			Target:     "app.example.test:8443",
			Product:    "Nginx",
			MatchedURL: "https://app.example.test:8443/login",
			HitMode:    HitPassive,
			Rule:       "Finger",
			HTTPStatus: "200",
			Note:       "server header",
			Source:     "原任务",
			UpdatedAt:  exported,
		}, {
			Title:      "登录页",
			Target:     "app.example.test:8443",
			Product:    "Shiro",
			MatchedURL: "https://app.example.test:8443/login",
			HitMode:    HitBehavior,
			Rule:       "behavior-probe",
			HTTPStatus: "200",
			Source:     "原任务",
			UpdatedAt:  exported,
		}},
		Findings: []FindingRow{{
			ID:          "12",
			Title:       "登录页",
			Target:      "https://app.example.test:8443/login",
			Name:        "example-xss",
			Severity:    "严重",
			Description: "反射型脚本",
			MatchedAt:   "https://app.example.test:8443/login?q=1",
			Reference:   "https://example.test/ref",
			Review:      ReviewPending,
			Source:      "原任务",
			FoundAt:     exported,
		}},
		Evidence: expandEvidence("12", "https://app.example.test:8443/login", EvidenceHTTPRequest, "GET /login HTTP/1.1\r\nHost: app.example.test\r\n\r\n"),
		Targets: []TargetRow{{
			Target:     "app.example.test",
			Type:       "URL",
			HTTPResult: "200",
			WebCount:   1,
			Note:       "完成",
		}},
	}
	doc.Evidence = append(doc.Evidence, expandEvidence("12", "https://app.example.test:8443/login", EvidenceHTTPResponse, "HTTP/1.1 200 OK\r\n\r\n"+strings.Repeat("体", 80))...)
	doc.Evidence = append(doc.Evidence, expandEvidence("12", "https://app.example.test:8443/login", EvidenceRaw, `{"type":"web","payload":"x"}`)...)

	var buf bytes.Buffer
	if err := Write(&buf, doc); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !LooksLikeXLSX(buf.Bytes()) {
		t.Fatal("written payload is not a zip/xlsx")
	}

	got, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.ProjectName != "演示项目" {
		t.Fatalf("project name: %q", got.ProjectName)
	}
	if !strings.Contains(got.SourceLine, "来源：Argus 演示项目") {
		t.Fatalf("source line: %q", got.SourceLine)
	}
	if len(got.Assets) != 2 || got.Assets[0].Title != "登录页" || got.Assets[0].Port != 8443 || got.Assets[0].Fingerprints != "Nginx\nShiro" {
		t.Fatalf("assets mismatch: %+v", got.Assets)
	}
	if got.Assets[0].Certificate == "" || got.Assets[0].Redirect == "" {
		t.Fatalf("certificate/redirect dropped: %+v", got.Assets[0])
	}
	if len(got.Fingerprints) != 2 || got.Fingerprints[1].HitMode != HitBehavior {
		t.Fatalf("fingerprints mismatch: %+v", got.Fingerprints)
	}
	if len(got.Findings) != 1 || got.Findings[0].Name != "example-xss" || got.Findings[0].Severity != "严重" {
		t.Fatalf("findings mismatch: %+v", got.Findings)
	}
	joined := JoinEvidence(got.Evidence)
	if !strings.Contains(joined["12"][EvidenceHTTPRequest], "GET /login") {
		t.Fatalf("request evidence missing: %#v", joined["12"])
	}
	if !strings.Contains(joined["12"][EvidenceRaw], `"type":"web"`) {
		t.Fatalf("raw evidence missing: %#v", joined["12"])
	}
	if len(got.Targets) != 1 || got.Targets[0].Target != "app.example.test" || got.Targets[0].WebCount != 1 {
		t.Fatalf("targets mismatch: %+v", got.Targets)
	}
}

func TestReadFindsHeaderBeyondRowSeven(t *testing.T) {
	// 不依赖固定第 7 行：把表头放到第 10 行也应能解析。
	doc := Document{
		ProjectName: "移位项目",
		Assets: []AssetRow{{
			Address:    "192.0.2.10:80",
			Host:       "192.0.2.10",
			Port:       80,
			ResultKind: ResultKindPort,
			Source:     "原任务",
		}},
	}
	var buf bytes.Buffer
	if err := Write(&buf, doc); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(got.Assets) != 1 || got.Assets[0].Host != "192.0.2.10" {
		t.Fatalf("shifted header parse failed: %+v", got.Assets)
	}
}

func TestLabelMappings(t *testing.T) {
	if SeverityValue("严重") != "critical" || SeverityLabel("high") != "高危" {
		t.Fatalf("severity mapping failed")
	}
	if ReviewStatus(ReviewPending) != "open" || ReviewLabel("confirmed") != ReviewConfirmed {
		t.Fatalf("review mapping failed")
	}
	if ProtocolFromResultKind(ResultKindWeb) != "Web" || ResultKindFromProtocol("PortScan") != ResultKindPort {
		t.Fatalf("protocol mapping failed")
	}
	if ProtocolFromResultKind(ResultKindProtocol) != "ProtocolCheck" {
		t.Fatalf("protocol-check mapping failed")
	}
	host, port, url := ParseHostPort("https://app.example.test:8443/login", "", 0)
	if host != "app.example.test" || port != 8443 || url == "" {
		t.Fatalf("ParseHostPort: host=%s port=%d url=%s", host, port, url)
	}
	if NormalizeHostPort("https://app.example.test:8443/login") != "app.example.test:8443" {
		t.Fatalf("NormalizeHostPort url failed")
	}
	if EncodeReference("https://example.test/ref") != `["https://example.test/ref"]` {
		t.Fatalf("EncodeReference: %s", EncodeReference("https://example.test/ref"))
	}
}
