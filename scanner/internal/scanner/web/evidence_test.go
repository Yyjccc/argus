package web

import (
	"strings"
	"testing"
)

func TestNormalizedBodyPreviewRemovesDynamicValues(t *testing.T) {
	a := `<html><script>document.cookie='secret'</script><body>Welcome request_id=550e8400-e29b-41d4-a716-446655440000 token=abcdefabcdefabcdefabcdefabcdef time=2026-11-19T12:30:01</body></html>`
	b := `<html><script>anotherSecret()</script><body>Welcome request_id=11111111-2222-4333-8444-555555555555 token=1234567890abcdef1234567890abcdef time=2026-11-20T01:02:03</body></html>`
	if got, want := normalizedBodyPreview(a), normalizedBodyPreview(b); got != want {
		t.Fatalf("dynamic templates differ:\na=%q\nb=%q", got, want)
	}
	preview := normalizedBodyPreview(a)
	if strings.Contains(preview, "secret") || strings.Contains(preview, "550e8400") || strings.Contains(preview, "abcdefabcdef") {
		t.Fatalf("raw script/dynamic value leaked into preview: %q", preview)
	}
}

func TestNormalizedBodyPreviewRetainsMeaningfulDifference(t *testing.T) {
	a := normalizedBodyPreview(`<title>Administration</title><p>GitLab sign in</p>`)
	b := normalizedBodyPreview(`<title>Administration</title><p>Jenkins sign in</p>`)
	if a == b {
		t.Fatalf("different applications collapsed to %q", a)
	}
	if len([]rune(normalizedBodyPreview(strings.Repeat("x", 1000)))) > 384 {
		t.Fatal("preview exceeds bound")
	}
}
