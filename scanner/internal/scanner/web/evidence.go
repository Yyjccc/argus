package web

import (
	"html"
	"regexp"
	"strings"
)

var (
	bodyNoiseBlocks = regexp.MustCompile(`(?is)<!--.*?-->|<script\b.*?</script\s*>|<style\b.*?</style\s*>`)
	bodyHTMLTags    = regexp.MustCompile(`(?s)<[^>]*>`)
	bodyUUIDs       = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`)
	bodyISOTimes    = regexp.MustCompile(`(?i)\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?`)
	bodyLongHex     = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b`)
	bodyLongTokens  = regexp.MustCompile(`\b[A-Za-z0-9_+/=-]{24,}\b`)
	bodyNumbers     = regexp.MustCompile(`\b\d+(?:[.:/-]\d+)*\b`)
	bodyWhitespace  = regexp.MustCompile(`\s+`)
)

// normalizedBodyPreview returns a bounded, dynamic-value-reduced text preview.
// It lets the sentinel and AI compare default-vhost/catch-all pages whose only
// differences are timestamps, request IDs, nonces or random tokens. Raw headers,
// cookies, scripts and style bodies are deliberately excluded.
func normalizedBodyPreview(body string) string {
	const maxRunes = 384
	body = bodyNoiseBlocks.ReplaceAllString(body, " ")
	body = bodyHTMLTags.ReplaceAllString(body, " ")
	body = html.UnescapeString(body)
	body = strings.ToLower(body)
	body = bodyUUIDs.ReplaceAllString(body, " <uuid> ")
	body = bodyISOTimes.ReplaceAllString(body, " <datetime> ")
	body = bodyLongHex.ReplaceAllString(body, " <hex> ")
	body = bodyLongTokens.ReplaceAllString(body, " <token> ")
	body = bodyNumbers.ReplaceAllString(body, " <num> ")
	body = bodyWhitespace.ReplaceAllString(body, " ")
	body = strings.TrimSpace(body)
	runes := []rune(body)
	if len(runes) > maxRunes {
		body = string(runes[:maxRunes])
	}
	return body
}
