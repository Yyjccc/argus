package ddout

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

func shouldBufferWEB(msg OutputMessage) bool {
	switch msg.Type {
	case "Web":
		return isHTTPWEBURI(msg.URI)
	case "Finger", "Active-Finger":
		return isHTTPWEBURI(msg.URI)
	default:
		return false
	}
}

func isHTTPWEBURI(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

// MergeWEBFingers attaches fingerprint names to a buffered WEB block so the
// later flush can print them under the original [WEB] header.
func MergeWEBFingers(uri string, fingers []string) {
	writeMu.Lock()
	defer writeMu.Unlock()
	if OutputType == "json" {
		return
	}
	noteWEBLocked(OutputMessage{Type: "Finger", URI: uri, Finger: append([]string(nil), fingers...)})
}

// FlushWEBBlocks writes one grouped [WEB] block per HTTP origin after fingerprinting.
func FlushWEBBlocks() error {
	writeMu.Lock()
	defer writeMu.Unlock()
	return flushWEBBlocksLocked()
}

func flushWEBBlocksLocked() error {
	if OutputType == "json" || len(webBlockOrder) == 0 {
		resetWEBBlocksLocked()
		return nil
	}
	for _, key := range webBlockOrder {
		block := webBlocks[key]
		if block == nil {
			continue
		}
		line := formatWEBBlock(block.outputMessage())
		if line == "" {
			continue
		}
		if err := writeLineLocked(line); err != nil {
			recordWriteErrorLocked(err)
			return err
		}
	}
	resetWEBBlocksLocked()
	return nil
}

func resetWEBBlocksLocked() {
	webBlocks = map[string]*webBlock{}
	webBlockOrder = nil
}

func noteWEBLocked(msg OutputMessage) {
	key := canonicalWEBOrigin(msg.URI)
	if key == "" {
		return
	}
	if webBlocks == nil {
		webBlocks = map[string]*webBlock{}
	}
	block, ok := webBlocks[key]
	if !ok {
		block = &webBlock{URI: key}
		webBlocks[key] = block
		webBlockOrder = append(webBlockOrder, key)
	}
	if block.RawURI == "" {
		block.RawURI = strings.TrimSpace(msg.URI)
	}
	applyWEBFields(block, msg)
	for _, finger := range msg.Finger {
		finger = strings.TrimSpace(finger)
		if finger == "" {
			continue
		}
		exists := false
		for _, existing := range block.Fingers {
			if existing == finger {
				exists = true
				break
			}
		}
		if !exists {
			block.Fingers = append(block.Fingers, finger)
		}
	}
	if msg.Type == "Active-Finger" && msg.AdditionalMsg != "" {
		block.FingerNote = strings.TrimSpace(msg.AdditionalMsg)
	}
}

func (block webBlock) outputMessage() OutputMessage {
	uri := block.URI
	if block.RawURI != "" {
		uri = block.RawURI
	}
	return OutputMessage{
		Type:          "Web",
		URI:           uri,
		Web:           block.Web,
		Finger:        append([]string(nil), block.Fingers...),
		AdditionalMsg: block.FingerNote,
	}
}

func applyWEBFields(block *webBlock, msg OutputMessage) {
	if block == nil {
		return
	}
	incoming := msg.Web
	newRank := webStatusRank(incoming.Status)
	oldRank := webStatusRank(block.Web.Status)
	if incoming.Status != "" && (block.Web.Status == "" || newRank > oldRank) {
		block.Web.Status = incoming.Status
		if incoming.Size != "" {
			block.Web.Size = incoming.Size
		}
		if incoming.Title != "" {
			block.Web.Title = incoming.Title
		}
	} else {
		if block.Web.Size == "" && incoming.Size != "" {
			block.Web.Size = incoming.Size
		}
		if block.Web.Title == "" && incoming.Title != "" {
			block.Web.Title = incoming.Title
		}
	}
	if incoming.Cert != "" && (block.Web.Cert == "" || newRank >= oldRank) {
		block.Web.Cert = incoming.Cert
	}
	if incoming.Redirect != "" && block.Web.Redirect == "" {
		block.Web.Redirect = incoming.Redirect
	}
	mergeWebEvidence := func(dst *WebInfo, src WebInfo, replace bool) {
		if replace || dst.BodySHA256 == "" {
			dst.BodySHA256 = src.BodySHA256
		}
		if replace || dst.BodyMD5 == "" {
			dst.BodyMD5 = src.BodyMD5
		}
		if replace || dst.BodySimhash == "" {
			dst.BodySimhash = src.BodySimhash
		}
		if replace || dst.HeaderSHA256 == "" {
			dst.HeaderSHA256 = src.HeaderSHA256
		}
		if replace || dst.FavIconMMH3 == "" {
			dst.FavIconMMH3 = src.FavIconMMH3
		}
		if replace || dst.CertSHA256 == "" {
			dst.CertSHA256 = src.CertSHA256
		}
		if replace || dst.Server == "" {
			dst.Server = src.Server
		}
		if replace || dst.ContentType == "" {
			dst.ContentType = src.ContentType
		}
		if replace || dst.BodyPreview == "" {
			dst.BodyPreview = src.BodyPreview
		}
	}
	mergeWebEvidence(&block.Web, incoming, incoming.Status != "" && newRank > oldRank)
}

func webStatusRank(status string) int {
	code, err := strconv.Atoi(strings.TrimSpace(status))
	if err != nil {
		return 0
	}
	switch {
	case code >= 200 && code < 300:
		return 3
	case code >= 400:
		return 2
	case code >= 300 && code < 400:
		return 1
	default:
		return 0
	}
}

func canonicalWEBURI(raw string) string {
	return canonicalWEBOrigin(raw)
}

func canonicalWEBOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return raw
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https":
	default:
		return ""
	}
	host := parsed.Hostname()
	if host == "" {
		return ""
	}
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		parsed.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		parsed.Host = "[" + host + "]"
	} else {
		parsed.Host = host
	}
	parsed.Scheme = scheme
	parsed.User = nil
	parsed.Path = "/"
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}
