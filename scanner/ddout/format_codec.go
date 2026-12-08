package ddout

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/TokEat/argus/scanner/structs"
)

func jsonFinding(msg OutputMessage) *JSONFinding {
	finding := &JSONFinding{
		Type: msg.Type, IP: msg.IP, IPs: msg.IPs, Port: msg.Port, Protocol: msg.Protocol,
		Product: msg.Product, Version: msg.Version, Transport: msg.Transport,
		Finger: msg.Finger, Domain: msg.Domain, URI: msg.URI, City: msg.City,
		AdditionalMsg: msg.AdditionalMsg, Nuclei: msg.Nuclei,
	}
	if msg.Web.Status != "" || msg.Web.Title != "" || msg.Web.Cert != "" || msg.Web.Size != "" || msg.Web.Redirect != "" || msg.Web.BodySHA256 != "" || msg.Web.BodyMD5 != "" || msg.Web.BodySimhash != "" || msg.Web.HeaderSHA256 != "" || msg.Web.FavIconMMH3 != "" || msg.Web.CertSHA256 != "" || msg.Web.Server != "" || msg.Web.ContentType != "" || msg.Web.BodyPreview != "" {
		finding.Web = &JSONWeb{
			Status: msg.Web.Status, Title: msg.Web.Title, Cert: msg.Web.Cert, Size: msg.Web.Size, Redirect: msg.Web.Redirect,
			BodySHA256: msg.Web.BodySHA256, BodyMD5: msg.Web.BodyMD5, BodySimhash: msg.Web.BodySimhash, HeaderSHA256: msg.Web.HeaderSHA256,
			FavIconMMH3: msg.Web.FavIconMMH3, CertSHA256: msg.Web.CertSHA256, Server: msg.Web.Server, ContentType: msg.Web.ContentType, BodyPreview: msg.Web.BodyPreview,
		}
	}
	if msg.GoPoc.PocName != "" || msg.GoPoc.Security != "" || msg.GoPoc.Description != "" || msg.GoPoc.Target != "" || msg.GoPoc.InfoLeft != "" || msg.GoPoc.InfoRight != "" || msg.GoPoc.ShowMsg != "" || len(msg.GoPoc.Exchanges) > 0 {
		finding.GoPoc = &JSONGoPoc{
			PocName: msg.GoPoc.PocName, Security: msg.GoPoc.Security, Description: msg.GoPoc.Description,
			Target: msg.GoPoc.Target, InfoLeft: msg.GoPoc.InfoLeft, InfoRight: msg.GoPoc.InfoRight, ShowMsg: msg.GoPoc.ShowMsg,
			Exchanges: append([]structs.GoPocExchange(nil), msg.GoPoc.Exchanges...),
		}
	}
	return finding
}

func (finding JSONFinding) outputMessage() OutputMessage {
	msg := OutputMessage{
		Type: finding.Type, IP: finding.IP, IPs: finding.IPs, Port: finding.Port, Protocol: finding.Protocol,
		Product: finding.Product, Version: finding.Version, Transport: finding.Transport,
		Finger: finding.Finger, Domain: finding.Domain, URI: finding.URI, City: finding.City,
		AdditionalMsg: finding.AdditionalMsg, Nuclei: finding.Nuclei,
	}
	if finding.Web != nil {
		msg.Web = WebInfo{
			Status: finding.Web.Status, Title: finding.Web.Title, Cert: finding.Web.Cert, Size: finding.Web.Size, Redirect: finding.Web.Redirect,
			BodySHA256: finding.Web.BodySHA256, BodyMD5: finding.Web.BodyMD5, BodySimhash: finding.Web.BodySimhash, HeaderSHA256: finding.Web.HeaderSHA256,
			FavIconMMH3: finding.Web.FavIconMMH3, CertSHA256: finding.Web.CertSHA256, Server: finding.Web.Server, ContentType: finding.Web.ContentType, BodyPreview: finding.Web.BodyPreview,
		}
	}
	if finding.GoPoc != nil {
		msg.GoPoc = GoPocsResultType{
			PocName: finding.GoPoc.PocName, Security: finding.GoPoc.Security, Description: finding.GoPoc.Description,
			Target: finding.GoPoc.Target, InfoLeft: finding.GoPoc.InfoLeft, InfoRight: finding.GoPoc.InfoRight, ShowMsg: finding.GoPoc.ShowMsg,
			Exchanges: append([]structs.GoPocExchange(nil), finding.GoPoc.Exchanges...),
		}
	}
	return msg
}

// DecodeFindingLine accepts both the versioned CLI record and the legacy
// top-level finding JSON used by historical result files. Summary lines are
// valid but return ok=false.
func DecodeFindingLine(line string) (message OutputMessage, ok bool, err error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return OutputMessage{}, false, nil
	}
	var header struct {
		SchemaVersion string `json:"schema_version"`
		RecordType    string `json:"record_type"`
	}
	if err := json.Unmarshal([]byte(line), &header); err != nil {
		return OutputMessage{}, false, err
	}
	if header.SchemaVersion == "" {
		var legacy OutputMessage
		if err := json.Unmarshal([]byte(line), &legacy); err != nil {
			return OutputMessage{}, false, err
		}
		return legacy, legacy.Type != "", nil
	}
	if header.SchemaVersion != JSONSchemaVersion {
		return OutputMessage{}, false, fmt.Errorf("unsupported CLI output schema %q", header.SchemaVersion)
	}
	var record JSONRecord
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		return OutputMessage{}, false, err
	}
	if record.RecordType == "run_summary" {
		return OutputMessage{}, false, nil
	}
	if record.RecordType != "finding" || record.Finding == nil {
		return OutputMessage{}, false, fmt.Errorf("invalid CLI finding record")
	}
	return record.Finding.outputMessage(), true, nil
}

func writeJSONRecordLocked(record JSONRecord) error {
	b, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal JSON output record: %w", err)
	}
	return writeLineLocked(string(b))
}

func writeTerminalJSONRecordLocked(record *JSONRecord) error {
	b, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal JSON output record: %w", err)
	}
	if OutputFileName == "" {
		if _, err := fmt.Fprintln(stdout, string(b)); err != nil {
			return fmt.Errorf("write stdout: %w", err)
		}
		return nil
	}

	file, offset, fileErr := appendTerminalRecord(OutputFileName, b)
	if fileErr != nil {
		failed, marshalErr := failedTerminalRecord(record)
		if marshalErr != nil {
			return errors.Join(fileErr, marshalErr)
		}
		if _, stdoutErr := fmt.Fprintln(stdout, string(failed)); stdoutErr != nil {
			return errors.Join(fileErr, fmt.Errorf("write stdout: %w", stdoutErr))
		}
		return fileErr
	}

	if _, stdoutErr := fmt.Fprintln(stdout, string(b)); stdoutErr != nil {
		failed, marshalErr := failedTerminalRecord(record)
		repairErr := marshalErr
		if marshalErr == nil {
			repairErr = replaceTerminalRecord(file, offset, failed)
		}
		_ = file.Close()
		return errors.Join(fmt.Errorf("write stdout: %w", stdoutErr), repairErr)
	}
	// The file was synced before stdout was published, so an eventual Close
	// error cannot make the two durable records disagree.
	_ = file.Close()
	return nil
}

func failedTerminalRecord(record *JSONRecord) ([]byte, error) {
	record.Summary.Status, record.Summary.ExitCode = "failed", 1
	b, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("marshal failed terminal record: %w", err)
	}
	return b, nil
}

func appendTerminalRecord(filename string, record []byte) (*os.File, int64, error) {
	file, err := openPrivateOutputFile(filename, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, 0, fmt.Errorf("open output file: %w", err)
	}
	offset, err := file.Seek(0, io.SeekEnd)
	if err == nil {
		_, err = fmt.Fprintln(file, string(record))
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		_ = file.Truncate(offset)
		_ = file.Close()
		return nil, 0, fmt.Errorf("append terminal output record: %w", err)
	}
	return file, offset, nil
}

func replaceTerminalRecord(file *os.File, offset int64, record []byte) error {
	if err := file.Truncate(offset); err != nil {
		return fmt.Errorf("remove stale terminal output record: %w", err)
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("seek terminal output record: %w", err)
	}
	if _, err := fmt.Fprintln(file, string(record)); err != nil {
		_ = file.Truncate(offset)
		return fmt.Errorf("write failed terminal output record: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Truncate(offset)
		return fmt.Errorf("sync failed terminal output record: %w", err)
	}
	return nil
}

// Render returns the legacy text-mode line without writing it.
func Render(msg OutputMessage) string { return formatTextLine(msg) }

func displayServiceName(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "tcp", "udp", "unknown", "unidentified", "portscan", "protocol":
		return ""
	default:
		return strings.TrimSpace(protocol)
	}
}

func formatIPPort(ip, port string) string {
	ip = strings.TrimSpace(ip)
	port = strings.TrimSuffix(strings.TrimSpace(port), "/udp")
	if ip == "" {
		return port
	}
	if port == "" {
		return ip
	}
	return ip + ":" + port
}

// TransportLabel maps a finding to the text identifier after [Port]:
// [web], [udp], [tcp], or [other]. HTTP/HTTPS stay TCP on the wire.
func TransportLabel(transport string) string {
	return ServiceTag(transport, "")
}

// ServiceTag prefers application class over raw L4 transport so HTTP
// ports render as [web] without changing later Web/fingerprint stages.
func ServiceTag(transport, protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "http", "https", "http2", "ssl/http", "http-proxy", "http-alt":
		return "web"
	}
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "udp":
		return "udp"
	case "web":
		return "web"
	case "tcp", "":
		return "tcp"
	default:
		return "other"
	}
}

// ParseServiceLineRest reads an optional [tcp]/[udp]/[other] prefix and the
// first host:port token. Legacy "53/udp" suffixes are still recognized.
func ParseServiceLineRest(rest string) (transport, endpoint string) {
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "[") {
		if end := strings.IndexByte(rest, ']'); end > 1 {
			tag := strings.ToLower(rest[1:end])
			switch tag {
			case "tcp", "udp", "web", "other":
				transport = tag
				rest = strings.TrimSpace(rest[end+1:])
			}
		}
	}
	endpoint = rest
	if i := strings.IndexAny(endpoint, " \t"); i >= 0 {
		endpoint = endpoint[:i]
	}
	endpoint = strings.TrimSpace(endpoint)
	if strings.HasSuffix(endpoint, "/udp") {
		transport = "udp"
		endpoint = strings.TrimSuffix(endpoint, "/udp")
	}
	return transport, endpoint
}

func formatPOCLine(msg OutputMessage) string {
	switch msg.Type {
	case "Nuclei":
		detail := strings.TrimSpace(msg.Show)
		if detail == "" {
			detail = strings.TrimSpace(msg.Nuclei)
		}
		if detail == "" {
			return ""
		}
		return "[POC] " + detail
	default:
		detail := strings.TrimSpace(msg.GoPoc.ShowMsg)
		if detail == "" {
			detail = strings.TrimSpace(strings.Join(nonEmptyPOC(msg.GoPoc.Target, msg.GoPoc.PocName, msg.GoPoc.Description), " "))
		}
		if detail == "" {
			return ""
		}
		if msg.GoPoc.Security != "" {
			return fmt.Sprintf("[POC] [%s] %s", msg.GoPoc.Security, detail)
		}
		return "[POC] " + detail
	}
}

func nonEmptyPOC(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func formatServiceFingerLine(msg OutputMessage) string {
	uri := strings.TrimSpace(msg.URI)
	if uri == "" {
		uri = formatIPPort(msg.IP, msg.Port)
	}
	line := "[Finger] " + uri
	if names := formatWEBFinger(msg); names != "" {
		return line + " " + names
	}
	return line
}

func formatWEBBlock(msg OutputMessage) string {
	uri := strings.TrimSpace(msg.URI)
	if uri == "" {
		uri = formatIPPort(msg.IP, msg.Port)
	}
	fields := []struct {
		key, value string
	}{
		{"Finger", formatWEBFinger(msg)},
		{"Certificates", strings.TrimSpace(msg.Web.Cert)},
		{"Code", strings.TrimSpace(msg.Web.Status)},
		{"Size", strings.TrimSpace(msg.Web.Size)},
		{"Redirect", displayRedirect(uri, msg.Web.Redirect)},
		{"Title", strings.TrimSpace(msg.Web.Title)},
	}
	var b strings.Builder
	b.WriteString("[WEB] ")
	b.WriteString(uri)
	for _, field := range fields {
		if field.value == "" {
			continue
		}
		b.WriteString("\n     [")
		b.WriteString(field.key)
		b.WriteString("] ")
		b.WriteString(field.value)
	}
	return b.String()
}

func formatWEBFinger(msg OutputMessage) string {
	finger := strings.Join(msg.Finger, ",")
	if msg.AdditionalMsg != "" {
		return strings.TrimSpace(finger + " " + msg.AdditionalMsg)
	}
	return finger
}

func displayRedirect(origin, value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	base, err := url.Parse(origin)
	loc, locErr := url.Parse(value)
	if err == nil && locErr == nil && base.Host != "" && loc.Host != "" {
		if strings.EqualFold(base.Scheme, loc.Scheme) && strings.EqualFold(base.Hostname(), loc.Hostname()) && effectiveWEBPort(base) == effectiveWEBPort(loc) {
			path := loc.RequestURI()
			if path == "" || path == origin {
				path = loc.Path
			}
			if path == "" {
				path = "/"
			}
			return compactRedirect(path)
		}
	}
	if err == nil && locErr == nil && !loc.IsAbs() {
		return compactRedirect(value)
	}
	return compactRedirect(value)
}

func effectiveWEBPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func compactRedirect(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 180 {
		return value[:180]
	}
	return value
}

func formatTextLine(msg OutputMessage) string {
	switch msg.Type {
	case "IPAlive":
		if msg.AdditionalMsg != "" {
			return fmt.Sprintf("[Alive] %s (%s)", msg.IP, msg.AdditionalMsg)
		}
		return fmt.Sprintf("[Alive] %s", msg.IP)
	case "Path":
		path := strings.Join(msg.IPs, " -> ")
		if msg.AdditionalMsg != "" && path != "" {
			return fmt.Sprintf("[Path] %s %s %s", msg.IP, msg.AdditionalMsg, path)
		}
		if msg.AdditionalMsg != "" {
			return fmt.Sprintf("[Path] %s %s", msg.IP, msg.AdditionalMsg)
		}
		if path != "" {
			return fmt.Sprintf("[Path] %s %s", msg.IP, path)
		}
		return fmt.Sprintf("[Path] %s", msg.IP)
	case "Topo":
		if msg.AdditionalMsg != "" {
			return "[Topo] " + msg.AdditionalMsg
		}
		return "[Topo] " + strings.Join(msg.IPs, " -> ")
	case "PortScan", "Protocol", "Nmap":
		line := fmt.Sprintf("[Port] [%s] %s", ServiceTag(msg.Transport, msg.Protocol), formatIPPort(msg.IP, msg.Port))
		if proto := displayServiceName(msg.Protocol); proto != "" {
			line += " " + proto
		}
		if msg.AdditionalMsg != "" {
			return line + " " + msg.AdditionalMsg
		}
		if extra := strings.TrimSpace(msg.Product + " " + msg.Version); extra != "" {
			return line + " " + extra
		}
		return line
	case "Web", "Finger", "Active-Finger":
		if msg.Type != "Web" && !isHTTPWEBURI(msg.URI) {
			return formatServiceFingerLine(msg)
		}
		return formatWEBBlock(msg)
	case "Domain-Bind":
		if msg.Web.Status != "" {
			return fmt.Sprintf("[Domain-Bind] [%s] %s", msg.Web.Status, msg.URI)
		}
		return fmt.Sprintf("[Domain-Bind] %s", msg.URI)
	case "Nuclei", "GoPoc":
		return formatPOCLine(msg)
	case "Domain":
		return fmt.Sprintf("[Domain] %s -> %s", msg.Domain, strings.Join(msg.IPs, ","))
	default:
		return msg.Show
	}
}
