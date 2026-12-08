// Package ddout provides the scanner output boundary.
//
// CLI text output remains human readable. CLI JSON output is UTF-8 NDJSON:
// each line is an independently decodable, versioned record. Agent callers
// continue to use SetOutputSink and receive the original OutputMessage.
package ddout

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/TokEat/argus/scanner/structs"
	"github.com/projectdiscovery/gologger"
)

const JSONSchemaVersion = "argus.cli-output/v1"

type WebInfo = structs.WebInfo
type OutputMessage = structs.OutputMessage
type GoPocsResultType = structs.GoPocsResultType

var OutputType = "text"
var OutputFileName string

// RunCounts is the stable, bounded counter set in a terminal summary.
type RunCounts struct {
	Targets            int64 `json:"targets"`
	Findings           int64 `json:"findings"`
	Coverage           int64 `json:"coverage"`
	AssetsNew          int64 `json:"assets_new"`
	ServicesChanged    int64 `json:"services_changed"`
	AssetsDisappeared  int64 `json:"assets_disappeared"`
	AssetsNotAssessed  int64 `json:"assets_not_assessed"`
	StagesExecuted     int64 `json:"stages_executed"`
	StagesReused       int64 `json:"stages_reused"`
	TargetsFull        int64 `json:"targets_full"`
	TargetsIncremental int64 `json:"targets_incremental"`
	TargetsPartial     int64 `json:"targets_partial"`
	TargetsSkipped     int64 `json:"targets_skipped"`
	AssetsPlanned      int64 `json:"assets_planned"`
	AssetsSkipped      int64 `json:"assets_history_skipped"`
}

// RunSummary is emitted once by EndRun in JSON mode. Findings always reflects
// records successfully written through this CLI output stream.
type RunSummary struct {
	Status   string    `json:"status"`
	ExitCode int       `json:"exit_code"`
	Counts   RunCounts `json:"counts"`
}

// JSONFinding is the stable CLI projection of a scanner finding. Pointer
// fields prevent empty Web/GoPoc structs from appearing in every record.
type JSONFinding struct {
	Type          string     `json:"type,omitempty"`
	IP            string     `json:"ip,omitempty"`
	IPs           []string   `json:"ips,omitempty"`
	Port          string     `json:"port,omitempty"`
	Protocol      string     `json:"protocol,omitempty"`
	Product       string     `json:"product,omitempty"`
	Version       string     `json:"version,omitempty"`
	Transport     string     `json:"transport,omitempty"`
	Web           *JSONWeb   `json:"web,omitempty"`
	Finger        []string   `json:"finger,omitempty"`
	Domain        string     `json:"domain,omitempty"`
	GoPoc         *JSONGoPoc `json:"go_poc,omitempty"`
	URI           string     `json:"uri,omitempty"`
	City          string     `json:"city,omitempty"`
	AdditionalMsg string     `json:"am,omitempty"`
	Nuclei        string     `json:"nuclei,omitempty"`
}

type JSONWeb struct {
	Status       string `json:"status,omitempty"`
	Title        string `json:"title,omitempty"`
	Cert         string `json:"cert,omitempty"`
	Size         string `json:"size,omitempty"`
	Redirect     string `json:"redirect,omitempty"`
	BodySHA256   string `json:"body_sha256,omitempty"`
	BodyMD5      string `json:"body_md5,omitempty"`
	BodySimhash  string `json:"body_simhash,omitempty"`
	HeaderSHA256 string `json:"header_sha256,omitempty"`
	FavIconMMH3  string `json:"favicon_mmh3,omitempty"`
	CertSHA256   string `json:"cert_sha256,omitempty"`
	Server       string `json:"server,omitempty"`
	ContentType  string `json:"content_type,omitempty"`
	BodyPreview  string `json:"body_preview,omitempty"`
}

type JSONGoPoc struct {
	PocName     string                  `json:"poc_name,omitempty"`
	Security    string                  `json:"security,omitempty"`
	Description string                  `json:"description,omitempty"`
	Target      string                  `json:"target,omitempty"`
	InfoLeft    string                  `json:"info_left,omitempty"`
	InfoRight   string                  `json:"info_right,omitempty"`
	ShowMsg     string                  `json:"show_msg,omitempty"`
	Exchanges   []structs.GoPocExchange `json:"exchanges,omitempty"`
}

// JSONRecord is the stable NDJSON wire record used by the CLI only.
// Exactly one of Finding or Summary is set according to RecordType.
type JSONRecord struct {
	SchemaVersion string       `json:"schema_version"`
	RecordType    string       `json:"record_type"`
	Sequence      uint64       `json:"sequence"`
	RunID         string       `json:"run_id,omitempty"`
	Finding       *JSONFinding `json:"finding,omitempty"`
	Summary       *RunSummary  `json:"summary,omitempty"`
}

var (
	outputSink func(msg OutputMessage)
	sinkMu     sync.Mutex

	writeMu             sync.Mutex
	stdout              io.Writer = os.Stdout
	runID               string
	sequence            uint64
	findingCount        int64
	runStarted          bool
	runEnded            bool
	runWriteErr         error
	protectedOutputPath string
	webBlocks           map[string]*webBlock
	webBlockOrder       []string
)

type webBlock struct {
	URI        string // canonical origin, used as the grouping key
	RawURI     string // first non-empty raw probe URI, used for the output line
	Web        WebInfo
	Fingers    []string
	FingerNote string
}

// SetOutputSink sets a non-CLI output sink and returns the prior sink.
func SetOutputSink(sink func(msg OutputMessage)) func(msg OutputMessage) {
	sinkMu.Lock()
	defer sinkMu.Unlock()
	prev := outputSink
	outputSink = sink
	return prev
}

// BeginRun starts one CLI output run. It does not emit a record; EndRun emits
// the single terminal run_summary record in JSON mode.
func BeginRun(id string) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	if runStarted && !runEnded {
		return errors.New("ddout: run already started")
	}
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 256 || strings.ContainsAny(id, "\r\n\x00") {
		return errors.New("ddout: run id is invalid")
	}
	runID, sequence, findingCount, runWriteErr, protectedOutputPath = id, 0, 0, nil, ""
	runStarted, runEnded = true, false
	resetWEBBlocksLocked()
	return nil
}

// EndRun emits exactly one terminal run_summary for a started JSON run.
func EndRun(summary RunSummary) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	if !runStarted {
		return errors.New("ddout: no run started")
	}
	if runEnded {
		return errors.New("ddout: run already ended")
	}
	if err := summary.validate(); err != nil {
		return err
	}
	if err := flushWEBBlocksLocked(); err != nil {
		runEnded = true
		recordWriteErrorLocked(err)
		return err
	}
	runEnded = true
	if OutputType != "json" {
		return nil
	}
	summary.Counts.Findings = findingCount
	sequence++
	record := JSONRecord{
		SchemaVersion: JSONSchemaVersion,
		RecordType:    "run_summary",
		Sequence:      sequence,
		RunID:         runID,
		Summary:       &summary,
	}
	err := writeTerminalJSONRecordLocked(&record)
	recordWriteErrorLocked(err)
	return err
}

func (summary RunSummary) validate() error {
	wantCode := map[string]int{"completed": 0, "failed": 1, "canceled": 130}
	code, ok := wantCode[summary.Status]
	if !ok || summary.ExitCode != code {
		return fmt.Errorf("ddout: invalid terminal status/exit code %q/%d", summary.Status, summary.ExitCode)
	}
	counts := []int64{
		summary.Counts.Targets, summary.Counts.Findings, summary.Counts.Coverage,
		summary.Counts.AssetsNew, summary.Counts.ServicesChanged, summary.Counts.AssetsDisappeared,
		summary.Counts.AssetsNotAssessed, summary.Counts.StagesExecuted, summary.Counts.StagesReused,
		summary.Counts.TargetsFull, summary.Counts.TargetsIncremental, summary.Counts.TargetsPartial,
		summary.Counts.TargetsSkipped, summary.Counts.AssetsPlanned, summary.Counts.AssetsSkipped,
	}
	for _, count := range counts {
		if count < 0 {
			return errors.New("ddout: summary count is negative")
		}
	}
	return nil
}

// FormatOutput writes one finding. Output failures are reported to stderr so
// legacy void call sites cannot silently lose a record.
func FormatOutput(msg OutputMessage) {
	if err := FormatOutputE(msg); err != nil {
		gologger.Error().Msgf("write scan output: %s", err)
	}
}

// FormatOutputE is the error-returning form for callers that need to fail a
// run when a result cannot be serialized or written.
func FormatOutputE(msg OutputMessage) error {
	sinkMu.Lock()
	sink := outputSink
	sinkMu.Unlock()
	if sink != nil {
		sink(msg)
		return nil
	}

	writeMu.Lock()
	defer writeMu.Unlock()
	if OutputType == "json" {
		if !runStarted {
			return errors.New("ddout: JSON output requires BeginRun")
		}
		if runEnded {
			return errors.New("ddout: cannot write finding after EndRun")
		}
		sequence++
		if err := writeJSONRecordLocked(JSONRecord{
			SchemaVersion: JSONSchemaVersion,
			RecordType:    "finding",
			Sequence:      sequence,
			RunID:         runID,
			Finding:       jsonFinding(msg),
		}); err != nil {
			recordWriteErrorLocked(err)
			return err
		}
		findingCount++
		return nil
	}

	if shouldBufferWEB(msg) {
		noteWEBLocked(msg)
		return nil
	}

	line := formatTextLine(msg)
	if line == "" {
		return nil
	}
	err := writeLineLocked(line)
	recordWriteErrorLocked(err)
	return err
}

func writeLineLocked(line string) error {
	if OutputFileName != "" {
		if err := appendToFile(OutputFileName, line); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(stdout, colorizeFindingLine(line)); err != nil {
		return fmt.Errorf("write stdout: %w", err)
	}
	return nil
}

func recordWriteErrorLocked(err error) {
	if err != nil {
		runWriteErr = errors.Join(runWriteErr, err)
	}
}

// RunError returns output failures observed since BeginRun.
func RunError() error {
	writeMu.Lock()
	defer writeMu.Unlock()
	return runWriteErr
}

func appendToFile(filename, line string) error {
	f, err := openPrivateOutputFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY)
	if err != nil {
		return fmt.Errorf("open output file: %w", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, line); err != nil {
		return fmt.Errorf("write output file: %w", err)
	}
	return nil
}

func openPrivateOutputFile(filename string, flags int) (*os.File, error) {
	file, err := os.OpenFile(filename, flags, 0o600)
	if err != nil {
		return nil, err
	}
	if protectedOutputPath != filename {
		if err := protectOutputFile(filename); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("protect output file: %w", err)
		}
		protectedOutputPath = filename
	}
	return file, nil
}

// resetForTest isolates package-global output state. It is intentionally
// unexported so production callers cannot reset an active run.
func resetForTest() {
	sinkMu.Lock()
	outputSink = nil
	sinkMu.Unlock()
	writeMu.Lock()
	OutputType, OutputFileName, stdout = "text", "", os.Stdout
	runID, sequence, findingCount, runStarted, runEnded, runWriteErr, protectedOutputPath = "", 0, 0, false, false, nil, ""
	resetWEBBlocksLocked()
	writeMu.Unlock()
}
