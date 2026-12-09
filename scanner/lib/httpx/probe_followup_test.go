package httpx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/httpx/runner"
	"github.com/stretchr/testify/require"
)

func TestRedirectEvidenceAndLoopAreBounded(t *testing.T) {
	var loopHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/done", 302)
		case "/done":
			fmt.Fprint(w, "<title>Application</title>ready")
		case "/a":
			loopHits.Add(1)
			http.Redirect(w, r, "/b", 302)
		case "/b":
			loopHits.Add(1)
			http.Redirect(w, r, "/a", 302)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	var results []runner.Result
	CallHTTPx([]string{server.URL + "/start", server.URL + "/a"}, func(r runner.Result) { results = append(results, r) }, "", 1, 5)
	var initial, final bool
	for _, r := range results {
		if strings.HasSuffix(r.URL, "/start") {
			initial = r.StatusCode == 302 && r.Location == "/done"
		}
		if strings.HasSuffix(r.URL, "/done") {
			final = r.StatusCode == 200
		}
	}
	require.True(t, initial, "original redirect evidence must survive")
	require.True(t, final, "ordinary probes must synchronously follow 302")
	require.EqualValues(t, 2, loopHits.Load(), "a redirect loop may visit each URL once")
}

func TestRedirectDoesNotExpandHostOrPort(t *testing.T) {
	var outside atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outside.Add(1) }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/outside", 302) }))
	defer server.Close()
	CallHTTPx([]string{server.URL}, nil, "", 1, 3)
	require.Zero(t, outside.Load(), "an unauthorized port must not be scanned")
	require.Empty(t, safeLocation(server.URL, strings.Replace(server.URL, "127.0.0.1", "localhost", 1)))
	require.Empty(t, safeLocation(server.URL, "http://user:pass@"+strings.TrimPrefix(server.URL, "http://")))
}

func TestProtocolCorrectionRequiresEvidence(t *testing.T) {
	for _, status := range []int{400, 403, 429, 500} {
		require.Empty(t, responseFollowUp(runner.Result{URL: "http://example.test:8443/a", StatusCode: status, Body: "Bad Request"}))
	}
	require.Equal(t, "https://example.test:8443/a", responseFollowUp(runner.Result{URL: "http://example.test:8443/a", StatusCode: 400, Body: "The plain HTTP request was sent to HTTPS port"}))
	require.Equal(t, "http://example.test:443/a", responseFollowUp(runner.Result{URL: "https://example.test/a", Err: errors.New("http: server gave HTTP response to HTTPS client")}))
	require.Empty(t, responseFollowUp(runner.Result{URL: "https://example.test/a", Err: context.DeadlineExceeded}))
}

func TestPlainHTTPToTLSIsCorrectedOnce(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<title>TLS application</title>ready") }))
	defer server.Close()
	input := strings.Replace(server.URL, "https://", "http://", 1)
	var corrected bool
	CallHTTPx([]string{input}, func(r runner.Result) {
		if r.StatusCode == 200 && strings.HasPrefix(r.URL, "https://") {
			corrected = true
		}
	}, "", 1, 5)
	require.True(t, corrected, "a server's explicit plaintext-to-TLS 400 must trigger correction")
}

func TestFollowUpsShareCapAndCancellation(t *testing.T) {
	s := NewProbeSession(context.Background(), 3)
	defer s.Close()
	source := "http://example.test:8443/"
	s.reserveInputs([]string{source})
	require.True(t, s.allowFollowUp("https://example.test:8443/", source))
	require.False(t, s.allowFollowUp("https://example.test:8443/again", source), "only one scheme correction per original input")
	for i := 1; i < maxProbeFollowUps; i++ {
		require.True(t, s.allowFollowUp(fmt.Sprintf("%sp%d", source, i), source))
	}
	require.False(t, s.allowFollowUp(source+"too-many", source))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := NewProbeSession(ctx, 3)
	defer cancelled.Close()
	start := time.Now()
	cancelled.CallHTTPx([]string{"http://127.0.0.1:1"}, func(r runner.Result) { t.Fatal("cancelled probe emitted a result") }, "", 1)
	require.Less(t, time.Since(start), time.Second)
}

func TestTLSToPlainHTTPIsCorrectedOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<title>Plain application</title>ready") }))
	defer server.Close()
	input := strings.Replace(server.URL, "http://", "https://", 1)
	var corrected bool
	CallHTTPx([]string{input}, func(r runner.Result) {
		if r.StatusCode == 200 && strings.HasPrefix(r.URL, "http://") {
			corrected = true
		}
	}, "", 1, 5)
	require.True(t, corrected, "an explicit TLS-to-plaintext mismatch must trigger correction")
}

func TestProtocolCorrectionPreservesHostAndSNI(t *testing.T) {
	var hostOK, sniOK atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostOK.Store(strings.HasPrefix(r.Host, "localhost:"))
		sniOK.Store(r.TLS != nil && r.TLS.ServerName == "localhost")
		fmt.Fprint(w, "<title>Virtual host</title>ready")
	}))
	defer server.Close()
	input := strings.Replace(strings.Replace(server.URL, "https://", "http://", 1), "127.0.0.1", "localhost", 1)
	CallHTTPx([]string{input}, nil, "", 1, 5)
	require.True(t, hostOK.Load(), "correction must keep domain Host rather than substitute IP")
	require.True(t, sniOK.Load(), "corrected TLS probe must send domain SNI")
}

func TestRedirectChainHasFixedHopCap(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/hop") {
			n := requests.Add(1)
			http.Redirect(w, r, fmt.Sprintf("/hop%d", n), 302)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	var callbacks int
	CallHTTPx([]string{server.URL + "/hop0"}, func(r runner.Result) { callbacks++ }, "", 1, 5)
	require.EqualValues(t, maxProbeFollowUps+1, callbacks)
	require.LessOrEqual(t, requests.Load(), int32(4*(maxProbeFollowUps+1)), "runner retries/favicon must remain bounded too")
}

func TestRunnerExposesTLSMismatchEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ready") }))
	defer server.Close()
	options := runner.Options{Methods: "GET", InputTargetHost: []string{strings.Replace(server.URL, "http://", "https://", 1)}, Probe: true, Timeout: 2, Threads: 1, NoFallbackScheme: true}
	r, err := runner.New(&options)
	require.NoError(t, err)
	defer r.Close()
	var recognized bool
	r.CallBack = func(result runner.Result) { recognized = result.Err != nil && responseFollowUp(result) != "" }
	r.RunEnumeration()
	require.True(t, recognized, "the runner's ztls mismatch error must be recognized")
}

func TestSlowFaviconCannotEraseUsableHomepage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "favicon") {
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, `<title>Usable application</title><link rel="icon" href="/favicon.ico">`)
	}))
	defer server.Close()
	s := NewProbeSession(context.Background(), 1)
	defer s.Close()
	var valid bool
	started := time.Now()
	s.CallHTTPx([]string{server.URL}, func(r runner.Result) { valid = r.StatusCode == 200 }, "", 1)
	require.True(t, valid, "optional icon timeout must not erase the primary response")
	require.NoError(t, s.Err(), "optional icon timeout is not target HTTP budget exhaustion")
	require.Less(t, time.Since(started), time.Second)
}

func TestFaviconDoesNotExpandScanEndpoint(t *testing.T) {
	var outside atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outside.Add(1) }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<title>Application</title><link rel="icon" href="%s/icon.ico">`, other.URL)
	}))
	defer server.Close()
	CallHTTPx([]string{server.URL}, nil, "", 1, 2)
	require.Zero(t, outside.Load())
}

// Distilled offline fixtures from the sanitized 2026-11-24 ECS export.
// Stored 400s lacked Host/SNI, TLS errors and bodies: do not invent evidence.
func TestObservedMissingEvidenceAndSamePortRedirects(t *testing.T) {
	for _, raw := range []string{"http://res.example.test:443", "http://dmp.example.test:7443", "http://www.example.test:8087"} {
		require.Empty(t, responseFollowUp(runner.Result{URL: raw, StatusCode: 400}))
	}
	for _, port := range []string{"8083", "3000"} {
		raw := "http://www.example.test:" + port
		require.Equal(t, "https://www.example.test:"+port+"/", responseFollowUp(runner.Result{URL: raw, StatusCode: 302, Location: "https://www.example.test:" + port + "/"}))
	}
	require.Empty(t, responseFollowUp(runner.Result{URL: "https://gcxx.example.test:443", StatusCode: 302, Location: "http://gcxx.example.test/login"}), "a changed port/downgrade remains outside automatic follow-up scope")
}
