package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/TokEat/argus/scanner/lib/ddfinger"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/projectdiscovery/httpx"
)

func TestHTTPFollowUpReachesRuntimeFingerprintAndEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/login", 302)
		case "/login":
			fmt.Fprint(w, "<title>LocalConsole</title>Business application")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	var emitted []structs.OutputMessage
	rt := NewRuntime(map[string]structs.URLEntity{}, &sync.Mutex{}, nil, nil, nil, nil,
		[]structs.FingerPEntity{{ProductName: "LocalConsole", AllString: `title="LocalConsole"`, Rule: ddfinger.ParseRule(`title="LocalConsole"`)}},
		nil, map[string][]string{}, &sync.Mutex{}, func(msg structs.OutputMessage) { emitted = append(emitted, msg) })
	httpx.CallHTTPx([]string{server.URL}, rt.URLCallback, "", 1, 3)
	var redirect, final, fingerprint bool
	for _, msg := range emitted {
		if msg.Web.Status == "302" && msg.Web.Redirect != "" {
			redirect = true
		}
		if msg.Web.Status == "200" && msg.Web.BodySHA256 != "" {
			final = true
		}
		for _, finger := range msg.Finger {
			if finger == "LocalConsole" {
				fingerprint = true
			}
		}
	}
	if !redirect || !final || !fingerprint {
		t.Fatalf("redirect=%v final=%v fingerprint=%v", redirect, final, fingerprint)
	}
	if rt.URLMap[server.URL].WebPaths["/login"].StatusCode != 200 {
		t.Fatal("final response did not reach the engine's runtime evidence")
	}
}
