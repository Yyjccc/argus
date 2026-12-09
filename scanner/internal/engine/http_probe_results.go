package engine

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/httpx/runner"
)

type httpProbeEndpoint struct {
	host, port, path, query string
	https                   bool
}

func httpProbeEndpointFor(result runner.Result) (httpProbeEndpoint, bool) {
	rawURL := result.FinalURL
	if rawURL == "" {
		rawURL = result.URL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return httpProbeEndpoint{}, false
	}
	endpoint := httpProbeEndpoint{
		host:  strings.ToLower(parsed.Hostname()),
		port:  parsed.Port(),
		path:  parsed.EscapedPath(),
		query: parsed.RawQuery,
		https: parsed.Scheme == "https",
	}
	if endpoint.port == "" {
		endpoint.port = endpoint.defaultPort()
	}
	if endpoint.path == "" {
		endpoint.path = "/"
	}
	return endpoint, true
}

func (endpoint httpProbeEndpoint) defaultPort() string {
	if endpoint.https {
		return "443"
	}
	return "80"
}

type httpBadRequest struct {
	endpoint httpProbeEndpoint
	result   runner.Result
}

// HTTP and HTTPS results can arrive in either order or in separate passes.
// Forward other responses immediately so redirect discovery can continue.
type httpProbeResults struct {
	emit        func(runner.Result)
	responses   map[httpProbeEndpoint]struct{}
	badRequests []httpBadRequest
}

func (r *httpProbeResults) observe(result runner.Result) {
	endpoint, ok := httpProbeEndpointFor(result)
	if ok && result.Err == nil {
		if result.StatusCode == http.StatusBadRequest {
			if !r.hasOtherScheme(endpoint) {
				r.badRequests = append(r.badRequests, httpBadRequest{endpoint: endpoint, result: result})
			}
			return
		}
		if result.StatusCode >= 100 && result.StatusCode <= 599 {
			r.responses[endpoint] = struct{}{}
		}
	}
	r.emit(result)
}

func (r *httpProbeResults) hasOtherScheme(endpoint httpProbeEndpoint) bool {
	other := endpoint
	other.https = !endpoint.https
	if _, ok := r.responses[other]; ok {
		return true
	}
	if endpoint.port != endpoint.defaultPort() {
		return false
	}
	other.port = other.defaultPort()
	_, ok := r.responses[other]
	return ok
}

func (r *httpProbeResults) flush() {
	for _, pending := range r.badRequests {
		if !r.hasOtherScheme(pending.endpoint) {
			r.emit(pending.result)
		}
	}
	r.badRequests = nil
}
