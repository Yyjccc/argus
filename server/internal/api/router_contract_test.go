package api

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAPIV1RouteContract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := NewRouter(RouterDependencies{})

	routes := make([]string, 0, len(router.Routes()))
	for _, route := range router.Routes() {
		if strings.HasPrefix(route.Path, "/api/v1/") {
			routes = append(routes, route.Method+" "+route.Path)
		}
	}
	sort.Strings(routes)

	if len(routes) != 269 {
		t.Fatalf("API v1 route count = %d, want 269\n%s", len(routes), strings.Join(routes, "\n"))
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(routes, "\n")+"\n")))
	const expected = "bf9b97a71d836f3af1c56a92cca46fee07a221bcc96392a869959c73e5272546"
	if digest != expected {
		t.Fatalf("API v1 route contract hash = %s, want %s\n%s", digest, expected, strings.Join(routes, "\n"))
	}
}

func TestNewRouterKeepsTenantAndRBACMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)

	NewRouter(RouterDependencies{}).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/projects without credentials status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestAllAPIV1RoutesResolveToValidRBACTier(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := NewRouter(RouterDependencies{})

	publicRoutes := map[string]bool{
		"POST /api/v1/auth/login":        true,
		"GET /api/v1/arsenals/bundle":    true,
		"GET /api/v1/arsenals/manifest":  true,
		"POST /api/v1/mcp/oauth/register": true,
		"GET /api/v1/mcp/oauth/authorize": true,
		"POST /api/v1/mcp/oauth/authorize": true,
		"POST /api/v1/mcp/oauth/token":    true,
	}

	for _, route := range router.Routes() {
		if !strings.HasPrefix(route.Path, "/api/v1/") {
			continue
		}
		if publicRoutes[route.Method+" "+route.Path] {
			continue
		}
		tier := matchPermission(route.Method, route.Path)
		if _, ok := roleHierarchy[tier]; !ok {
			t.Errorf("route %s %s resolved to unknown RBAC tier %q", route.Method, route.Path, tier)
		}
	}
}
