package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	grpcpkg "github.com/TokEat/argus/server/internal/grpc"
	pb "github.com/TokEat/argus/shared/proto/go/scan"
	"google.golang.org/grpc/metadata"
)

func TestAgentOfflineUpdatesPreserveSessionToken(t *testing.T) {
	updates := agentOfflineUpdates()
	if updates["status"] != "Offline" {
		t.Fatalf("unexpected status update: %#v", updates["status"])
	}
	if updates["running_tasks"] != 0 {
		t.Fatalf("unexpected running_tasks update: %#v", updates["running_tasks"])
	}
	if _, ok := updates["token"]; ok {
		t.Fatalf("offline liveness update must not clear token: %#v", updates)
	}
	if _, ok := updates["token_revoked_at"]; ok {
		t.Fatalf("offline liveness update must not revoke token: %#v", updates)
	}
}

func TestShouldMarkAgentOfflineHonorsActiveSubscribe(t *testing.T) {
	hub := grpcpkg.NewNotifyHub()
	stream := &subscribeTestStream{}
	hub.Register("agent-1", stream, 1, nil)

	if shouldMarkAgentOffline(hub, "agent-1") {
		t.Fatalf("active subscribe stream should keep agent online")
	}
	if !shouldMarkAgentOffline(hub, "missing-agent") {
		t.Fatalf("missing subscribe stream should allow offline marking")
	}
}

func TestBuildCloudAdvertiseAddrsUsesDetectedPublicHostForWildcardBind(t *testing.T) {
	grpcAddr, apiURL, err := buildCloudAdvertiseAddrs(50051, ":8085", "", "", func() (string, error) {
		return "198.51.100.8", nil
	})
	if err != nil {
		t.Fatalf("buildCloudAdvertiseAddrs: %v", err)
	}
	if grpcAddr != "198.51.100.8:50051" {
		t.Fatalf("unexpected gRPC advertise addr: %s", grpcAddr)
	}
	if apiURL != "http://198.51.100.8:8085" {
		t.Fatalf("unexpected API advertise URL: %s", apiURL)
	}
}

func TestBuildCloudAdvertiseAddrsRejectsPrivateDetectedHost(t *testing.T) {
	_, _, err := buildCloudAdvertiseAddrs(50051, ":8085", "", "", func() (string, error) {
		return "172.31.246.80", nil
	})
	if err == nil {
		t.Fatal("expected private detected host to be rejected")
	}
	if !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBuildCloudAdvertiseAddrsAllowsExplicitPrivateOverride(t *testing.T) {
	grpcAddr, apiURL, err := buildCloudAdvertiseAddrs(50051, ":8085", "172.31.246.80", "", func() (string, error) {
		t.Fatal("detectHost should not be called when public overrides are set")
		return "", nil
	})
	if err != nil {
		t.Fatalf("buildCloudAdvertiseAddrs: %v", err)
	}
	if grpcAddr != "172.31.246.80:50051" {
		t.Fatalf("unexpected gRPC advertise addr: %s", grpcAddr)
	}
	if apiURL != "http://172.31.246.80:8085" {
		t.Fatalf("unexpected API advertise URL: %s", apiURL)
	}
}

func TestIsPublicAdvertiseHost(t *testing.T) {
	cases := map[string]bool{
		"8.160.174.154":    true,
		"198.51.100.8":     true,
		"scan.example.com": true,
		"10.0.0.12":        false,
		"172.31.246.80":    false,
		"192.168.1.1":      false,
		"127.0.0.1":        false,
		"0.0.0.0":          false,
		"localhost":        false,
		"169.254.169.254":  false,
		"100.100.100.200":  false,
		"100.64.0.1":       false,
		"iZinstanceHost":   false,
		"":                 false,
	}
	for host, want := range cases {
		if got := isPublicAdvertiseHost(host); got != want {
			t.Errorf("isPublicAdvertiseHost(%q)=%v, want %v", host, got, want)
		}
	}
}

func TestLookupPublicIPFromURLsPrefersMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/meta-data/eipv4" {
			_, _ = io.WriteString(w, "8.160.174.154\n")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	ip, err := lookupPublicIPFromURLs(srv.Client(), []string{srv.URL + "/latest/meta-data/eipv4"})
	if err != nil {
		t.Fatalf("lookupPublicIPFromURLs: %v", err)
	}
	if ip != "8.160.174.154" {
		t.Fatalf("unexpected public IP: %s", ip)
	}
}

func TestLookupPublicIPFromURLsSkipsPrivateMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "172.31.246.80\n")
	}))
	defer srv.Close()

	_, err := lookupPublicIPFromURLs(srv.Client(), []string{srv.URL + "/latest/meta-data/eipv4"})
	if err == nil {
		t.Fatal("expected private metadata IP to be rejected")
	}
}

func TestBuildCloudAdvertiseAddrsHonorsExplicitPublicOverrides(t *testing.T) {
	grpcAddr, apiURL, err := buildCloudAdvertiseAddrs(50051, ":8085", "198.51.100.8", "https://scan.example.com", func() (string, error) {
		t.Fatal("detectHost should not be called when public overrides are set")
		return "", nil
	})
	if err != nil {
		t.Fatalf("buildCloudAdvertiseAddrs: %v", err)
	}
	if grpcAddr != "198.51.100.8:50051" {
		t.Fatalf("unexpected gRPC advertise addr: %s", grpcAddr)
	}
	if apiURL != "https://scan.example.com" {
		t.Fatalf("unexpected API advertise URL: %s", apiURL)
	}
}

type subscribeTestStream struct{}

func (s *subscribeTestStream) Send(*pb.TaskNotify) error      { return nil }
func (s *subscribeTestStream) Recv() (*pb.AgentSignal, error) { return nil, io.EOF }
func (s *subscribeTestStream) SetHeader(metadata.MD) error    { return nil }
func (s *subscribeTestStream) SendHeader(metadata.MD) error   { return nil }
func (s *subscribeTestStream) SetTrailer(metadata.MD)         {}
func (s *subscribeTestStream) Context() context.Context       { return context.Background() }
func (s *subscribeTestStream) SendMsg(interface{}) error      { return nil }
func (s *subscribeTestStream) RecvMsg(interface{}) error      { return io.EOF }
