package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
)

// platformReporter is an attestation API that counts its health requests.
type platformReporter struct {
	URL    string
	health atomic.Int32
}

// reportingPlatform proxies api and answers health with platform, nil for none.
func reportingPlatform(t *testing.T, api string, platform *teetypes.PlatformType) *platformReporter {
	t.Helper()
	target, err := url.Parse(api)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	reporter := &platformReporter{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			proxy.ServeHTTP(w, r)
			return
		}
		reporter.health.Add(1)
		json.NewEncoder(w).Encode(remote.HealthResponse{
			Status:   "ok",
			Platform: platform,
		})
	}))
	t.Cleanup(server.Close)
	reporter.URL = server.URL
	return reporter
}

func TestDetectPlatformReturnsExactlyTDXOrSNP(t *testing.T) {
	t.Parallel()
	for _, reported := range []teetypes.PlatformType{teetypes.PlatformTDX, teetypes.PlatformSNP} {
		got, err := detectPlatform(context.Background(), reportingPlatform(t, "http://127.0.0.1:1", &reported).URL)
		if err != nil || got != string(reported) {
			t.Errorf("detectPlatform = %q, %v; want %q", got, err, reported)
		}
	}
	for _, reported := range []teetypes.PlatformType{"", teetypes.PlatformGcpTDX, teetypes.PlatformAzSNP, teetypes.PlatformDstack} {
		if got, err := detectPlatform(context.Background(), reportingPlatform(t, "http://127.0.0.1:1", &reported).URL); err == nil || !strings.Contains(err.Error(), "want tdx or snp") {
			t.Errorf("detectPlatform = %q, %v for a report of %q; want a refusal of the tag", got, err, reported)
		}
	}
	if got, err := detectPlatform(context.Background(), reportingPlatform(t, "http://127.0.0.1:1", nil).URL); err == nil || !strings.Contains(err.Error(), "reports no platform") {
		t.Errorf("detectPlatform = %q, %v for a report of no platform; want a refusal", got, err)
	}
}

func TestDetectPlatformNamesAnUnansweredHealthCheck(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(api.Close)
	got, err := detectPlatform(context.Background(), api.URL)
	if err == nil || !strings.Contains(err.Error(), "ask the attestation-api for this node's platform") {
		t.Fatalf("detectPlatform = %q, %v; want the failed health check named", got, err)
	}
}

func TestDetectPlatformRefusesAnUnhealthyService(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(remote.HealthResponse{
			Status:   "degraded",
			Platform: teetypes.Ptr(teetypes.PlatformTDX),
		})
	}))
	t.Cleanup(api.Close)
	if got, err := detectPlatform(context.Background(), api.URL); err == nil || !strings.Contains(err.Error(), "is not ready") {
		t.Fatalf("detectPlatform = %q, %v; want a refusal of a degraded service", got, err)
	}
}

// neutralWorkerRoot is a platform-neutral worker image: its floor has none.
func neutralWorkerRoot(t *testing.T) string {
	t.Helper()
	root := workerRoot(t)
	neutral := strings.TrimPrefix(bakedFloor, "platform: sev-snp\n")
	if err := os.WriteFile(filepath.Join(root, "/usr/lib/c8s/image-policy.yaml"), []byte(neutral), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// stagedFloorPlatform is the platform key of the floor staged under root.
func stagedFloorPlatform(t *testing.T, root string) any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "etc/nri/conf.d/image-policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var floor map[string]any
	if err := yaml.Unmarshal(data, &floor); err != nil {
		t.Fatal(err)
	}
	return floor["platform"]
}

func TestStageSetsTheDetectedPlatformInAFloorWithoutOne(t *testing.T) {
	for _, platform := range []teetypes.PlatformType{teetypes.PlatformTDX, teetypes.PlatformSNP} {
		t.Run(string(platform), func(t *testing.T) {
			data := workerDocumentBytes(t)
			root := neutralWorkerRoot(t)
			api := reportingPlatform(t, launchedWith(t, data), &platform)
			if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), api.URL); err != nil {
				t.Fatal(err)
			}
			if got := stagedFloorPlatform(t, root); got != string(platform) {
				t.Fatalf("staged platform = %v, want the detected %s", got, platform)
			}
		})
	}
}

func TestStageWithoutADetectedPlatformStagesNothing(t *testing.T) {
	for _, tc := range []struct {
		platform *teetypes.PlatformType
		want     string
	}{
		{
			platform: nil,
			want:     "reports no platform",
		},
		{
			platform: teetypes.Ptr(teetypes.PlatformGcpSNP),
			want:     "want tdx or snp",
		},
	} {
		data := workerDocumentBytes(t)
		root := neutralWorkerRoot(t)
		before := stagedOutputs(t, root)
		api := reportingPlatform(t, launchedWith(t, data), tc.platform)
		if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), api.URL); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("stage = %v, want a refusal containing %q", err, tc.want)
		}
		if after := stagedOutputs(t, root); !maps.Equal(before, after) {
			t.Fatalf("outputs = %v, want them untouched: %v", after, before)
		}
	}
}

// stagedFloorDigest is the SHA-256 of workerRoot's staged floor; a failing run prints the new one.
const stagedFloorDigest = "e9336ec21ab15c4ec4a8a36a137fa81d84cf973bf35b36a9d61e81dfb4de4706"

// stagedHealthCalls counts the health requests of one stage run, whether it succeeds or fails.
func stagedHealthCalls(t *testing.T, root string, data []byte, api *platformReporter) int32 {
	t.Helper()
	before := api.health.Load()
	_ = stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), api.URL)
	return api.health.Load() - before
}

// A baked platform stages the pinned bytes and skips the detection request.
func TestStageKeepsTheBakedPlatformByteForByte(t *testing.T) {
	data := workerDocumentBytes(t)
	api := reportingPlatform(t, launchedWith(t, data), teetypes.Ptr(teetypes.PlatformGcpTDX))
	root := workerRoot(t)
	baked := stagedHealthCalls(t, root, data, api)
	got, err := os.ReadFile(filepath.Join(root, "etc/nri/conf.d/image-policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(got); hex.EncodeToString(digest[:]) != stagedFloorDigest {
		t.Fatalf("staged floor SHA-256 = %x, want %s", digest, stagedFloorDigest)
	}
	neutral := stagedHealthCalls(t, neutralWorkerRoot(t), data, api)
	if detection := neutral - baked; detection != 1 {
		t.Fatalf("a floor without a platform made %d more health requests than a baked one, want the one detection request", detection)
	}
}
