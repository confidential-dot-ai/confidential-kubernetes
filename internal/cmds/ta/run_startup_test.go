package ta

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
)

// Start-up logs each step once, in the order the steps run, up to listening.
func TestRun_StartupLogsInOrder(t *testing.T) {
	const (
		identities    = `INFO node identities loaded images=1 tee="tdx"`
		operatorKeys  = `INFO operator write authorization enabled (pinned operator keys) count=1 key_set_hash=*`
		newDatabase   = `WARN allowlist db did not exist, creating path=*`
		meshCA        = `INFO generated in-memory mesh CA fingerprint=* key_id=* not_after=*`
		pinning       = `INFO node image pinning enabled for /attest count=1`
		firmwareOnly  = `WARN these TDX node images pin no RTMR: the pin covers TDVF firmware only (MRTD), and the guest kernel and rootfs are not pinned images=["node"]`
		seeded        = `INFO allowlist seeded workloads_added=1 workloads_in_seed=1 workloads_retired=0`
		noRoutes      = `WARN no route manifest stored: write one with 'c8s routes put' or 'c8s routes add'`
		notPersistent = `WARN allowlist store is not persistent: a restart resets the served allowlist to the configured workloads and regenerates the mesh CA. Operator-added digests, the allowlist history, spent operator tokens and the route manifest do not survive`
		secretsOn     = `INFO serving /secrets; release is gated on an allowlist entry carrying a secrets grant`
		provisioned   = `INFO armtls: certificate provisioned rotateAt=* ttl=86400000000000`
		servingArmTLS = `INFO Trust Authority serving armTLS platform="sev-snp"`
	)
	for _, tc := range []struct {
		name      string
		configure func(t *testing.T, cfg *config)
		want      []string
	}{
		{
			name:      "defaults",
			configure: func(*testing.T, *config) {},
			want: []string{
				identities,
				operatorKeys,
				newDatabase,
				meshCA,
				pinning,
				firmwareOnly,
				seeded,
				noRoutes,
				notPersistent,
				secretsOn,
				provisioned,
				servingArmTLS,
			},
		},
		{
			name: "persistent, registers pinned, no node addresses, KMS",
			configure: func(t *testing.T, cfg *config) {
				cfg.allowlistPersistent = true
				cfg.measured = measuredConfig(t, cluster{
					operatorPEM: operatorKeysPEM(t),
					workloads:   map[string]string{"ta": digestA},
					nodes:       upgradingNodesDocument,
				})
				cfg.measured.NodeCIDRs = nil
				cfg.measured.KMS = &taconfig.KMS{URL: "https://kms.example/release"}
			},
			want: []string{
				`INFO node identities loaded images=2 tee="tdx"`,
				operatorKeys,
				newDatabase,
				meshCA,
				`INFO node image pinning enabled for /attest count=2`,
				seeded,
				noRoutes,
				`WARN NOT serving /secrets: any workload depending on a secret will fail to start reason="the inventory callback has no node addresses to bound it"`,
				`INFO serving /pod-secrets; pod secret release is brokered to the configured KMS kms_url="https://kms.example/release"`,
				provisioned,
				servingArmTLS,
			},
		},
		{
			name: "single replica",
			configure: func(t *testing.T, cfg *config) {
				document := measuredDocument(t, cluster{
					operatorPEM: operatorKeysPEM(t),
					workloads:   map[string]string{"ta": digestA},
					nodes:       `{"schema_version":"1","tee":"sev-snp","measurements":[]}`,
				})
				document = append(document, fmt.Sprintf("\nha:\n  endpoints: [127.0.0.1:%d]\n", cfg.port)...)
				var err error
				if cfg.measured, err = taconfig.Parse(document); err != nil {
					t.Fatal(err)
				}
				cfg.ha = haConfig{storeMemory: true, gossip: time.Minute, peerTimeout: time.Minute, storeTimeout: time.Second}
			},
			want: []string{
				`INFO node identities loaded images=0 tee="sev-snp"`,
				operatorKeys,
				newDatabase,
				meshCA,
				`INFO node image pinning enabled for /attest count=0`,
				seeded,
				noRoutes,
				notPersistent,
				`WARN Trust Authority chain store is in memory: the chain dies with this replica`,
				secretsOn,
				provisioned,
				servingArmTLS,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := armTLSRunConfig(t)
			cfg.logLevel = "info"
			// A probe that cannot time out keeps the readiness warning out of the log.
			cfg.readinessInterval = time.Hour
			tc.configure(t, &cfg)
			want := slices.Concat(tc.want, []string{fmt.Sprintf(`INFO Trust Authority listening addr="127.0.0.1:%d"`, cfg.port)})
			if got := startupLog(t, cfg); !slices.Equal(got, want) {
				t.Fatalf("start-up log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// Start-up stops at the first failing step: with two faults, the earlier
// step's error is the one returned.
func TestRun_FailsAtTheEarliestFaultyStep(t *testing.T) {
	api := newHealthyAttestationApi(t)
	logLevel := func(_ *testing.T, cfg *config) { cfg.logLevel = "bogus" }
	invalidConfig := func(_ *testing.T, cfg *config) { cfg.namedCertTTL = 0 }
	limiter := func(_ *testing.T, cfg *config) { cfg.rateLimiterMax = 0 }
	unopenableDB := func(t *testing.T, cfg *config) {
		cfg.allowlistDB = filepath.Join(t.TempDir(), "no-such-dir", "allowlist.db")
	}
	cnPattern := func(_ *testing.T, cfg *config) { cfg.allowedCNPattern = "(" }
	unreadableRoutes := func(t *testing.T, cfg *config) {
		execOnAllowlistDB(t, cfg.allowlistDB, "DROP TABLE route_manifest; CREATE TABLE route_manifest (id INTEGER PRIMARY KEY)")
	}
	tamperedHistory := func(t *testing.T, cfg *config) { tamperHistory(t, cfg.allowlistDB) }
	platform := func(_ *testing.T, cfg *config) { cfg.armtlsPlatform = "bogus-platform" }
	for _, tc := range []struct {
		name    string
		faults  []func(*testing.T, *config)
		wantPre string
	}{
		{"log level before config", []func(*testing.T, *config){invalidConfig, logLevel}, "--log-level: "},
		{"config before limiter", []func(*testing.T, *config){limiter, invalidConfig}, "--named-cert-ttl must be positive"},
		{"limiter before database", []func(*testing.T, *config){unopenableDB, limiter}, "challenge rate limiter: "},
		{"database before CN pattern", []func(*testing.T, *config){cnPattern, unopenableDB}, "open allowlist database: "},
		{"CN pattern before route manifest", []func(*testing.T, *config){unreadableRoutes, cnPattern}, "invalid --allowed-cn-pattern "},
		{"route manifest before history", []func(*testing.T, *config){tamperedHistory, unreadableRoutes}, "read route manifest: "},
		{"history before platform", []func(*testing.T, *config){platform, tamperedHistory}, "start allowlist history: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validRunConfig(t, api.URL)
			for _, fault := range tc.faults {
				fault(t, &cfg)
			}
			if err := run(t.Context(), cfg); err == nil || !strings.HasPrefix(err.Error(), tc.wantPre) {
				t.Fatalf("run() error = %v, want it to start with %q", err, tc.wantPre)
			}
		})
	}
}

// A stored route manifest that cannot be read stops start-up after seeding;
// only a missing one is a warning.
func TestRun_UnreadableRouteManifestStopsStartup(t *testing.T) {
	cfg := validRunConfig(t, newHealthyAttestationApi(t).URL)
	cfg.logLevel = "info"
	execOnAllowlistDB(t, cfg.allowlistDB, "DROP TABLE route_manifest; CREATE TABLE route_manifest (id INTEGER PRIMARY KEY)")
	logged, err := failedStartupLog(t, cfg)
	if err == nil || !strings.HasPrefix(err.Error(), "read route manifest: ") {
		t.Fatalf("run() error = %v, want the route manifest read failure", err)
	}
	if last := logged[len(logged)-1]; !strings.HasPrefix(last, "INFO allowlist seeded ") {
		t.Fatalf("last log line before the failure = %q, want the seed", last)
	}
}

// A history that fails verification stops start-up after the route manifest
// check and before the non-persistent store warning.
func TestRun_TamperedHistoryStopsStartupBeforeTheStoreWarning(t *testing.T) {
	cfg := validRunConfig(t, newHealthyAttestationApi(t).URL)
	cfg.logLevel = "info"
	tamperHistory(t, cfg.allowlistDB)
	logged, err := failedStartupLog(t, cfg)
	if err == nil || !strings.HasPrefix(err.Error(), "start allowlist history: ") {
		t.Fatalf("run() error = %v, want the history failure", err)
	}
	if last := logged[len(logged)-1]; !strings.HasPrefix(last, "WARN no route manifest stored") {
		t.Fatalf("last log line before the failure = %q, want the route manifest warning", last)
	}
}

// The armTLS serving certificate is provisioned before the port is opened,
// and a failure to provision it stops start-up.
func TestRun_ServingCertificateWarmUpPrecedesListening(t *testing.T) {
	upstream, err := url.Parse(mockapi.New(t).URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	servingEvidence, release := make(chan struct{}), make(chan struct{})
	var evidenceCalls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first evidence request is the sandbox-digests client's, the
		// second the serving certificate's.
		if r.URL.Path == "/attest" && evidenceCalls.Add(1) == 2 {
			close(servingEvidence)
			<-release
			http.Error(w, "no evidence for you", http.StatusInternalServerError)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(api.Close)
	t.Cleanup(unblock)
	cfg := validRunConfig(t, api.URL)
	cfg.port = freePort(t)
	cfg.armtlsPlatform = "sev-snp"

	errCh := make(chan error, 1)
	go func() { errCh <- run(t.Context(), cfg) }()
	select {
	case <-servingEvidence:
	case err := <-errCh:
		t.Fatalf("run() = %v before asking for the serving certificate's evidence", err)
	case <-time.After(15 * time.Second):
		t.Fatal("run() never asked for the serving certificate's evidence")
	}
	if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.port)); err == nil {
		_ = conn.Close()
		t.Error("the port accepts connections before the serving certificate is provisioned")
	}
	unblock()
	select {
	case err := <-errCh:
		if err == nil || !strings.HasPrefix(err.Error(), "warm up armtls serving cert: ") {
			t.Fatalf("run() error = %v, want the serving certificate warm-up failure", err)
		}
	case <-time.After(45 * time.Second):
		t.Fatal("run() kept going after the serving certificate warm-up failed")
	}
}

func startupLog(t *testing.T, cfg config) []string {
	t.Helper()
	out := captureStdout(t, func() {
		t.Run("serve", func(t *testing.T) { startRunServer(t, cfg) })
	})
	var lines []string
	for _, raw := range strings.Split(out, "\n") {
		line := formatLogLine(t, raw)
		lines = append(lines, line)
		if strings.HasPrefix(line, "INFO Trust Authority listening ") {
			return lines
		}
	}
	t.Fatalf("run() never logged that it listens:\n%s", out)
	return nil
}

func failedStartupLog(t *testing.T, cfg config) ([]string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = run(t.Context(), cfg) })
	var lines []string
	for _, raw := range strings.Split(strings.TrimSpace(out), "\n") {
		lines = append(lines, formatLogLine(t, raw))
	}
	return lines, err
}

// captureStdout returns what do writes to os.Stdout; no test here may be parallel.
func captureStdout(t *testing.T, do func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(&out, r)
		close(copied)
	}()
	orig := os.Stdout
	os.Stdout = w
	do()
	os.Stdout = orig
	// run() left slog's default pointed at the pipe; detach it before closing.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	_ = w.Close()
	<-copied
	return out.String()
}

// formatLogLine renders a JSON line as "LEVEL msg key=value", per-run values masked.
func formatLogLine(t *testing.T, raw string) string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatalf("log line %q is not JSON: %v", raw, err)
	}
	line := fmt.Sprintf("%s %s", fields["level"], fields["msg"])
	delete(fields, "level")
	delete(fields, "msg")
	delete(fields, "time")
	keys := slices.Sorted(maps.Keys(fields))
	for _, key := range keys {
		value, _ := json.Marshal(fields[key])
		if slices.Contains([]string{"key_set_hash", "fingerprint", "key_id", "not_after", "path", "rotateAt"}, key) {
			value = []byte("*")
		}
		line += fmt.Sprintf(" %s=%s", key, value)
	}
	return line
}

func tamperHistory(t *testing.T, path string) {
	t.Helper()
	store, err := allowlist.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	store.Close()
	execOnAllowlistDB(t, path, "UPDATE journal_object SET body = CAST('{}' AS BLOB)")
}

func execOnAllowlistDB(t *testing.T, path, statement string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		store, err := allowlist.OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		store.Close()
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement); err != nil {
		t.Fatal(err)
	}
}
