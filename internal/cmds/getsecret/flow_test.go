package getsecret

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/sidecar"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/credvolume"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// fakeTA records what it was asked and answers from a scripted sequence.
type fakeTA struct {
	mu         sync.Mutex
	challenges int
	requests   []string // "METHOD /path"
	tokens     []string // the Authorization header of each secret request
	replies    map[string][]reply
}

type reply struct {
	status int
	value  string // raw value; encoded as base64 in the response
	code   string // C8s error-envelope code, for a non-2xx body
	raw    string // raw body when testing malformed responses
}

func newFakeTA(t *testing.T, replies map[string][]reply) (*fakeTA, string) {
	t.Helper()
	f := &fakeTA{replies: replies}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv.URL
}

func (f *fakeTA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Method == http.MethodPost && r.URL.Path == secrets.ChallengeRoute {
		f.challenges++
		nonce := make([]byte, 32)
		rand.Read(nonce)
		json.NewEncoder(w).Encode(types.ChallengeResponse{Challenge: base64.StdEncoding.EncodeToString(nonce)})
		return
	}

	key := r.Method + " " + r.URL.Path
	f.requests = append(f.requests, key)
	f.tokens = append(f.tokens, r.Header.Get("Authorization"))
	if r.Header.Get(secrets.ChallengeHeader) == "" {
		http.Error(w, "no challenge", http.StatusBadRequest)
		return
	}

	queue := f.replies[key]
	if len(queue) == 0 {
		http.Error(w, "unscripted", http.StatusTeapot)
		return
	}
	next := queue[0]
	f.replies[key] = queue[1:]
	if next.raw != "" {
		w.WriteHeader(next.status)
		_, _ = w.Write([]byte(next.raw))
		return
	}
	if next.status != http.StatusOK && next.status != http.StatusCreated {
		w.WriteHeader(next.status)
		if next.code != "" {
			json.NewEncoder(w).Encode(types.ErrorResponse{Error: next.code, Message: "secret storage limit reached"})
		}
		return
	}
	w.WriteHeader(next.status)
	json.NewEncoder(w).Encode(map[string]string{"value": base64.StdEncoding.EncodeToString([]byte(next.value))})
}

func flowConfig(t *testing.T, url string) config {
	t.Helper()
	cfg := validConfig(t)
	cfg.TAURL = url
	return cfg
}

func testKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

// An existing secret is read and returned without a create.
func TestFetchOneReadsExisting(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db": {{status: http.StatusOK, value: "existing"}},
	})
	got, err := fetchOne(context.Background(), flowConfig(t, url), http.DefaultClient, testKey(t), endpoint, "/api/db")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "existing" {
		t.Fatalf("value = %q, want %q", got, "existing")
	}
	if len(ta.requests) != 1 || ta.requests[0] != "GET /secrets/api/db" {
		t.Fatalf("requests = %v, want a single GET", ta.requests)
	}
}

// A path the store does not hold yet is created by the workload that finds it
// empty.
func TestFetchOneCreatesWhenAbsent(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db":  {{status: http.StatusNotFound}},
		"POST /secrets/api/db": {{status: http.StatusCreated, value: "minted"}},
	})
	got, err := fetchOne(context.Background(), flowConfig(t, url), http.DefaultClient, testKey(t), endpoint, "/api/db")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "minted" {
		t.Fatalf("value = %q, want %q", got, "minted")
	}
	if want := []string{"GET /secrets/api/db", "POST /secrets/api/db"}; !equal(ta.requests, want) {
		t.Fatalf("requests = %v, want %v", ta.requests, want)
	}
}

// The replica that loses the create race is told 409 with no value, and
// recovers by reading — otherwise it would hold nothing while its sibling holds
// the secret.
func TestFetchOneRereadsAfterLosingCreateRace(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db":  {{status: http.StatusNotFound}, {status: http.StatusOK, value: "winner"}},
		"POST /secrets/api/db": {{status: http.StatusConflict}},
	})
	got, err := fetchOne(context.Background(), flowConfig(t, url), http.DefaultClient, testKey(t), endpoint, "/api/db")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "winner" {
		t.Fatalf("value = %q, want the winning replica's value", got)
	}
	want := []string{"GET /secrets/api/db", "POST /secrets/api/db", "GET /secrets/api/db"}
	if !equal(ta.requests, want) {
		t.Fatalf("requests = %v, want %v", ta.requests, want)
	}
}

// The ceiling clears only on a Trust Authority restart, which empties the store, so
// retrying it cannot succeed.
func TestFetchStopsRetryingWhenTheStoreIsFull(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db":  {{status: http.StatusNotFound}},
		"POST /secrets/api/db": {{status: http.StatusInsufficientStorage, code: types.ErrorCodeSecretStoreFull}},
	})
	cfg := flowConfig(t, url)
	pub := testKey(t)
	err := sidecar.Retry(context.Background(), cfg.Config, "secret", func(ctx context.Context) error {
		_, err := fetchAllWith(ctx, cfg, http.DefaultClient, pub, endpoint)
		return err
	})
	if err == nil {
		t.Fatal("a full store was treated as success")
	}
	if !strings.Contains(err.Error(), "/api/db") {
		t.Fatalf("err = %v, want the refused path in the detail", err)
	}
	want := []string{"GET /secrets/api/db", "POST /secrets/api/db"}
	if !equal(ta.requests, want) {
		t.Fatalf("requests = %v, want the single pass %v", ta.requests, want)
	}
}

// Every other create failure keeps retrying: an operator overwrite frees holder
// quota with no restart, and a 500 is not a bound at all. Both share the branch
// the ceiling is terminal on.
func TestFetchRetriesCreateFailuresThatCanClear(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refusal reply
	}{
		{"holder quota", reply{status: http.StatusInsufficientStorage, code: types.ErrorCodeSecretHolderQuota}},
		{"507 with no envelope", reply{status: http.StatusInsufficientStorage}},
		{"server failure", reply{status: http.StatusInternalServerError}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := "unix://" + testutil.StartInventory(t)
			ta, url := newFakeTA(t, map[string][]reply{
				"GET /secrets/api/db":  {{status: http.StatusNotFound}, {status: http.StatusNotFound}},
				"POST /secrets/api/db": {tc.refusal, {status: http.StatusCreated, value: "minted"}},
			})
			cfg := flowConfig(t, url)
			cfg.RetryInterval = time.Millisecond
			cfg.Attempts = 2
			pub := testKey(t)
			var values map[string][]byte
			err := sidecar.Retry(context.Background(), cfg.Config, "secret", func(ctx context.Context) error {
				var err error
				values, err = fetchAllWith(ctx, cfg, http.DefaultClient, pub, endpoint)
				return err
			})
			if err != nil {
				t.Fatalf("a refusal that can clear was treated as terminal: %v", err)
			}
			if string(values["DB"]) != "minted" {
				t.Fatalf("value = %q, want the second pass's", values["DB"])
			}
			want := []string{
				"GET /secrets/api/db", "POST /secrets/api/db",
				"GET /secrets/api/db", "POST /secrets/api/db",
			}
			if !equal(ta.requests, want) {
				t.Fatalf("requests = %v, want two passes %v", ta.requests, want)
			}
		})
	}
}

// A denial is not a create: only 404 means the path is free.
func TestFetchOneDoesNotCreateOnDenial(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db": {{status: http.StatusForbidden}},
	})
	if _, err := fetchOne(context.Background(), flowConfig(t, url), http.DefaultClient, testKey(t), endpoint, "/api/db"); err == nil {
		t.Fatal("a denial was treated as success")
	}
	for _, r := range ta.requests {
		if strings.HasPrefix(r, "POST") {
			t.Fatalf("a denial triggered a create: %v", ta.requests)
		}
	}
}

// Every request takes its own challenge and its own token: both are single-use,
// so reusing either would be refused by the Trust Authority.
func TestEveryRequestTakesAFreshChallengeAndToken(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db":  {{status: http.StatusNotFound}, {status: http.StatusOK, value: "v"}},
		"POST /secrets/api/db": {{status: http.StatusConflict}},
	})
	if _, err := fetchOne(context.Background(), flowConfig(t, url), http.DefaultClient, testKey(t), endpoint, "/api/db"); err != nil {
		t.Fatal(err)
	}
	if ta.challenges != len(ta.requests) {
		t.Fatalf("%d challenges for %d requests, want one each", ta.challenges, len(ta.requests))
	}
	seen := map[string]bool{}
	for _, tok := range ta.tokens {
		if tok == "" || !strings.HasPrefix(tok, secrets.AuthScheme) {
			t.Fatalf("request carried no sandbox token: %q", tok)
		}
		if seen[tok] {
			t.Fatal("a sandbox token was reused across requests")
		}
		seen[tok] = true
	}
}

// The sidecar's log leaves the TEE (docs/engineering-standards.md §8), so a
// fetched value must never reach it: the read, create, write, and retry legs
// are each driven with the log captured.
func TestSecretValueNeverReachesTheLog(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	var log bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const existing = "sentinel-existing-value"
	const minted = "sentinel-minted-value"
	_, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db":   {{status: http.StatusOK, value: existing}},
		"GET /secrets/api/new":  {{status: http.StatusNotFound}},
		"POST /secrets/api/new": {{status: http.StatusCreated, value: minted}},
	})
	cfg := flowConfig(t, url)
	cfg.Secrets = []secretRequest{{Name: "DB", Path: "/api/db"}, {Name: "NEW", Path: "/api/new"}}
	pub := testKey(t)
	values, err := fetchAllWith(context.Background(), cfg, http.DefaultClient, pub, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if string(values["DB"]) != existing || string(values["NEW"]) != minted {
		t.Fatalf("values = %q, %q; want both sentinels", values["DB"], values["NEW"])
	}
	root := openOutRoot(t, cfg.OutDir)
	if err := writeAll(root, cfg, values); err != nil {
		t.Fatal(err)
	}

	// A refusal and a server failure: each attempt's error is logged, the last
	// at ERROR.
	_, brokenURL := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db": {{status: http.StatusForbidden}, {status: http.StatusInternalServerError}},
	})
	cfg = flowConfig(t, brokenURL)
	cfg.RetryInterval = time.Millisecond
	cfg.Attempts = 2
	if err := sidecar.Retry(context.Background(), cfg.Config, "secret", func(ctx context.Context) error {
		_, err := fetchAllWith(ctx, cfg, http.DefaultClient, pub, endpoint)
		return err
	}); err == nil {
		t.Fatal("a refused release reported success")
	}

	out := log.String()
	if !strings.Contains(out, "not released yet") {
		t.Fatalf("the retries never reached the captured log; capture is broken:\n%s", out)
	}
	for _, v := range []string{existing, minted} {
		if strings.Contains(out, v) || strings.Contains(out, base64.StdEncoding.EncodeToString([]byte(v))) {
			t.Fatalf("the secret reached the log as %q:\n%s", v, out)
		}
	}
}

// Retries are the normal case — release is refused until every main container
// is running — so a denial that later clears must succeed rather than fail the
// pod.
func TestFetchWithRetryRecoversOnceReleased(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	ta, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db": {
			{status: http.StatusForbidden},
			{status: http.StatusForbidden},
			{status: http.StatusOK, value: "released"},
		},
	})
	cfg := flowConfig(t, url)
	cfg.RetryInterval = time.Millisecond
	cfg.Attempts = 5
	pub := testKey(t)
	var values map[string][]byte
	err := sidecar.Retry(context.Background(), cfg.Config, "secret", func(ctx context.Context) error {
		var err error
		values, err = fetchAllWith(ctx, cfg, http.DefaultClient, pub, endpoint)
		return err
	})
	if err != nil {
		t.Fatalf("never released: %v", err)
	}
	if string(values["DB"]) != "released" {
		t.Fatalf("value = %q", values["DB"])
	}
	if ta.challenges < 3 {
		t.Fatalf("challenges = %d, want one per attempt", ta.challenges)
	}
}

// A bounded run that never gets released fails rather than idling in a Running
// pod with no secret.
func TestFetchWithRetryGivesUp(t *testing.T) {
	endpoint := "unix://" + testutil.StartInventory(t)
	_, url := newFakeTA(t, map[string][]reply{
		"GET /secrets/api/db": {{status: http.StatusForbidden}, {status: http.StatusForbidden}},
	})
	cfg := flowConfig(t, url)
	cfg.RetryInterval = time.Millisecond
	cfg.Attempts = 2
	pub := testKey(t)
	attempts := 0
	err := sidecar.Retry(context.Background(), cfg.Config, "secret", func(ctx context.Context) error {
		attempts++
		_, err := fetchAllWith(ctx, cfg, http.DefaultClient, pub, endpoint)
		return err
	})
	if err == nil {
		t.Fatal("a permanently refused release reported success")
	}
	if attempts != cfg.Attempts {
		t.Fatalf("tried %d times, want %d", attempts, cfg.Attempts)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRunReleaseReadinessMarkers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		blockOut bool
		fetchErr error
	}{
		{"denied retry", false, errors.New("403 forbidden")},
		{"write target obstructed", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readyDir := t.TempDir()
			if err := credvolume.MarkReady(readyDir, credvolume.SecretsReady); err != nil {
				t.Fatal(err)
			}
			cfg := validConfig(t)
			cfg.RetryInterval, cfg.Attempts = time.Millisecond, 2
			cfg.SignalReady, cfg.readyDir = true, readyDir
			if tc.blockOut {
				if err := os.Mkdir(filepath.Join(cfg.OutDir, "DB"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			err := runRelease(context.Background(), cfg, openOutRoot(t, cfg.OutDir), func(context.Context) (map[string][]byte, error) {
				if !called {
					called = true
					if ready, err := credvolume.Ready(readyDir, credvolume.SecretsReady); err != nil || ready {
						t.Errorf("stale marker present before retry: ready=%v err=%v", ready, err)
					}
				}
				return map[string][]byte{"DB": []byte("secret")}, tc.fetchErr
			})
			if err == nil || !called {
				t.Fatalf("err=%v called=%v, want failure after fetch", err, called)
			}
			if ready, err := credvolume.Ready(readyDir, credvolume.SecretsReady); err != nil || ready {
				t.Fatalf("marker present after failure: ready=%v err=%v", ready, err)
			}
		})
	}

	t.Run("marks ready before idling when enabled", func(t *testing.T) {
		readyDir := t.TempDir()
		cfg := validConfig(t)
		cfg.SignalReady, cfg.readyDir = true, readyDir
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- runRelease(ctx, cfg, openOutRoot(t, cfg.OutDir), func(context.Context) (map[string][]byte, error) {
				return map[string][]byte{"DB": []byte("val")}, nil
			})
		}()
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
			if ready, err := credvolume.Ready(readyDir, credvolume.SecretsReady); err != nil {
				t.Fatal(err)
			} else if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("marker never appeared while idling")
			}
		}
		if got, err := os.ReadFile(filepath.Join(cfg.OutDir, "DB")); err != nil || string(got) != "val" {
			t.Fatalf("written secret = %q, %v", got, err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("runRelease: %v", err)
		}
	})

	t.Run("writes no marker when disabled", func(t *testing.T) {
		readyDir := t.TempDir()
		cfg := validConfig(t)
		cfg.readyDir = readyDir
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- runRelease(ctx, cfg, openOutRoot(t, cfg.OutDir), func(context.Context) (map[string][]byte, error) {
				return map[string][]byte{"DB": []byte("val")}, nil
			})
		}()
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := os.Stat(filepath.Join(cfg.OutDir, "DB")); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("secret file never appeared")
			}
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("runRelease: %v", err)
		}
		if ready, err := credvolume.Ready(readyDir, credvolume.SecretsReady); err != nil || ready {
			t.Fatalf("marker written with signaling disabled: ready=%v err=%v", ready, err)
		}
	})
}

func TestFetchOneRejectsMalformedCreateAndConflictBodies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replies map[string][]reply
	}{
		{
			name: "malformed 201",
			replies: map[string][]reply{
				"GET /secrets/api/db":  {{status: http.StatusNotFound}},
				"POST /secrets/api/db": {{status: http.StatusCreated, raw: "{truncated"}},
			},
		},
		{
			name: "malformed 409 reread 200",
			replies: map[string][]reply{
				"GET /secrets/api/db":  {{status: http.StatusNotFound}, {status: http.StatusOK, raw: `{"value":"***not-base64***"}`}},
				"POST /secrets/api/db": {{status: http.StatusConflict}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := "unix://" + testutil.StartInventory(t)
			_, url := newFakeTA(t, tc.replies)
			cfg := flowConfig(t, url)
			cfg.RetryInterval, cfg.Attempts = time.Millisecond, 1
			cfg.SignalReady, cfg.readyDir = true, t.TempDir()
			pub := testKey(t)

			err := runRelease(context.Background(), cfg, openOutRoot(t, cfg.OutDir), func(ctx context.Context) (map[string][]byte, error) {
				return fetchAllWith(ctx, cfg, http.DefaultClient, pub, endpoint)
			})
			if err == nil {
				t.Fatal("malformed response was accepted")
			}
			if ready, err := credvolume.Ready(cfg.readyDir, credvolume.SecretsReady); err != nil || ready {
				t.Fatalf("marker present after malformed response: ready=%v err=%v", ready, err)
			}
		})
	}
}
