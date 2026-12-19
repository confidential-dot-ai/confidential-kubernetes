package localverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	tdxtrust "github.com/google/go-tdx-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// The signed fixture rates this platform OutOfDate at the capture time.
var recordedPCSTime = time.Date(2026, time.November, 17, 22, 30, 0, 0, time.UTC)

const recordedPCSPath = "testdata/tdx-pcs-collateral.json"

type recordedPCS struct {
	responses map[string]struct {
		Header map[string][]string `json:"header"`
		Body   []byte              `json:"body"`
	}
	tamper func(url string, body []byte) []byte

	mu       sync.Mutex
	requests int
}

func (r *recordedPCS) Get(url string) (map[string][]string, []byte, error) {
	r.mu.Lock()
	r.requests++
	r.mu.Unlock()
	resp, ok := r.responses[url]
	if !ok {
		return nil, nil, errors.New("no recorded response for " + url)
	}
	body := bytes.Clone(resp.Body)
	if r.tamper != nil {
		body = r.tamper(url, body)
	}
	return resp.Header, body, nil
}

func useRecordedPCS(t *testing.T, getter tdxtrust.HTTPSGetter) {
	t.Helper()
	prevGetter, prevTime := pcsGetter, tdxCollateralTime
	pcsGetter = func() tdxtrust.HTTPSGetter { return getter }
	tdxCollateralTime = recordedPCSTime
	t.Cleanup(func() { pcsGetter, tdxCollateralTime = prevGetter, prevTime })
}

func loadRecordedPCS(t *testing.T, path string) *recordedPCS {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &recordedPCS{}
	if err := json.Unmarshal(data, &r.responses); err != nil {
		t.Fatal(err)
	}
	return r
}

type failingPCS struct{ err error }

func (f failingPCS) Get(string) (map[string][]string, []byte, error) { return nil, nil, f.err }

func TestVerifyTDXTCBStatus(t *testing.T) {
	platform, evidence := envelopeFixture(t, "tdx-evidence.json")
	upToDate := []teetypes.TdxTcbStatus{teetypes.TdxUpToDate}

	t.Run("OutOfDate platform is rejected when only UpToDate is accepted", func(t *testing.T) {
		useRecordedPCS(t, loadRecordedPCS(t, recordedPCSPath))
		_, _, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{TDXTCBStatuses: upToDate})
		if err == nil || !strings.Contains(err.Error(), "OutOfDate is not accepted") {
			t.Fatalf("want an OutOfDate rejection, got %v", err)
		}
		if _, ok := errors.AsType[*CollateralError](err); ok {
			t.Fatalf("a rejected TCB status is a verdict, not unavailable collateral: %v", err)
		}
	})

	t.Run("accepted status is reported with the collateral expiry", func(t *testing.T) {
		pcs := loadRecordedPCS(t, recordedPCSPath)
		useRecordedPCS(t, pcs)
		res, collateral, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{
			TDXTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxUpToDate, teetypes.TdxOutOfDate},
		})
		if err != nil {
			t.Fatalf("an accepted status must verify: %v", err)
		}
		if res.TCBStatus == nil || res.TCBStatus.TCBStatus != teetypes.TdxOutOfDate {
			t.Fatalf("TCB status = %+v, want OutOfDate", res.TCBStatus)
		}
		if want := time.Date(2026, time.December, 17, 21, 30, 1, 0, time.UTC); collateral == nil || !collateral.Equal(want) {
			t.Fatalf("collateral = %+v, want NextUpdate %s", collateral, want)
		}
		if pcs.requests != 4 {
			t.Fatalf("PCS requests = %d, want 4 (TCB info, QE identity, PCK CRL, root CRL)", pcs.requests)
		}
	})

	t.Run("collateral rewritten to UpToDate fails its Intel signature", func(t *testing.T) {
		pcs := loadRecordedPCS(t, recordedPCSPath)
		pcs.tamper = func(url string, body []byte) []byte {
			if strings.Contains(url, "/tcb?") {
				return bytes.ReplaceAll(body, []byte(`"OutOfDate"`), []byte(`"UpToDate"`))
			}
			return body
		}
		useRecordedPCS(t, pcs)
		_, _, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{TDXTCBStatuses: upToDate})
		if err == nil {
			t.Fatal("collateral whose signature does not verify must be refused")
		}
		if _, ok := errors.AsType[*CollateralError](err); ok {
			t.Fatalf("forged collateral is a verdict, not unavailable collateral: %v", err)
		}
	})

	t.Run("a response with members beyond the signed object is refused", func(t *testing.T) {
		for _, tc := range []struct{ name, url, member string }{
			{"extra member in TCB info", "/tcb?", `"unsigned":{}`},
			{"repeated member in TCB info", "/tcb?", `"signature":""`},
			{"extra member in QE identity", "/qe/identity", `"unsigned":{}`},
			{"data after the object", "/tcb?", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pcs := loadRecordedPCS(t, recordedPCSPath)
				pcs.tamper = func(url string, body []byte) []byte {
					if !strings.Contains(url, tc.url) {
						return body
					}
					if tc.member == "" {
						return append(body, "{}"...)
					}
					end := bytes.LastIndexByte(body, '}')
					return append(append(body[:end:end], ","+tc.member...), body[end:]...)
				}
				useRecordedPCS(t, pcs)
				_, _, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{
					TDXTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxUpToDate, teetypes.TdxOutOfDate},
				})
				if err == nil || !strings.Contains(err.Error(), "Intel PCS") {
					t.Fatalf("want the response refused for its shape, got %v", err)
				}
				if _, ok := errors.AsType[*CollateralError](err); ok {
					t.Fatalf("a malformed response is a verdict, not unavailable collateral: %v", err)
				}
			})
		}
	})

	t.Run("evidence that fails on its own is rejected without a fetch", func(t *testing.T) {
		pcs := loadRecordedPCS(t, recordedPCSPath)
		useRecordedPCS(t, pcs)
		_, _, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{
			TDXTCBStatuses: upToDate,
			VerifyParams:   teetypes.VerifyParams{ExpectedReportData: []byte("another challenge")},
		})
		if err == nil {
			t.Fatal("evidence bound to other report data must be refused")
		}
		if _, ok := errors.AsType[*CollateralError](err); ok || pcs.requests != 0 {
			t.Fatalf("want a verdict with no PCS request, got %d requests and %v", pcs.requests, err)
		}
	})

	t.Run("Intel TCB info cannot grade the quote before its signed issue date", func(t *testing.T) {
		useRecordedPCS(t, loadRecordedPCS(t, recordedPCSPath))
		tdxCollateralTime = recordedPCSTime.Add(-time.Hour)
		_, _, err := VerifyWithCollateralExpiry(t.Context(), platform, evidence, Params{
			TDXTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxUpToDate, teetypes.TdxOutOfDate},
		})
		if err == nil || !strings.Contains(err.Error(), "not yet valid") {
			t.Fatalf("want a future-dated collateral rejection, got %v", err)
		}
	})

	t.Run("expired collateral is refused", func(t *testing.T) {
		useRecordedPCS(t, loadRecordedPCS(t, recordedPCSPath))
		tdxCollateralTime = recordedPCSTime.AddDate(0, 2, 0)
		if _, _, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{
			TDXTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxOutOfDate},
		}); err == nil {
			t.Fatal("collateral past its nextUpdate must be refused")
		}
	})

	t.Run("unreachable PCS is a CollateralError", func(t *testing.T) {
		useRecordedPCS(t, failingPCS{err: errors.New("connection refused")})
		_, _, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{TDXTCBStatuses: upToDate})
		if _, ok := errors.AsType[*CollateralError](err); !ok {
			t.Fatalf("want CollateralError, got %v", err)
		}
	})

	t.Run("the fetch is bounded by ctx", func(t *testing.T) {
		prev := pcsGetter
		t.Cleanup(func() { pcsGetter = prev })
		pcsGetter = func() tdxtrust.HTTPSGetter {
			return &tdxtrust.RetryHTTPSGetter{Timeout: time.Minute, MaxRetryDelay: 10 * time.Millisecond, Getter: failingPCS{err: errors.New("unreachable")}}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, _, err := VerifyWithCollateralExpiry(ctx, platform, evidence, Params{TDXTCBStatuses: upToDate})
		if _, ok := errors.AsType[*CollateralError](err); !ok {
			t.Fatalf("want CollateralError, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("fetch took %s, want it ended by the 200ms context", elapsed)
		}
	})

	t.Run("without accepted statuses TDX verifies offline", func(t *testing.T) {
		pcs := loadRecordedPCS(t, recordedPCSPath)
		useRecordedPCS(t, pcs)
		res, collateral, err := VerifyWithCollateralExpiry(context.Background(), platform, evidence, Params{})
		if err != nil {
			t.Fatalf("offline TDX verification: %v", err)
		}
		if pcs.requests != 0 || res.TCBStatus != nil || collateral != nil {
			t.Fatalf("offline verification fetched %d PCS responses, status %+v, collateral %+v", pcs.requests, res.TCBStatus, collateral)
		}
	})
}

func TestParseTDXTCBStatus(t *testing.T) {
	if got, err := ParseTDXTCBStatus("SWHardeningNeeded"); err != nil || got != teetypes.TdxSWHardeningNeeded {
		t.Fatalf("ParseTDXTCBStatus(SWHardeningNeeded) = %q, %v", got, err)
	}
	for _, s := range []string{"Revoked", "uptodate", ""} {
		if _, err := ParseTDXTCBStatus(s); err == nil {
			t.Errorf("ParseTDXTCBStatus(%q) must fail", s)
		}
	}
}

func TestTDXCollateralExpiryIncludesCRLs(t *testing.T) {
	responses := loadRecordedPCS(t, recordedPCSPath).responses
	bodies := make(map[string][]byte, len(responses))
	for url, response := range responses {
		bodies[url] = response.Body
	}
	tcbURL := pcs.TcbInfoURL("b0c06f000000")
	bodies[tcbURL] = []byte(`{"tcbInfo":{"nextUpdate":"2028-01-01T00:00:00Z"}}`)
	bodies[pcs.QeIdentityURL()] = []byte(`{"enclaveIdentity":{"nextUpdate":"2028-01-01T00:00:00Z"}}`)
	fetch := &collateralFetch{bodies: bodies}
	got, err := fetch.earliestNextUpdate("b0c06f000000", recordedPCSTime)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, time.December, 17, 21, 31, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("collateral expiry = %s, want PCK CRL expiry %s", got, want)
	}
	rootURL := "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
	bodies[rootURL] = bytes.Replace(bodies[rootURL], []byte("270226130400Z"), []byte("261217212900Z"), 1)
	got, err = fetch.earliestNextUpdate("b0c06f000000", recordedPCSTime)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, time.December, 17, 21, 29, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("collateral expiry = %s, want root CRL expiry %s", got, want)
	}
}

func TestPCSFetchRecovery(t *testing.T) {
	fetch := collateralFetch{ctx: t.Context(), inner: loadRecordedPCS(t, recordedPCSPath), bodies: make(map[string][]byte)}
	if _, _, err := fetch.Get("unavailable"); err == nil || fetch.failure() == nil {
		t.Fatal("missing response must record a fetch failure")
	}
	if _, _, err := fetch.Get(pcs.QeIdentityURL()); err != nil || fetch.failure() != nil {
		t.Fatalf("successful response must clear the earlier fetch failure: %v", err)
	}
}

func TestIntelCollateralMirror(t *testing.T) {
	t.Run("rewrites Intel URLs under the mirror", func(t *testing.T) {
		for base, want := range map[string]string{
			"http://127.0.0.1:8455":       "http://127.0.0.1:8455/api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=b0c06f000000",
			"https://mirror.example/pcs/": "https://mirror.example/pcs/api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=b0c06f000000",
		} {
			u, err := ParseIntelCollateralMirror(base)
			if err != nil {
				t.Fatal(err)
			}
			got, err := mirrorGetter{base: u}.rewrite(pcs.TcbInfoURL("b0c06f000000"))
			if err != nil || got != want {
				t.Fatalf("rewrite under %s = %q, %v; want %q", base, got, err, want)
			}
		}
	})

	t.Run("refuses mirrors that are not a plain http(s) base", func(t *testing.T) {
		for _, bad := range []string{
			"10.0.0.10:8455",
			"ftp://10.0.0.10",
			"http://",
			"http://:8455",
			"http://10.0.0.10:8455",
			"http://mirror.example",
			"http://user:pass@10.0.0.10",
			"http://10.0.0.10/?x=1",
			"http://10.0.0.10/?",
			"http://10.0.0.10/#frag",
		} {
			if _, err := ParseIntelCollateralMirror(bad); err == nil {
				t.Errorf("ParseIntelCollateralMirror(%q) accepted", bad)
			}
		}
		for _, ok := range []string{"http://localhost:8455", "http://[::1]:8455", "https://10.0.0.10:8455"} {
			if _, err := ParseIntelCollateralMirror(ok); err != nil {
				t.Errorf("ParseIntelCollateralMirror(%q) = %v", ok, err)
			}
		}
	})

	t.Run("a refusal does not echo a secret", func(t *testing.T) {
		for _, bad := range []string{"https://user:hunter2@mirror.example", "https://mirror.example/?token=hunter2", "http://user:hunter2@10.0.0.10"} {
			if _, err := ParseIntelCollateralMirror(bad); err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("ParseIntelCollateralMirror(%q) = %v, want a refusal without the secret", bad, err)
			}
		}
	})

	t.Run("verification reads collateral from the mirror", func(t *testing.T) {
		platform, evidence := envelopeFixture(t, "tdx-evidence.json")
		recorded := loadRecordedPCS(t, recordedPCSPath)
		var mu sync.Mutex
		var served []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resp, ok := recorded.responses["https:/"+r.URL.RequestURI()]
			if !ok {
				http.NotFound(w, r)
				return
			}
			mu.Lock()
			served = append(served, r.URL.RequestURI())
			mu.Unlock()
			for k, v := range resp.Header {
				w.Header()[k] = v
			}
			_, _ = w.Write(resp.Body)
		}))
		t.Cleanup(srv.Close)
		prev := tdxCollateralTime
		tdxCollateralTime = recordedPCSTime
		t.Cleanup(func() { tdxCollateralTime = prev })

		res, _, err := VerifyWithCollateralExpiry(t.Context(), platform, evidence, Params{
			TDXTCBStatuses:        []teetypes.TdxTcbStatus{teetypes.TdxUpToDate, teetypes.TdxOutOfDate},
			IntelCollateralMirror: srv.URL,
		})
		if err != nil {
			t.Fatalf("verification through the mirror: %v", err)
		}
		if res.TCBStatus == nil || res.TCBStatus.TCBStatus != teetypes.TdxOutOfDate {
			t.Fatalf("TCB status = %+v, want OutOfDate", res.TCBStatus)
		}
		if len(served) != 4 || !slices.Contains(served, "/api.trustedservices.intel.com/tdx/certification/v4/qe/identity") {
			t.Fatalf("mirror served %v, want the four Intel objects under their host paths", served)
		}
	})

	t.Run("an invalid mirror fails before any fetch", func(t *testing.T) {
		platform, evidence := envelopeFixture(t, "tdx-evidence.json")
		_, _, err := VerifyWithCollateralExpiry(t.Context(), platform, evidence, Params{
			TDXTCBStatuses:        []teetypes.TdxTcbStatus{teetypes.TdxUpToDate},
			IntelCollateralMirror: "http://user@10.0.0.10",
		})
		if err == nil || !strings.Contains(err.Error(), "credentials") {
			t.Fatalf("want a refused mirror, got %v", err)
		}
	})
}
