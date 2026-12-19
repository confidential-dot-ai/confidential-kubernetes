package ta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// testPeer is httptest.NewRequest's RemoteAddr.
const testPeer = "192.0.2.1:1234"

// leafEndedMsg is leafTTL's error for an ended admission.
const leafEndedMsg = "an admission of the pod's images or the last component set the pod is on has ended"

// clockReachingDeadline reads a minute before componentDeadline, then a minute later per read.
func clockReachingDeadline() func() time.Time {
	next := componentDeadline.Add(-time.Minute)
	return func() time.Time {
		now := next
		next = next.Add(time.Minute)
		return now
	}
}

// retiringSidecarEnv's mesh sidecar is admitted only by the set retiring at componentDeadline.
func retiringSidecarEnv(t *testing.T) (AttestHandler, *workloadclaims.SandboxTokenSigner) {
	t.Helper()
	stub := newStubAttestationApi(t, testLaunchDigest)
	h, signer := newSandboxTestEnv(t, stub.URL())
	h.AllowlistStore = componentDoc(t,
		[]string{anyArgvEntry("api", wlDigestA)},
		[]string{retiringSet("0.42.1", wlDigestB, pkgallowlist.RoleMesh)},
	)
	h.SandboxDigests = fakeDigests{
		digests: map[string][]string{testSandboxID: {wlDigestA, wlDigestB}},
		containers: map[string][]workloadclaims.SandboxContainer{testSandboxID: {
			workloadLaunch(wlDigestA),
			sidecarLaunch(wlDigestB, pkgallowlist.RoleMesh),
		}},
		key: signerPublicKey(t, signer),
	}
	return h, signer
}

func unallowlistedImageEnv(t *testing.T) (AttestHandler, *workloadclaims.SandboxTokenSigner) {
	t.Helper()
	stub := newStubAttestationApi(t, testLaunchDigest)
	h, signer := newSandboxTestEnv(t, stub.URL())
	h.SandboxDigests = fakeDigests{
		digests: map[string][]string{testSandboxID: {wlDigestA, wlDigestB}},
		key:     signerPublicKey(t, signer),
	}
	return h, signer
}

func sandboxAttestRequest(ctx context.Context, t *testing.T, h AttestHandler, signer *workloadclaims.SandboxTokenSigner, csrPEM string) *http.Request {
	t.Helper()
	challenge := issueChallenge(t, h)
	body, err := json.Marshal(types.AttestRequestBody{
		Challenge:    challenge,
		Evidence:     teetypes.AttestationEvidence{Platform: "snp", Evidence: json.RawMessage(`{"test":true}`)},
		CSR:          csrPEM,
		SandboxToken: signedSandboxToken(t, signer, csrPEM, challenge, testSandboxID),
	})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodPost, "/attest", bytes.NewReader(body)).WithContext(ctx)
}

func attestSandbox(ctx context.Context, t *testing.T, h AttestHandler, signer *workloadclaims.SandboxTokenSigner) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.HandleAttest(w, sandboxAttestRequest(ctx, t, h, signer, sandboxCSR(t)))
	return w
}

type cancellingDigests struct {
	fakeDigests
	cancel context.CancelFunc
}

func (c cancellingDigests) FetchSandbox(ctx context.Context, host, sandboxID string) (workloadclaims.SandboxDigestsResponse, error) {
	c.cancel()
	return c.fakeDigests.FetchSandbox(ctx, host, sandboxID)
}

func cancelDuringResolution(h *AttestHandler) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	h.SandboxDigests = cancellingDigests{fakeDigests: h.SandboxDigests.(fakeDigests), cancel: cancel}
	return ctx
}

// cancelDuringVerification cancels the returned context after a passing verdict.
func cancelDuringVerification(t *testing.T, h *AttestHandler) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	stub := newStubAttestationApi(t, testLaunchDigest)
	h.AttestationClient = remote.NewClientWithHTTP(stub.URL(), &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			defer cancel()
			return http.DefaultTransport.RoundTrip(req.WithContext(context.Background()))
		}),
	})
	return ctx
}

func servingNotChecked(t *testing.T, h *AttestHandler) {
	h.Serving = func(context.Context) error {
		t.Error("serving checked before a refusal")
		return nil
	}
}

// wantWorkloadRejectedRecord checks the refusal record's sandbox and peer and returns its error.
func wantWorkloadRejectedRecord(t *testing.T, logs *bytes.Buffer) string {
	t.Helper()
	record := logRecord(t, logs, "sandbox workload rejected")
	for key, want := range map[string]any{
		"sandbox_id":     testSandboxID,
		"inventory_addr": testInventoryHost,
		"remote_addr":    testPeer,
	} {
		if got := record[key]; got != want {
			t.Errorf("sandbox workload rejected %s = %#v, want %#v", key, got, want)
		}
	}
	detail, _ := record["error"].(string)
	return detail
}

func TestAttest_AdmissionEndingBeforeTheLeafIsDatedRefused(t *testing.T) {
	h, signer := retiringSidecarEnv(t)
	h.Now = clockReachingDeadline()
	servingNotChecked(t, &h)

	logs := captureSlog(t)
	wantWorkloadRefusal(t, attestSandbox(context.Background(), t, h, signer))
	if detail := wantWorkloadRejectedRecord(t, logs); detail != leafEndedMsg {
		t.Fatalf("refusal detail = %q, want %q", detail, leafEndedMsg)
	}
}

// The detail stays out of the response.
func TestAttest_WorkloadRefusalIsRecordedWithItsSandbox(t *testing.T) {
	h, signer := unallowlistedImageEnv(t)
	servingNotChecked(t, &h)

	logs := captureSlog(t)
	w := attestSandbox(context.Background(), t, h, signer)
	wantWorkloadRefusal(t, w)
	detail := wantWorkloadRejectedRecord(t, logs)
	if detail == "" || bytes.Contains(w.Body.Bytes(), []byte(detail)) {
		t.Fatalf("refusal detail %q missing from the log or echoed in the response %s", detail, w.Body)
	}
}

func TestPodAttestProfileRefusedBeforeTheCSRKey(t *testing.T) {
	t.Parallel()
	p := podTestClaims(t, wlDigestA)
	h, _ := podTestHandler(t, p)
	req := podRequest(t, h, p)
	req.Evidence.Platform = "snp"
	req.CSR = rsaCSRPEM(t)

	wantRefusal(t, postPodRequest(t, h, req), http.StatusForbidden, types.ErrorCodeCSRDenied)
}

func TestAttest_WorkloadRefusalPrecedesTheTimeout(t *testing.T) {
	h, signer := unallowlistedImageEnv(t)
	ctx := cancelDuringVerification(t, &h)

	wantWorkloadRefusal(t, attestSandbox(ctx, t, h, signer))
}

func TestAttest_TimeoutPrecedesTheLeafLifetime(t *testing.T) {
	t.Parallel()
	h, signer := retiringSidecarEnv(t)
	h.Now = clockReachingDeadline()
	servingNotChecked(t, &h)
	ctx := cancelDuringResolution(&h)

	wantRefusal(t, attestSandbox(ctx, t, h, signer), http.StatusGatewayTimeout, types.ErrorCodeTimeout)
}

func TestAttest_ServingRefusalIsPlainText(t *testing.T) {
	t.Parallel()
	stub := newStubAttestationApi(t, testLaunchDigest)
	h := newTestAttestHandler(t, stub.URL(), nil)
	h.Serving = func(context.Context) error { return errors.New("unconfirmed: no gossip") }
	csrPEM, _ := generateCSR(t)
	w := postAttest(t, h, issueChallenge(t, h), csrPEM)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "unconfirmed: no gossip\n" ||
		w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("/attest = %d %q (%s), want 503 with the check's error in plain text", w.Code, w.Body, w.Header().Get("Content-Type"))
	}
}

// writeWatch records the binding, the issuance record and the response start, in order.
type writeWatch struct {
	*httptest.ResponseRecorder
	events []string
}

func (b *writeWatch) note(event string) {
	if event != "response" || !slices.Contains(b.events, event) {
		b.events = append(b.events, event)
	}
}

func (b *writeWatch) WriteHeader(code int) {
	b.note("response")
	b.ResponseRecorder.WriteHeader(code)
}

func (b *writeWatch) Write(p []byte) (int, error) {
	b.note("response")
	return b.ResponseRecorder.Write(p)
}

func (b *writeWatch) Record(string, string) bool {
	b.note("binding")
	return true
}

func (b *writeWatch) Enabled(context.Context, slog.Level) bool { return true }

func (b *writeWatch) Handle(_ context.Context, r slog.Record) error {
	if r.Message == issuanceRecordMsg {
		b.note("issuance record")
	}
	return nil
}

func (b *writeWatch) WithAttrs([]slog.Attr) slog.Handler { return b }

func (b *writeWatch) WithGroup(string) slog.Handler { return b }

func TestAttest_IssuanceRecordedBeforeTheLeafIsReturned(t *testing.T) {
	stub := newStubAttestationApi(t, testLaunchDigest)
	h, signer := newSandboxTestEnv(t, stub.URL())
	watch := &writeWatch{ResponseRecorder: httptest.NewRecorder()}
	h.SandboxBindings = watch
	prev := slog.Default()
	slog.SetDefault(slog.New(watch))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h.HandleAttest(watch, sandboxAttestRequest(context.Background(), t, h, signer, sandboxCSR(t)))
	if watch.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", watch.Code, watch.Body)
	}
	if want := []string{"binding", "issuance record", "response"}; !slices.Equal(watch.events, want) {
		t.Fatalf("events = %q, want %q", watch.events, want)
	}
}

// deadlineDigests answers once the request's deadline passes, and refuses a request without one.
type deadlineDigests struct {
	fakeDigests
}

func (d deadlineDigests) FetchSandbox(ctx context.Context, host, sandboxID string) (workloadclaims.SandboxDigestsResponse, error) {
	if _, ok := ctx.Deadline(); !ok {
		return workloadclaims.SandboxDigestsResponse{}, errors.New("the inventory callback has no deadline")
	}
	<-ctx.Done()
	return d.fakeDigests.FetchSandbox(ctx, host, sandboxID)
}

func TestAttest_WorkloadResolutionHasTheRequestTimeout(t *testing.T) {
	t.Parallel()
	h, signer := retiringSidecarEnv(t)
	h.Now = func() time.Time { return componentDeadline.Add(-time.Hour) }
	h.RequestTimeout = time.Second
	h.SandboxDigests = deadlineDigests{h.SandboxDigests.(fakeDigests)}

	wantRefusal(t, attestSandbox(context.Background(), t, h, signer), http.StatusGatewayTimeout, types.ErrorCodeTimeout)
}

func pinOnlyAnotherNodeImage(t *testing.T, h *AttestHandler) {
	h.Images = fixedImages([]remote.ImagePin{imagePin(t, "node-next", otherLaunchDigest)})
}

type fetchCountingDigests struct {
	fakeDigests
	fetches *int
}

func (f fetchCountingDigests) FetchSandbox(ctx context.Context, host, sandboxID string) (workloadclaims.SandboxDigestsResponse, error) {
	*f.fetches++
	return f.fakeDigests.FetchSandbox(ctx, host, sandboxID)
}

// The image is also judged before the CSR's names.
func TestAttest_ImageAndCSRSubjectJudgedBeforeTheWorkload(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		tune    func(*testing.T, *AttestHandler)
		errCode string
	}{
		{
			name:    "unpinned image",
			tune:    pinOnlyAnotherNodeImage,
			errCode: types.ErrorCodeMeasurementDenied,
		},
		{
			name:    "pinned image",
			tune:    func(*testing.T, *AttestHandler) {},
			errCode: types.ErrorCodeCSRDenied,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := newStubAttestationApi(t, testLaunchDigest)
			h, signer := newSandboxTestEnv(t, stub.URL())
			fetches := 0
			h.SandboxDigests = fetchCountingDigests{fakeDigests: h.SandboxDigests.(fakeDigests), fetches: &fetches}
			tc.tune(t, &h)
			csrPEM, _ := generateCSRWith(t, pkix.Name{}, []string{"unconfigured.example"}, nil)

			w := httptest.NewRecorder()
			h.HandleAttest(w, sandboxAttestRequest(context.Background(), t, h, signer, csrPEM))
			wantRefusal(t, w, http.StatusForbidden, tc.errCode)
			if fetches != 0 {
				t.Fatalf("inventory asked %d times for a refused request, want 0", fetches)
			}
		})
	}
}

func TestAttest_LeafCarriesTheVerifiedEvidenceDigest(t *testing.T) {
	t.Parallel()
	stub := newStubAttestationApi(t, testLaunchDigest)
	h := newTestAttestHandler(t, stub.URL(), nil)
	csrPEM, _ := generateCSR(t)
	w := postAttest(t, h, issueChallenge(t, h), csrPEM)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	evidence, err := json.Marshal(teetypes.AttestationEvidence{Platform: "snp", Evidence: json.RawMessage(`{"test":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(evidence)
	for _, ext := range leafFromAttestResponse(t, w).Extensions {
		if !ext.Id.Equal(certutil.OIDAttestationDigest) {
			continue
		}
		var got []byte
		if _, err := asn1.Unmarshal(ext.Value, &got); err != nil || !bytes.Equal(got, want[:]) {
			t.Fatalf("attestation digest = %x (%v), want %x", got, err, want)
		}
		return
	}
	t.Fatal("leaf carries no attestation digest")
}

// Each refusal is logged with its detail and, where the record names one,
// the refused peer.
func TestAttest_RefusalsAreRecorded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		attest func(*testing.T) *httptest.ResponseRecorder
		msg    string
		fields map[string]any
		detail string
	}{
		{
			name: "attestation-api unreachable",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "boom", http.StatusInternalServerError)
				}))
				t.Cleanup(down.Close)
				h := newTestAttestHandler(t, down.URL, nil)
				csrPEM, _ := generateCSR(t)
				return postAttest(t, h, issueChallenge(t, h), csrPEM)
			},
			msg:    "attestation verification failed",
			fields: map[string]any{"status": float64(http.StatusBadGateway), "remote_addr": testPeer},
			detail: "error",
		},
		{
			name: "node image",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				stub := newStubAttestationApi(t, testLaunchDigest)
				h := newTestAttestHandler(t, stub.URL(), []remote.ImagePin{imagePin(t, "node-next", otherLaunchDigest)})
				csrPEM, _ := generateCSR(t)
				return postAttest(t, h, issueChallenge(t, h), csrPEM)
			},
			msg:    "node identity does not match policy",
			fields: map[string]any{"launch_digest": testLaunchDigest, "remote_addr": testPeer},
			detail: "error",
		},
		{
			name: "Pod image",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				p := podTestClaims(t, wlDigestA)
				h, stub := podTestHandler(t, p)
				unpinned := podTestVerdict(t, p)
				unpinned.Claims.LaunchDigest = strings.Repeat("CD", 48)
				stub.SetVerdict(unpinned)
				return postPodRequest(t, h, podRequest(t, h, p))
			},
			msg:    "Pod identity does not match policy",
			fields: map[string]any{"launch_digest": strings.Repeat("cd", 48), "remote_addr": testPeer},
			detail: "error",
		},
		{
			name: "Pod profile",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				p := podTestClaims(t, wlDigestA)
				h, _ := podTestHandler(t, p)
				req := podRequest(t, h, p)
				req.Evidence.Platform = "snp"
				return postPodRequest(t, h, req)
			},
			msg:    "Pod attestation profile refused",
			fields: map[string]any{"remote_addr": testPeer},
			detail: "reason",
		},
		{
			name: "CSR names",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				stub := newStubAttestationApi(t, testLaunchDigest)
				h := newTestAttestHandler(t, stub.URL(), nil)
				csrPEM, _ := generateCSRWith(t, pkix.Name{CommonName: "test-node"}, []string{"unconfigured.example"}, nil)
				return postAttest(t, h, issueChallenge(t, h), csrPEM)
			},
			msg:    "CSR validation failed",
			fields: map[string]any{"remote_addr": testPeer},
			detail: "error",
		},
		{
			name: "leaf subject",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				stub := newStubAttestationApi(t, testLaunchDigest)
				h, signer := newSandboxTestEnv(t, stub.URL())
				csrPEM, _ := generateCSR(t)
				w := httptest.NewRecorder()
				h.HandleAttest(w, sandboxAttestRequest(context.Background(), t, h, signer, csrPEM))
				return w
			},
			msg:    "leaf subject denied",
			fields: map[string]any{"remote_addr": testPeer},
			detail: "error",
		},
		{
			name: "signing",
			attest: func(t *testing.T) *httptest.ResponseRecorder {
				stub := newStubAttestationApi(t, testLaunchDigest)
				h := newTestAttestHandler(t, stub.URL(), nil)
				h.MeshCA.Current().CA.Key = nil
				csrPEM, _ := generateCSR(t)
				return postAttest(t, h, issueChallenge(t, h), csrPEM)
			},
			msg:    "in-process sign failed",
			fields: map[string]any{},
			detail: "error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureSlog(t)
			if w := tc.attest(t); w.Code == http.StatusOK {
				t.Fatal("refused request issued a leaf")
			}
			record := logRecord(t, logs, tc.msg)
			for key, want := range tc.fields {
				if got := record[key]; got != want {
					t.Errorf("%s %s = %#v, want %#v", tc.msg, key, got, want)
				}
			}
			if detail, _ := record[tc.detail].(string); detail == "" {
				t.Errorf("%s carries no %s: %v", tc.msg, tc.detail, record)
			}
		})
	}
}
