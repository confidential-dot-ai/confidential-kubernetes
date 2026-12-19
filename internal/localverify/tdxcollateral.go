package localverify

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	tdxtrust "github.com/google/go-tdx-guest/verify/trust"
	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/teeverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
)

var pcsGetter = func() tdxtrust.HTTPSGetter {
	return &tdxtrust.RetryHTTPSGetter{
		Timeout:       kdsMaxFetchTime,
		MaxRetryDelay: kdsMaxRetryDelay,
		Getter:        &tdxtrust.SimpleHTTPSGetter{},
	}
}

var tdxCollateralTime time.Time

// ParseIntelCollateralMirror checks a collateral mirror base URL. The mirror
// serves https://H/P at <mirror>/H/P, the scheme guests use for the host
// collateral cache. go-tdx-guest still checks every response against Intel's
// signatures and root, but a mirror can replay an older copy until its signed
// nextUpdate, so plain http is allowed only to a loopback host (a tunnel), where
// no one on the path can swap in that copy. Errors never echo the raw value,
// which may hold a secret.
func ParseIntelCollateralMirror(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("collateral mirror is not a valid URL")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, errors.New("collateral mirror must not carry credentials, a query or a fragment")
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("collateral mirror %s must be an http or https URL", u)
	case u.Hostname() == "":
		return nil, fmt.Errorf("collateral mirror %s has no host", u)
	case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
		return nil, fmt.Errorf("collateral mirror %s must use https unless its host is loopback", u)
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// mirrorGetter fetches each Intel URL from the mirror at the same host and path.
type mirrorGetter struct {
	base  *url.URL
	inner tdxtrust.HTTPSGetter
}

func (m mirrorGetter) Get(raw string) (map[string][]string, []byte, error) {
	return m.GetContext(context.Background(), raw)
}

func (m mirrorGetter) GetContext(ctx context.Context, raw string) (map[string][]string, []byte, error) {
	mirrored, err := m.rewrite(raw)
	if err != nil {
		return nil, nil, err
	}
	header, body, err := tdxtrust.GetWith(ctx, m.inner, mirrored)
	if err != nil {
		return nil, nil, fmt.Errorf("from mirror %s: %w", mirrored, err)
	}
	return header, body, nil
}

func (m mirrorGetter) rewrite(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("cannot mirror collateral URL %q", raw)
	}
	mirrored := *m.base
	mirrored.Path = m.base.Path + "/" + u.Host + u.Path
	mirrored.RawQuery = u.RawQuery
	return mirrored.String(), nil
}

// ParseTDXTCBStatus accepts Intel PCS status names that can appear in a verifier policy.
func ParseTDXTCBStatus(s string) (teetypes.TdxTcbStatus, error) {
	status, err := tdx.ParseTCBStatus(s)
	if err != nil {
		return "", err
	}
	if status == teetypes.TdxRevoked {
		return "", fmt.Errorf("TDX TCB status %s cannot be accepted", status)
	}
	return status, nil
}

type collateralFetch struct {
	ctx   context.Context
	inner tdxtrust.HTTPSGetter

	mu           sync.Mutex
	bodies       map[string][]byte
	lastFetchErr error
}

func verifySiteTDX(ctx context.Context, envelope teetypes.AttestationEvidence, p Params) (*teetypes.VerificationResult, *time.Time, error) {
	if !envelope.Platform.IsTDX() {
		return nil, nil, fmt.Errorf("--tdx-collateral-profile requires TDX evidence, received %q", envelope.Platform)
	}
	if err := requireUpToDateOnly(p.TDXTCBStatuses); err != nil {
		return nil, nil, err
	}
	p.TDXTCBStatuses = []teetypes.TdxTcbStatus{teetypes.TdxUpToDate}
	snapshot, err := openSiteSnapshot(ctx, p.TDXCollateralProfile)
	if err != nil {
		return nil, nil, err
	}
	res, expires, err := verifyTDXStatus(ctx, envelope, p, snapshot, snapshot.Time)
	if err == nil && snapshot.Manifest.ExpiresAt.Before(*expires) {
		expires = &snapshot.Manifest.ExpiresAt
	}
	return res, expires, err
}

func requireUpToDateOnly(statuses []teetypes.TdxTcbStatus) error {
	for _, status := range statuses {
		if status != teetypes.TdxUpToDate {
			return fmt.Errorf("--tdx-collateral-profile requires an UpToDate TCB, cannot accept %s", status)
		}
	}
	return nil
}

func openSiteSnapshot(ctx context.Context, path string) (*sitecollateral.Snapshot, error) {
	snapshot, err := sitecollateral.Open(ctx, path)
	if errors.Is(err, sitecollateral.ErrUnavailable) {
		return nil, &CollateralError{Err: err}
	}
	if err != nil {
		return nil, err
	}
	if snapshot.Time.IsZero() {
		return nil, fmt.Errorf("site selection lacks authenticated verification time")
	}
	return snapshot, nil
}

func provesTDXStatus(res *teetypes.VerificationResult, accepted []teetypes.TdxTcbStatus) bool {
	return res.Platform.IsTDX() && res.TCBStatus != nil && slices.Contains(accepted, res.TCBStatus.TCBStatus)
}

func verifyTDXStatus(
	ctx context.Context,
	envelope teetypes.AttestationEvidence,
	p Params,
	getter tdxtrust.HTTPSGetter,
	at time.Time,
) (*teetypes.VerificationResult, *time.Time, error) {
	if at.IsZero() {
		at = time.Now()
	}
	// Authenticate the quote before looking up its collateral.
	if _, err := verifyEnvelope(ctx, envelope, p, teeverify.Options{TDX: tdx.Options{Now: at}}); err != nil {
		return nil, nil, err
	}
	fetch := &collateralFetch{
		ctx:    ctx,
		inner:  getter,
		bodies: make(map[string][]byte),
	}
	res, err := verifyEnvelope(ctx, envelope, p, teeverify.Options{TDX: tdx.Options{
		GetCollateral:       true,
		CheckRevocations:    true,
		Getter:              fetch,
		Now:                 at,
		AcceptedTCBStatuses: p.TDXTCBStatuses,
	}})
	if err != nil {
		if fetchErr := fetch.failure(); fetchErr != nil {
			if p.TDXCollateralProfile != "" && !errors.Is(fetchErr, sitecollateral.ErrUnavailable) {
				return nil, nil, fetchErr
			}
			return nil, nil, &CollateralError{Err: fetchErr}
		}
		return nil, nil, err
	}
	if !provesTDXStatus(res, p.TDXTCBStatuses) {
		return nil, nil, fmt.Errorf("TDX TCB status not proven to be one of %v", p.TDXTCBStatuses)
	}
	expiresAt, err := fetch.earliestNextUpdate(res.TCBStatus.FMSPC, at)
	if err != nil {
		return nil, nil, err
	}
	return res, expiresAt, nil
}

// The upstream TDX verifier supplies a background context to its getter.
func (f *collateralFetch) Get(url string) (map[string][]string, []byte, error) {
	header, body, err := tdxtrust.GetWith(f.ctx, f.inner, url)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		f.lastFetchErr = fmt.Errorf("fetch Intel PCS collateral %s: %w", url, err)
		return nil, nil, err
	}
	f.lastFetchErr = nil
	if err := checkSignedEnvelope(url, body); err != nil {
		return nil, nil, err
	}
	f.bodies[url] = body
	return header, body, nil
}

// Intel PCS envelopes contain exactly one signed payload and one signature.
func checkSignedEnvelope(url string, body []byte) error {
	var signed string
	switch {
	case url == pcs.QeIdentityURL():
		signed = "enclaveIdentity"
	case strings.HasPrefix(url, pcs.TcbInfoURL("")):
		signed = "tcbInfo"
	default:
		return nil
	}
	var members map[string]json.RawMessage
	strictErrs, err := sigsjson.UnmarshalStrict(body, &members)
	if err != nil || len(strictErrs) != 0 || len(members) != 2 ||
		members[signed] == nil || members["signature"] == nil {
		return fmt.Errorf("response %s from Intel PCS must contain exactly %q and %q once each", url, signed, "signature")
	}
	return nil
}

func (f *collateralFetch) failure() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastFetchErr
}

// Read expiry only from the responses authenticated by this verification.
func (f *collateralFetch) earliestNextUpdate(fmspc string, at time.Time) (*time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var tcbInfo pcs.TdxTcbInfo
	tcbURL := pcs.TcbInfoURL(fmspc)
	if err := json.Unmarshal(f.bodies[tcbURL], &tcbInfo); err != nil {
		return nil, fmt.Errorf("read TDX TCB info expiry: %w", err)
	}
	var qeIdentity pcs.QeIdentity
	if err := json.Unmarshal(f.bodies[pcs.QeIdentityURL()], &qeIdentity); err != nil {
		return nil, fmt.Errorf("read TDX QE identity expiry: %w", err)
	}
	if tcbInfo.TcbInfo.IssueDate.After(at) {
		return nil, fmt.Errorf("TDX TCB info for %s is not yet valid", fmspc)
	}
	if qeIdentity.EnclaveIdentity.IssueDate.After(at) {
		return nil, fmt.Errorf("TDX QE identity is not yet valid")
	}
	next := tcbInfo.TcbInfo.NextUpdate
	if qe := qeIdentity.EnclaveIdentity.NextUpdate; qe.Before(next) {
		next = qe
	}
	crls := 0
	for url, body := range f.bodies {
		if url == tcbURL || url == pcs.QeIdentityURL() {
			continue
		}
		crl, err := x509.ParseRevocationList(body)
		if err != nil {
			return nil, fmt.Errorf("read TDX CRL expiry: %w", err)
		}
		if crl.ThisUpdate.After(at) {
			return nil, fmt.Errorf("TDX CRL %s is not yet valid", url)
		}
		if crl.NextUpdate.Before(next) {
			next = crl.NextUpdate
		}
		crls++
	}
	if crls != 2 {
		return nil, fmt.Errorf("TDX collateral carries %d CRLs, want PCK and root CRLs", crls)
	}
	if next.IsZero() {
		return nil, fmt.Errorf("TDX collateral carries no nextUpdate")
	}
	return &next, nil
}
