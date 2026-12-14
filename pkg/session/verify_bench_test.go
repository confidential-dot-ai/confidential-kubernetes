package session

import (
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	tdxverify "github.com/google/go-tdx-guest/verify"

	attestationtdx "github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// A verdict on real evidence against documents the engine already holds:
// what a verifier pays for each guest after its first.
func BenchmarkVerifyTDXWithKeptCollateral(b *testing.B) {
	env, reportData := fixture(b)
	k := keptCollateral(b)
	engine := k.engineAt(k.newest.Add(10*time.Minute), k.intel(true), false)
	ctx := lenient()
	if _, err := engine.VerifyEvidence(ctx, env, reportData); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := engine.VerifyEvidence(ctx, env, reportData); err != nil {
			b.Fatal(err)
		}
	}
}

// benchEvidence names a directory of TDX evidence for the benchmarks below
// to run over, a file a quote, as a burst's binder keeps it (warmstart
// --keep-evidence). Without it they run over the fixture's one quote.
const benchEvidence = "C8S_BENCH_EVIDENCE"

// benchQuote is one quote of those: its bytes, the report data it binds, and
// the certificate chain it brings.
type benchQuote struct {
	raw, reportData []byte
	chain           *tdxverify.PCKCertificateChain
}

func benchQuotes(b *testing.B) ([]benchQuote, *x509.CertPool) {
	b.Helper()
	var envelopes []teetypes.AttestationEvidence
	if dir := os.Getenv(benchEvidence); dir != "" {
		files, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil || len(files) == 0 {
			b.Fatalf("%s names %s, which holds no evidence (%v)", benchEvidence, dir, err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				b.Fatal(err)
			}
			var env teetypes.AttestationEvidence
			if err := json.Unmarshal(data, &env); err != nil {
				b.Fatalf("%s: %v", file, err)
			}
			envelopes = append(envelopes, env)
		}
	} else {
		env, _ := fixture(b)
		envelopes = append(envelopes, env)
	}
	quotes := make([]benchQuote, 0, len(envelopes))
	for _, env := range envelopes {
		quote, raw, err := parseTDQuote(env.Evidence)
		if err != nil {
			b.Fatal(err)
		}
		chain, err := tdxverify.ExtractChainFromQuote(quote)
		if err != nil {
			b.Fatal(err)
		}
		quotes = append(quotes, benchQuote{raw: raw, reportData: quote.GetTdQuoteBody().GetReportData(), chain: chain})
	}
	roots, err := intelRoots()
	if err != nil {
		b.Fatal(err)
	}
	return quotes, roots
}

// The attestation library's own pass over a quote, which is given none of
// the vendor's documents: the quote's signature, the certificate chain it
// brings and the quoting enclave's report. An engine pays it for every quote,
// since nothing remembers it.
func BenchmarkTDXFirstPass(b *testing.B) {
	quotes, roots := benchQuotes(b)
	now := time.Now()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		q := quotes[i%len(quotes)]
		params := teetypes.VerifyParams{ExpectedReportData: q.reportData}
		if _, err := attestationtdx.VerifyQuoteBytes(q.raw, params, teetypes.PlatformTDX, attestationtdx.Options{TrustedRoots: roots, Now: now}); err != nil {
			b.Fatal(err)
		}
	}
}

// What that pass spends on the chain, as go-tdx-guest's
// verifyPCKCertificationChain checks one without the vendor's documents:
// each certificate's signature under its issuer, the root's under itself,
// and then the path crypto/x509 builds from the PCK certificate to the
// root. Every quote of a platform brings the same chain.
func BenchmarkTDXQuoteChain(b *testing.B) {
	quotes, roots := benchQuotes(b)
	now := time.Now()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		chain := quotes[i%len(quotes)].chain
		root, intermediate, pck := chain.RootCertificate, chain.IntermediateCertificate, chain.PCKCertificate
		for _, signed := range [][2]*x509.Certificate{{root, root}, {intermediate, root}, {pck, intermediate}} {
			if err := signed[0].CheckSignatureFrom(signed[1]); err != nil {
				b.Fatal(err)
			}
		}
		intermediates := x509.NewCertPool()
		intermediates.AddCert(intermediate)
		if _, err := pck.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
			b.Fatal(err)
		}
	}
}

// Reading that chain's three certificates out of a quote, which the pass
// does before it checks them.
func BenchmarkTDXQuoteChainParse(b *testing.B) {
	quotes, _ := benchQuotes(b)
	parsed := make([]any, len(quotes))
	for i, q := range quotes {
		quote, err := parseVerifiedTDQuote(q.raw)
		if err != nil {
			b.Fatal(err)
		}
		parsed[i] = quote
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if _, err := tdxverify.ExtractChainFromQuote(parsed[i%len(parsed)]); err != nil {
			b.Fatal(err)
		}
	}
}
