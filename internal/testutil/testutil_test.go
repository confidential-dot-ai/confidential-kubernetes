package testutil

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

func TestApproveMeasurement(t *testing.T) {
	good := bytes.Repeat([]byte{0x42}, armtls.SNPMeasurementSize)
	other := bytes.Repeat([]byte{0x01}, armtls.SNPMeasurementSize)
	verify := ApproveMeasurement(good)

	res, err := verify.Verify(context.Background(), "sev-snp", nil, localverify.Params{Measurements: [][]byte{good}})
	if err != nil || !res.SignatureValid || res.Platform != teetypes.NormalizePlatform("sev-snp") {
		t.Fatalf("matching measurement = %+v, %v", res, err)
	}
	if _, err := verify.Verify(context.Background(), "sev-snp", nil, localverify.Params{Measurements: [][]byte{other}}); !errors.Is(err, localverify.ErrMeasurementNotAllowed) {
		t.Fatalf("mismatched measurement err = %v, want ErrMeasurementNotAllowed", err)
	}
}

func TestNewARMTLSServerWithAttestationAndRouterWithHandler(t *testing.T) {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	att := &armtls.Attestation{Family: armtls.TEETypeSEVSNP, Report: make([]byte, armtls.SNPReportSize)}
	attested := NewARMTLSServerWithAttestation(t, att, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	resp, err := client.Get(attested.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("missing peer certificate")
	}
	if _, err := armtls.ExtractAttestation(resp.TLS.PeerCertificates[0]); err != nil {
		t.Fatalf("peer cert missing armTLS extension: %v", err)
	}

	leaf := certtest.NewSelfSignedLeaf(t, certtest.LeafSpec{CommonName: "router"})
	challenge := []byte("chal")
	router := StartTLSServer(t, leaf.TLS(), NewRouterHandler(t, leaf.DER, challenge, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("proxied"))
	})))
	discResp, err := client.Get(router.URL + "/v1/discovery")
	if err != nil {
		t.Fatal(err)
	}
	defer discResp.Body.Close()
	var doc types.DiscoveryDocument
	if err := json.NewDecoder(discResp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.PublicTLS.Mode != types.FrontDoorModeTA {
		t.Fatalf("mode = %q, want ta", doc.PublicTLS.Mode)
	}
	discCert, gotRD, err := armtls.AttestedCertFromDiscovery(&doc)
	if err != nil {
		t.Fatalf("AttestedCertFromDiscovery: %v", err)
	}
	if len(discResp.TLS.PeerCertificates) == 0 || !bytes.Equal(discCert.Raw, discResp.TLS.PeerCertificates[0].Raw) {
		t.Fatal("discovery certificate does not match TLS peer")
	}
	wantRD, err := armtls.ReportDataForKey(leaf.Cert.PublicKey, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if gotRD != wantRD {
		t.Fatalf("report data = %x, want %x", gotRD, wantRD)
	}
	extraResp, err := client.Get(router.URL + "/extra")
	if err != nil {
		t.Fatal(err)
	}
	defer extraResp.Body.Close()
	body, err := io.ReadAll(extraResp.Body)
	if err != nil || string(body) != "proxied" {
		t.Fatalf("extra route = %q, %v", body, err)
	}

	ca := MeshCA(t, "test-ca")
	bundlePath := WritePEMCerts(t, "mesh-ca.pem", ca)
	got, err := os.ReadFile(bundlePath)
	if err != nil || !bytes.Equal(got, PEMCerts(ca)) {
		t.Fatalf("WritePEMCerts mismatch: %v", err)
	}
}
