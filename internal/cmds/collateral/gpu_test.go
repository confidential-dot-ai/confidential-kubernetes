package collateral

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

const (
	testRIMURL    = "https://rim.attestation.nvidia.com/v1/rim/NV_GPU_CC_DRIVER_GB110_595.71.05"
	testStatusURL = "https://ocsp.ndis.nvidia.com#cert-id=09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9"
)

func writeEnrolledGPUJSON(t *testing.T, dir string, quote []byte) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"platform":   "tdx",
		"evidence":   map[string]any{"quote": base64.StdEncoding.EncodeToString(quote)},
		"nvidia_gpu": map[string]any{"devices": []any{map[string]any{"arch": "BLACKWELL"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "attest.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFakeGPUTool(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-gpu-tool")
	if err := os.WriteFile(path, []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadRegularFileAndEnrolledGPUEvidence(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularFile(fifo, 1024); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("FIFO read = %v", err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRegularFile(big, 32); err != nil || len(got) != 32 {
		t.Fatalf("exact-cap read = %d, %v", len(got), err)
	}
	if _, err := ReadRegularFile(big, 16); !errors.Is(err, readutil.ErrTooLarge) {
		t.Fatalf("oversized read = %v, want ErrTooLarge", err)
	}
	if _, err := ReadRegularFile(big, -1); err == nil || errors.Is(err, readutil.ErrTooLarge) {
		t.Fatalf("negative limit = %v", err)
	}

	quote := []byte{0x01}
	evPath := writeEnrolledGPUJSON(t, dir, quote)
	if got, err := ReadEnrolledGPUEvidence(evPath, quote); err != nil || len(got.raw) == 0 {
		t.Fatalf("valid enrolled evidence refused: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(quote)
	for name, body := range map[string]string{
		"quote mismatch":   `{"platform":"tdx","evidence":{"quote":"Ag=="},"nvidia_gpu":{}}`,
		"non-tdx":          `{"platform":"snp","evidence":{"quote":"` + b64 + `"},"nvidia_gpu":{}}`,
		"collateral":       `{"platform":"tdx","evidence":{"quote":"` + b64 + `"},"nvidia_gpu":{},"collateral":[]}`,
		"no gpu":           `{"platform":"tdx","evidence":{"quote":"` + b64 + `"}}`,
		"null gpu":         `{"platform":"tdx","evidence":{"quote":"` + b64 + `"},"nvidia_gpu":null}`,
		"crlf quote":       `{"platform":"tdx","evidence":{"quote":"` + b64 + `\n"},"nvidia_gpu":{}}`,
		"non-strict b64":   `{"platform":"tdx","evidence":{"quote":"AR=="},"nvidia_gpu":{}}`,
		"unknown ev field": `{"platform":"tdx","evidence":{"quote":"` + b64 + `","x":1},"nvidia_gpu":{}}`,
		"duplicate key":    `{"platform":"tdx","evidence":{"quote":"` + b64 + `"},"nvidia_gpu":{"a":1,"a":2}}`,
	} {
		path := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadEnrolledGPUEvidence(path, quote); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestResolveGPUToolAndReportGPUs(t *testing.T) {
	toolDir := t.TempDir()
	pathBin := filepath.Join(toolDir, defaultGPUTool)
	if err := os.WriteFile(pathBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", toolDir)
	t.Setenv(gpuToolEnv, "")
	os.Unsetenv(gpuToolEnv)
	got, err := ResolveGPUTool("")
	if err != nil || got.path != pathBin {
		t.Fatalf("PATH lookup = %+v, %v", got, err)
	}
	t.Setenv(gpuToolEnv, pathBin)
	if got, err := ResolveGPUTool(""); err != nil || got.path != pathBin {
		t.Fatalf("env lookup = %+v, %v", got, err)
	}
	t.Setenv(gpuToolEnv, "   ")
	if _, err := ResolveGPUTool(""); err == nil || !strings.Contains(err.Error(), "set but empty") {
		t.Fatalf("empty %s = %v", gpuToolEnv, err)
	}
	if _, err := ResolveGPUTool("/no/such/tool"); err == nil {
		t.Fatal("missing tool accepted")
	}

	var out bytes.Buffer
	if err := ReportGPUs(&out, []string{"100", "200"}); err != nil {
		t.Fatal(err)
	}
	if want := "enrolled GPU 100\nenrolled GPU 200\n"; out.String() != want {
		t.Fatalf("ReportGPUs = %q, want %q", out.String(), want)
	}
}

func TestGPUToolRecordCheckAndFailureModes(t *testing.T) {
	quote := []byte("sample-tdx-quote-bytes")
	ev, err := ReadEnrolledGPUEvidence(writeEnrolledGPUJSON(t, t.TempDir(), quote), quote)
	if err != nil {
		t.Fatal(err)
	}
	capturedGen := filepath.Join(t.TempDir(), "captured.json")
	// Emit RIM before status so Record must sort them (ocsp < rim).
	toolPath := writeFakeGPUTool(t, `
		for v in LD_PRELOAD LD_AUDIT DYLD_INSERT_LIBRARIES HTTP_PROXY http_proxy HTTPS_PROXY ALL_PROXY; do
			if [[ -n "${!v:-}" ]]; then echo "leaked $v" >&2; exit 9; fi
		done
		[[ "$2" == "--" && "$3" = /* ]]
		if [[ "$1" == "record" ]]; then
			echo '{"objects":[{"url":"`+testRIMURL+`","body":"e30="},{"url":"`+testStatusURL+`","body":"MAM="}],"ueids":["200","100"]}'
		else
			[[ "$4" = /* ]]
			cp "$3" "`+capturedGen+`"
			echo '{"ueids":["200","100"]}'
		fi
	`)
	for _, k := range []string{"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(k, "blocked")
	}

	tool, err := ResolveGPUTool(toolPath)
	if err != nil {
		t.Fatal(err)
	}
	objects, ueids, err := tool.Record(t.Context(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 2 || objects[0].URL != testStatusURL || objects[1].URL != testRIMURL {
		t.Fatalf("objects = %+v, want sorted [status, rim]", objects)
	}
	if !slices.Equal(ueids, []string{"100", "200"}) {
		t.Fatalf("ueids = %v, want [100 200]", ueids)
	}
	genBytes := []byte(`{"prepared_at":"2026-12-01T00:00:00Z","objects":[]}`)
	checkedUEIDs, err := tool.Check(t.Context(), genBytes, ev)
	if err != nil || !slices.Equal(checkedUEIDs, []string{"100", "200"}) {
		t.Fatalf("Check = %v, %v", checkedUEIDs, err)
	}
	if gotGen, err := os.ReadFile(capturedGen); err != nil || !bytes.Equal(gotGen, genBytes) {
		t.Fatalf("staged generation mismatch: %q, %v", gotGen, err)
	}

	// Zero-value guards, timeout propagation (with and without stderr), cappedBuffer, and UEID bounds.
	if _, _, err := (GPUTool{}).Record(t.Context(), ev); err == nil {
		t.Fatal("zero GPUTool accepted")
	}
	if _, err := (GPUTool{path: toolPath}).Check(t.Context(), genBytes, ev); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("zero timeout = %v", err)
	}
	if _, err := tool.Check(t.Context(), genBytes, EnrolledGPUEvidence{}); err == nil {
		t.Fatal("empty evidence accepted")
	}
	slow, err := ResolveGPUTool(writeFakeGPUTool(t, `exec sleep 5`))
	if err != nil {
		t.Fatal(err)
	}
	slow.checkTimeout = 50 * time.Millisecond
	if _, err := slow.Check(t.Context(), genBytes, ev); !errors.Is(err, context.DeadlineExceeded) || strings.HasSuffix(err.Error(), ": ") {
		t.Fatalf("silent timeout err = %v", err)
	}
	slowLoud, err := ResolveGPUTool(writeFakeGPUTool(t, `echo stuck >&2; exec sleep 5`))
	if err != nil {
		t.Fatal(err)
	}
	slowLoud.checkTimeout = 50 * time.Millisecond
	if _, err := slowLoud.Check(t.Context(), genBytes, ev); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "stuck") {
		t.Fatalf("stderr timeout err = %v", err)
	}
	var cb cappedBuffer
	cb.max = 4
	_, _ = cb.Write([]byte("ab"))
	_, _ = cb.Write([]byte("cd"))
	if cb.overflow || cb.buf.String() != "abcd" {
		t.Fatalf("exact cappedBuffer = %q overflow=%v", cb.buf.String(), cb.overflow)
	}
	_, _ = cb.Write([]byte("e"))
	if !cb.overflow || cb.buf.String() != "abcd" {
		t.Fatalf("overflow cappedBuffer = %q overflow=%v", cb.buf.String(), cb.overflow)
	}
	var cbPartial cappedBuffer
	cbPartial.max = 3
	_, _ = cbPartial.Write([]byte("abcd"))
	if !cbPartial.overflow || cbPartial.buf.String() != "abc" {
		t.Fatalf("partial cappedBuffer = %q overflow=%v", cbPartial.buf.String(), cbPartial.overflow)
	}
	if got, err := validateUEIDs([]string{"~", "!"}); err != nil || !slices.Equal(got, []string{"!", "~"}) {
		t.Fatalf("boundary ASCII graphic UEIDs = %v, %v", got, err)
	}
	if _, err := validateUEIDs([]string{"\x7f"}); err == nil {
		t.Fatal("DEL accepted as UEID")
	}

	for name, tc := range map[string]struct{ script, want string }{
		"non-zero exit": {`echo boom >&2; exit 1`, "boom"},
		"empty objects": {`echo '{"objects":[],"ueids":["100"]}'`, "no NVIDIA objects"},
		"intel url":     {`echo '{"objects":[{"url":"https://certificates.trustedservices.intel.com/IntelSGXRootCA.der","body":"AQ=="}],"ueids":["100"]}'`, "invalid object"},
		"issuer chain":  {`echo '{"objects":[{"url":"` + testRIMURL + `","body":"AQ==","issuer_chain":"PEM"}],"ueids":["100"]}'`, "issuer_chain"},
		"duplicate url": {`echo '{"objects":[{"url":"` + testRIMURL + `","body":"AQ=="},{"url":"` + testRIMURL + `","body":"Ag=="}],"ueids":["100"]}'`, "duplicate object"},
		"duplicate id":  {`echo '{"objects":[{"url":"` + testRIMURL + `","body":"AQ=="}],"ueids":["100","100"]}'`, "duplicate GPU UEIDs"},
		"bad ueid":      {`echo '{"objects":[{"url":"` + testRIMURL + `","body":"AQ=="}],"ueids":["bad id"]}'`, "invalid GPU UEID"},
	} {
		bad, err := ResolveGPUTool(writeFakeGPUTool(t, tc.script))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := bad.Record(t.Context(), ev); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Record %s = %v, want substring %q", name, err, tc.want)
		}
	}
	badCheck, err := ResolveGPUTool(writeFakeGPUTool(t, `echo '{"ueids":[]}'`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badCheck.Check(t.Context(), genBytes, ev); err == nil || !strings.Contains(err.Error(), "no GPU UEIDs") {
		t.Fatalf("Check empty ueids = %v", err)
	}
}
