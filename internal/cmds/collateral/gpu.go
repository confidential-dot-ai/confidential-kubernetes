package collateral

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

const (
	defaultGPUTool      = "attestation-site-collateral"
	gpuToolEnv          = "C8S_GPU_TOOL"
	maxGPUEvidenceBytes = 10 << 20
	maxToolStdoutBytes  = 2 << 20
	maxToolStderrBytes  = 64 << 10
	gpuRecordTimeout    = 2 * time.Minute
	gpuCheckTimeout     = 1 * time.Minute
	gpuToolWaitDelay    = 5 * time.Second
)

// EnrolledGPUEvidence holds a validated bare TDX + NVIDIA GPU /attest response.
type EnrolledGPUEvidence struct{ raw []byte }

type enrolledEvidenceEnvelope struct {
	Platform  string          `json:"platform"`
	Evidence  json.RawMessage `json:"evidence"`
	NvidiaGPU json.RawMessage `json:"nvidia_gpu"`
}

type enrolledTDXEvidence struct {
	Quote      string  `json:"quote"`
	CCEventlog *string `json:"cc_eventlog,omitempty"`
}

// GPUTool invokes an external attestation-site-collateral executable.
type GPUTool struct {
	path          string
	recordTimeout time.Duration
	checkTimeout  time.Duration
}

type gpuRecordOutput struct {
	Objects []generation.Object `json:"objects"`
	UEIDs   []string            `json:"ueids"`
}

type gpuCheckOutput struct {
	UEIDs []string `json:"ueids"`
}

// ReadRegularFile reads path as a regular file up to maxBytes, using
// O_NONBLOCK so a FIFO cannot block on open.
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := readutil.ReadAll(f, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

// ReadEnrolledGPUEvidence validates a bare TDX + NVIDIA GPU /attest JSON
// response and requires its TDX quote to match expectedQuote byte for byte.
func ReadEnrolledGPUEvidence(path string, expectedQuote []byte) (EnrolledGPUEvidence, error) {
	raw, err := ReadRegularFile(path, maxGPUEvidenceBytes)
	if err != nil {
		return EnrolledGPUEvidence{}, err
	}
	var env enrolledEvidenceEnvelope
	if err := unmarshalStrictJSON(raw, &env); err != nil {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s: %w", path, err)
	}
	if env.Platform != "tdx" {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s platform is %q, expected tdx", path, env.Platform)
	}
	if trimmed := bytes.TrimSpace(env.NvidiaGPU); len(trimmed) == 0 || trimmed[0] != '{' {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s carries no nvidia_gpu bundle", path)
	}
	var tdx enrolledTDXEvidence
	if err := unmarshalStrictJSON(env.Evidence, &tdx); err != nil {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s TDX payload: %w", path, err)
	}
	// StdEncoding.Strict still ignores CR/LF, which Rust's base64 refuses.
	if tdx.Quote == "" || strings.ContainsAny(tdx.Quote, "\r\n") {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s has an invalid base64 TDX quote", path)
	}
	quoteBytes, err := base64.StdEncoding.Strict().DecodeString(tdx.Quote)
	if err != nil {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s TDX quote base64: %w", path, err)
	}
	if !bytes.Equal(quoteBytes, expectedQuote) {
		return EnrolledGPUEvidence{}, fmt.Errorf("enrolled GPU evidence %s TDX quote does not match the enrolled quote file", path)
	}
	return EnrolledGPUEvidence{raw: raw}, nil
}

// ResolveGPUTool locates attestation-site-collateral from flagValue,
// C8S_GPU_TOOL, or PATH.
func ResolveGPUTool(flagValue string) (GPUTool, error) {
	candidate := flagValue
	if candidate == "" {
		if envVal, set := os.LookupEnv(gpuToolEnv); set {
			if strings.TrimSpace(envVal) == "" {
				return GPUTool{}, fmt.Errorf("%s is set but empty", gpuToolEnv)
			}
			candidate = envVal
		} else {
			candidate = defaultGPUTool
		}
	}
	resolved, err := exec.LookPath(candidate)
	if err != nil {
		return GPUTool{}, fmt.Errorf("resolve GPU collateral tool %q (set --gpu-tool or %s): %w", candidate, gpuToolEnv, err)
	}
	abs, err := filepath.Abs(resolved)
	if err != nil {
		return GPUTool{}, err
	}
	return GPUTool{path: abs, recordTimeout: gpuRecordTimeout, checkTimeout: gpuCheckTimeout}, nil
}

// Record runs `attestation-site-collateral record` and validates every
// returned NVIDIA object and GPU UEID.
func (t GPUTool) Record(ctx context.Context, evidence EnrolledGPUEvidence) ([]generation.Object, []string, error) {
	if len(evidence.raw) == 0 {
		return nil, nil, errors.New("enrolled GPU evidence is empty")
	}
	dir, cleanup, err := makePrivateTempDir()
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()

	evPath := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(evPath, evidence.raw, 0o600); err != nil {
		return nil, nil, err
	}
	stdout, err := t.run(ctx, t.recordTimeout, "record", "--", evPath)
	if err != nil {
		return nil, nil, fmt.Errorf("record NVIDIA GPU objects: %w", err)
	}
	var out gpuRecordOutput
	if err := unmarshalStrictJSON(stdout, &out); err != nil {
		return nil, nil, fmt.Errorf("decode GPU tool record output: %w", err)
	}
	if len(out.Objects) == 0 {
		return nil, nil, errors.New("GPU tool recorded no NVIDIA objects")
	}
	seen := make(map[string]bool, len(out.Objects))
	objects := make([]generation.Object, 0, len(out.Objects))
	for _, rawObj := range out.Objects {
		obj, err := generation.NewNVIDIAObject(rawObj.URL, rawObj.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("GPU tool returned invalid object: %w", err)
		}
		if rawObj.IssuerChain != "" {
			return nil, nil, fmt.Errorf("GPU tool returned issuer_chain on %q", rawObj.URL)
		}
		if seen[obj.URL] {
			return nil, nil, fmt.Errorf("GPU tool returned duplicate object %s", obj.URL)
		}
		seen[obj.URL] = true
		objects = append(objects, obj)
	}
	slices.SortFunc(objects, func(a, b generation.Object) int { return strings.Compare(a.URL, b.URL) })
	ueids, err := validateUEIDs(out.UEIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("GPU tool record output: %w", err)
	}
	return objects, ueids, nil
}

// Check runs `attestation-site-collateral check` against generationBytes and
// returns the sorted GPU UEIDs reported on pass.
func (t GPUTool) Check(ctx context.Context, generationBytes []byte, evidence EnrolledGPUEvidence) ([]string, error) {
	if len(evidence.raw) == 0 {
		return nil, errors.New("enrolled GPU evidence is empty")
	}
	dir, cleanup, err := makePrivateTempDir()
	if err != nil {
		return nil, err
	}
	defer cleanup()

	genPath := filepath.Join(dir, "generation.json")
	if err := os.WriteFile(genPath, generationBytes, 0o600); err != nil {
		return nil, err
	}
	evPath := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(evPath, evidence.raw, 0o600); err != nil {
		return nil, err
	}
	stdout, err := t.run(ctx, t.checkTimeout, "check", "--", genPath, evPath)
	if err != nil {
		return nil, fmt.Errorf("verify generation with GPU tool: %w", err)
	}
	var out gpuCheckOutput
	if err := unmarshalStrictJSON(stdout, &out); err != nil {
		return nil, fmt.Errorf("decode GPU tool check output: %w", err)
	}
	ueids, err := validateUEIDs(out.UEIDs)
	if err != nil {
		return nil, fmt.Errorf("GPU tool check output: %w", err)
	}
	return ueids, nil
}

// ReportGPUs prints one enrolled GPU line per UEID in order.
func ReportGPUs(w io.Writer, ueids []string) error {
	for _, id := range ueids {
		if _, err := fmt.Fprintf(w, "enrolled GPU %s\n", id); err != nil {
			return err
		}
	}
	return nil
}

func (t GPUTool) run(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	if t.path == "" || timeout <= 0 {
		return nil, errors.New("GPU tool is not configured")
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, t.path, args...)
	cmd.WaitDelay = gpuToolWaitDelay
	cmd.Env = sanitizedToolEnv()
	stdout := &cappedBuffer{max: maxToolStdoutBytes}
	stderr := &cappedBuffer{max: maxToolStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if ctxErr := runCtx.Err(); ctxErr != nil {
			if msg != "" {
				return nil, fmt.Errorf("%w (%v): %s", ctxErr, err, msg)
			}
			return nil, fmt.Errorf("%w (%v)", ctxErr, err)
		}
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	if stdout.overflow {
		return nil, fmt.Errorf("GPU tool stdout exceeded %d bytes", maxToolStdoutBytes)
	}
	return stdout.buf.Bytes(), nil
}

type cappedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if remain := c.max - c.buf.Len(); remain <= 0 {
		c.overflow = c.overflow || len(p) > 0
	} else if len(p) <= remain {
		c.buf.Write(p)
	} else {
		c.buf.Write(p[:remain])
		c.overflow = true
	}
	return len(p), nil
}

func makePrivateTempDir() (string, func(), error) {
	dir, err := os.MkdirTemp("", "c8s-gpu-*")
	if err != nil {
		return "", nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(abs) }
	if err := os.Chmod(abs, 0o700); err != nil {
		cleanup()
		return "", nil, err
	}
	return abs, cleanup, nil
}

func sanitizedToolEnv() []string {
	// Non-nil slice ensures exec.Cmd never falls back to inheriting os.Environ().
	kept := []string{}
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "ld_preload", "ld_audit", "dyld_insert_libraries", "http_proxy", "https_proxy", "all_proxy":
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

func unmarshalStrictJSON(data []byte, out any) error {
	if err := strictjson.Validate(data); err != nil {
		return err
	}
	unknownOrMiscased, err := sigsjson.UnmarshalStrict(data, out)
	return errors.Join(append(unknownOrMiscased, err)...)
}

func validateUEIDs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("no GPU UEIDs reported")
	}
	ueids := make([]string, 0, len(raw))
	for _, id := range raw {
		if id == "" || !isASCIIGraphic(id) {
			return nil, fmt.Errorf("invalid GPU UEID %q", id)
		}
		ueids = append(ueids, id)
	}
	slices.Sort(ueids)
	ueids = slices.Compact(ueids)
	if len(ueids) != len(raw) {
		return nil, errors.New("duplicate GPU UEIDs reported")
	}
	return ueids, nil
}

func isASCIIGraphic(s string) bool {
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
