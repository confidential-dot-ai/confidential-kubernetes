package helmchart

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

// staticTestDataDir is the committed internal/testdata directory.
var staticTestDataDir = testutil.RepoPath("internal", "testdata")

type cachedHelmRender struct {
	once sync.Once
	out  string
	err  error
}

// helmTemplateCache memoizes immutable helm template renders across parallel tests.
type helmTemplateCache struct {
	mu      sync.Mutex
	entries map[string]*cachedHelmRender
}

func (c *helmTemplateCache) render(key string, fn func() (string, error)) (string, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*cachedHelmRender)
	}
	entry, ok := c.entries[key]
	if !ok {
		entry = &cachedHelmRender{}
		c.entries[key] = entry
	}
	c.mu.Unlock()

	entry.once.Do(func() {
		entry.out, entry.err = fn()
	})
	return entry.out, entry.err
}

var sharedHelmCache helmTemplateCache

// runHelmTemplate executes helm with cmdArgs, memoizing renders whose chart
// directory and file arguments are all committed repository paths.
func runHelmTemplate(chartDir string, cmdArgs []string) (string, error) {
	run := func() (string, error) {
		out, err := helmOutput(exec.Command("helm", cmdArgs...))
		return string(out), err
	}
	if !isCacheableHelmTemplate(chartDir, cmdArgs) {
		return run()
	}
	return sharedHelmCache.render(strings.Join(cmdArgs, "\x00"), run)
}

func isCacheableHelmTemplate(chartDir string, cmdArgs []string) bool {
	if !isStaticChartDir(chartDir) {
		return false
	}
	if len(cmdArgs) < 3 || cmdArgs[0] != "template" || cmdArgs[2] != chartDir {
		return false
	}
	return areCacheableHelmArgs(cmdArgs[3:])
}

func isStaticChartDir(dir string) bool {
	return dir == cloudChartDir || dir == workerChart || dir == controlPlaneChartDir
}

// nonCacheableHelmFlags read external files or run external binaries that may vary across tests.
var nonCacheableHelmFlags = map[string]bool{
	"--ca-file":           true,
	"--cert-file":         true,
	"--key-file":          true,
	"--keyring":           true,
	"--kube-ca-file":      true,
	"--kubeconfig":        true,
	"--output-dir":        true,
	"--post-renderer":     true,
	"--registry-config":   true,
	"--repository-cache":  true,
	"--repository-config": true,
}

func areCacheableHelmArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		switch {
		case arg == "-f" || arg == "--values":
			if i+1 >= len(args) || !isStaticRepoPath(args[i+1]) {
				return false
			}
			i++
		case strings.HasPrefix(arg, "-f="):
			if !isStaticRepoPath(strings.TrimPrefix(arg, "-f=")) {
				return false
			}
		case strings.HasPrefix(arg, "-f") && len(arg) > 2:
			if !isStaticRepoPath(strings.TrimPrefix(arg, "-f")) {
				return false
			}
		case strings.HasPrefix(arg, "--values="):
			if !isStaticRepoPath(strings.TrimPrefix(arg, "--values=")) {
				return false
			}
		case arg == "--set-file":
			if i+1 >= len(args) || !isStaticSetFileArg(args[i+1]) {
				return false
			}
			i++
		case strings.HasPrefix(arg, "--set-file="):
			if !isStaticSetFileArg(strings.TrimPrefix(arg, "--set-file=")) {
				return false
			}
		default:
			flag, _, _ := strings.Cut(arg, "=")
			if nonCacheableHelmFlags[flag] {
				return false
			}
		}
	}
	return true
}

func isStaticSetFileArg(val string) bool {
	if val == "" || strings.Contains(val, `\`) {
		return false
	}
	for entry := range strings.SplitSeq(val, ",") {
		_, path, ok := strings.Cut(entry, "=")
		if !ok || !isStaticRepoPath(path) {
			return false
		}
	}
	return true
}

func isStaticRepoPath(path string) bool {
	if path == "" || path == "-" {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	return isPathWithin(abs, chartsDir) || isPathWithin(abs, staticTestDataDir)
}

func isPathWithin(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func TestHelmTemplateCacheDeduplicatesConcurrentAndFailedRenders(t *testing.T) {
	t.Parallel()
	var cache helmTemplateCache
	var calls atomic.Int32
	start := make(chan struct{})

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	outs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := cache.render("same-key", func() (string, error) {
				calls.Add(1)
				return "rendered", nil
			})
			outs <- out
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(outs)
	close(errs)

	if got := calls.Load(); got != 1 {
		t.Fatalf("render calls = %d, want 1", got)
	}
	for out := range outs {
		if out != "rendered" {
			t.Fatalf("out = %q, want %q", out, "rendered")
		}
	}
	for err := range errs {
		if err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	}

	wantErr := errors.New("helm failed")
	var failCalls atomic.Int32
	for range 3 {
		out, err := cache.render("fail-key", func() (string, error) {
			failCalls.Add(1)
			return "stderr diagnostics", wantErr
		})
		if out != "stderr diagnostics" || !errors.Is(err, wantErr) {
			t.Fatalf("cached failure = (%q, %v), want (%q, %v)", out, err, "stderr diagnostics", wantErr)
		}
	}
	if got := failCalls.Load(); got != 1 {
		t.Fatalf("failed render calls = %d, want 1", got)
	}
}

func TestIsCacheableHelmTemplate(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	tempFile := filepath.Join(tempDir, "values.yaml")
	stockValues := filepath.Join(cloudChartDir, "values-aks-snp.yaml")
	taPin := baseTAPin(t)

	for _, tc := range []struct {
		name     string
		chartDir string
		args     []string
		want     bool
	}{
		{
			name:     "cloud chart with static stock values and ta pin",
			chartDir: cloudChartDir,
			args:     []string{"template", "c8s", cloudChartDir, "-f", stockValues, "--set-file", "ta.measurementsConfig=" + taPin},
			want:     true,
		},
		{
			name:     "worker chart with static stock file",
			chartDir: workerChart,
			args:     []string{"template", "c8s", workerChart, "-f", workerChart + "/values-sev-snp.yaml"},
			want:     true,
		},
		{
			name:     "control plane chart",
			chartDir: controlPlaneChartDir,
			args:     []string{"template", "c8s", controlPlaneChartDir, "--set", "webhook.extraExcluded={a}"},
			want:     true,
		},
		{
			name:     "temp chart dir is not cached",
			chartDir: tempDir,
			args:     []string{"template", "c8s", tempDir},
			want:     false,
		},
		{
			name:     "temp values file with -f is not cached",
			chartDir: cloudChartDir,
			args:     []string{"template", "c8s", cloudChartDir, "-f", tempFile},
			want:     false,
		},
		{
			name:     "temp values file with --values= is not cached",
			chartDir: cloudChartDir,
			args:     []string{"template", "c8s", cloudChartDir, "--values=" + tempFile},
			want:     false,
		},
		{
			name:     "temp file with --set-file is not cached",
			chartDir: cloudChartDir,
			args:     []string{"template", "c8s", cloudChartDir, "--set-file", "ta.operatorKeys=" + tempFile},
			want:     false,
		},
		{
			name:     "mixed static and temp --set-file is not cached",
			chartDir: cloudChartDir,
			args:     []string{"template", "c8s", cloudChartDir, "--set-file=" + "a=" + taPin + ",b=" + tempFile},
			want:     false,
		},
		{
			name:     "post-renderer is not cached",
			chartDir: cloudChartDir,
			args:     []string{"template", "c8s", cloudChartDir, "--post-renderer", "/bin/cat"},
			want:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isCacheableHelmTemplate(tc.chartDir, tc.args); got != tc.want {
				t.Fatalf("isCacheableHelmTemplate(%q, %v) = %v, want %v", tc.chartDir, tc.args, got, tc.want)
			}
		})
	}
}
