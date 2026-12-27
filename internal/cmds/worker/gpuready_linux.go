package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"

	nriimagepolicy "github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nri-image-policy"
)

// gpuReadyCondition is the node condition gpu-ready keeps:
// docs/launch-configuration.md#a-workers-gpu-condition.
const gpuReadyCondition corev1.NodeConditionType = "GPUReady"

// newWorkerCondition is True on a worker that a new one should replace: its
// GPU is broken, and it has run long enough that its host is not the likelier
// cause. It bounds how often a host whose GPU stays broken gets a new worker.
const newWorkerCondition corev1.NodeConditionType = "GPUNeedsNewWorker"

const (
	// gpuReadInterval is the pause after a good read. Each read makes calls to
	// the GPUs' firmware, so a worker whose GPUs work gets few.
	gpuReadInterval = 2 * time.Minute
	// gpuRetryInterval is the pause after any other read, or a failed report.
	gpuRetryInterval = 30 * time.Second
	// gpuReadTimeout is how long the driver has to answer before the read
	// counts as one of a broken GPU, so it is far above what a busy one needs.
	gpuReadTimeout = 2 * time.Minute
	// gpuKillGrace is how long nvidia-smi may take to end once killed.
	gpuKillGrace = 5 * time.Second
	// nodeTimeout bounds each request to the API server.
	nodeTimeout = 20 * time.Second
	// gpuReadsToReport is how many reads must find a GPU broken, or fail,
	// with no good read between them, before the condition says so.
	gpuReadsToReport = 3
	// gpuConditionRefresh is how often an unchanged condition is written.
	gpuConditionRefresh = 5 * time.Minute
	// nodeWait is how long a worker without a GPU waits for its node before
	// it fails, for systemd to start it again.
	nodeWait = 5 * time.Minute
	// newWorkerAfter is how long since boot a worker with a broken GPU waits
	// before it asks for a new one.
	newWorkerAfter = 6 * time.Hour
)

// NewGPUReadyCmd returns `worker gpu-ready`, run on a worker with an NVIDIA GPU.
func NewGPUReadyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "gpu-ready",
		Short: "Report on this worker's node whether its NVIDIA GPUs work",
		Long: `Ask the NVIDIA driver every two minutes whether a GPU needs a reset or a
reboot, and keep the answer in the GPUReady condition of this worker's node,
and in GPUNeedsNewWorker whether a new worker should replace it, both written
with the kubelet's credentials. A driver that does not answer counts as a
broken GPU. Exits on a worker without an NVIDIA GPU whose node has never had
the condition.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireWorkerImage(""); err != nil {
				return err
			}
			gpus, err := countNVIDIAGPUs("")
			if err != nil {
				return err
			}
			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			reporter := &gpuReporter{client: nriimagepolicy.WorkerNodeClient, now: time.Now}
			read := func(ctx context.Context) gpuReading { return readGPUs(ctx, gpus) }
			if gpus == 0 {
				if read, err = reporter.readLostGPUs(cmd.Context(), nodeWait, gpuRetryInterval); err != nil || read == nil {
					return err
				}
			}
			reporter.keep(cmd.Context(), logger, read)
			return nil
		},
	}
}

// countNVIDIAGPUs counts rootDir's NVIDIA PCI functions of the display class,
// which leaves out NVSwitches and network cards.
func countNVIDIAGPUs(rootDir string) (int, error) {
	devices, err := filepath.Glob(filepath.Join(rootDir, pciDevices, "*"))
	if err != nil {
		return 0, err
	}
	gpus := 0
	for _, device := range devices {
		vendor, err := os.ReadFile(filepath.Join(device, "vendor"))
		if err != nil {
			return 0, err
		}
		class, err := os.ReadFile(filepath.Join(device, "class"))
		if err != nil {
			return 0, err
		}
		if strings.TrimSpace(string(vendor)) == "0x10de" && strings.HasPrefix(string(class), "0x03") {
			gpus++
		}
	}
	return gpus, nil
}

type gpuState int

const (
	gpuUnread gpuState = iota
	gpuWorks
	gpuBroken
)

// gpuReading is what one read of all the worker's GPUs found.
type gpuReading struct {
	state   gpuState
	message string
}

// gpuHangs is the reading of a driver that does not answer in time.
var gpuHangs = gpuReading{gpuBroken, fmt.Sprintf("nvidia-smi did not answer within %s", gpuReadTimeout)}

// gpuReader runs one read at a time. A driver call can hang where no signal
// reaches the process, so next stops waiting for a read without ending it.
type gpuReader struct {
	read    func(context.Context) gpuReading
	running chan gpuReading
}

// next reads the GPUs, or waits once more for a read that did not end when
// killed. What such a read returns in the end has been counted already.
func (r *gpuReader) next(ctx context.Context, timeout, grace time.Duration) gpuReading {
	late := r.running != nil
	if !late {
		result := make(chan gpuReading, 1)
		r.running = result
		go func() {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			result <- r.read(ctx)
		}()
	}
	select {
	case reading := <-r.running:
		r.running = nil
		if late {
			return r.next(ctx, timeout, grace)
		}
		return reading
	case <-ctx.Done():
		return gpuReading{gpuUnread, ctx.Err().Error()}
	case <-time.After(timeout + grace):
		return gpuHangs
	}
}

// gpuHealth turns readings into the condition. An unread one says nothing of
// the GPUs, so it neither adds to the broken count nor clears it.
type gpuHealth struct {
	broken, failed int
	condition      corev1.NodeCondition
}

// observe returns the last condition the readings supported, so that one whose
// write failed is written again, and false while they have supported none.
func (h *gpuHealth) observe(reading gpuReading) (corev1.NodeCondition, bool) {
	switch reading.state {
	case gpuWorks:
		*h = gpuHealth{condition: gpuCondition(corev1.ConditionTrue, "GPUsWork", reading.message)}
	case gpuBroken:
		h.broken++
		if h.broken >= gpuReadsToReport {
			h.condition = gpuCondition(corev1.ConditionFalse, "GPURecoveryRequired", reading.message)
		}
	default:
		h.failed++
		if h.failed >= gpuReadsToReport && h.broken < gpuReadsToReport {
			h.condition = gpuCondition(corev1.ConditionUnknown, "GPUsUnread", reading.message)
		}
	}
	return h.condition, h.condition.Type != ""
}

func gpuCondition(status corev1.ConditionStatus, reason, message string) corev1.NodeCondition {
	return corev1.NodeCondition{Type: gpuReadyCondition, Status: status, Reason: reason, Message: message}
}

// startConditions withdraw what an earlier boot asked for, since a rebooted
// worker keeps its node. GPUReady stays as it is until the GPUs are read.
func startConditions() []corev1.NodeCondition {
	return []corev1.NodeCondition{needsNewWorker(gpuCondition(corev1.ConditionUnknown, "GPUsUnread", "the GPUs are not read yet"), 0)}
}

// needsNewWorker is newWorkerCondition of a worker up for this long. Its message
// is never empty, since the API server would keep the last one.
func needsNewWorker(gpus corev1.NodeCondition, up time.Duration) corev1.NodeCondition {
	condition := corev1.NodeCondition{Type: newWorkerCondition, Status: corev1.ConditionFalse, Reason: gpus.Reason, Message: gpus.Message}
	switch {
	case gpus.Status != corev1.ConditionFalse:
	case up < newWorkerAfter:
		condition.Reason = "WorkerIsNew"
		condition.Message = fmt.Sprintf("a GPU broke within %s of boot, so look at the host first", newWorkerAfter)
	default:
		condition.Status = corev1.ConditionTrue
	}
	return condition
}

// gpuReporter writes the conditions to this worker's node.
type gpuReporter struct {
	client  func() (coreclient.CoreV1Interface, string, error)
	now     func() time.Time
	written []corev1.NodeCondition
}

// keep reports what read finds until ctx ends. It reads nothing before it has
// withdrawn an earlier boot's request, since a read can hang.
func (r *gpuReporter) keep(ctx context.Context, logger *slog.Logger, read func(context.Context) gpuReading) {
	reader := &gpuReader{read: read}
	var health gpuHealth
	conditions := startConditions()
	report := func() bool {
		err := r.report(ctx, conditions...)
		if err != nil {
			logger.Warn("report the GPUs' condition", "error", err)
		}
		return err == nil
	}
	for !report() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(gpuRetryInterval):
		}
	}
	for {
		reading, pause := reader.next(ctx, gpuReadTimeout, gpuKillGrace), gpuReadInterval
		if reading.state != gpuWorks {
			reading.message += xidEvidence()
			logger.Warn("read the GPUs", "found", reading.message)
			pause = gpuRetryInterval
		}
		if condition, ok := health.observe(reading); ok {
			conditions = []corev1.NodeCondition{condition, needsNewWorker(condition, uptime())}
		}
		if !report() {
			pause = gpuRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// readLostGPUs is the read of a worker that lists no GPU: a failed one if its
// node has a condition, so a worker on it had a GPU, and otherwise nil. It waits
// up to timeout for the kubelet to register the node.
func (r *gpuReporter) readLostGPUs(ctx context.Context, timeout, interval time.Duration) (func(context.Context) gpuReading, error) {
	var read func(context.Context) gpuReading
	var unread error
	err := wait.PollUntilContextTimeout(ctx, interval, timeout, true, func(ctx context.Context) (bool, error) {
		var node *corev1.Node
		if _, node, unread = r.node(ctx); unread != nil {
			return false, nil
		}
		if slices.ContainsFunc(node.Status.Conditions, func(c corev1.NodeCondition) bool {
			return c.Type == gpuReadyCondition || c.Type == newWorkerCondition
		}) {
			read = func(context.Context) gpuReading {
				return gpuReading{gpuUnread, "the worker lists no NVIDIA GPU, and its node has had one"}
			}
		}
		return true, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read whether this worker's node had a GPU: %w", errors.Join(err, unread))
	}
	return read, nil
}

func (r *gpuReporter) node(ctx context.Context) (coreclient.NodeInterface, *corev1.Node, error) {
	client, name, err := r.client()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	node, err := client.Nodes().Get(ctx, name, metav1.GetOptions{})
	return client.Nodes(), node, err
}

func (r *gpuReporter) report(ctx context.Context, conditions ...corev1.NodeCondition) error {
	now := metav1.NewTime(r.now())
	same := slices.EqualFunc(conditions, r.written, func(c, w corev1.NodeCondition) bool {
		return c.Status == w.Status && c.Reason == w.Reason && c.Message == w.Message && now.Sub(w.LastHeartbeatTime.Time) < gpuConditionRefresh
	})
	if same {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	nodes, node, err := r.node(ctx)
	if err != nil {
		return err
	}
	conditions = slices.Clone(conditions)
	for i := range conditions {
		conditions[i].LastHeartbeatTime, conditions[i].LastTransitionTime = now, now
		for _, held := range node.Status.Conditions {
			if held.Type == conditions[i].Type && held.Status == conditions[i].Status {
				conditions[i].LastTransitionTime = held.LastTransitionTime
			}
		}
	}
	patch, err := json.Marshal(map[string]any{"status": map[string]any{"conditions": conditions}})
	if err != nil {
		return err
	}
	if _, err := nodes.PatchStatus(ctx, node.Name, patch); err != nil {
		return err
	}
	r.written = conditions
	return nil
}

// readGPUs asks the driver for the recovery action of each GPU, then reads
// their NVLinks, since a GPU can need a reset that only that read reports.
func readGPUs(ctx context.Context, gpus int) gpuReading {
	actions, err := nvidiaSMI(ctx, "--query-gpu=index,pci.bus_id,gpu_recovery_action,driver_version,vbios_version", "--format=csv,noheader")
	reading := recoveryActions(actions, err, gpus)
	if reading.state == gpuWorks {
		links, err := nvidiaSMI(ctx, "nvlink", "--status")
		reading = linkErrors(links, err, reading)
	}
	return reading
}

func nvidiaSMI(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "nvidia-smi", args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return string(out), err
}

// gpuNeedsRecovery matches the driver's errors for a GPU no program can use.
var gpuNeedsRecovery = regexp.MustCompile(`(?i)requires reset|gpu is lost`)

// recoveryActions reads the driver's answer for each GPU. An action this
// version does not know is a failed read, so a new one replaces no node.
func recoveryActions(out string, err error, gpus int) gpuReading {
	var broken []string
	var unread, versions string
	rows := 0
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if gpuNeedsRecovery.MatchString(line) {
			broken = append(broken, line)
			continue
		}
		fields := strings.Split(line, ", ")
		if len(fields) != 5 {
			continue
		}
		rows++
		versions = fmt.Sprintf("driver %s, VBIOS %s", fields[3], fields[4])
		switch action := strings.ToLower(fields[2]); {
		// An IMEX domain is several nodes' memory sharing, not this GPU.
		case action == "none", strings.Contains(action, "imex"):
		case strings.Contains(action, "reset"), strings.Contains(action, "reboot"), strings.Contains(action, "drain"):
			broken = append(broken, fmt.Sprintf("GPU %s (%s) needs %s, %s", fields[0], fields[1], fields[2], versions))
		default:
			unread = fmt.Sprintf("GPU %s reports the recovery action %q", fields[0], fields[2])
		}
	}
	switch {
	case len(broken) > 0:
		return gpuReading{gpuBroken, strings.Join(broken, "; ")}
	case errors.Is(err, context.DeadlineExceeded):
		return gpuHangs
	case err != nil:
		return gpuReading{gpuUnread, fmt.Sprintf("nvidia-smi: %v", err)}
	case unread != "":
		return gpuReading{gpuUnread, unread}
	case rows < gpus:
		return gpuReading{gpuUnread, fmt.Sprintf("nvidia-smi lists %d of %d GPUs", rows, gpus)}
	}
	return gpuReading{gpuWorks, "no GPU needs a reset, " + versions}
}

// linkErrors is reading unless the NVLink read says that a GPU needs a reset
// or doesn't return in time. A GPU without NVLink fails this read otherwise.
func linkErrors(out string, err error, reading gpuReading) gpuReading {
	gpu := "a GPU"
	for line := range strings.Lines(out) {
		if gpuNeedsRecovery.MatchString(line) {
			return gpuReading{gpuBroken, fmt.Sprintf("NVLink of %s: %s; otherwise %s", gpu, strings.TrimSpace(line), reading.message)}
		}
		if name, _, ok := strings.Cut(line, ":"); ok && strings.HasPrefix(name, "GPU ") {
			gpu = name
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return gpuHangs
	}
	return reading
}

// xidEvidence ends the message of a read that is not good. It makes no call to
// a GPU, so a driver that hangs does not hold it back.
func xidEvidence() string {
	up := uptime()
	if up == 0 {
		return ""
	}
	xids := lastXids(kernelLog(), time.Now().Add(-up))
	if xids == "" {
		return ""
	}
	return "; last Xids " + xids
}

// xidsToReport bounds the error numbers in the condition's message.
const xidsToReport = 5

// xidRecord is a kernel log record, stamped in microseconds since boot, of a
// GPU error. What follows the number can name a process, which must not leave
// the worker.
var xidRecord = regexp.MustCompile(`(?m)^\d+,\d+,(\d+),[^;]*;.*NVRM: Xid \(PCI:([0-9a-fA-F:.]+)\): (\d+)`)

// lastXids are the newest GPU errors in the kernel log of a worker booted at
// boot, the oldest first.
func lastXids(log []byte, boot time.Time) string {
	records := xidRecord.FindAllSubmatch(log, -1)
	var xids []string
	for _, record := range records[max(0, len(records)-xidsToReport):] {
		stamp, err := time.ParseDuration(string(record[1]) + "us")
		if err != nil {
			continue
		}
		xids = append(xids, fmt.Sprintf("%s on %s at %s", record[3], record[2], boot.Add(stamp).UTC().Format(time.RFC3339)))
	}
	return strings.Join(xids, ", ")
}

// uptime is the kernel log's clock, which stops in suspend, or 0 if it cannot
// be read.
func uptime() time.Duration {
	var up unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &up); err != nil {
		return 0
	}
	return time.Duration(up.Nano())
}

// kernelLog is what /dev/kmsg still holds, nothing if it cannot be read.
func kernelLog() []byte {
	fd, err := unix.Open("/dev/kmsg", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	var log bytes.Buffer
	record := make([]byte, 8192)
	for {
		n, err := unix.Read(fd, record)
		// A record overwritten during the read; the next one follows.
		if errors.Is(err, unix.EPIPE) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return log.Bytes()
		}
		log.Write(record[:n])
	}
}
