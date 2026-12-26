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
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"

	nriimagepolicy "github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nri-image-policy"
)

// gpuReadyCondition is the node condition gpu-ready keeps:
// docs/launch-configuration.md#a-workers-gpu-condition.
const gpuReadyCondition corev1.NodeConditionType = "GPUReady"

const (
	// gpuReadInterval is the pause after a good read. Each read makes calls to
	// the GPUs' firmware, so a worker whose GPUs work gets few.
	gpuReadInterval = 2 * time.Minute
	// gpuRetryInterval is the pause after any other read.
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
)

// NewGPUReadyCmd returns `worker gpu-ready`, run on a worker with an NVIDIA GPU.
func NewGPUReadyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "gpu-ready",
		Short: "Report on this worker's node whether its NVIDIA GPUs work",
		Long: `Ask the NVIDIA driver every two minutes whether a GPU needs a reset or a
reboot, and keep the answer in the GPUReady condition of this worker's node,
written with the kubelet's credentials. A driver that does not answer counts
as a broken GPU. Exits at once on a worker without an
NVIDIA GPU.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireWorkerImage(""); err != nil {
				return err
			}
			gpus, err := countNVIDIAGPUs("")
			if err != nil || gpus == 0 {
				return err
			}
			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			reader := &gpuReader{read: func(ctx context.Context) gpuReading { return readGPUs(ctx, gpus) }}
			reporter := &gpuReporter{client: nriimagepolicy.WorkerNodeClient, now: time.Now}
			var health gpuHealth
			ctx := cmd.Context()
			for {
				reading, pause := reader.next(ctx, gpuReadTimeout, gpuKillGrace), gpuReadInterval
				if reading.state != gpuWorks {
					reading.message += xidEvidence()
					logger.Warn("read the GPUs", "found", reading.message)
					pause = gpuRetryInterval
				}
				if condition, ok := health.observe(reading); ok {
					if err := reporter.report(ctx, condition); err != nil {
						logger.Warn("report the GPUs' condition", "error", err)
					}
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(pause):
				}
			}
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

// gpuReporter writes the condition to this worker's node.
type gpuReporter struct {
	client  func() (coreclient.CoreV1Interface, string, error)
	now     func() time.Time
	written corev1.NodeCondition
}

func (r *gpuReporter) report(ctx context.Context, condition corev1.NodeCondition) error {
	now := metav1.NewTime(r.now())
	same := condition.Status == r.written.Status && condition.Reason == r.written.Reason && condition.Message == r.written.Message
	if same && now.Sub(r.written.LastHeartbeatTime.Time) < gpuConditionRefresh {
		return nil
	}
	client, name, err := r.client()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	node, err := client.Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	condition.LastHeartbeatTime, condition.LastTransitionTime = now, now
	for _, held := range node.Status.Conditions {
		if held.Type == gpuReadyCondition && held.Status == condition.Status {
			condition.LastTransitionTime = held.LastTransitionTime
		}
	}
	patch, err := json.Marshal(map[string]any{"status": map[string]any{"conditions": []corev1.NodeCondition{condition}}})
	if err != nil {
		return err
	}
	if _, err := client.Nodes().PatchStatus(ctx, name, patch); err != nil {
		return err
	}
	r.written = condition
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
	if xids := lastXids(kernelLog(), bootTime()); xids != "" {
		return "; last Xids " + xids
	}
	return ""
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

// bootTime is when the kernel log's clock, which stops in suspend, was zero.
func bootTime() time.Time {
	var up unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &up); err != nil {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(up.Nano()))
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
