package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	clienttesting "k8s.io/client-go/testing"
)

// Each case is what nvidia-smi prints and exits with for the recovery actions
// and for the NVLinks of a worker with two GPUs.
func TestReadGPUs(t *testing.T) {
	const healthy = "0, 00000000:0B:00.0, None, 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8"
	for name, tc := range map[string]struct {
		actions, links string
		actionsExit    string
		linksExit      string
		want           gpuState
		message        string
	}{
		"both work":             {actions: healthy, want: gpuWorks},
		"one needs a reset":     {actions: "0, 00000000:0B:00.0, None, 1.2, 9.8\n1, 00000000:0C:00.0, Reset, 1.2, 9.8", want: gpuBroken, message: "GPU 1 (00000000:0C:00.0) needs Reset, driver 1.2, VBIOS 9.8"},
		"one needs a reboot":    {actions: "0, 00000000:0B:00.0, System Reboot, 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8", want: gpuBroken, message: "GPU 0 (00000000:0B:00.0) needs System Reboot"},
		"one is to be drained":  {actions: "0, 00000000:0B:00.0, Drain and Reset, 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8", want: gpuBroken, message: "needs Drain and Reset"},
		"the action is refused": {actions: "0, 00000000:0B:00.0, [GPU requires reset], 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8", want: gpuBroken, message: "GPU requires reset"},
		"one is lost":           {actions: "Unable to determine the device handle for GPU0: 0000:0B:00.0: GPU is lost.  Reboot the system to recover this GPU", actionsExit: "15", want: gpuBroken, message: "GPU is lost"},
		"only NVLink tells":     {actions: healthy, links: "GPU 0: NVIDIA B300 (UUID: GPU-a)\n\t Link 0: 53 GB/s\nGPU 1: NVIDIA B300 (UUID: GPU-b)\nUnable to retrieve NVLink information: GPU requires reset", linksExit: "255", want: gpuBroken, message: "NVLink of GPU 1: Unable to retrieve NVLink information: GPU requires reset; otherwise no GPU needs a reset, driver 1.2, VBIOS 9.8"},
		"no NVLink":             {actions: healthy, links: "Not Supported", linksExit: "3", want: gpuWorks},
		"an IMEX domain":        {actions: "0, 00000000:0B:00.0, Recover IMEX Domain, 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8", want: gpuWorks},
		"an action not known":   {actions: "0, 00000000:0B:00.0, Polish, 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8", want: gpuUnread, message: `"Polish"`},
		"no action to read":     {actions: "0, 00000000:0B:00.0, [N/A], 1.2, 9.8\n1, 00000000:0C:00.0, None, 1.2, 9.8", want: gpuUnread, message: `"[N/A]"`},
		"one is not listed":     {actions: "0, 00000000:0B:00.0, None, 1.2, 9.8", want: gpuUnread, message: "lists 1 of 2 GPUs"},
		"no driver":             {actions: "NVIDIA-SMI has failed", actionsExit: "9", want: gpuUnread, message: "exit status 9"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			script := "#!/bin/sh\nif [ \"$1\" = nvlink ]; then\ncat <<'EOF'\n" + tc.links + "\nEOF\nexit " + tc.linksExit +
				"\nfi\ncat <<'EOF'\n" + tc.actions + "\nEOF\nexit " + tc.actionsExit + "\n"
			if err := os.WriteFile(filepath.Join(dir, "nvidia-smi"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			got := readGPUs(t.Context(), 2)
			if got.state != tc.want || !strings.Contains(got.message, tc.message) {
				t.Errorf("read %+v, want state %d and a message with %q", got, tc.want, tc.message)
			}
		})
	}
}

// Either call can hang, on a driver that waits for a GPU's firmware. A stopped
// worker's call says nothing of the GPUs.
func TestReadGPUsThatHang(t *testing.T) {
	const actions = "echo '0, 00000000:0B:00.0, None, 1.2, 9.8'\n"
	for name, script := range map[string]string{
		"the recovery actions": "exec sleep 60\n",
		"the NVLinks":          "[ \"$1\" = nvlink ] && exec sleep 60\n" + actions,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "nvidia-smi"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			hangs, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if got := readGPUs(hangs, 1); got != gpuHangs {
				t.Errorf("read %+v, want %+v", got, gpuHangs)
			}
			stopped, stop := context.WithCancel(t.Context())
			time.AfterFunc(time.Second, stop)
			if got := readGPUs(stopped, 1); got.state == gpuBroken {
				t.Errorf("a stopped worker reads %+v", got)
			}
		})
	}
}

// The condition follows three reads of a kind, w(orks), b(roken) or u(nread),
// with no good read between them, and stays until then. "." is no condition yet.
func TestGPUHealthNeedsThreeReads(t *testing.T) {
	statuses := map[corev1.ConditionStatus]string{corev1.ConditionTrue: "T", corev1.ConditionFalse: "F", corev1.ConditionUnknown: "U"}
	states := map[rune]gpuState{'w': gpuWorks, 'b': gpuBroken, 'u': gpuUnread}
	for reads, want := range map[string]string{
		"wbbbb":     "TTTFF",
		"wbbwbb":    "TTTTTT",
		"wbbbw":     "TTTFT",
		"wuuuu":     "TTTUU",
		"wuuwuu":    "TTTTTT",
		"bububb":    "....FF",
		"bbbuuuu":   "..FFFFF",
		"uuubbbw":   "..UUUFT",
		"buuubb":    "...UUF",
		"wuuuwbuub": "TTTUTTTTT",
	} {
		var health gpuHealth
		got := ""
		for _, read := range reads {
			condition, ok := health.observe(gpuReading{state: states[read]})
			if !ok {
				got += "."
				continue
			}
			got += statuses[condition.Status]
		}
		if got != want {
			t.Errorf("reads %s give %s, want %s", reads, got, want)
		}
	}
}

// A read that never returns is one of a broken GPU each time, and no second read
// starts beside it. Once it returns, a new one answers in its place.
func TestGPUReaderHoldsOneRead(t *testing.T) {
	started, release := 0, make(chan struct{})
	reader := &gpuReader{read: func(context.Context) gpuReading {
		started++
		if started == 1 {
			<-release
			return gpuHangs
		}
		return gpuReading{state: gpuWorks}
	}}
	for range 2 {
		if got := reader.next(t.Context(), time.Millisecond, 0); got != gpuHangs {
			t.Fatalf("a read that hangs is %+v, want %+v", got, gpuHangs)
		}
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if got := reader.next(stopped, time.Hour, 0); got.state != gpuUnread {
		t.Errorf("a stopped worker's read is %+v, want unread", got)
	}
	close(release)
	if got := reader.next(t.Context(), time.Minute, 0); got.state != gpuWorks || started != 2 {
		t.Errorf("read %+v after %d reads, want the second one's", got, started)
	}
}

func TestGPUReporterKeepsTheTransitionTime(t *testing.T) {
	ready := corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}
	client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{ready}}})
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	start := now
	reporter := func() *gpuReporter {
		return &gpuReporter{now: func() time.Time { return now }, client: func() (coreclient.CoreV1Interface, string, error) {
			return client.CoreV1(), "worker", nil
		}}
	}
	check := func(r *gpuReporter, status corev1.ConditionStatus, heartbeat, transition time.Time) {
		t.Helper()
		condition := gpuCondition(status, "Reason", "message")
		if err := r.report(t.Context(), condition, needsNewWorker(condition, 0)); err != nil {
			t.Fatal(err)
		}
		node, err := client.CoreV1().Nodes().Get(t.Context(), "worker", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(node.Status.Conditions) != 3 {
			t.Fatalf("conditions %+v, want Ready kept and one of each other", node.Status.Conditions)
		}
		for _, got := range node.Status.Conditions {
			if got.Type == gpuReadyCondition && (got.Status != status || !got.LastHeartbeatTime.Time.Equal(heartbeat) || !got.LastTransitionTime.Time.Equal(transition)) {
				t.Errorf("condition %+v, want %s since %s, written %s", got, status, transition, heartbeat)
			}
			if got.Type == newWorkerCondition && (got.Status != corev1.ConditionFalse || !got.LastTransitionTime.Time.Equal(start)) {
				t.Errorf("condition %+v, want False since %s", got, start)
			}
		}
	}
	r := reporter()
	check(r, corev1.ConditionTrue, start, start)
	now = start.Add(time.Minute)
	check(r, corev1.ConditionTrue, start, start)
	now = start.Add(gpuConditionRefresh)
	check(r, corev1.ConditionTrue, now, start)
	now = start.Add(7 * time.Minute)
	check(r, corev1.ConditionFalse, now, now)
	// A restarted reporter holds nothing of what the last one wrote.
	broken := now
	now = start.Add(8 * time.Minute)
	check(reporter(), corev1.ConditionFalse, now, broken)
}

// Only a broken GPU asks for a new worker, and only once the worker has run
// for long enough, so a host whose GPU stays broken is not given one after
// another.
func TestNeedsNewWorker(t *testing.T) {
	for _, tc := range []struct {
		gpus   corev1.ConditionStatus
		up     time.Duration
		want   corev1.ConditionStatus
		reason string
	}{
		{corev1.ConditionTrue, newWorkerAfter, corev1.ConditionFalse, "Reason"},
		{corev1.ConditionUnknown, newWorkerAfter, corev1.ConditionFalse, "Reason"},
		{corev1.ConditionFalse, newWorkerAfter - time.Second, corev1.ConditionFalse, "WorkerIsNew"},
		{corev1.ConditionFalse, newWorkerAfter, corev1.ConditionTrue, "Reason"},
		{corev1.ConditionFalse, 0, corev1.ConditionFalse, "WorkerIsNew"},
	} {
		got := needsNewWorker(gpuCondition(tc.gpus, "Reason", "message"), tc.up)
		if got.Type != newWorkerCondition || got.Status != tc.want || got.Reason != tc.reason || got.Message == "" {
			t.Errorf("GPUReady %s on a worker up for %s: %+v, want %s for %s", tc.gpus, tc.up, got, tc.want, tc.reason)
		}
	}
}

// The report has the newest error numbers with their GPU and time, and nothing
// else of their lines, which can name a tenant's process.
func TestLastXids(t *testing.T) {
	boot := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	log := "4,1,1000000,-;NVRM: Xid (PCI:0000:0b:00): 13, pid=7, name=tenant, Graphics Exception\n" +
		"6,2,1500000,-;an unrelated line\n SUBSYSTEM=pci\n" +
		"4,3,60000000,-;NVRM: Xid (PCI:0000:0c:00): 119, pid=7, name=tenant, Timeout after 6s\n"
	if got, want := lastXids([]byte(log), boot), "13 on 0000:0b:00 at 2030-01-01T00:00:01Z, 119 on 0000:0c:00 at 2030-01-01T00:01:00Z"; got != want {
		t.Errorf("lastXids = %q, want %q", got, want)
	}
	log = ""
	var want []string
	for i := range xidsToReport + 2 {
		log += fmt.Sprintf("4,%d,%d000000,-;NVRM: Xid (PCI:0000:0b:00): %d, pid=7\n", i, i, 100+i)
		want = append(want, fmt.Sprintf("%d on 0000:0b:00 at 2030-01-01T00:00:%02dZ", 100+i, i))
	}
	if got, want := lastXids([]byte(log), boot), strings.Join(want[2:], ", "); got != want {
		t.Errorf("lastXids = %q, want the newest: %q", got, want)
	}
	if got := lastXids(nil, boot); got != "" {
		t.Errorf("lastXids of an empty log = %q", got)
	}
}

// A GPU breaks while the API server refuses the write, then no read succeeds.
// The node still learns that the GPU broke.
func TestGPUReporterRetriesAFailedWrite(t *testing.T) {
	client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker"}})
	refused := true
	client.PrependReactor("patch", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
		return refused, nil, errors.New("refused")
	})
	reporter := &gpuReporter{now: time.Now, client: func() (coreclient.CoreV1Interface, string, error) {
		return client.CoreV1(), "worker", nil
	}}
	var health gpuHealth
	observe := func(reading gpuReading) error {
		condition, ok := health.observe(reading)
		if !ok {
			return nil
		}
		return reporter.report(t.Context(), condition)
	}
	for range gpuReadsToReport - 1 {
		if err := observe(gpuReading{gpuBroken, "GPU 0 needs Reset"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := observe(gpuReading{gpuBroken, "GPU 0 needs Reset"}); err == nil {
		t.Fatal("the refused write reports no error")
	}
	refused = false
	if err := observe(gpuReading{state: gpuUnread}); err != nil {
		t.Fatal(err)
	}
	node, err := client.CoreV1().Nodes().Get(t.Context(), "worker", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := node.Status.Conditions; len(got) != 1 || got[0].Status != corev1.ConditionFalse || got[0].Message != "GPU 0 needs Reset" {
		t.Errorf("conditions %+v, want the broken GPU", got)
	}
}

// A rebooted worker keeps its node, so it withdraws the request of its last
// boot before it has read a GPU. It asks again only once it has run for long
// enough, with a message that says why.
func TestGPUReporterWithdrawsAnOldRequest(t *testing.T) {
	boot := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	before := metav1.NewTime(boot.Add(-time.Hour))
	client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
		{Type: gpuReadyCondition, Status: corev1.ConditionFalse, Reason: "GPURecoveryRequired", Message: "GPU 0 needs Reset", LastTransitionTime: before},
		{Type: newWorkerCondition, Status: corev1.ConditionTrue, Reason: "GPURecoveryRequired", Message: "GPU 0 needs Reset", LastTransitionTime: before},
	}}})
	now := boot
	reporter := &gpuReporter{now: func() time.Time { return now }, client: func() (coreclient.CoreV1Interface, string, error) {
		return client.CoreV1(), "worker", nil
	}}
	broken := gpuCondition(corev1.ConditionFalse, "GPURecoveryRequired", "GPU 0 needs Reset")
	for _, step := range []struct {
		up      time.Duration
		report  []corev1.NodeCondition
		status  corev1.ConditionStatus
		since   time.Duration
		message string
	}{
		{0, startConditions(), corev1.ConditionFalse, 0, "not read yet"},
		{time.Minute, []corev1.NodeCondition{broken, needsNewWorker(broken, time.Minute)}, corev1.ConditionFalse, 0, "look at the host first"},
		{newWorkerAfter, []corev1.NodeCondition{broken, needsNewWorker(broken, newWorkerAfter)}, corev1.ConditionTrue, newWorkerAfter, "GPU 0 needs Reset"},
	} {
		now = boot.Add(step.up)
		if err := reporter.report(t.Context(), step.report...); err != nil {
			t.Fatal(err)
		}
		node, err := client.CoreV1().Nodes().Get(t.Context(), "worker", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(node.Status.Conditions) != 2 {
			t.Fatalf("conditions %+v, want one of each", node.Status.Conditions)
		}
		for _, got := range node.Status.Conditions {
			if got.Type == gpuReadyCondition && (got.Status != corev1.ConditionFalse || !got.LastTransitionTime.Equal(&before)) {
				t.Errorf("up for %s: %+v, want False since the last boot", step.up, got)
			}
			if got.Type == newWorkerCondition && (got.Status != step.status || !got.LastTransitionTime.Time.Equal(boot.Add(step.since)) || !strings.Contains(got.Message, step.message)) {
				t.Errorf("up for %s: %+v, want %s since %s with %q", step.up, got, step.status, boot.Add(step.since), step.message)
			}
		}
	}
}

// A read can hang, so an old request that the API server at first keeps is
// withdrawn before the first one.
func TestGPUReporterWithdrawsBeforeItReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: newWorkerCondition, Status: corev1.ConditionTrue, Reason: "GPURecoveryRequired", Message: "GPU 0 needs Reset"},
		}}})
		patches := 0
		client.PrependReactor("patch", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
			patches++
			return patches <= 2, nil, errors.New("refused")
		})
		reporter := &gpuReporter{now: time.Now, client: func() (coreclient.CoreV1Interface, string, error) {
			return client.CoreV1(), "worker", nil
		}}
		ctx, cancel := context.WithCancel(t.Context())
		start, waited := time.Now(), time.Duration(0)
		var atFirstRead []corev1.NodeCondition
		reporter.keep(ctx, slog.New(slog.DiscardHandler), func(context.Context) gpuReading {
			defer cancel()
			waited = time.Since(start)
			node, err := client.CoreV1().Nodes().Get(t.Context(), "worker", metav1.GetOptions{})
			if err != nil {
				t.Error(err)
				return gpuReading{}
			}
			atFirstRead = node.Status.Conditions
			return gpuReading{gpuWorks, "1 GPU works"}
		})
		if len(atFirstRead) != 1 || atFirstRead[0].Type != newWorkerCondition || atFirstRead[0].Status != corev1.ConditionFalse {
			t.Errorf("conditions at the first read %+v, want the request withdrawn", atFirstRead)
		}
		if waited != 2*gpuRetryInterval {
			t.Errorf("read the GPUs after %s, want two retries", waited)
		}
	})
}

// A worker that lists no GPU has lost one if its node has either condition, and
// never reads as one whose GPUs work. The node can be missing at first, before
// the kubelet has registered it.
func TestGPUReporterKnowsALostGPU(t *testing.T) {
	for _, tc := range []struct {
		had  corev1.NodeConditionType
		lost bool
	}{{gpuReadyCondition, true}, {newWorkerCondition, true}, {corev1.NodeReady, false}} {
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker"}}
		node.Status.Conditions = []corev1.NodeCondition{{Type: tc.had, Status: corev1.ConditionTrue}}
		client := fake.NewClientset(node)
		gets := 0
		client.PrependReactor("get", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
			gets++
			return gets == 1, nil, errors.New("not registered yet")
		})
		reporter := &gpuReporter{client: func() (coreclient.CoreV1Interface, string, error) { return client.CoreV1(), "worker", nil }}
		read, err := reporter.readLostGPUs(t.Context(), time.Minute, time.Millisecond)
		if err != nil || (read != nil) != tc.lost || gets != 2 {
			t.Fatalf("a node with %s: lost %v, %v after %d reads, want %v after 2", tc.had, read != nil, err, gets, tc.lost)
		}
		if !tc.lost {
			continue
		}
		var health gpuHealth
		var got corev1.NodeCondition
		for range gpuReadsToReport {
			got, _ = health.observe(read(t.Context()))
		}
		if got.Status != corev1.ConditionUnknown || !strings.Contains(got.Message, "its node has had one") {
			t.Errorf("a lost GPU reads as %+v, want Unknown", got)
		}
	}
}

// A worker that cannot read its node fails with the reason, so its log has it.
func TestGPUReporterGivesUpOnItsNode(t *testing.T) {
	reporter := &gpuReporter{client: func() (coreclient.CoreV1Interface, string, error) { return nil, "", errors.New("no kubeconfig") }}
	read, err := reporter.readLostGPUs(t.Context(), 10*time.Millisecond, time.Millisecond)
	if read != nil || err == nil || !strings.Contains(err.Error(), "no kubeconfig") {
		t.Errorf("readLostGPUs = %v, %v, want why the node cannot be read", read != nil, err)
	}
}

func TestCountNVIDIAGPUs(t *testing.T) {
	root := t.TempDir()
	for name, ids := range map[string][2]string{
		"0000:0b:00.0": {"0x10de", "0x030200"},
		"0000:0c:00.0": {"0x10de", "0x030000"},
		"0000:0d:00.0": {"0x10de", "0x068000"},
		"0000:0e:00.0": {"0x1af4", "0x030000"},
	} {
		dir := filepath.Join(root, pciDevices, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]string{"vendor": ids[0], "class": ids[1]} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(value+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, err := countNVIDIAGPUs(root); err != nil || got != 2 {
		t.Errorf("countNVIDIAGPUs = %d, %v, want 2", got, err)
	}
}
