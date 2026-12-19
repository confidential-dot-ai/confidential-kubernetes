package volumed

import (
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// fakeClock is a clock a test moves by hand.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// sharedOpener opens for testPodUID and a second pod, sharing immutable
// volumes, with linger kept under a holder directory.
func sharedOpener(t *testing.T, ops *fakeOps, linger time.Duration) (*Opener, string, *fakeClock) {
	t.Helper()
	root, otherUID := conflictTree(t)
	clock := &fakeClock{t: time.Unix(1000, 0)}
	o := &Opener{
		Ops: ops, Targets: KubeletTargets{Root: root}, Records: newRecords(),
		Share: true, SharedLinger: linger, HolderDir: t.TempDir(), Now: clock.now,
	}
	return o, otherUID, clock
}

func forPod(req Request, uid string) Request {
	req.Pod = testPod(uid)
	return req
}

func sharedVerity(req Request) string {
	c := commitmentFor(volumeKeyOf(req), req.Blob)
	return sharedMapperName(verityKind, req.Name, sharedTag(c))
}

func volumeKeyOf(req Request) []byte {
	if req.Blob.Unencrypted {
		return nil
	}
	key, _ := req.Blob.DecodeKey()
	return key
}

// Two pods presenting one commitment mount one verity device, so the kernel
// gives them one filesystem and one page cache. Each pod's close unmounts only
// its own mount, and the last one closes the stack.
func TestSharedOpensMountOneStackIntoEveryPod(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		request func(*testing.T) Request
		opens   string
	}{
		{"encrypted", testRequest, "CryptOpen,VerityOpen,MountRO,MountRO"},
		{"unencrypted", testUnencryptedRequest, "VerityOpen,MountRO,MountRO"},
	} {
		ops := newOps()
		o, otherUID, _ := sharedOpener(t, ops, 0)
		req := tc.request(t)
		if err := o.Open(t.Context(), req); err != nil {
			t.Fatalf("%s: first open: %v", tc.name, err)
		}
		if err := o.Open(t.Context(), forPod(req, otherUID)); err != nil {
			t.Fatalf("%s: second open: %v", tc.name, err)
		}
		if got := ops.sequence(); got != tc.opens {
			t.Fatalf("%s: sequence = %q, want %q", tc.name, got, tc.opens)
		}
		verity := devPath(sharedVerity(req))
		for _, m := range ops.mounts {
			if m.source != verity || m.fsType != fsTypeErofs || !m.readOnly {
				t.Fatalf("%s: mount %+v, want read-only erofs of %s", tc.name, m, verity)
			}
		}

		o.closeVolume(t.Context(), testPodUID, "weights")
		if !ops.verityOpen[sharedVerity(req)] || len(ops.mounted) != 1 {
			t.Fatalf("%s: the first pod's close took the stack from the second", tc.name)
		}
		o.closeVolume(t.Context(), otherUID, "weights")
		if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
			t.Fatalf("%s: after the last close, leaked crypt=%d verity=%d mounts=%d", tc.name, c, v, m)
		}
		if len(o.shared) != 0 {
			t.Fatalf("%s: a closed stack is still held", tc.name)
		}
	}
}

// Another root hash is another commitment, so it gets a stack of its own and
// can never read through the first one.
func TestSharedStackIsNotHandedToAnotherRootHash(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o, otherUID, _ := sharedOpener(t, ops, 0)
	req := testUnencryptedRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	other := forPod(testUnencryptedRequest(t), otherUID)
	v := *other.Blob.Verity
	v.RootHash = strings.Repeat("ef", 32)
	blob, err := volume.NewUnencryptedBlob("weights", v)
	if err != nil {
		t.Fatal(err)
	}
	other.Blob = blob
	if err := o.Open(t.Context(), other); err != nil {
		t.Fatalf("open with another root hash: %v", err)
	}
	if sharedVerity(req) == sharedVerity(other) || !ops.verityOpen[sharedVerity(other)] {
		t.Fatal("another root hash was given the first stack")
	}
	if ops.mountSource[o.Targets.Path(otherUID, KubeVolumeName("weights"))] != devPath(sharedVerity(other)) {
		t.Fatal("the second pod does not read through its own root hash")
	}
}

// An unencrypted stack outlives its last pod for the linger, held by volumed's
// own mount, so a pod that comes back finds it open; the reaper closes it once
// the linger has passed with no pod.
func TestSharedUnencryptedStackLingers(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o, otherUID, clock := sharedOpener(t, ops, time.Hour)
	req := testUnencryptedRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	holder := o.holderPath(o.shared[sharedVerity(req)])
	if !ops.mounted[holder] {
		t.Fatal("volumed does not hold the lingering stack")
	}
	o.closeVolume(t.Context(), testPodUID, "weights")
	if !ops.verityOpen[sharedVerity(req)] {
		t.Fatal("the stack closed with its pod despite the linger")
	}

	clock.t = clock.t.Add(30 * time.Minute)
	o.CloseIdleShared(t.Context())
	if err := o.Open(t.Context(), forPod(req, otherUID)); err != nil {
		t.Fatalf("reopen within the linger: %v", err)
	}
	if n := strings.Count(ops.sequence(), "VerityOpen"); n != 1 {
		t.Fatalf("the stack was opened %d times, want once", n)
	}

	o.closeVolume(t.Context(), otherUID, "weights")
	clock.t = clock.t.Add(59 * time.Minute)
	o.CloseIdleShared(t.Context())
	if !ops.verityOpen[sharedVerity(req)] {
		t.Fatal("closed before the linger passed")
	}
	clock.t = clock.t.Add(time.Minute)
	o.CloseIdleShared(t.Context())
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("after the linger, leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

// Plaintext is not kept mapped for a pod that may never come: an encrypted
// stack closes with its last pod whatever the linger.
func TestSharedEncryptedStackDoesNotLinger(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o, _, _ := sharedOpener(t, ops, time.Hour)
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	o.closeVolume(t.Context(), testPodUID, "weights")
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

// A failed build leaves nothing open, and the next open builds the stack again.
func TestSharedStackUnwindsAFailedBuild(t *testing.T) {
	t.Parallel()
	ops := newOps()
	ops.failOn = "VerityOpen"
	o, otherUID, _ := sharedOpener(t, ops, 0)
	if err := o.Open(t.Context(), testRequest(t)); err == nil {
		t.Fatal("open succeeded despite the verity failure")
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
	ops.failOn = ""
	if err := o.Open(t.Context(), forPod(testRequest(t), otherUID)); err != nil {
		t.Fatalf("open after a failed build: %v", err)
	}
}

// A restarted volumed holds the pods' mounts of a shared stack from their
// records, and the stack with them; a lingering stack no record names has no
// commitment to check, so it is closed.
func TestAdoptHoldsSharedStacksItsRecordsName(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first, otherUID, _ := sharedOpener(t, ops, time.Hour)
	req := testUnencryptedRequest(t)
	for _, r := range []Request{req, forPod(req, otherUID)} {
		if err := first.Open(t.Context(), r); err != nil {
			t.Fatalf("open: %v", err)
		}
	}
	restarted := &Opener{Ops: ops, Targets: first.Targets, Records: first.Records,
		Share: true, SharedLinger: time.Hour, HolderDir: first.HolderDir, Now: first.Now}
	got := mustAdopt(t, restarted, livenessFor{live: map[string]bool{testPodUID: true, otherUID: true}})
	if got.Adopted != 2 || got.Closed != 0 {
		t.Fatalf("reconciliation = %+v, want both pods adopted", got)
	}
	if err := restarted.Open(t.Context(), req); err != nil {
		t.Fatalf("the pod's repeated open after a restart: %v", err)
	}
	stack := restarted.shared[sharedVerity(req)]
	if stack == nil || stack.built != 1 || !ops.mounted[restarted.holderPath(stack)] {
		t.Fatal("the adopted stack is not held whole, with volumed's own mount")
	}
	restarted.closeVolume(t.Context(), testPodUID, "weights")
	restarted.closeVolume(t.Context(), otherUID, "weights")
	if !ops.verityOpen[sharedVerity(req)] {
		t.Fatal("the adopted stack did not linger")
	}

	again := &Opener{Ops: ops, Targets: first.Targets, Records: first.Records,
		Share: true, SharedLinger: time.Hour, HolderDir: first.HolderDir, Now: first.Now}
	_ = again.Ops.Unmount(t.Context(), restarted.holderPath(restarted.shared[sharedVerity(req)]))
	got = mustAdopt(t, again, livenessFor{})
	if got.Closed != 1 {
		t.Fatalf("reconciliation = %+v, want the unrecorded stack closed", got)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

// An adopted stack closes as one this volumed opened would: every layer goes
// with its last pod.
func TestAdoptedSharedStackClosesWithItsLastPod(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first, _, _ := sharedOpener(t, ops, time.Hour)
	if err := first.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	restarted := &Opener{Ops: ops, Targets: first.Targets, Records: first.Records,
		Share: true, SharedLinger: time.Hour, HolderDir: first.HolderDir, Now: first.Now}
	mustAdopt(t, restarted, livenessFor{live: map[string]bool{testPodUID: true}})
	restarted.closeVolume(t.Context(), testPodUID, "weights")
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

func TestSharedVolumeOfReadsOnlySharedNames(t *testing.T) {
	t.Parallel()
	tag := strings.Repeat("a1", sharedTagLen/2)
	for mapper, want := range map[string]bool{
		sharedMapperName(verityKind, "weights", tag):        true,
		sharedMapperName(cryptKind, "w", tag):               true,
		"c8s-verity-shared-" + tag:                          false,
		"c8s-verity-shared--" + tag:                         false,
		"c8s-verity-shared-weights" + tag:                   false,
		"c8s-verity-shared-weights-" + strings.ToUpper(tag): false,
		"c8s-verity-shared-weights-" + tag[1:]:              false,
		mapperName(verityKind, testPodUID, "weights"):       false,
	} {
		name, gotTag, ok := sharedVolumeOf(mapper)
		if ok != want {
			t.Errorf("%s: shared = %v, want %v", mapper, ok, want)
		}
		if ok && (gotTag != tag || !strings.HasSuffix(mapper, "-"+name+"-"+tag)) {
			t.Errorf("%s: read as %q %q", mapper, name, gotTag)
		}
	}
}
