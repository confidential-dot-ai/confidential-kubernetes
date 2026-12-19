package volumed

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// sharedTagLen is how much of the commitment, in hex, a shared mapping's name
// carries: 128 bits, so no other key or root hash can name the same mapping.
const sharedTagLen = 32

// sharedStack is one immutable volume's device stack and filesystem, opened
// once on the node for every pod presenting the same commitment. Each pod
// mounts the same verity device, so the kernel gives all of them one erofs
// superblock and one page cache. With a linger the stack outlives its last pod
// for that long, held by volumed's own mount, so a pod that restarts reads what
// the last one cached instead of the disk.
type sharedStack struct {
	name        string
	tag         string
	commitment  [sha256.Size]byte
	device      string
	unencrypted bool

	// Opener.mu guards refs and idleSince. refs counts the pods' mounts that use
	// the stack; idleSince is when it fell to zero.
	refs      int
	idleSince time.Time

	// mu serializes building and closing the stack, and guards built and held.
	mu sync.Mutex
	// built counts the layers, the device's first, that are open.
	built int
	// held is volumed's own mount of the stack, under Opener.HolderDir.
	held bool
}

// sharedMapperName names a shared layer after the volume and the commitment
// that opened it, not after a pod.
func sharedMapperName(kind, name, tag string) string {
	return fmt.Sprintf("c8s-%s-shared-%s-%s", kind, name, tag)
}

// sharedVolumeOf is the inverse of sharedMapperName.
func sharedVolumeOf(mapper string) (name, tag string, ok bool) {
	for _, kind := range []string{cryptKind, verityKind} {
		rest, found := strings.CutPrefix(mapper, "c8s-"+kind+"-shared-")
		if !found || len(rest) <= sharedTagLen+1 || rest[len(rest)-sharedTagLen-1] != '-' {
			continue
		}
		name, tag = rest[:len(rest)-sharedTagLen-1], rest[len(rest)-sharedTagLen:]
		if ValidVolumeName(name) == nil && isLowerHex(tag) {
			return name, tag, true
		}
	}
	return "", "", false
}

func isLowerHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

func sharedTag(commitment [sha256.Size]byte) string {
	return hex.EncodeToString(commitment[:])[:sharedTagLen]
}

// layers is the stack, the device's first: crypt unless the volume is
// unencrypted, then verity.
func (s *sharedStack) layers() []layer {
	var stack []layer
	if !s.unencrypted {
		stack = append(stack, cryptMapping{name: sharedMapperName(cryptKind, s.name, s.tag)})
	}
	return append(stack, verityMapping{name: sharedMapperName(verityKind, s.name, s.tag)})
}

func (s *sharedStack) top() layer {
	stack := s.layers()
	return stack[len(stack)-1]
}

// acquireShared takes a reference on the stack for the commitment, making it
// when the node has none. A stack of the same name on another device, or under
// another commitment, is refused rather than shared. Caller holds mu.
func (o *Opener) acquireShared(m *mount) (*sharedStack, error) {
	tag := sharedTag(m.commitment)
	key := sharedMapperName(verityKind, m.name, tag)
	s := o.shared[key]
	if s == nil {
		s = &sharedStack{name: m.name, tag: tag, commitment: m.commitment, device: m.device, unencrypted: m.unencrypted}
		if o.shared == nil {
			o.shared = map[string]*sharedStack{}
		}
		o.shared[key] = s
	}
	if subtle.ConstantTimeCompare(s.commitment[:], m.commitment[:]) != 1 {
		return nil, ErrNotAuthorized
	}
	if s.device != m.device {
		return nil, ErrVolumeInUse
	}
	s.refs++
	s.idleSince = time.Time{}
	return s, nil
}

// buildShared opens whatever of the stack is not open yet, and volumed's own
// mount of it when the stack is to linger. A failed build closes what it
// opened, so the stack is either whole or not open at all.
func (o *Opener) buildShared(ctx context.Context, s *sharedStack, b volume.Blob, key []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	stack := s.layers()
	if s.built < len(stack) {
		lower := s.device
		if s.built > 0 {
			lower = devPath(stack[s.built-1].mapper())
		}
		for _, l := range stack[s.built:] {
			if err := l.open(ctx, o.Ops, lower, b, key); err != nil {
				o.closeSharedLocked(ctx, s)
				return err
			}
			s.built++
			lower = devPath(l.mapper())
		}
	}
	if !s.held && o.lingerFor(s) > 0 {
		// The stack is usable without it: only the linger is lost.
		s.held = o.holdShared(ctx, s) == nil
	}
	return nil
}

// releaseShared drops a pod's reference. The last one closes the stack at once
// unless it is to linger, in which case the reaper closes it later.
func (o *Opener) releaseShared(ctx context.Context, s *sharedStack) {
	o.mu.Lock()
	s.refs--
	idle := s.refs == 0
	if idle {
		s.idleSince = o.now()
	}
	o.mu.Unlock()
	if idle && o.lingerFor(s) == 0 {
		o.closeShared(ctx, s)
	}
}

// CloseIdleShared closes the stacks no pod has used for their linger, and
// retries those whose close failed. The reaper calls it each sweep.
func (o *Opener) CloseIdleShared(ctx context.Context) {
	o.mu.Lock()
	var due []*sharedStack
	now := o.now()
	for _, s := range o.shared {
		if s.refs == 0 && now.Sub(s.idleSince) >= o.lingerFor(s) {
			due = append(due, s)
		}
	}
	o.mu.Unlock()
	for _, s := range due {
		o.closeShared(ctx, s)
	}
}

// closeShared closes an unused stack, top first, and forgets it once it is
// closed. A pod that took a reference meanwhile keeps it open.
func (o *Opener) closeShared(ctx context.Context, s *sharedStack) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o.mu.Lock()
	inUse := s.refs > 0
	o.mu.Unlock()
	if inUse {
		return
	}
	cleanup, cancel := cleanupContext(ctx)
	defer cancel()
	o.closeSharedLocked(cleanup, s)
	o.mu.Lock()
	if s.refs == 0 && s.built == 0 && o.shared[s.top().mapper()] == s {
		delete(o.shared, s.top().mapper())
	}
	o.mu.Unlock()
}

// closeSharedLocked unmounts volumed's own mount and closes the open layers,
// top first and past a failure; built keeps what did not close. Caller holds
// s.mu.
func (o *Opener) closeSharedLocked(ctx context.Context, s *sharedStack) {
	if s.held {
		_ = o.Ops.Unmount(ctx, o.holderPath(s))
		s.held = false
	}
	stack := s.layers()
	for s.built > 0 {
		if stack[s.built-1].close(ctx, o.Ops) != nil {
			return
		}
		s.built--
	}
}

// holdShared mounts the stack under HolderDir, so its filesystem, and the page
// cache with it, outlives the pods' mounts. A mount left there by an earlier
// volumed is detached first, so mounts do not stack up on the directory.
func (o *Opener) holdShared(ctx context.Context, s *sharedStack) error {
	path := o.holderPath(s)
	_ = o.Ops.Unmount(ctx, path)
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return s.top().mountVolume(ctx, o.Ops, dir)
}

func (o *Opener) holderPath(s *sharedStack) string {
	return filepath.Join(o.HolderDir, s.top().mapper())
}

// lingerFor is how long the stack stays open after its last pod: SharedLinger
// for an unencrypted volume, and none for an encrypted one, whose plaintext is
// not kept mapped for a pod that may never come.
func (o *Opener) lingerFor(s *sharedStack) time.Duration {
	if !s.unencrypted || o.HolderDir == "" {
		return 0
	}
	return o.SharedLinger
}

func (o *Opener) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// openShared mounts the node's stack for the mount's commitment at target,
// building the stack when no pod has it open.
func (o *Opener) openShared(ctx context.Context, m *mount, b volume.Blob, key []byte, target *os.File) error {
	o.mu.Lock()
	s, err := o.acquireShared(m)
	if err == nil {
		m.shared = s
	}
	o.mu.Unlock()
	if err != nil {
		return err
	}
	if err := o.buildShared(ctx, s, b, key); err != nil {
		return err
	}
	if err := s.top().mountVolume(ctx, o.Ops, target); err != nil {
		return fmt.Errorf("volumed: mount: %w", err)
	}
	o.mu.Lock()
	m.target = target.Name()
	o.mu.Unlock()
	return nil
}
