package sessionlauncher

import "testing"

func TestParseVsock(t *testing.T) {
	for in, want := range map[string]struct {
		cid  uint32
		auto bool
	}{"0": {0, false}, "4243": {4243, false}, "auto": {0, true}} {
		if cid, auto, err := parseVsock(in); err != nil || cid != want.cid || auto != want.auto {
			t.Errorf("%q = %d, %v, %v", in, cid, auto, err)
		}
	}
	for _, bad := range []string{"", "AUTO", "-1", "4294967296", "7,vhostfd=0"} {
		if _, _, err := parseVsock(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
