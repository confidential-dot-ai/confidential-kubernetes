package taha

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
)

func TestCheckEntryStoreSizeThresholds(t *testing.T) {
	t.Parallel()
	const warnThreshold = haapi.MaxKubeEntry * storeWarnPercent / 100
	for _, tc := range []struct {
		name       string
		compressed int
		wantWarn   bool
		wantErr    bool
	}{
		{"below 75 percent", warnThreshold - 1, false, false},
		{"exact 75 percent", warnThreshold, true, false},
		{"exact 100 percent", haapi.MaxKubeEntry, true, false},
		{"above 100 percent", haapi.MaxKubeEntry + 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			size, err := checkEntryStoreSize(1500000, tc.compressed, haapi.MaxKubeEntry)
			if tc.wantErr {
				wantCompressed := fmt.Sprintf("%d", tc.compressed)
				wantLimit := fmt.Sprintf("%d", haapi.MaxKubeEntry)
				if err == nil || !strings.Contains(err.Error(), wantCompressed) || !strings.Contains(err.Error(), wantLimit) {
					t.Fatalf("err = %v, want error naming %s and %s", err, wantCompressed, wantLimit)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if size.warn != tc.wantWarn || size.compressedBytes != tc.compressed || size.limitBytes != haapi.MaxKubeEntry {
				t.Fatalf("size = %+v, want warn=%v", size, tc.wantWarn)
			}
			var errOut bytes.Buffer
			warnIfNearStoreLimit(&errOut, size)
			if tc.wantWarn {
				if errOut.Len() == 0 || !strings.Contains(errOut.String(), "warning:") {
					t.Fatalf("expected warning line, got %q", errOut.String())
				}
			} else if errOut.Len() != 0 {
				t.Fatalf("unexpected warning: %q", errOut.String())
			}
		})
	}
	if _, err := checkEntryStoreSize(100, 50, 0); err == nil {
		t.Fatal("accepted zero ConfigMap limit")
	}
}
