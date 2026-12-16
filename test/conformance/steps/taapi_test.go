package steps

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cucumber/godog"
)

func TestPrecondition(t *testing.T) {
	refused := errors.New("refused")
	for _, tc := range []struct {
		name        string
		write, via  error
		wantVia     bool
		wantViaUsed bool
		wantErr     error
	}{
		{name: "the write is stored"},
		{name: "the write fails", write: refused, wantErr: refused},
		{name: "the write skips and via stores it", write: godog.ErrSkip, wantVia: true, wantViaUsed: true},
		{name: "a wrapped skip still goes through via", write: fmt.Errorf("ta_request: %w", godog.ErrSkip), wantVia: true, wantViaUsed: true},
		{name: "the write skips and via fails", write: godog.ErrSkip, via: refused, wantVia: true, wantViaUsed: true, wantErr: refused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viaCalled := false
			viaUsed, err := precondition(
				func() error { return tc.write },
				func() error { viaCalled = true; return tc.via },
			)
			if viaCalled != tc.wantVia {
				t.Errorf("via called = %v, want %v", viaCalled, tc.wantVia)
			}
			if viaUsed != tc.wantViaUsed {
				t.Errorf("viaUsed = %v, want %v", viaUsed, tc.wantViaUsed)
			}
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
