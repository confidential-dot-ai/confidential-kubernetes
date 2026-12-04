package cdschain_test

import (
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// A replica answers a page past its head with null entries, which reads as
// an empty page; every other departure from the envelope is refused.
func TestParsePage(t *testing.T) {
	head := `"head":{"v":1,"cluster":"lane","seq":0,"hash":"` + strings.Repeat("00", 32) + `"}`
	tests := []struct {
		name    string
		page    string
		wantErr bool
	}{
		{name: "empty", page: `{"entries":[],` + head + `}`},
		{name: "null_entries", page: `{"entries":null,` + head + `}`},
		{name: "no_entries", page: `{` + head + `}`, wantErr: true},
		{name: "null_entries_in_another_case", page: `{"Entries":null,` + head + `}`, wantErr: true},
		{name: "null_head", page: `{"entries":null,"head":null}`, wantErr: true},
		{name: "unknown_member", page: `{"entries":null,"x":1,` + head + `}`, wantErr: true},
		{name: "other_head_version", page: `{"entries":[],` + strings.Replace(head, `"v":1`, `"v":2`, 1) + `}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := cdschain.ParsePage([]byte(tt.page))
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParsePage(%s) = %v, want error %v", tt.page, err, tt.wantErr)
			}
			if err == nil && len(p.Entries) != 0 {
				t.Errorf("ParsePage(%s) = %d entries, want 0", tt.page, len(p.Entries))
			}
		})
	}
}
