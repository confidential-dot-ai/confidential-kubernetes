package cdschain_test

import (
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// A page is the public envelope exactly: every member present, entries an
// array, names in their case, version 1.
func TestParsePage(t *testing.T) {
	head := `"head":{"seq":0,"hash":"` + strings.Repeat("00", 32) + `"}`
	oldHead := `"head":{"v":1,"cluster":"lane","seq":0,"hash":"` + strings.Repeat("00", 32) + `"}`
	tests := []struct {
		name    string
		page    string
		wantErr bool
	}{
		{name: "empty", page: `{"v":1,"cluster":"lane",` + head + `,"entries":[]}`},
		{name: "null_entries", page: `{"v":1,"cluster":"lane",` + head + `,"entries":null}`, wantErr: true},
		{name: "no_entries", page: `{"v":1,"cluster":"lane",` + head + `}`, wantErr: true},
		{name: "no_version", page: `{"cluster":"lane",` + head + `,"entries":[]}`, wantErr: true},
		{name: "other_version", page: `{"v":2,"cluster":"lane",` + head + `,"entries":[]}`, wantErr: true},
		{name: "no_cluster", page: `{"v":1,` + head + `,"entries":[]}`, wantErr: true},
		{name: "null_head", page: `{"v":1,"cluster":"lane","head":null,"entries":[]}`, wantErr: true},
		{name: "member_in_another_case", page: `{"v":1,"Cluster":"lane",` + head + `,"entries":[]}`, wantErr: true},
		{name: "unknown_member", page: `{"v":1,"cluster":"lane",` + head + `,"entries":[],"x":1}`, wantErr: true},
		{name: "version_and_cluster_in_head", page: `{"v":1,"cluster":"lane",` + oldHead + `,"entries":[]}`, wantErr: true},
		{name: "replica_envelope", page: `{"entries":[],` + oldHead + `}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := cdschain.ParsePage([]byte(tt.page))
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParsePage(%s) = %v, want error %v", tt.page, err, tt.wantErr)
			}
			if err == nil && (len(p.Entries) != 0 || p.Cluster != "lane") {
				t.Errorf("ParsePage(%s) = %d entries of cluster %q, want 0 of lane", tt.page, len(p.Entries), p.Cluster)
			}
		})
	}
}
