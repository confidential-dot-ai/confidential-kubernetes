package timestamp

import (
	"testing"
	"time"
)

func TestParseLeapSecond(t *testing.T) {
	tests := []struct {
		in   string
		want time.Time // zero means rejected
	}{
		{"2016-12-31T23:59:60Z", time.Date(2017, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"2015-06-30T23:59:60Z", time.Date(2015, 7, 1, 0, 0, 0, 0, time.UTC)},
		{"2016-12-31T18:59:60-05:00", time.Date(2017, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"2026-09-01T12:34:60Z", time.Time{}},
		{"2016-12-31T23:59:60+01:00", time.Time{}},
		{"2016-12-30T23:59:60Z", time.Time{}},
	}
	for _, tt := range tests {
		got, err := Parse(tt.in)
		if tt.want.IsZero() {
			if err == nil {
				t.Errorf("Parse(%q) = %v, want an error", tt.in, got)
			}
		} else if err != nil || !got.Equal(tt.want) {
			t.Errorf("Parse(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
}
