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

func TestParseFraction(t *testing.T) {
	tests := []struct {
		in      string
		wantUTC string // empty means refused
	}{
		{
			in:      "2026-09-01T12:34:56.5Z",
			wantUTC: "2026-09-01T12:34:56.5Z",
		},
		{
			in:      "2026-09-01T12:34:56.000000001Z",
			wantUTC: "2026-09-01T12:34:56.000000001Z",
		},
		{
			in:      "2026-09-01T12:34:56.123456789+01:00",
			wantUTC: "2026-09-01T11:34:56.123456789Z",
		},
		{
			in:      "2026-09-01T12:34:56.0000000001Z",
			wantUTC: "",
		},
		{
			in:      "2026-09-01T12:34:56.0000000000Z",
			wantUTC: "",
		},
		{
			in:      "2016-12-31T23:59:60.9999999999Z",
			wantUTC: "",
		},
	}
	for _, tt := range tests {
		got, err := Parse(tt.in)
		if tt.wantUTC == "" {
			if err == nil {
				t.Errorf("Parse(%q) = %v, want an error", tt.in, got)
			}
		} else if err != nil || got.UTC().Format(time.RFC3339Nano) != tt.wantUTC {
			t.Errorf("Parse(%q) = %v, %v; want %s", tt.in, got, err, tt.wantUTC)
		}
	}
}
