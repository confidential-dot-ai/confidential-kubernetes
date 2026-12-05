package cdschain

import (
	"testing"
	"time"
)

func TestCheckLeafBounds(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for _, tc := range []struct {
		name                string
		notBefore, notAfter time.Time
		valid               bool
	}{
		{name: "zero span", notBefore: now, notAfter: now, valid: true},
		{name: "longest span", notBefore: now, notAfter: now.Add(MaxRouterLeafSpan), valid: true},
		{name: "span too long", notBefore: now, notAfter: now.Add(MaxRouterLeafSpan + time.Second)},
		{name: "negative span", notBefore: now, notAfter: now.Add(-time.Second)},
		{name: "starts at the allowance", notBefore: now.Add(ClockAllowance), notAfter: now.Add(ClockAllowance), valid: true},
		{name: "starts past the allowance", notBefore: now.Add(ClockAllowance + time.Second), notAfter: now.Add(ClockAllowance + time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckLeaf(tc.notBefore, tc.notAfter, now); (err == nil) != tc.valid {
				t.Errorf("CheckLeaf(%s, %s, %s) = %v, want valid: %t", tc.notBefore, tc.notAfter, now, err, tc.valid)
			}
		})
	}
}
