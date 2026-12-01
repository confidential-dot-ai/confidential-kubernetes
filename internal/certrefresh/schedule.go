// Package certrefresh schedules certificate replacement within a validity window.
package certrefresh

import "time"

// MinRetryDelay spaces requests when renewal leaves the credential's expiry unchanged.
const MinRetryDelay = 5 * time.Second

func HalfLife(lifetime time.Duration) time.Duration {
	return lifetime / 2
}

// ServingInterval is the renewal interval for ACME and webhook serving certificates.
func ServingInterval(lifetime time.Duration) time.Duration {
	return lifetime - lifetime/3
}

// MeshDelay reserves half the locally remaining validity for obtaining a replacement.
// A replacement with the same expiry can otherwise trigger ever faster retries.
func MeshDelay(now, previousExpiry, expiry time.Time, preferred time.Duration) time.Duration {
	if expiry.IsZero() {
		return preferred
	}
	delay := min(preferred, HalfLife(expiry.Sub(now)))
	if !expiry.After(now) || expiry.Equal(previousExpiry) {
		return max(delay, MinRetryDelay)
	}
	return delay
}
