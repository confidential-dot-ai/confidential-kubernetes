//go:build !linux

package timerslack

import "time"

// Only a Linux program gives its threads a timer slack of their own.
func set(time.Duration) error { return nil }

func startWithDefault(start func() error) error { return start() }
