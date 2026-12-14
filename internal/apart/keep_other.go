//go:build !linux

package apart

// Only a Linux program keeps its threads to some of a guest's processors.
func keepTo(int) error { return nil }

func startWide(start func() error) error { return start() }
