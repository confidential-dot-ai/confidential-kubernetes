//go:build !linux

package nriimagepolicy

func nullDevice(string) bool              { return false }
func nodeRootFile(string) bool            { return false }
func nodeRootUnavailable() (string, bool) { return "unsupported platform", false }
