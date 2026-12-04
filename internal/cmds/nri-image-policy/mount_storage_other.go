//go:build !linux

package nriimagepolicy

import "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"

type platformStorageInspector struct{}

func newMountStorageInspector() mountStorageInspector {
	return platformStorageInspector{}
}

func (platformStorageInspector) Inspect(string) allowlist.MountStorage {
	return allowlist.MountUnknown
}

type noMountOrigins struct{}

func newMountOriginInspector() mountOriginInspector {
	return noMountOrigins{}
}

func (noMountOrigins) Origin(string) (mountOrigin, bool) {
	return mountOrigin{}, false
}

func (noMountOrigins) VolumeOrigins(string, string) []mountOrigin {
	return nil
}
