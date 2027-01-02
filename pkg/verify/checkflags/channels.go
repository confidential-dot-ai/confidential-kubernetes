package checkflags

import "github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"

var bootChannels = map[string]policy.BootChannel{}

var clusterChannels = map[string]policy.ClusterChannel{}

var workloadChannels = map[string]policy.WorkloadChannel{}

func bootChannel(name, semverRange string) (any, bool) {
	c, ok := bootChannels[name]
	if !ok {
		return nil, false
	}
	c.SemverRange = rangeOr(semverRange, c.SemverRange)
	return c, true
}

func clusterChannel(name, semverRange string) (any, bool) {
	c, ok := clusterChannels[name]
	if !ok {
		return nil, false
	}
	c.SemverRange = rangeOr(semverRange, c.SemverRange)
	return c, true
}

func workloadChannel(name, semverRange string) (any, bool) {
	c, ok := workloadChannels[name]
	if !ok {
		return nil, false
	}
	c.SemverRange = rangeOr(semverRange, c.SemverRange)
	return c, true
}

func rangeOr(given, builtIn string) string {
	if given == "" {
		return builtIn
	}
	return given
}
