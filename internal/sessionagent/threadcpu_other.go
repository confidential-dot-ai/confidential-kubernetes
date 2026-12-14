//go:build !linux

package sessionagent

import "time"

// Only a Linux guest has an agent that times its threads.
func threadCPU() time.Duration { return 0 }

func agentTimes() (user, system time.Duration) { return 0, 0 }
