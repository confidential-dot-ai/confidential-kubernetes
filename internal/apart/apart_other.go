//go:build !linux

package apart

import "errors"

// Only a Linux guest has a partition to set its processors apart in.
func set(int) (int, func() (Back, error), error) {
	return 0, nil, errors.New("processors are set apart in a Linux guest alone")
}
