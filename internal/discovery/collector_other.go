//go:build !linux

package discovery

import (
	"fmt"
	"runtime"
)

func collect() (Inventory, error) {
	return Inventory{}, fmt.Errorf("local discovery is currently supported on Linux only (current platform: %s)", runtime.GOOS)
}
