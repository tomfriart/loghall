//go:build windows

package main

import "fmt"

func getDiskUsage(path string) (total, free int64, err error) {
	return 0, 0, fmt.Errorf("disk usage not supported on windows")
}
