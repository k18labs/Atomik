//go:build !unix && !windows

package logstore

import (
	"errors"
	"fmt"
	"os"
)

func openLogFile(path string, flags int, perm os.FileMode) (*os.File, error) {
	before, beforeErr := os.Lstat(path)
	if beforeErr == nil && (!before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0) {
		return nil, errors.New("refuse non-regular workload log path")
	}
	if beforeErr != nil && !errors.Is(beforeErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect workload log path: %w", beforeErr)
	}
	file, err := os.OpenFile(path, flags, perm)
	if err != nil {
		return nil, fmt.Errorf("open workload log: %w", err)
	}
	opened, statErr := file.Stat()
	after, pathErr := os.Lstat(path)
	if statErr != nil || pathErr != nil || !opened.Mode().IsRegular() || after.Mode()&os.ModeSymlink != 0 || !after.Mode().IsRegular() || !os.SameFile(opened, after) {
		_ = file.Close()
		if statErr != nil {
			return nil, fmt.Errorf("inspect opened workload log: %w", statErr)
		}
		if pathErr != nil {
			return nil, fmt.Errorf("inspect workload log path after open: %w", pathErr)
		}
		return nil, errors.New("refuse non-regular or replaced workload log path")
	}
	return file, nil
}
