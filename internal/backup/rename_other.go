//go:build !linux && !windows

package backup

import (
	"fmt"
)

func renameNoReplace(oldPath, newPath string) error {
	return fmt.Errorf("atomic no-replace restore is unsupported on this platform")
}
