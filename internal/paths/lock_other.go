//go:build !unix && !windows

package paths

import (
	"errors"
	"os"
)

func lockDataDir(*os.File) error {
	return errors.New("exclusive data-directory locking is unsupported on this platform")
}
func unlockDataDir(*os.File) error { return nil }
