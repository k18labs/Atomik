//go:build unix

package paths

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockDataDir(file *os.File) error {
	err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return ErrDataDirLocked
	}
	return err
}

func unlockDataDir(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_UN)
}
