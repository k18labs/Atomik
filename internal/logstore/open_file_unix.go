//go:build unix

package logstore

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openLogFile(path string, flags int, perm os.FileMode) (*os.File, error) {
	unixFlags := unix.O_CLOEXEC | unix.O_NOFOLLOW
	switch flags & (os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		unixFlags |= unix.O_WRONLY
	case os.O_RDWR:
		unixFlags |= unix.O_RDWR
	default:
		unixFlags |= unix.O_RDONLY
	}
	if flags&os.O_CREATE != 0 {
		unixFlags |= unix.O_CREAT
	}
	if flags&os.O_APPEND != 0 {
		unixFlags |= unix.O_APPEND
	}
	if flags&os.O_EXCL != 0 {
		unixFlags |= unix.O_EXCL
	}
	if flags&os.O_TRUNC != 0 {
		unixFlags |= unix.O_TRUNC
	}
	fd, err := unix.Open(path, unixFlags, uint32(perm.Perm()))
	if err != nil {
		return nil, fmt.Errorf("open log file without following symlinks: %w", err)
	}
	return os.NewFile(uintptr(fd), path), nil
}
