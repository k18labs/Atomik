//go:build windows

package state

import (
	"fmt"
	"os"
	"path/filepath"
)

// Windows permissions are governed by ACLs rather than POSIX mode bits. Keep
// the path handling portable; deployments should protect the state directory
// with an ACL that grants access only to the Atomik service identity.
func secureDatabaseFile(path string) (string, error) {
	path = filepath.Clean(path)
	if _, err := os.Stat(path); err == nil {
		return path, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect database file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil && os.IsExist(err) {
		return path, nil
	}
	if err != nil {
		return "", fmt.Errorf("create database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close newly created database file: %w", err)
	}
	return path, nil
}

func validateBackupPermissions(info os.FileInfo) error {
	// Windows access is governed by ACLs, which Go's portable FileInfo mode
	// does not expose. Callers must keep the backup directory ACL restricted.
	return nil
}

func syncDirectory(string) error {
	// Windows directory handles do not support the portable File.Sync call.
	return nil
}
