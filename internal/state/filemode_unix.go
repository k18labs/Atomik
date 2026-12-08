//go:build !windows

package state

import (
	"fmt"
	"os"
	"path/filepath"
)

// secureDatabaseFile creates a private SQLite file or tightens an existing
// regular file before SQLite opens it and can read persisted workload data.
// The database directory is created by Open with mode 0700 when absent.
func secureDatabaseFile(path string) (string, error) {
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		f, createErr := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if createErr == nil {
			if err := f.Close(); err != nil {
				return "", fmt.Errorf("close newly created database file: %w", err)
			}
			return path, nil
		}
		if !os.IsExist(createErr) {
			return "", fmt.Errorf("create private database file: %w", createErr)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", fmt.Errorf("inspect database file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("database path must be a regular file, not a symlink or special file")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("open database file for permission check: %w", err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat opened database file: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return "", fmt.Errorf("database file changed while securing permissions")
	}
	if err := f.Chmod(0o600); err != nil {
		return "", fmt.Errorf("restrict database file permissions to 0600: %w", err)
	}
	return path, nil
}

func validateBackupPermissions(info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("backup permissions are too broad; require mode 0600 or stricter")
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
