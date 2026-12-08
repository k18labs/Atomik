package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var ErrDataDirLocked = errors.New("Atomik data directory is already in use")

// DataDirLock holds exclusive ownership of one daemon data directory.
type DataDirLock struct {
	file      *os.File
	closeOnce sync.Once
	closeErr  error
}

// AcquireDataDirLock prevents multiple daemons from reconciling the same
// desired state or adopting each other's native processes.
func AcquireDataDirLock(dir string) (*DataDirLock, error) {
	if dir == "" {
		return nil, errors.New("data directory is empty")
	}
	path := filepath.Join(dir, "atomikd.lock")
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("data-directory lock path must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect data-directory lock: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open data-directory lock: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure data-directory lock: %w", err)
	}
	if err := lockDataDir(file); err != nil {
		_ = file.Close()
		if errors.Is(err, ErrDataDirLocked) {
			return nil, err
		}
		return nil, fmt.Errorf("lock data directory: %w", err)
	}
	return &DataDirLock{file: file}, nil
}

// Close releases directory ownership. The persistent lock file is kept in
// place so another process cannot race onto a newly created inode.
func (l *DataDirLock) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		unlockErr := unlockDataDir(l.file)
		closeErr := l.file.Close()
		l.closeErr = errors.Join(unlockErr, closeErr)
	})
	return l.closeErr
}
