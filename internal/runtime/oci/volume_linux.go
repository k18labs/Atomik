//go:build linux

package oci

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func validateVolumeRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", nil
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || len(root) > maxVolumeRootPath || strings.ContainsAny(root, ",=\x00\r\n") || root == "/" {
		return "", errors.New("OCI volume root must be a clean absolute path under 2048 bytes other than / and contain no commas or control characters")
	}
	fd, err := openDirectoryNoFollow(root)
	if err != nil {
		return "", fmt.Errorf("open OCI volume root without following symlinks: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return "", fmt.Errorf("inspect OCI volume root: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o7777 != 0o700 {
		return "", errors.New("OCI volume root must be a daemon-owned directory with exactly mode 0700")
	}
	return root, nil
}

func persistentClaimPath(root, ownerID, claimName string) (string, error) {
	if root == "" || !validVolumeOwnerID(ownerID) || !validObjectName(claimName) {
		return "", errors.New("volume root, stable Atomik atom ID, and DNS-style claim name are required")
	}
	if _, err := validateVolumeRoot(root); err != nil {
		return "", err
	}
	fd, err := openDirectoryNoFollow(root)
	if err != nil {
		return "", fmt.Errorf("reopen private volume root: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	for _, component := range []string{"owners", ownerID, claimName} {
		next, openErr := openOrCreatePrivateDir(fd, component)
		if openErr != nil {
			return "", fmt.Errorf("open claim directory %q without following symlinks: %w", component, openErr)
		}
		unix.Close(fd)
		fd = next
	}
	return filepath.Join(root, "owners", ownerID, claimName), nil
}

func openDirectoryNoFollow(absolute string) (int, error) {
	if !filepath.IsAbs(absolute) || filepath.Clean(absolute) != absolute {
		return -1, errors.New("path must be absolute and clean")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(absolute, "/"), "/") {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			unix.Close(fd)
			return -1, openErr
		}
		var stat unix.Stat_t
		if statErr := unix.Fstat(next, &stat); statErr != nil {
			unix.Close(next)
			unix.Close(fd)
			return -1, statErr
		}
		if stat.Mode&0o022 != 0 && stat.Mode&unix.S_ISVTX == 0 {
			unix.Close(next)
			unix.Close(fd)
			return -1, errors.New("volume root path crosses a group/world-writable directory without the sticky bit")
		}
		unix.Close(fd)
		fd = next
	}
	return fd, nil
}

func openOrCreatePrivateDir(parent int, name string) (int, error) {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err == unix.ENOENT {
		if err = unix.Mkdirat(parent, name, 0o700); err != nil && err != unix.EEXIST {
			return -1, err
		}
		fd, err = unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		return -1, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o7777 != 0o700 {
		unix.Close(fd)
		return -1, errors.New("claim directory must be daemon-owned with exactly mode 0700")
	}
	return fd, nil
}
