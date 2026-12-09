//go:build linux

package linux

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func ensurePrivateKey(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("WireGuard private key path must be absolute")
	}
	if _, err := LoadPrivateKey(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := requirePrivateDirectory(directory); err != nil {
		return err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(directory, ".wireguard-key-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	fileErr := tmp.Chmod(0600)
	if fileErr == nil {
		_, fileErr = tmp.WriteString(key.String() + "\n")
	}
	if fileErr == nil {
		fileErr = tmp.Sync()
	}
	closeErr := tmp.Close()
	if fileErr != nil || closeErr != nil {
		return errors.Join(fileErr, closeErr)
	}
	if err := os.Link(tmpPath, path); err != nil {
		if os.IsExist(err) {
			_, loadErr := LoadPrivateKey(path)
			return loadErr
		}
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr = dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func LoadPrivateKey(path string) (wgtypes.Key, error) {
	if !filepath.IsAbs(path) {
		return wgtypes.Key{}, fmt.Errorf("WireGuard private key path must be absolute")
	}
	if err := requirePrivateDirectory(filepath.Dir(path)); err != nil {
		return wgtypes.Key{}, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return wgtypes.Key{}, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return wgtypes.Key{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return wgtypes.Key{}, fmt.Errorf("WireGuard private key must be a regular file with mode 0600")
	}
	rawBytes, err := io.ReadAll(io.LimitReader(file, 256))
	if err != nil {
		return wgtypes.Key{}, err
	}
	if len(rawBytes) > 128 {
		return wgtypes.Key{}, fmt.Errorf("WireGuard private key file is too large")
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(string(rawBytes)))
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("parse local WireGuard private key: %w", err)
	}
	return key, nil
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("WireGuard private key directory must be a private real directory")
	}
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("WireGuard private key directory is empty")
	}
	return nil
}

// GenerateWorkloadKey returns key material for local namespace setup. Callers
// must not serialize or log the private half.
func GenerateWorkloadKey() (private, public string, err error) {
	curve := ecdh.X25519()
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}
