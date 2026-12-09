//go:build !linux

package native

import (
	"errors"
	"os"
)

func processRecoverySupported() bool                          { return false }
func executableIdentity(string) (uint64, uint64, error)       { return 0, 0, ErrRecoveryUnsupported }
func executableFileIdentity(*os.File) (uint64, uint64, error) { return 0, 0, ErrRecoveryUnsupported }
func processStartTicks(int) (uint64, error) {
	return 0, errors.New("process identity verification is unsupported on this platform")
}
func verifyProcessIdentity(int, uint64, string) (bool, error) { return false, ErrRecoveryUnsupported }
func findVerifiedProcess(recoveryEntry) (int, uint64, error)  { return 0, 0, ErrRecoveryUnsupported }
func openVerifiedPidfd(int, uint64, string) (int, error)      { return -1, ErrRecoveryUnsupported }
func closeProcessHandle(int) error                            { return nil }
func processGroupHasMembers(int) (bool, error)                { return false, nil }
