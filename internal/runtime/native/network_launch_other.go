//go:build !linux

package native

import (
	"context"
	"os"
	"os/exec"
)

type networkLauncher struct{}

func networkLaunchSupported() bool { return false }

func prepareNetworkLauncher(context.Context, *exec.Cmd, NetworkLaunch, *os.File) (*networkLauncher, *networkRecovery, error) {
	return nil, nil, ErrUnsupportedPolicy
}

func (*networkLauncher) close()                                      {}
func (*networkLauncher) release(context.Context, func() error) error { return ErrUnsupportedPolicy }
func verifyNetworkLaunchProcess(int, uint64, string, *networkRecovery) error {
	return ErrUnsupportedPolicy
}
func verifyProcessNetworkNamespace(_ int, record *networkRecovery) error {
	if record != nil {
		return ErrUnsupportedPolicy
	}
	return nil
}
