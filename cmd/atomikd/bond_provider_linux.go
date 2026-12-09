//go:build linux

package main

import (
	"path/filepath"

	"github.com/k18labs/atomik/internal/network"
	linuxnetwork "github.com/k18labs/atomik/internal/network/linux"
)

func newPlatformBondProvider(cfg network.Config) (network.Provider, error) {
	store, err := linuxnetwork.NewFileStateStore(filepath.Join(cfg.StateDir, "state.json"))
	if err != nil {
		return nil, err
	}
	return linuxnetwork.NewLinuxProvider(linuxnetwork.Config{
		NodeID: cfg.NodeID, UnderlayAddress: cfg.UnderlayAddress, ListenPort: cfg.ListenPort,
		OverlayCIDR: cfg.OverlayCIDR, StateDir: cfg.StateDir,
	}, store, nil)
}
