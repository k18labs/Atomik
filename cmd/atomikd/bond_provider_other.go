//go:build !linux

package main

import "github.com/k18labs/atomik/internal/network"

func newPlatformBondProvider(network.Config) (network.Provider, error) {
	return nil, network.ErrUnavailable
}
