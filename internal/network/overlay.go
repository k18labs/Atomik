package network

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrOverlayOverlap identifies conflicting node overlay allocations.
var ErrOverlayOverlap = errors.New("overlay CIDRs overlap")

var privateOverlayRanges = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// ValidateOverlayPrefix requires a canonical allocation wholly within an IPv4
// private-use range or the IPv6 unique-local range, with room for host addresses.
func ValidateOverlayPrefix(prefix netip.Prefix) error {
	if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().BitLen()-prefix.Bits() < 2 {
		return fmt.Errorf("%w: overlay CIDR must be canonical with at least two host bits", ErrInvalid)
	}
	for _, allowed := range privateOverlayRanges {
		if prefix.Bits() >= allowed.Bits() && allowed.Contains(prefix.Addr()) {
			return nil
		}
	}
	return fmt.Errorf("%w: overlay CIDR must be within RFC1918 IPv4 or IPv6 ULA space", ErrInvalid)
}

// ValidateOverlayNonOverlap checks two allocations. A state backend must call
// it within the same transaction that publishes the allocation.
func ValidateOverlayNonOverlap(first, second netip.Prefix) error {
	if err := ValidateOverlayPrefix(first); err != nil {
		return fmt.Errorf("first overlay: %w", err)
	}
	if err := ValidateOverlayPrefix(second); err != nil {
		return fmt.Errorf("second overlay: %w", err)
	}
	if first.Overlaps(second) {
		return fmt.Errorf("%w: %s and %s", ErrOverlayOverlap, first, second)
	}
	return nil
}
