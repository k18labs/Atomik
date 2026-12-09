package network

import (
	"errors"
	"net/netip"
	"testing"
)

func TestValidateOverlayNonOverlap(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		want                error
	}{
		{"adjacent IPv4", "10.18.0.0/24", "10.18.1.0/24", nil},
		{"equal", "10.18.0.0/24", "10.18.0.0/24", ErrOverlayOverlap},
		{"contained IPv4", "10.18.0.0/24", "10.18.0.64/26", ErrOverlayOverlap},
		{"reverse containment", "10.18.0.64/26", "10.18.0.0/24", ErrOverlayOverlap},
		{"contained IPv6", "fd18::/48", "fd18:0:0:1::/64", ErrOverlayOverlap},
		{"disjoint IPv6", "fd18::/48", "fd19::/48", nil},
		{"different families", "10.18.0.0/24", "fd18::/48", nil},
		{"malformed existing allocation", "10.18.0.0/24", "10.18.0.1/24", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateOverlayNonOverlap(netip.MustParsePrefix(tc.first), netip.MustParsePrefix(tc.second))
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateOverlayNonOverlap(%s, %s) = %v, want %v", tc.first, tc.second, err, tc.want)
			}
		})
	}
}
