//go:build linux

package linux

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/vishvananda/netns"
)

func TestNewNamedNamespaceRestoresCallingThreadAfterSuccess(t *testing.T) {
	current := netns.NsHandle(11)
	created, err := createNamedNamespaceWith(
		"testns",
		func(name string) (netns.NsHandle, error) {
			if name != "testns" {
				t.Fatalf("name=%q", name)
			}
			current = 22
			return 22, nil
		},
		func() (netns.NsHandle, error) { return current, nil },
		func(ns netns.NsHandle) error { current = ns; return nil },
		func(netns.NsHandle) error { return nil },
		func() {}, func() {},
	)
	if err != nil || created != 22 || current != 11 {
		t.Fatalf("created=%d current=%d err=%v", created, current, err)
	}
}

func TestNewNamedNamespaceRestoresCallingThreadAfterCreationError(t *testing.T) {
	want := errors.New("mount failed after unshare")
	current := netns.NsHandle(31)
	created, err := createNamedNamespaceWith(
		"broken",
		func(string) (netns.NsHandle, error) { current = 32; return netns.None(), want },
		func() (netns.NsHandle, error) { return current, nil },
		func(ns netns.NsHandle) error { current = ns; return nil },
		func(netns.NsHandle) error { return nil },
		func() {}, func() {},
	)
	if created != netns.None() || !errors.Is(err, want) || current != 31 {
		t.Fatalf("created=%d current=%d err=%v", created, current, err)
	}
}

func TestNewNamedNamespaceDiscardsThreadWhenRestoreFails(t *testing.T) {
	current := netns.NsHandle(41)
	unlocked := false
	created, err := createNamedNamespaceWith(
		"restore-failure",
		func(string) (netns.NsHandle, error) { current = 42; return 42, nil },
		func() (netns.NsHandle, error) { return current, nil },
		func(netns.NsHandle) error { return errors.New("setns denied") },
		func(netns.NsHandle) error { return nil },
		func() {}, func() { unlocked = true },
	)
	if created != netns.None() || err == nil || unlocked {
		t.Fatalf("created=%d err=%v unlocked=%v", created, err, unlocked)
	}
}

func TestDefaultRoutePlanIsActualZeroPrefix(t *testing.T) {
	for _, address := range []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("fd00::2")} {
		got := workloadDefaultRoutePrefix(address)
		want := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if address.Is6() {
			want = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		if got != want {
			t.Errorf("default route for %s=%s want %s", address, got, want)
		}
	}
}
