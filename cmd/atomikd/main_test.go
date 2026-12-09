package main

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/k18labs/atomik/internal/controller"
)

func TestStandaloneEtcdModeRequiresMTLSConfiguration(t *testing.T) {
	err := run([]string{"standalone", "--state-backend", "etcd"})
	if err == nil || !strings.Contains(err.Error(), "requires --etcd-endpoints") {
		t.Fatalf("run() error = %v, want missing Etcd configuration", err)
	}
}

func TestStandaloneSQLiteModeRejectsEtcdFlags(t *testing.T) {
	err := run([]string{"standalone", "--etcd-endpoints", "https://etcd.example:2379"})
	if err == nil || !strings.Contains(err.Error(), "require --state-backend etcd") {
		t.Fatalf("run() error = %v, want explicit backend selection", err)
	}
}

func TestIsLoopbackAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:7681", "[::1]:7681"} {
		if !isLoopbackAddress(address) {
			t.Errorf("%q should be loopback", address)
		}
	}
	for _, address := range []string{"0.0.0.0:7681", "192.0.2.10:7681", "localhost:7681", "7681"} {
		if isLoopbackAddress(address) {
			t.Errorf("%q must not be accepted as a loopback address", address)
		}
	}
}

func TestListenAndReconcileDoesNotReconcileWhenAddressIsUnavailable(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	called := false
	listener, err := listenAndReconcile(occupied.Addr().String(), func() error {
		called = true
		return nil
	})
	if err == nil {
		if listener != nil {
			_ = listener.Close()
		}
		t.Fatal("listenAndReconcile unexpectedly bound an occupied address")
	}
	if listener != nil {
		_ = listener.Close()
		t.Fatal("listenAndReconcile returned a listener after bind failure")
	}
	if called {
		t.Fatal("reconciliation ran before listener binding succeeded")
	}
}

func TestListenAndReconcileReturnsBoundListenerAfterReconciliation(t *testing.T) {
	called := false
	listener, err := listenAndReconcile("127.0.0.1:0", func() error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if !called {
		t.Fatal("reconciliation was not called after binding")
	}
}

func TestListenAndReconcileClosesListenerWhenReconcileFails(t *testing.T) {
	wantErr := errors.New("initial reconcile failed")
	listener, err := listenAndReconcile("127.0.0.1:0", func() error { return wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
	if listener != nil {
		t.Fatal("listener should not escape when reconciliation fails")
	}
}

func TestValidateLogLimit(t *testing.T) {
	for _, bytes := range []int{1, 16 << 10, 64 << 10} {
		if err := validateLogLimit(bytes); err != nil {
			t.Errorf("validateLogLimit(%d): %v", bytes, err)
		}
	}
	for _, bytes := range []int{0, -1, (64 << 10) + 1} {
		if err := validateLogLimit(bytes); err == nil {
			t.Errorf("validateLogLimit(%d) unexpectedly succeeded", bytes)
		}
	}
}

func TestWorkloadLogOptionsBoundDiskRetention(t *testing.T) {
	options, err := workloadLogOptions(16<<10, 1, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	if options.MaxActiveHandles != controller.DefaultMaxProcesses || options.TotalBytes != 64<<20 {
		t.Fatalf("unexpected log options: %+v", options)
	}
	for _, values := range [][3]int64{
		{0, 1, 64 << 20},
		{16 << 10, -1, 64 << 20},
		{16 << 10, 17, 64 << 20},
		{16 << 10, 1, 1 << 20},
		{64 << 20, 16, 1 << 30},
	} {
		if _, err := workloadLogOptions(values[0], int(values[1]), values[2]); err == nil {
			t.Errorf("workloadLogOptions(%d,%d,%d) unexpectedly succeeded", values[0], values[1], values[2])
		}
	}
}
