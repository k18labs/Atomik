package health

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func TestCheckProcessHealth(t *testing.T) {
	check := domain.HealthCheck{Kind: "process", Interval: time.Second, Timeout: 100 * time.Millisecond}
	if err := Check(context.Background(), check, true, nil, nil); err != nil {
		t.Fatalf("running process check failed: %v", err)
	}
	if err := Check(context.Background(), check, false, nil, nil); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("stopped process check error = %v", err)
	}
}

func TestCheckHTTPHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	check := domain.HealthCheck{Kind: "http", Target: server.URL, Interval: time.Second, Timeout: time.Second}
	if err := Check(context.Background(), check, true, nil, nil); err != nil {
		t.Fatalf("2xx HTTP check failed: %v", err)
	}
	check.Target = strings.Replace(server.URL, "http://", "http://user:pass@", 1)
	if err := Check(context.Background(), check, true, nil, nil); err == nil {
		t.Fatal("URL with credentials unexpectedly passed")
	}
}

func TestCheckHTTPRejectsUnhealthyAndRedirectResponses(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer server.Close()
			check := domain.HealthCheck{Kind: "http", Target: server.URL, Interval: time.Second, Timeout: time.Second}
			if err := Check(context.Background(), check, true, nil, nil); err == nil {
				t.Fatalf("status %d unexpectedly passed", status)
			}
		})
	}
}

func TestCheckExecUsesExplicitEnvironmentAndEnforcesTimeout(t *testing.T) {
	check := domain.HealthCheck{Kind: "exec", Target: "probe", Interval: time.Second, Timeout: 30 * time.Millisecond}
	called := false
	runner := func(ctx context.Context, executable string, environment []string) error {
		called = true
		if executable != "probe" || len(environment) != 0 {
			t.Fatalf("exec args = %q %#v", executable, environment)
		}
		<-ctx.Done()
		return ctx.Err()
	}
	err := Check(context.Background(), check, true, nil, runner)
	if !called || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exec probe result called=%v err=%v", called, err)
	}
}

func TestLinuxExecProbeRunsWithoutShellArgumentsAndStopsProcessGroupOnTimeout(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux process-group execution is required")
	}
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok")
	if err := os.WriteFile(okPath, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(okPath, 0700); err != nil {
		t.Fatal(err)
	}
	check := domain.HealthCheck{Kind: "exec", Target: okPath, Interval: time.Second, Timeout: time.Second}
	if err := Check(context.Background(), check, true, nil, nil); err != nil {
		t.Fatalf("successful exec probe failed: %v", err)
	}

	slowPath := filepath.Join(dir, "slow")
	if err := os.WriteFile(slowPath, []byte("#!/bin/sh\nsleep 5 &\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(slowPath, 0700); err != nil {
		t.Fatal(err)
	}
	check.Target = slowPath
	check.Timeout = 50 * time.Millisecond
	start := time.Now()
	err := Check(context.Background(), check, true, nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed exec probe error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("exec process group did not stop promptly: %s", elapsed)
	}
}

func TestCheckRejectsInvalidIntervals(t *testing.T) {
	checks := []domain.HealthCheck{
		{Kind: "process", Interval: time.Second, Timeout: 2 * time.Second},
		{Kind: "process", Interval: 25 * time.Hour, Timeout: time.Second},
		{Kind: "process", Interval: 10 * time.Minute, Timeout: 6 * time.Minute},
	}
	for _, check := range checks {
		if err := Check(context.Background(), check, true, nil, nil); err == nil {
			t.Fatalf("invalid health check unexpectedly passed: %#v", check)
		}
	}
}
