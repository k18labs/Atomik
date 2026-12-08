// Package health runs bounded readiness probes for an individual workload.
package health

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

// ExecRunner executes a configured executable without a shell. It is injectable
// so callers can apply platform-specific execution controls and tests can
// verify the timeout and arguments without launching arbitrary programs.
type ExecRunner func(context.Context, string, []string) error

const (
	maxProbeInterval = 24 * time.Hour
	maxProbeTimeout  = 5 * time.Minute
)

// Check evaluates one health check. processRunning must reflect a fresh runtime
// inspection by the caller. For exec checks, environment is the explicit set of
// variables passed to the probe; nil means an empty environment.
func Check(ctx context.Context, check domain.HealthCheck, processRunning bool, environment []string, run ExecRunner) error {
	if check.Kind == "" {
		return nil
	}
	if check.Timeout <= 0 || check.Interval <= 0 || check.Timeout > check.Interval || check.Timeout > maxProbeTimeout || check.Interval > maxProbeInterval {
		return errors.New("health check requires positive timeout and interval, timeout no greater than interval, timeout at most 5m, and interval at most 24h")
	}
	probeCtx, cancel := context.WithTimeout(ctx, check.Timeout)
	defer cancel()
	switch check.Kind {
	case "process":
		if !processRunning {
			return errors.New("workload process is not running")
		}
		return probeCtx.Err()
	case "http":
		return checkHTTP(probeCtx, check.Target)
	case "exec":
		if run == nil {
			run = runExecutable
		}
		env := append([]string{}, environment...)
		if err := run(probeCtx, check.Target, env); err != nil {
			if probeCtx.Err() != nil {
				return fmt.Errorf("exec health probe timed out: %w", probeCtx.Err())
			}
			return fmt.Errorf("exec health probe failed: %w", err)
		}
		return probeCtx.Err()
	default:
		return fmt.Errorf("unsupported health check kind %q", check.Kind)
	}
}

func checkHTTP(ctx context.Context, target string) error {
	parsed, err := url.ParseRequestURI(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("HTTP health target must be an absolute http or https URL without credentials or a fragment")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("create HTTP health probe: %w", err)
	}
	transport := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("HTTP health probe timed out: %w", ctx.Err())
		}
		return fmt.Errorf("HTTP health probe failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("HTTP health probe returned status %d", resp.StatusCode)
	}
	// Do not buffer an arbitrary response body. Closing after a small bounded
	// drain keeps the probe's memory and connection cost predictable.
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	return nil
}

func runExecutable(ctx context.Context, executable string, environment []string) error {
	cmd := exec.CommandContext(ctx, executable)
	cmd.Env = append([]string{}, environment...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Run()
}

// IntervalUntilNext returns the requested interval from the end of a probe.
// Controllers can use it to avoid overlapping probes per replica.
func IntervalUntilNext(check domain.HealthCheck, completed time.Time) time.Time {
	return completed.Add(check.Interval)
}
