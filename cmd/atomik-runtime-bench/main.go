// Command atomik-runtime-bench measures the local native workload lifecycle.
// Run it on Linux with an explicitly trusted, long-running executable.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/runtime/native"
)

type report struct {
	MeasuredAtUTC        string  `json:"measured_at_utc"`
	SourceRevision       string  `json:"source_revision,omitempty"`
	Hardware             string  `json:"hardware"`
	Executable           string  `json:"executable"`
	GoVersion            string  `json:"go_version"`
	OS                   string  `json:"os"`
	Architecture         string  `json:"architecture"`
	CPUCount             int     `json:"cpu_count"`
	Samples              int     `json:"samples"`
	StartP50Millis       float64 `json:"durable_start_p50_ms"`
	StartP95Millis       float64 `json:"durable_start_p95_ms"`
	StartP99Millis       float64 `json:"durable_start_p99_ms"`
	StopCleanupP50Millis float64 `json:"stop_cleanup_p50_ms"`
	StopCleanupP95Millis float64 `json:"stop_cleanup_p95_ms"`
	StopCleanupP99Millis float64 `json:"stop_cleanup_p99_ms"`
	ObservedRSSP50Bytes  int64   `json:"observed_workload_rss_p50_bytes"`
	ObservedRSSP95Bytes  int64   `json:"observed_workload_rss_p95_bytes"`
	ObservedRSSP99Bytes  int64   `json:"observed_workload_rss_p99_bytes"`
}

func main() {
	samples := flag.Int("samples", 20, "number of process start/stop samples (1-10000)")
	hardware := flag.String("hardware", "unspecified", "host CPU and memory description")
	executable := flag.String("executable", "/bin/sleep", "trusted long-running executable to measure")
	sleepSeconds := flag.Int("sleep-seconds", 30, "argument passed to the executable")
	flag.Parse()
	if runtime.GOOS != "linux" {
		fatal(errors.New("native lifecycle measurement requires Linux"))
	}
	if *samples < 1 || *samples > 10000 || *hardware == "" || *sleepSeconds < 2 || *sleepSeconds > 3600 {
		fatal(errors.New("invalid samples, hardware description, or sleep duration"))
	}
	path, err := filepath.Abs(*executable)
	if err != nil {
		fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		fatal(fmt.Errorf("read benchmark executable: %w", err))
	}
	digest := sha256.Sum256(content)
	tempDir, err := os.MkdirTemp("", "atomik-runtime-bench-")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(tempDir)
	engine := native.New(native.WithRecoveryFile(filepath.Join(tempDir, "processes.json")))
	defer func() {
		if err := engine.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "atomik-runtime-bench: close runtime:", err)
		}
	}()
	spec := domain.AtomSpec{
		Name: "runtime-benchmark", Runtime: domain.RuntimeNative, Replicas: 1,
		Artifact: path, Digest: "sha256:" + hex.EncodeToString(digest[:]), Args: []string{strconv.Itoa(*sleepSeconds)},
		Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	prepared, err := engine.Prepare(context.Background(), spec)
	if err != nil {
		fatal(fmt.Errorf("prepare native benchmark workload: %w", err))
	}
	starts, stops := make([]float64, 0, *samples), make([]float64, 0, *samples)
	rsses := make([]int64, 0, *samples)
	for i := 0; i < *samples; i++ {
		owner := native.WorkloadIdentity{AtomID: "runtime-benchmark", Generation: 1, Replica: i}
		start := time.Now()
		handle, err := engine.StartOwned(context.Background(), prepared, owner)
		if err != nil {
			fatal(fmt.Errorf("start sample %d: %w", i, err))
		}
		starts = append(starts, float64(time.Since(start))/float64(time.Millisecond))
		status, err := engine.Inspect(context.Background(), handle)
		if err != nil {
			fatal(fmt.Errorf("inspect sample %d: %w", i, err))
		}
		rss, err := readRSS(status.PID)
		if err != nil {
			fatal(fmt.Errorf("read RSS for sample %d: %w", i, err))
		}
		rsses = append(rsses, rss)
		stop := time.Now()
		if err := engine.Stop(context.Background(), handle, time.Second); err != nil {
			fatal(fmt.Errorf("stop sample %d: %w", i, err))
		}
		if err := engine.Cleanup(context.Background(), handle); err != nil {
			fatal(fmt.Errorf("cleanup sample %d: %w", i, err))
		}
		stops = append(stops, float64(time.Since(stop))/float64(time.Millisecond))
	}
	result := report{
		MeasuredAtUTC: time.Now().UTC().Format(time.RFC3339), SourceRevision: sourceRevision(),
		Hardware: *hardware, Executable: path, GoVersion: runtime.Version(), OS: runtime.GOOS,
		Architecture: runtime.GOARCH, CPUCount: runtime.NumCPU(), Samples: *samples,
		StartP50Millis: percentile(starts, .50), StartP95Millis: percentile(starts, .95),
		StartP99Millis:       percentile(starts, .99),
		StopCleanupP50Millis: percentile(stops, .50), StopCleanupP95Millis: percentile(stops, .95), StopCleanupP99Millis: percentile(stops, .99),
		ObservedRSSP50Bytes: int64(percentileInt64(rsses, .50)), ObservedRSSP95Bytes: int64(percentileInt64(rsses, .95)), ObservedRSSP99Bytes: int64(percentileInt64(rsses, .99)),
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fatal(err)
	}
}

func readRSS(pid int) (int64, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "statm"))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, errors.New("invalid /proc statm data")
	}
	residentPages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || residentPages < 0 {
		return 0, errors.New("invalid resident page count")
	}
	return residentPages * int64(os.Getpagesize()), nil
}

func sourceRevision() string {
	if revision := os.Getenv("ATOMIK_SOURCE_REVISION"); revision != "" {
		return revision
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			return setting.Value
		}
	}
	return ""
}

func percentile(values []float64, p float64) float64 {
	sort.Float64s(values)
	return values[int(float64(len(values)-1)*p)]
}

func percentileInt64(values []int64, p float64) float64 {
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	return float64(values[int(float64(len(values)-1)*p)])
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "atomik-runtime-bench:", err)
	os.Exit(2)
}
