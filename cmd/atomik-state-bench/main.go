// Command atomik-state-bench measures durable audited creates in the
// standalone SQLite state store. Schema setup and warmup operations are
// excluded from the reported per-operation latency distribution.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

type report struct {
	MeasuredAtUTC       string  `json:"measured_at_utc"`
	SourceRevision      string  `json:"source_revision,omitempty"`
	Operation           string  `json:"operation"`
	Backend             string  `json:"backend"`
	Hardware            string  `json:"hardware"`
	GoVersion           string  `json:"go_version"`
	OS                  string  `json:"os"`
	Architecture        string  `json:"architecture"`
	CPUCount            int     `json:"cpu_count"`
	GOMAXPROCS          int     `json:"gomaxprocs"`
	Samples             int     `json:"samples"`
	WarmupOperations    int     `json:"warmup_operations"`
	P50Micros           float64 `json:"p50_latency_us"`
	P95Micros           float64 `json:"p95_latency_us"`
	P99Micros           float64 `json:"p99_latency_us"`
	MeanMicros          float64 `json:"mean_latency_us"`
	OperationsPerSecond float64 `json:"operations_per_second"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "atomik-state-bench:", err)
		os.Exit(2)
	}
}

func run(args []string, output io.Writer) error {
	flags := flag.NewFlagSet("atomik-state-bench", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	samples := flags.Int("samples", 100, "measured audited creates (1-100000)")
	warmups := flags.Int("warmup", 10, "audited creates excluded before measurement (0-100000)")
	hardware := flags.String("hardware", "unspecified", "hardware and virtualization description to include in the report")
	dataDir := flags.String("data-dir", "", "directory for the temporary SQLite database (default: temporary directory)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if *samples < 1 || *samples > 100000 {
		return errors.New("-samples must be between 1 and 100000")
	}
	if *warmups < 0 || *warmups > 100000 {
		return errors.New("-warmup must be between 0 and 100000")
	}
	if *hardware == "" {
		return errors.New("-hardware must not be empty")
	}

	directory := *dataDir
	removeDirectory := false
	if directory == "" {
		var err error
		directory, err = os.MkdirTemp("", "atomik-state-bench-")
		if err != nil {
			return fmt.Errorf("create temporary state directory: %w", err)
		}
		removeDirectory = true
	}
	if removeDirectory {
		defer os.RemoveAll(directory)
	} else if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0o700); err != nil {
			return fmt.Errorf("secure state directory: %w", err)
		}
	}

	result, err := measureStore(context.Background(), filepath.Join(directory, "atomik.db"), *samples, *warmups, *hardware)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		return fmt.Errorf("encode benchmark report: %w", err)
	}
	return nil
}

func measureStore(ctx context.Context, databasePath string, samples, warmups int, hardware string) (report, error) {
	store, err := state.Open(databasePath)
	if err != nil {
		return report{}, fmt.Errorf("open SQLite state store: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = store.Close()
		}
	}()

	runID := strconv.FormatInt(time.Now().UTC().UnixNano(), 36)
	for i := 0; i < warmups; i++ {
		if err := createAuditedAtom(ctx, store, runID, "warmup", i); err != nil {
			return report{}, fmt.Errorf("warmup audited create %d: %w", i, err)
		}
	}

	latencies := make([]float64, samples)
	measuredStart := time.Now()
	for i := 0; i < samples; i++ {
		started := time.Now()
		if err := createAuditedAtom(ctx, store, runID, "measured", i); err != nil {
			return report{}, fmt.Errorf("measured audited create %d: %w", i, err)
		}
		latencies[i] = float64(time.Since(started)) / float64(time.Microsecond)
	}
	measuredElapsed := time.Since(measuredStart)
	if err := store.Close(); err != nil {
		return report{}, fmt.Errorf("close SQLite state store: %w", err)
	}
	closed = true

	var sum float64
	for _, latency := range latencies {
		sum += latency
	}
	return report{
		MeasuredAtUTC:       time.Now().UTC().Format(time.RFC3339),
		SourceRevision:      os.Getenv("ATOMIK_SOURCE_REVISION"),
		Operation:           "sqlite_audited_create",
		Backend:             "sqlite_wal_synchronous_full",
		Hardware:            hardware,
		GoVersion:           runtime.Version(),
		OS:                  runtime.GOOS,
		Architecture:        runtime.GOARCH,
		CPUCount:            runtime.NumCPU(),
		GOMAXPROCS:          runtime.GOMAXPROCS(0),
		Samples:             samples,
		WarmupOperations:    warmups,
		P50Micros:           percentileMicros(latencies, 0.50),
		P95Micros:           percentileMicros(latencies, 0.95),
		P99Micros:           percentileMicros(latencies, 0.99),
		MeanMicros:          sum / float64(samples),
		OperationsPerSecond: float64(samples) / measuredElapsed.Seconds(),
	}, nil
}

func createAuditedAtom(ctx context.Context, store *state.Store, runID, phase string, sequence int) error {
	name := "state-bench-" + runID + "-" + phase + "-" + strconv.Itoa(sequence)
	atom := domain.Atom{Spec: domain.AtomSpec{
		SchemaVersion: domain.CurrentSchemaVersion,
		Name:          name,
		Namespace:     "default",
		Runtime:       domain.RuntimeNative,
		Artifact:      "/bin/true",
		Replicas:      1,
		Resources:     domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 64 << 20},
		Security:      domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}}
	if _, err := store.CreateAtomAudited(ctx, "benchmark-operator", atom); err != nil {
		return err
	}
	return nil
}

func percentileMicros(values []float64, percentile float64) float64 {
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	if len(ordered) == 0 {
		return 0
	}
	index := int(math.Ceil(percentile*float64(len(ordered)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(ordered) {
		index = len(ordered) - 1
	}
	return ordered[index]
}
