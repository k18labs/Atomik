// Command atomik-bench measures deterministic scheduler planning workloads.
// It is a development tool and does not contact a daemon or modify state.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/scheduler"
)

type scenario struct {
	Nodes               int     `json:"nodes"`
	Replicas            int     `json:"replicas"`
	Samples             int     `json:"samples"`
	AvgPlansPerSample   float64 `json:"avg_plans_per_sample"`
	P50SampleMeanMicros float64 `json:"sample_mean_p50_us"`
	P95SampleMeanMicros float64 `json:"sample_mean_p95_us"`
	P99SampleMeanMicros float64 `json:"sample_mean_p99_us"`
	MeanMicros          float64 `json:"mean_us"`
	PlansPerSec         float64 `json:"plans_per_second"`
	AvgAllocBytes       uint64  `json:"avg_alloc_bytes_per_plan"`
	AvgAllocs           uint64  `json:"avg_allocations_per_plan"`
}

type report struct {
	MeasuredAtUTC string     `json:"measured_at_utc"`
	Hardware      string     `json:"hardware"`
	GoVersion     string     `json:"go_version"`
	OS            string     `json:"os"`
	Architecture  string     `json:"architecture"`
	CPUCount      int        `json:"cpu_count"`
	GOMAXPROCS    int        `json:"gomaxprocs"`
	WarmupPlans   int        `json:"warmup_plans_per_scenario"`
	Scenarios     []scenario `json:"scenarios"`
}

func main() {
	samples := flag.Int("samples", 100, "timed samples per scenario (1-100000)")
	hardware := flag.String("hardware", "unspecified", "hardware description to include in the report")
	flag.Parse()
	if *samples < 1 || *samples > 100000 {
		fatal(errors.New("-samples must be between 1 and 100000"))
	}
	if *hardware == "" {
		fatal(errors.New("-hardware must not be empty"))
	}

	const warmups = 20
	const minimumSampleDuration = 50 * time.Millisecond
	result := report{
		MeasuredAtUTC: time.Now().UTC().Format(time.RFC3339),
		Hardware:      *hardware,
		GoVersion:     runtime.Version(),
		OS:            runtime.GOOS,
		Architecture:  runtime.GOARCH,
		CPUCount:      runtime.NumCPU(),
		GOMAXPROCS:    runtime.GOMAXPROCS(0),
		WarmupPlans:   warmups,
	}
	for _, nodeCount := range []int{1, 10, 100} {
		for _, replicaCount := range []int{1, 10, 100} {
			measured, err := measure(nodeCount, replicaCount, *samples, warmups, minimumSampleDuration)
			if err != nil {
				fatal(err)
			}
			result.Scenarios = append(result.Scenarios, measured)
		}
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fatal(err)
	}
}

func measure(nodeCount, replicaCount, samples, warmups int, minimumSampleDuration time.Duration) (scenario, error) {
	spec := domain.AtomSpec{
		Name: "benchmark", Runtime: domain.RuntimeNative, Replicas: replicaCount,
		Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 64 << 20, PIDs: 1},
		Security:  domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
	nodes := make([]scheduler.Node, nodeCount)
	for i := range nodes {
		nodes[i] = scheduler.Node{
			ID: fmt.Sprintf("node-%04d", i), OperatingSystem: "linux", Architecture: "amd64", Online: true,
			Runtimes:         []domain.RuntimeKind{domain.RuntimeNative},
			Capacity:         domain.ResourceRequest{CPUMilli: 100000, MemoryBytes: 64 << 30, PIDs: 10000},
			IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted},
			FailureDomain:    fmt.Sprintf("zone-%02d", i%3),
			Labels:           map[string]string{"region": "benchmark", "tier": "worker"},
		}
	}
	for i := 0; i < warmups; i++ {
		if _, err := scheduler.BuildPlan(spec, nodes, nil); err != nil {
			return scenario{}, fmt.Errorf("warmup planning: %w", err)
		}
	}

	latencies := make([]float64, samples)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var totalElapsed time.Duration
	var totalPlans uint64
	for i := range latencies {
		start := time.Now()
		plansThisSample := uint64(0)
		var elapsed time.Duration
		for elapsed < minimumSampleDuration {
			for planIndex := 0; planIndex < 32; planIndex++ {
				plan, err := scheduler.BuildPlan(spec, nodes, nil)
				if err != nil {
					return scenario{}, fmt.Errorf("measured planning call: %w", err)
				}
				if len(plan.Placements)+len(plan.Pending) != replicaCount {
					return scenario{}, errors.New("scheduler benchmark returned an incomplete plan")
				}
				plansThisSample++
			}
			elapsed = time.Since(start)
		}
		latencies[i] = float64(elapsed) / float64(plansThisSample) / float64(time.Microsecond)
		totalElapsed += elapsed
		totalPlans += plansThisSample
	}
	runtime.ReadMemStats(&after)
	sort.Float64s(latencies)
	meanMicros := float64(totalElapsed) / float64(totalPlans) / float64(time.Microsecond)
	return scenario{
		Nodes: nodeCount, Replicas: replicaCount, Samples: samples,
		AvgPlansPerSample:   float64(totalPlans) / float64(samples),
		P50SampleMeanMicros: percentileMicros(latencies, 0.50),
		P95SampleMeanMicros: percentileMicros(latencies, 0.95),
		P99SampleMeanMicros: percentileMicros(latencies, 0.99),
		MeanMicros:          meanMicros,
		PlansPerSec:         float64(totalPlans) * float64(time.Second) / float64(totalElapsed),
		AvgAllocBytes:       (after.TotalAlloc - before.TotalAlloc) / totalPlans,
		AvgAllocs:           (after.Mallocs - before.Mallocs) / totalPlans,
	}, nil
}

func percentileMicros(samples []float64, percentile float64) float64 {
	index := int(float64(len(samples)-1) * percentile)
	return samples[index]
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "atomik-bench:", err)
	os.Exit(2)
}
