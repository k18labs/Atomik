package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/k18labs/atomik/internal/state"
)

func TestPercentileMicrosUsesNearestRank(t *testing.T) {
	values := []float64{5, 1, 4, 2, 3}
	if got := percentileMicros(values, 0.50); got != 3 {
		t.Fatalf("p50 = %v, want 3", got)
	}
	if got := percentileMicros(values, 0.95); got != 5 {
		t.Fatalf("p95 = %v, want 5", got)
	}
}

func TestMeasureStoreRecordsAuditedCreates(t *testing.T) {
	t.Setenv("ATOMIK_SOURCE_REVISION", "test-revision")
	databasePath := filepath.Join(t.TempDir(), "state", "atomik.db")
	report, err := measureStore(context.Background(), databasePath, 3, 1, "test host")
	if err != nil {
		t.Fatalf("measureStore(): %v", err)
	}
	if report.Operation != "sqlite_audited_create" || report.SourceRevision != "test-revision" || report.Samples != 3 || report.WarmupOperations != 1 {
		t.Fatalf("unexpected report metadata: %#v", report)
	}
	if report.P50Micros <= 0 || report.P95Micros < report.P50Micros || report.P99Micros < report.P95Micros || report.OperationsPerSecond <= 0 {
		t.Fatalf("invalid latency or throughput results: %#v", report)
	}

	store, err := state.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	atoms, err := store.ListAtoms(context.Background(), "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(atoms) != 4 {
		t.Fatalf("stored %d atoms; want 3 measured plus 1 warmup", len(atoms))
	}
	events, err := store.ListAuditEvents(context.Background(), "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 4 {
		t.Fatalf("stored %d audit events; want one per create", len(events))
	}
}
