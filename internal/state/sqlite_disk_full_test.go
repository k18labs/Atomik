package state

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSQLiteDiskFullAuditedUpdateRollsBackAtomRevisionAndAudit(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	created, err := s.CreateAtomAudited(ctx, "operator-before-full", testAtom("disk-full-atomic"))
	if err != nil {
		t.Fatalf("create baseline atom: %v", err)
	}

	// Compact first so the test starts with no reusable free pages. Limiting the
	// database to its current page count then makes the large revision payload
	// exercise SQLite's real SQLITE_FULL path without filling the host disk.
	var busy, logFrames, checkpointed int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		t.Fatalf("checkpoint baseline database: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		t.Fatalf("compact baseline database: %v", err)
	}
	var pageCount, freePages int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount); err != nil {
		t.Fatalf("read SQLite page count: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freePages); err != nil {
		t.Fatalf("read SQLite free-page count: %v", err)
	}
	if pageCount < 1 || freePages != 0 {
		t.Fatalf("unexpected compacted SQLite page state: pages=%d free=%d", pageCount, freePages)
	}
	var pageLimit int64
	pragma := fmt.Sprintf(`PRAGMA max_page_count = %d`, pageCount)
	if err := s.db.QueryRowContext(ctx, pragma).Scan(&pageLimit); err != nil {
		t.Fatalf("set SQLite page limit: %v", err)
	}
	if pageLimit != pageCount {
		t.Fatalf("SQLite page limit=%d, want current page count %d", pageLimit, pageCount)
	}

	updatedSpec := created.Spec
	updatedSpec.Environment = map[string]string{
		"ATOMIK_DISK_FULL_PAYLOAD": strings.Repeat("x", 4<<20),
	}
	_, err = s.UpdateSpecAudited(ctx, "operator-after-full", AuditActionScale, created.Metadata.ID, created.Metadata.Generation, created.Metadata.ResourceVersion, updatedSpec)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "full") {
		t.Fatalf("UpdateSpecAudited error=%v, want SQLite full-disk error", err)
	}

	current, err := s.GetAtom(ctx, created.Metadata.ID)
	if err != nil {
		t.Fatalf("read atom after full-disk failure: %v", err)
	}
	if current.Metadata.Generation != created.Metadata.Generation || current.Metadata.ResourceVersion != created.Metadata.ResourceVersion || !reflect.DeepEqual(current.Spec, created.Spec) {
		t.Fatalf("disk-full mutation partially changed atom: %#v", current)
	}
	revisions, err := s.ListRevisions(ctx, created.Metadata.ID)
	if err != nil || len(revisions) != 1 {
		t.Fatalf("revision history after disk-full failure has %d rows, err=%v", len(revisions), err)
	}
	events, err := s.ListAuditEvents(ctx, created.Metadata.ID, 10, 0)
	if err != nil || len(events) != 1 || events[0].ActorID != "operator-before-full" {
		t.Fatalf("audit history after disk-full failure=%#v err=%v", events, err)
	}
	var integrity string
	if err := s.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("SQLite integrity after failed transaction=%q err=%v", integrity, err)
	}

	// Release the artificial limit and prove the same store can still commit a
	// small audited mutation after SQLite rolled back the failed transaction.
	pragma = fmt.Sprintf(`PRAGMA max_page_count = %d`, pageCount+4096)
	if err := s.db.QueryRowContext(ctx, pragma).Scan(&pageLimit); err != nil {
		t.Fatalf("restore SQLite page limit: %v", err)
	}
	recoveredSpec := created.Spec
	recoveredSpec.Replicas = 2
	if _, err := s.UpdateSpecAudited(ctx, "operator-after-recovery", AuditActionScale, created.Metadata.ID, created.Metadata.Generation, created.Metadata.ResourceVersion, recoveredSpec); err != nil {
		t.Fatalf("commit after lifting artificial page limit: %v", err)
	}
}
