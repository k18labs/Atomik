package state

import (
	"context"
	"errors"
	"testing"
	"time"
)

func FuzzAssignmentLifecyclePreservesReservationAndFencing(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4})
	f.Add([]byte{3, 4, 6, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, actions []byte) {
		if len(actions) > 64 {
			t.Skip()
		}
		ctx := context.Background()
		store, _ := openTestStore(t)
		assignmentNode(t, store, "node-a", 1000, 1<<30, 100)
		atom, err := store.CreateAtom(ctx, assignmentSpec(1, 100, 1024, 1))
		if err != nil {
			t.Fatal(err)
		}
		created, err := store.CreateAssignmentSet(ctx, "scheduler-1", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
		if err != nil || len(created) != 1 {
			t.Fatalf("create initial assignment: count=%d err=%v", len(created), err)
		}
		assignment := created[0]

		for i, action := range actions {
			var transitionErr error
			switch action % 7 {
			case 0:
				_, transitionErr = store.AcknowledgeAssignment(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch)
			case 1:
				_, transitionErr = store.MarkAssignmentStarting(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch)
			case 2:
				_, transitionErr = store.MarkAssignmentStarted(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch)
			case 3:
				_, transitionErr = store.RequestAssignmentStop(ctx, "operator-1", assignment.ID, assignment.FencingEpoch)
			case 4:
				_, transitionErr = store.MarkAssignmentStopped(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch)
			case 5:
				_, transitionErr = store.MarkAssignmentUnknown(ctx, "controller-1", assignment.ID, assignment.FencingEpoch)
			case 6:
				_, transitionErr = store.RenewAssignmentLease(ctx, assignment.ID, "node-a", testFingerprint, assignment.FencingEpoch, time.Minute)
			}
			if transitionErr != nil && !errors.Is(transitionErr, ErrConflict) {
				t.Fatalf("action %d returned unexpected error: %v", i, transitionErr)
			}

			current, err := store.GetAssignment(ctx, assignment.ID)
			if err != nil {
				t.Fatalf("read assignment after action %d: %v", i, err)
			}
			if current.FencingEpoch != assignment.FencingEpoch {
				t.Fatalf("action %d changed fencing epoch from %d to %d", i, assignment.FencingEpoch, current.FencingEpoch)
			}
			active, err := store.ListAssignmentsForNode(ctx, "node-a", 10, 0)
			if err != nil {
				t.Fatalf("list reservations after action %d: %v", i, err)
			}
			if current.State == AssignmentStopped {
				if len(active) != 0 {
					t.Fatalf("stopped assignment retained %d reservations after action %d", len(active), i)
				}
			} else if len(active) != 1 || active[0].ID != assignment.ID {
				t.Fatalf("unresolved assignment lost or duplicated its reservation after action %d: %#v", i, active)
			}
		}

		current, err := store.GetAssignment(ctx, assignment.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.State == AssignmentStopped {
			next, err := store.CreateAssignmentSet(ctx, "scheduler-1", atom.Metadata.ID, atom.Metadata.Generation, []AssignmentPlacement{{Replica: 0, NodeID: "node-a"}}, time.Minute, time.Minute)
			if err != nil || len(next) != 1 {
				t.Fatalf("reserve replacement after confirmed stop: count=%d err=%v", len(next), err)
			}
			if next[0].FencingEpoch != assignment.FencingEpoch+1 {
				t.Fatalf("replacement fencing epoch=%d, want %d", next[0].FencingEpoch, assignment.FencingEpoch+1)
			}
		}
	})
}
