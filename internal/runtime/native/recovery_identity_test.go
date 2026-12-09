package native

import (
	"encoding/json"
	"testing"
	"time"
)

func TestWorkloadIdentityRecoveryRoundTripPreservesSchemaV1(t *testing.T) {
	standalone := WorkloadIdentity{AtomID: "atom-a", Generation: 2, Replica: 1}
	legacyJSON, err := json.Marshal(standalone)
	if err != nil {
		t.Fatal(err)
	}
	var legacy WorkloadIdentity
	if err := json.Unmarshal(legacyJSON, &legacy); err != nil || legacy != standalone {
		t.Fatalf("legacy identity round-trip = %#v, err=%v", legacy, err)
	}
	if string(legacyJSON) != `{"atom_id":"atom-a","generation":2,"replica":1}` {
		t.Fatalf("standalone identity JSON changed: %s", legacyJSON)
	}

	owner := WorkloadIdentity{AtomID: "atom-a", Generation: 3, Replica: 4, AssignmentID: "assignment-9f3b", FencingEpoch: 7}
	snapshot := recoveryFile{Version: 1, Entries: []recoveryEntry{{Owner: owner, HandleID: "handle-1", Token: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Executable: "/bin/worker", Device: 1, Inode: 2, StartedAt: time.Now().UTC()}}}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var restored recoveryFile
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Version != 1 || len(restored.Entries) != 1 || restored.Entries[0].Owner != owner {
		t.Fatalf("assignment recovery round-trip = %#v", restored)
	}
}

func TestValidateWorkloadAssignmentIdentityRejectsPartialOrInvalidIdentity(t *testing.T) {
	cases := []struct {
		name  string
		owner WorkloadIdentity
	}{
		{"id without epoch", WorkloadIdentity{AtomID: "atom-a", Generation: 1, Replica: 0, AssignmentID: "assignment-1"}},
		{"epoch without id", WorkloadIdentity{AtomID: "atom-a", Generation: 1, Replica: 0, FencingEpoch: 1}},
		{"invalid ID", WorkloadIdentity{AtomID: "atom-a", Generation: 1, Replica: 0, AssignmentID: "bad assignment", FencingEpoch: 1}},
		{"negative epoch", WorkloadIdentity{AtomID: "atom-a", Generation: 1, Replica: 0, AssignmentID: "assignment-1", FencingEpoch: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateWorkloadAssignmentIdentity(tc.owner); err == nil {
				t.Fatal("validateWorkloadAssignmentIdentity() accepted invalid identity")
			}
		})
	}
	if err := validateWorkloadAssignmentIdentity(WorkloadIdentity{AtomID: "atom-a", Generation: 1, Replica: 0}); err != nil {
		t.Fatalf("standalone identity rejected: %v", err)
	}
}
