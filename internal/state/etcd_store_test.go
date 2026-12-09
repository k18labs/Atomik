package state

import (
	"testing"
)

func TestBondViewInvalidationTracksEveryViewInputCollection(t *testing.T) {
	for _, collection := range []string{"nodes", "assignments", "revisions", "bond-node-overlays", "bond-assignment-endpoints"} {
		key, err := etcdKey(collection, "sample")
		if err != nil {
			t.Fatal(err)
		}
		if !bondViewMutation([]EtcdMutation{{Key: key, Value: []byte("x")}}) {
			t.Errorf("mutation to %s did not request view invalidation", collection)
		}
	}
	for _, collection := range []string{"audit", "policy-decisions", "bond-view-version"} {
		key, err := etcdKey(collection, "sample")
		if err != nil {
			t.Fatal(err)
		}
		if bondViewMutation([]EtcdMutation{{Key: key, Value: []byte("x")}}) {
			t.Errorf("mutation to unrelated %s requested view invalidation", collection)
		}
	}
}

func TestEtcdListCursorAllowsNestedRevisionKeysOnly(t *testing.T) {
	prefix, err := etcdCollectionPrefix("revisions")
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, maxEtcdPageEntries+2)
	for number := 1; number <= maxEtcdPageEntries+2; number++ {
		key, err := etcdRevisionKey("cursor-atom", int64(number))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	for _, key := range keys {
		if !validEtcdListCursor(prefix, key) {
			t.Errorf("nested revision cursor %q rejected", key)
		}
	}
	nodePrefix, err := etcdCollectionPrefix("nodes")
	if err != nil {
		t.Fatal(err)
	}
	nestedNode, err := etcdKey("nodes", "node-a", "child")
	if err != nil {
		t.Fatal(err)
	}
	if validEtcdListCursor(nodePrefix, nestedNode) {
		t.Fatalf("nested non-revision cursor %q accepted", nestedNode)
	}
	outside, err := etcdKey("nodes", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if validEtcdListCursor(prefix, outside) {
		t.Fatalf("out-of-prefix cursor %q accepted", outside)
	}
	if len(keys) <= maxEtcdPageEntries || !validEtcdListCursor(prefix, keys[maxEtcdPageEntries-1]) || !validEtcdListCursor(prefix, keys[maxEtcdPageEntries]) {
		t.Fatal("nested revision cursor validation failed across page boundary")
	}
}
