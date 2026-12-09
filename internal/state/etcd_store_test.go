package state

import (
	"testing"
)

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
