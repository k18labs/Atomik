package domain

import "testing"

func TestDigestSpecStableAndSensitiveToChange(t *testing.T) {
	spec := AtomSpec{SchemaVersion: 1, Name: "api", Runtime: RuntimeNative, Artifact: "/srv/api", Replicas: 1}
	a, err := DigestSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DigestSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("identical spec digest changed: %s != %s", a, b)
	}
	spec.Replicas++
	c, err := DigestSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	if a == c {
		t.Fatal("digest did not change when desired spec changed")
	}
}
