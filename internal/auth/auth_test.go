package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialLifecycleAndRBAC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "credentials.json")
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	admin, adminToken, err := m.Create("local operator", RoleAdmin, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.Authenticate(adminToken); err != nil || got.ID != admin.ID {
		t.Fatalf("admin auth = %v, %v", got, err)
	}
	if !admin.Allows("write", "any") {
		t.Fatal("admin should be allowed to write any namespace")
	}

	viewer, viewerToken, err := m.Create("observer", RoleViewer, "apps")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.Authenticate(viewerToken); err != nil || got.ID != viewer.ID {
		t.Fatalf("viewer auth = %v, %v", got, err)
	}
	if !viewer.Allows("read", "apps") || viewer.Allows("write", "apps") || viewer.Allows("read", "other") {
		t.Fatal("viewer RBAC does not enforce read-only namespace scope")
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), adminToken) || strings.Contains(string(b), viewerToken) {
		t.Fatal("credential file contains a bearer token in plaintext")
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reopened.Authenticate(viewerToken); err != nil || got.ID != viewer.ID {
		t.Fatalf("persisted viewer auth = %v, %v", got, err)
	}
	if err := reopened.Revoke(viewer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Authenticate(viewerToken); err == nil {
		t.Fatal("revoked token authenticated")
	}
}

func TestCreateRejectsInvalidIdentity(t *testing.T) {
	m, err := Open(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		role Role
		ns   string
	}{
		{"", RoleViewer, "apps"}, {"user", RoleViewer, ""}, {"user", "root", "apps"},
	} {
		if _, _, err := m.Create(tc.name, tc.role, tc.ns); err == nil {
			t.Fatalf("Create(%q, %q, %q) succeeded", tc.name, tc.role, tc.ns)
		}
	}
}
