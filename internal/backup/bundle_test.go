package backup

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/state"
)

func makeDataDir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(dir, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	atom, err := store.CreateAtom(context.Background(), domain.Atom{Spec: domain.AtomSpec{
		SchemaVersion: domain.CurrentSchemaVersion, Namespace: "default", Name: "api", Runtime: domain.RuntimeNative,
		Artifact: "/bin/true", Replicas: 1, Resources: domain.ResourceRequest{CPUMilli: 100, MemoryBytes: 1024},
		Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}})
	if err != nil {
		t.Fatal(err)
	}
	spec := atom.Spec
	spec.Replicas = 2
	if _, err := store.UpdateSpec(context.Background(), atom.Metadata.ID, atom.Metadata.Generation, atom.Metadata.ResourceVersion, spec); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	manager, err := auth.Open(filepath.Join(dir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := manager.Create("operator", auth.RoleAdmin, "*")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestCreateAndRestorePreservesRevisionsAndCredentials(t *testing.T) {
	ctx := context.Background()
	source := filepath.Join(t.TempDir(), "source")
	token := makeDataDir(t, source)
	store, err := state.Open(filepath.Join(source, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	bundle := filepath.Join(t.TempDir(), "backup.atomik.zip")
	if err := Create(ctx, store, filepath.Join(source, "credentials.json"), bundle); err != nil {
		t.Fatalf("Create(): %v", err)
	}
	archiveBytes, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(archiveBytes), token) {
		t.Fatal("backup included plaintext bearer token")
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := Restore(ctx, bundle, restored); err != nil {
		t.Fatalf("Restore(): %v", err)
	}
	info, err := state.ValidateBackup(ctx, filepath.Join(restored, "atomik.db"))
	if err != nil {
		t.Fatalf("ValidateBackup(restored): %v", err)
	}
	if info.SchemaVersion != domain.CurrentSchemaVersion || info.AtomCount != 1 || info.RevisionCount != 2 {
		t.Fatalf("restored state summary=%#v, want current schema, one atom, two revisions", info)
	}
	manager, err := auth.Open(filepath.Join(restored, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(token); err != nil {
		t.Fatalf("restored credentials reject original token: %v", err)
	}
}

func TestCreateRefusesExistingOutput(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	makeDataDir(t, source)
	store, err := state.Open(filepath.Join(source, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	out := filepath.Join(t.TempDir(), "backup.zip")
	if err := os.WriteFile(out, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Create(context.Background(), store, filepath.Join(source, "credentials.json"), out); err == nil {
		t.Fatal("Create() replaced existing output")
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "preserve" {
		t.Fatalf("existing output changed: bytes=%q err=%v", got, err)
	}
}

func TestRestoreRefusesExistingTargetAndDoesNotModifyIt(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	makeDataDir(t, source)
	store, err := state.Open(filepath.Join(source, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "backup.zip")
	if err := Create(context.Background(), store, filepath.Join(source, "credentials.json"), bundle); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	target := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(target, "keep")
	if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), bundle, target); err == nil {
		t.Fatal("Restore() replaced existing target")
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
		t.Fatalf("existing target changed: bytes=%q err=%v", got, err)
	}
}

func TestRestoreRejectsTamperedBundleAndLeavesNoTarget(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	makeDataDir(t, source)
	store, err := state.Open(filepath.Join(source, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "backup.zip")
	if err := Create(context.Background(), store, filepath.Join(source, "credentials.json"), bundle); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	corrupt := filepath.Join(t.TempDir(), "tampered.zip")
	reader, err := zip.OpenReader(bundle)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(corrupt)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	for _, entry := range reader.File {
		if entry.Name == "credentials.json" {
			continue
		}
		in, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		out, err := writer.Create(entry.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := out.Write([]byte("tampered")); err != nil {
			t.Fatal(err)
		}
		_ = in.Close()
	}
	_ = reader.Close()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "restored")
	if err := Restore(context.Background(), corrupt, target); err == nil {
		t.Fatal("Restore() accepted tampered archive")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("failed restore left target behind: %v", err)
	}
}
