package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyRequiresValidSHA256AndSBOM(t *testing.T) {
	for _, tc := range []struct {
		name      string
		digest    string
		includeSB bool
		wantErr   string
	}{
		{name: "malformed digest", digest: "xyz", includeSB: true, wantErr: "invalid SHA-256 digest"},
		{name: "missing SBOM", digest: strings.Repeat("0", sha256.Size*2), wantErr: "missing SPDX SBOM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, target := range targets {
				name := "atomik_1.0.0_" + target.goos + "_" + target.goarch + ".tar.gz"
				writeValidArchive(t, filepath.Join(dir, name))
			}
			if tc.includeSB {
				if err := os.WriteFile(filepath.Join(dir, "atomik_sbom.spdx.json"), []byte(`{"spdxVersion":"SPDX-2.3"}`), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			for _, entry := range entries {
				data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(data)
				digest := hex.EncodeToString(sum[:])
				if tc.name == "malformed digest" && entry.Name() == "atomik_1.0.0_linux_amd64.tar.gz" {
					digest = tc.digest
				}
				lines = append(lines, digest+"  "+entry.Name())
			}
			if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := verify([]string{"-dir", dir}); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("verify() error=%v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func writeValidArchive(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"atomik", "atomikd", "LICENSE"} {
		mode := int64(0o644)
		if name != "LICENSE" {
			mode = 0o755
		}
		content := []byte(name)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
