// Command release builds and verifies deterministic Linux release archives.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var targets = []struct{ goos, goarch string }{{"linux", "amd64"}, {"linux", "arm64"}}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "build":
		err = build(os.Args[2:])
	case "finalize":
		err = finalize(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: go run ./scripts/release {build|finalize|verify} [flags]")
	os.Exit(2)
}

func build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	out := fs.String("out", "dist", "output directory")
	version := fs.String("version", "dev", "release version or tag")
	epoch := fs.Int64("source-date-epoch", 0, "fixed archive timestamp (Unix seconds)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *epoch < 0 {
		return errors.New("source-date-epoch must be nonnegative")
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	stamp := time.Unix(*epoch, 0).UTC()
	for _, target := range targets {
		stage, err := os.MkdirTemp("", "atomik-release-stage-")
		if err != nil {
			return err
		}
		for _, name := range []string{"atomik", "atomikd"} {
			binary := filepath.Join(stage, name)
			cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid= -s -w", "-o", binary, "./cmd/"+name)
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0", "SOURCE_DATE_EPOCH="+fmt.Sprint(*epoch))
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				_ = os.RemoveAll(stage)
				return fmt.Errorf("build %s/%s %s: %w", target.goos, target.goarch, name, err)
			}
			if err := os.Chmod(binary, 0o755); err != nil {
				_ = os.RemoveAll(stage)
				return err
			}
		}
		license, err := os.ReadFile("LICENSE")
		if err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		if err := os.WriteFile(filepath.Join(stage, "LICENSE"), license, 0o644); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		archive := filepath.Join(*out, fmt.Sprintf("atomik_%s_%s_%s.tar.gz", clean(*version), target.goos, target.goarch))
		err = writeArchive(archive, stage, stamp)
		_ = os.RemoveAll(stage)
		if err != nil {
			return err
		}
		fmt.Println(archive)
	}
	return nil
}

func clean(s string) string {
	s = strings.TrimPrefix(s, "refs/tags/")
	s = strings.TrimPrefix(s, "v")
	if s == "" || strings.ContainsAny(s, "/\\\x00") || s == "." || s == ".." {
		return "dev"
	}
	return s
}

func writeArchive(path, dir string, stamp time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	gz.Header.ModTime, gz.Header.Name, gz.Header.Comment, gz.Header.OS = stamp, "", "", 255
	tw := tar.NewWriter(gz)
	names := []string{"atomik", "atomikd", "LICENSE"}
	for _, name := range names {
		p := filepath.Join(dir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		mode := int64(0o644)
		if name != "LICENSE" {
			mode = 0o755
		}
		h := &tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: stamp, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR, Uid: 0, Gid: 0, Uname: "", Gname: ""}
		if err := tw.WriteHeader(h); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func finalize(args []string) error {
	fs := flag.NewFlagSet("finalize", flag.ContinueOnError)
	dir := fs.String("dir", "dist", "release directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	entries, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && e.Name() != "SHA256SUMS" {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return errors.New("no release files found")
	}
	var b strings.Builder
	for _, name := range files {
		f, err := os.Open(filepath.Join(*dir, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(h.Sum(nil)), name)
	}
	return os.WriteFile(filepath.Join(*dir, "SHA256SUMS"), []byte(b.String()), 0o644)
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	dir := fs.String("dir", "dist", "release directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	checksums, err := os.ReadFile(filepath.Join(*dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(checksums)), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			return errors.New("invalid SHA256SUMS line")
		}
		if len(parts[0]) != sha256.Size*2 {
			return fmt.Errorf("invalid SHA-256 digest for %s", parts[1])
		}
		if _, err := hex.DecodeString(parts[0]); err != nil {
			return fmt.Errorf("invalid SHA-256 digest for %s", parts[1])
		}
		name := filepath.Base(parts[1])
		if name != parts[1] || name == "SHA256SUMS" || seen[name] {
			return fmt.Errorf("invalid or duplicate asset name %q", parts[1])
		}
		seen[name] = true
		f, err := os.Open(filepath.Join(*dir, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if !strings.EqualFold(parts[0], hex.EncodeToString(h.Sum(nil))) {
			return fmt.Errorf("checksum mismatch: %s", name)
		}
		if strings.HasSuffix(name, ".tar.gz") {
			if err := verifyArchive(filepath.Join(*dir, name)); err != nil {
				return err
			}
		}
	}
	for _, target := range targets {
		found := false
		for name := range seen {
			if strings.HasSuffix(name, "_"+target.goos+"_"+target.goarch+".tar.gz") {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("missing archive for %s/%s", target.goos, target.goarch)
		}
	}
	if !seen["atomik_sbom.spdx.json"] {
		return errors.New("missing SPDX SBOM")
	}
	fmt.Println("verified release checksums and archives")
	return nil
}

func verifyArchive(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	want := []string{"atomik", "atomikd", "LICENSE"}
	for _, expected := range want {
		h, err := tr.Next()
		if err != nil {
			return fmt.Errorf("%s: missing %s: %w", filepath.Base(path), expected, err)
		}
		if h.Name != expected {
			return fmt.Errorf("%s: expected %s, found %s", filepath.Base(path), expected, h.Name)
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("%s: %s is not a regular file", filepath.Base(path), expected)
		}
		if expected != "LICENSE" && h.Mode&0o111 == 0 {
			return fmt.Errorf("%s: %s is not executable", filepath.Base(path), expected)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		return fmt.Errorf("%s: unexpected extra archive content", filepath.Base(path))
	}
	return nil
}
