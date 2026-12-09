package sealverify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerifierAcceptsSealFileSignatureForTrustedKey(t *testing.T) {
	artifact, signature, trustDir, digest := signedFixture(t)
	verifier, err := LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyFile(context.Background(), artifact, signature, digest); err != nil {
		t.Fatalf("VerifyFile() rejected valid Seal signature: %v", err)
	}
}

func TestVerifierRejectsUnknownSignerAndChangedArtifact(t *testing.T) {
	artifact, signature, trustDir, digest := signedFixture(t)
	foreignPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trustDir, "foreign.pub"), opensshPublic(foreignPublic), 0600); err != nil {
		t.Fatal(err)
	}
	verifier, err := LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyFile(context.Background(), artifact, signature, digest); err != nil {
		t.Fatalf("trusted signer should remain accepted with another trust key: %v", err)
	}
	if err := os.Remove(filepath.Join(trustDir, "trusted.pub")); err != nil {
		t.Fatal(err)
	}
	verifier, err = LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyFile(context.Background(), artifact, signature, digest); err == nil {
		t.Fatal("VerifyFile() accepted signature from an unknown key")
	}
}

func TestVerifierRejectsArtifactSwapAndDigestMismatch(t *testing.T) {
	artifact, signature, trustDir, digest := signedFixture(t)
	verifier, err := LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifact, []byte("swapped artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyFile(context.Background(), artifact, signature, digest); err == nil {
		t.Fatal("VerifyFile() accepted changed artifact bytes")
	}
}

func TestVerifierRejectsMalformedSealRecords(t *testing.T) {
	artifact, signature, trustDir, digest := signedFixture(t)
	verifier, err := LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signature, []byte("SEAL-SIGNATURE 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyFile(context.Background(), artifact, signature, digest); err == nil {
		t.Fatal("VerifyFile() accepted an unsupported Seal version")
	}
}

func TestVerifierRejectsNilContext(t *testing.T) {
	artifact, signature, trustDir, digest := signedFixture(t)
	verifier, err := LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyFile(nil, artifact, signature, digest); err == nil {
		t.Fatal("VerifyFile() accepted a nil context")
	}
}

func TestVerifierUsesOpenedArtifactAfterItsPathIsReplaced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow renaming an open file")
	}
	artifact, signature, trustDir, digest := signedFixture(t)
	verifier, err := LoadTrustDirectory(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(artifact)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if err := os.Rename(artifact, artifact+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifact, []byte("replacement bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyOpenFile(context.Background(), opened, signature, digest); err != nil {
		t.Fatalf("VerifyOpenFile() followed replaced path instead of open file: %v", err)
	}
}

func signedFixture(t *testing.T) (string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	artifact, signature, trustDir := filepath.Join(dir, "program"), filepath.Join(dir, "program.seal"), filepath.Join(dir, "trusted-keys")
	if err := os.Mkdir(trustDir, 0700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("verified program bytes")
	if err := os.WriteFile(artifact, contents, 0600); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trustDir, "trusted.pub"), opensshPublic(public), 0600); err != nil {
		t.Fatal(err)
	}
	digestBytes := sha256.Sum256(contents)
	digest := hex.EncodeToString(digestBytes[:])
	fileMessage := append([]byte("SEAL-FILE-V1\x00sha256\x00"), uint64Bytes(uint64(len(contents)))...)
	fileMessage = append(fileMessage, digestBytes[:]...)
	sshsig := sshsig(private, public, fileMessage)
	record := fmt.Sprintf("SEAL-SIGNATURE 1\nobject file\nhash sha256\nsize %d\ndigest %s\n-----BEGIN SSH SIGNATURE-----\n%s\n-----END SSH SIGNATURE-----\n", len(contents), digest, base64.StdEncoding.EncodeToString(sshsig))
	if err := os.WriteFile(signature, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	return artifact, signature, trustDir, "sha256:" + digest
}

func opensshPublic(public ed25519.PublicKey) []byte {
	blob := append(testSSHString([]byte("ssh-ed25519")), testSSHString(public)...)
	return []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " test\n")
}

func sshsig(private ed25519.PrivateKey, public ed25519.PublicKey, message []byte) []byte {
	messageHash := sha256.Sum256(message)
	toSign := append([]byte("SSHSIG"), testSSHString([]byte("seal-file-v1"))...)
	toSign = append(toSign, testSSHString(nil)...)
	toSign = append(toSign, testSSHString([]byte("sha256"))...)
	toSign = append(toSign, testSSHString(messageHash[:])...)
	sigBlob := append(testSSHString([]byte("ssh-ed25519")), testSSHString(ed25519.Sign(private, toSign))...)
	keyBlob := append(testSSHString([]byte("ssh-ed25519")), testSSHString(public)...)
	out := append([]byte("SSHSIG"), uint32Bytes(1)...)
	out = append(out, testSSHString(keyBlob)...)
	out = append(out, testSSHString([]byte("seal-file-v1"))...)
	out = append(out, testSSHString(nil)...)
	out = append(out, testSSHString([]byte("sha256"))...)
	return append(out, testSSHString(sigBlob)...)
}

func testSSHString(value []byte) []byte { return append(uint32Bytes(uint32(len(value))), value...) }
func uint32Bytes(value uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, value)
	return out
}
func uint64Bytes(value uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, value)
	return out
}
