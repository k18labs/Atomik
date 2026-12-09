package sealverify

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxKeyBytes       = 16 << 10
	maxSignatureBytes = 64 << 10
	sealMagic         = "SEAL-SIGNATURE 1\n"
	sshsigMagic       = "SSHSIG"
)

// Verifier holds only the operator-selected public keys in memory. It never
// writes keys, signatures, or artifact bytes to disk.
type Verifier struct {
	keys map[string]ed25519.PublicKey
}

// LoadTrustDirectory reads OpenSSH Ed25519 public keys from regular .pub files
// in an operator-managed directory. Keys are selected by their OpenSSH
// SHA-256 fingerprint, and no key shipped with an artifact is trusted.
func LoadTrustDirectory(dir string) (*Verifier, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("signature trust directory is required")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect signature trust directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("signature trust path must be a real directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read signature trust directory: %w", err)
	}
	verifier := &Verifier{keys: make(map[string]ed25519.PublicKey)}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".pub" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		keyInfo, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect trusted signature key: %w", err)
		}
		if !keyInfo.Mode().IsRegular() || keyInfo.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("trusted signature keys must be regular files")
		}
		encoded, err := readBounded(path, maxKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("read trusted signature key: %w", err)
		}
		key, blob, err := parsePublicKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted signature key in %q: %w", entry.Name(), err)
		}
		fingerprint := fingerprint(blob)
		if existing, ok := verifier.keys[fingerprint]; ok && !equalKey(existing, key) {
			return nil, errors.New("duplicate trusted signature key fingerprint")
		}
		verifier.keys[fingerprint] = append(ed25519.PublicKey(nil), key...)
	}
	return verifier, nil
}

func (v *Verifier) Available() bool { return v != nil && len(v.keys) > 0 }

// VerifyFile checks a Seal v1 detached file signature against the caller's
// admitted SHA-256 digest and the operator-managed trusted keys.
func (v *Verifier) VerifyFile(ctx context.Context, artifactPath, signaturePath, expectedDigest string) (string, error) {
	if ctx == nil {
		return "", errors.New("signature verification context is required")
	}
	artifactInfo, err := os.Lstat(artifactPath)
	if err != nil {
		return "", fmt.Errorf("inspect artifact for signature verification: %w", err)
	}
	if !artifactInfo.Mode().IsRegular() || artifactInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("signed artifact must be a regular file")
	}
	file, err := os.Open(artifactPath)
	if err != nil {
		return "", fmt.Errorf("open artifact for signature verification: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(artifactInfo, openedInfo) {
		return "", errors.New("artifact changed while it was being opened")
	}
	return v.VerifyOpenFile(ctx, file, signaturePath, expectedDigest)
}

// VerifyOpenFile verifies the bytes read from an already-open artifact. It
// rewinds the descriptor before and after hashing so the caller can execute or
// otherwise consume the same opened file without resolving its path again.
func (v *Verifier) VerifyOpenFile(ctx context.Context, file *os.File, signaturePath, expectedDigest string) (string, error) {
	if ctx == nil {
		return "", errors.New("signature verification context is required")
	}
	if file == nil {
		return "", errors.New("open artifact file is required")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("signed artifact must be an open regular file")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !validDigest(expectedDigest) {
		return "", errors.New("required artifact digest must use sha256:<64 lowercase hex characters>")
	}
	if !v.Available() {
		return "", errors.New("required artifact signature verifier has no trusted keys")
	}
	if strings.TrimSpace(signaturePath) == "" || len(signaturePath) > 4096 || strings.ContainsRune(signaturePath, '\x00') {
		return "", errors.New("detached artifact signature path is required")
	}
	signatureInfo, err := os.Lstat(signaturePath)
	if err != nil {
		return "", fmt.Errorf("inspect detached artifact signature: %w", err)
	}
	if !signatureInfo.Mode().IsRegular() || signatureInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("detached artifact signature must be a regular file")
	}
	record, err := readBounded(signaturePath, maxSignatureBytes)
	if err != nil {
		return "", fmt.Errorf("read detached artifact signature: %w", err)
	}
	parsed, err := parseRecord(record)
	if err != nil {
		return "", err
	}
	key, ok := v.keys[fingerprint(parsed.publicBlob)]
	if !ok || !equalKey(key, parsed.publicKey) {
		return "", errors.New("artifact signature uses an unknown signer")
	}
	if err := verifySSHSIG(parsed); err != nil {
		return "", err
	}
	if "sha256:"+hex.EncodeToString(parsed.digest[:]) != expectedDigest {
		return "", errors.New("artifact signature digest does not match admitted digest")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind artifact for signature verification: %w", err)
	}
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", fmt.Errorf("read artifact for signature verification: %w", err)
	}
	if uint64(size) != parsed.size || !equalBytes(hash.Sum(nil), parsed.digest[:]) {
		return "", errors.New("artifact signature integrity check failed")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind verified artifact: %w", err)
	}
	return fingerprint(parsed.publicBlob), nil
}

type signatureRecord struct {
	size       uint64
	digest     [sha256.Size]byte
	publicKey  ed25519.PublicKey
	publicBlob []byte
	namespace  string
	reserved   []byte
	hashAlg    string
	sshsig     []byte
}

func parseRecord(record []byte) (signatureRecord, error) {
	var parsed signatureRecord
	if len(record) == 0 || len(record) > maxSignatureBytes || !strings.HasPrefix(string(record), sealMagic) {
		return parsed, errors.New("unsupported or oversized Seal signature record")
	}
	lines := strings.Split(string(record), "\n")
	if len(lines) < 8 || lines[0] != "SEAL-SIGNATURE 1" || lines[1] != "object file" || lines[2] != "hash sha256" {
		return parsed, errors.New("unsupported Seal signature record")
	}
	if !strings.HasPrefix(lines[3], "size ") || !strings.HasPrefix(lines[4], "digest ") || lines[5] != "-----BEGIN SSH SIGNATURE-----" || lines[len(lines)-2] != "-----END SSH SIGNATURE-----" || lines[len(lines)-1] != "" {
		return parsed, errors.New("malformed Seal signature record")
	}
	sizeText := strings.TrimPrefix(lines[3], "size ")
	if sizeText == "" || len(sizeText) > 1 && sizeText[0] == '0' {
		return parsed, errors.New("non-canonical Seal signature size")
	}
	for _, ch := range sizeText {
		if ch < '0' || ch > '9' {
			return parsed, errors.New("invalid Seal signature size")
		}
	}
	parsedSize, err := parseUint64(sizeText)
	if err != nil {
		return parsed, errors.New("invalid Seal signature size")
	}
	parsed.size = parsedSize
	digestText := strings.TrimPrefix(lines[4], "digest ")
	if len(digestText) != sha256.Size*2 || strings.ToLower(digestText) != digestText {
		return parsed, errors.New("invalid Seal signature digest")
	}
	digest, err := hex.DecodeString(digestText)
	if err != nil {
		return parsed, errors.New("invalid Seal signature digest")
	}
	copy(parsed.digest[:], digest)
	var encoded strings.Builder
	for _, line := range lines[6 : len(lines)-2] {
		if line == "" {
			return parsed, errors.New("malformed SSHSIG armor")
		}
		encoded.WriteString(line)
	}
	sshsig, err := base64.StdEncoding.DecodeString(encoded.String())
	if err != nil {
		return parsed, errors.New("malformed SSHSIG armor")
	}
	if err := parseSSHSIG(sshsig, &parsed); err != nil {
		return signatureRecord{}, err
	}
	return parsed, nil
}

func parseSSHSIG(encoded []byte, out *signatureRecord) error {
	if len(encoded) > maxSignatureBytes || len(encoded) < len(sshsigMagic)+4 || string(encoded[:len(sshsigMagic)]) != sshsigMagic {
		return errors.New("unsupported SSHSIG signature")
	}
	offset := len(sshsigMagic)
	version, ok := readUint32(encoded, &offset)
	if !ok || version != 1 {
		return errors.New("unsupported SSHSIG version")
	}
	publicBlob, ok := readString(encoded, &offset)
	if !ok {
		return errors.New("malformed SSHSIG public key")
	}
	key, err := parsePublicKeyBlob(publicBlob)
	if err != nil {
		return errors.New("unsupported SSHSIG public key")
	}
	namespace, ok := readString(encoded, &offset)
	if !ok {
		return errors.New("malformed SSHSIG namespace")
	}
	reserved, ok := readString(encoded, &offset)
	if !ok {
		return errors.New("malformed SSHSIG reserved field")
	}
	hashAlg, ok := readString(encoded, &offset)
	if !ok {
		return errors.New("malformed SSHSIG hash algorithm")
	}
	sigBlob, ok := readString(encoded, &offset)
	if !ok || offset != len(encoded) {
		return errors.New("malformed SSHSIG signature blob")
	}
	if string(namespace) != "seal-file-v1" || len(reserved) != 0 || string(hashAlg) != "sha256" {
		return errors.New("unsupported SSHSIG signature policy")
	}
	sigOffset := 0
	algorithm, ok := readString(sigBlob, &sigOffset)
	if !ok || string(algorithm) != "ssh-ed25519" {
		return errors.New("unsupported SSHSIG key algorithm")
	}
	signature, ok := readString(sigBlob, &sigOffset)
	if !ok || sigOffset != len(sigBlob) || len(signature) != ed25519.SignatureSize {
		return errors.New("malformed Ed25519 signature")
	}
	out.publicKey = key
	out.publicBlob = append([]byte(nil), publicBlob...)
	out.namespace = string(namespace)
	out.reserved = append([]byte(nil), reserved...)
	out.hashAlg = string(hashAlg)
	out.sshsig = append([]byte(nil), signature...)
	return nil
}

func verifySSHSIG(record signatureRecord) error {
	message := make([]byte, 0, 64)
	message = append(message, []byte("SEAL-FILE-V1\x00sha256\x00")...)
	var sizeBytes [8]byte
	binary.BigEndian.PutUint64(sizeBytes[:], record.size)
	message = append(message, sizeBytes[:]...)
	message = append(message, record.digest[:]...)
	messageHash := sha256.Sum256(message)
	toSign := append([]byte(sshsigMagic), sshString([]byte(record.namespace))...)
	toSign = append(toSign, sshString(record.reserved)...)
	toSign = append(toSign, sshString([]byte(record.hashAlg))...)
	toSign = append(toSign, sshString(messageHash[:])...)
	if !ed25519.Verify(record.publicKey, toSign, record.sshsig) {
		return errors.New("artifact signature cryptographic check failed")
	}
	return nil
}

func parsePublicKey(encoded []byte) (ed25519.PublicKey, []byte, error) {
	if len(encoded) > maxKeyBytes {
		return nil, nil, errors.New("trusted public key is too large")
	}
	fields := strings.Fields(string(encoded))
	if (len(fields) != 2 && len(fields) != 3) || fields[0] != "ssh-ed25519" {
		return nil, nil, errors.New("trusted key must be an OpenSSH Ed25519 public key")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, nil, errors.New("invalid trusted public key encoding")
	}
	key, err := parsePublicKeyBlob(blob)
	if err != nil {
		return nil, nil, err
	}
	return key, blob, nil
}

func parsePublicKeyBlob(blob []byte) (ed25519.PublicKey, error) {
	offset := 0
	algorithm, ok := readString(blob, &offset)
	if !ok || string(algorithm) != "ssh-ed25519" {
		return nil, errors.New("unsupported public key algorithm")
	}
	key, ok := readString(blob, &offset)
	if !ok || len(key) != ed25519.PublicKeySize || offset != len(blob) {
		return nil, errors.New("invalid Ed25519 public key")
	}
	return append(ed25519.PublicKey(nil), key...), nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("input is not a bounded regular file")
	}
	bytes, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(bytes)) > limit {
		return nil, errors.New("input exceeds size limit")
	}
	return bytes, nil
}

func readUint32(data []byte, offset *int) (uint32, bool) {
	if *offset < 0 || len(data)-*offset < 4 {
		return 0, false
	}
	value := binary.BigEndian.Uint32(data[*offset : *offset+4])
	*offset += 4
	return value, true
}

func readString(data []byte, offset *int) ([]byte, bool) {
	length, ok := readUint32(data, offset)
	if !ok || uint64(length) > uint64(len(data)-*offset) {
		return nil, false
	}
	end := *offset + int(length)
	value := data[*offset:end]
	*offset = end
	return value, true
}

func sshString(value []byte) []byte {
	out := make([]byte, 4+len(value))
	binary.BigEndian.PutUint32(out[:4], uint32(len(value)))
	copy(out[4:], value)
	return out
}

func fingerprint(publicBlob []byte) string {
	digest := sha256.Sum256(publicBlob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+sha256.Size*2 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && strings.ToLower(value) == value
}

func equalKey(left, right ed25519.PublicKey) bool { return equalBytes(left, right) }
func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var different byte
	for i := range left {
		different |= left[i] ^ right[i]
	}
	return different == 0
}

func parseUint64(value string) (uint64, error) {
	var parsed uint64
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return 0, errors.New("invalid integer")
		}
		digit := uint64(ch - '0')
		if parsed > (^uint64(0)-digit)/10 {
			return 0, errors.New("integer overflow")
		}
		parsed = parsed*10 + digit
	}
	return parsed, nil
}
