package native

import (
	"bytes"
	"testing"
)

func TestRedactingWriterFiltersSecretsAcrossWriteBoundaries(t *testing.T) {
	var output bytes.Buffer
	writer := newRedactingWriter(&output, []string{"secret-token", "secret"})
	for _, part := range []string{"prefix secret", "-to", "ken suffix"} {
		if _, err := writer.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), "prefix [REDACTED] suffix"; got != want {
		t.Fatalf("redacted output = %q, want %q", got, want)
	}
}

func TestRedactingWriterHandlesOverlappingSecretsAndEmptyValues(t *testing.T) {
	var output bytes.Buffer
	writer := newRedactingWriter(&output, []string{"token", "token-value", ""})
	if _, err := writer.Write([]byte("token-value token")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), "[REDACTED] [REDACTED]"; got != want {
		t.Fatalf("redacted output = %q, want %q", got, want)
	}
}
