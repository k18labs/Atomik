package native

import (
	"bytes"
	"io"
	"sync"
)

const redactionMarker = "[REDACTED]"

// redactingWriter keeps a bounded suffix between writes so secret values split
// across child-output chunks are redacted before reaching memory or disk logs.
type redactingWriter struct {
	mu        sync.Mutex
	target    io.Writer
	secrets   [][]byte
	maxSecret int
	pending   []byte
}

func newRedactingWriter(target io.Writer, values []string) *redactingWriter {
	w := &redactingWriter{target: target}
	for _, value := range values {
		if value == "" {
			continue
		}
		secret := []byte(value)
		w.secrets = append(w.secrets, secret)
		if len(secret) > w.maxSecret {
			w.maxSecret = len(secret)
		}
	}
	return w
}

func (w *redactingWriter) Write(value []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	combined := make([]byte, 0, len(w.pending)+len(value))
	combined = append(combined, w.pending...)
	combined = append(combined, value...)
	if w.maxSecret == 0 {
		n, err := w.target.Write(combined)
		return len(value), writeErrorIfShort(n, len(combined), err)
	}
	safeLength := len(combined) - (w.maxSecret - 1)
	if safeLength < 0 {
		safeLength = 0
	}
	for changed := true; changed; {
		changed = false
		for _, secret := range w.secrets {
			for offset := 0; offset < safeLength; {
				index := bytes.Index(combined[offset:], secret)
				if index < 0 {
					break
				}
				start := offset + index
				if start >= safeLength {
					break
				}
				end := start + len(secret)
				if end > safeLength {
					safeLength = start
					changed = true
					break
				}
				offset = start + 1
			}
		}
	}
	output := redactPrefix(combined[:safeLength], w.secrets)
	n, err := w.target.Write(output)
	w.pending = append(w.pending[:0], combined[safeLength:]...)
	return len(value), writeErrorIfShort(n, len(output), err)
}

func (w *redactingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 {
		return nil
	}
	output := redactPrefix(w.pending, w.secrets)
	n, err := w.target.Write(output)
	w.pending = nil
	return writeErrorIfShort(n, len(output), err)
}

func redactPrefix(value []byte, secrets [][]byte) []byte {
	if len(secrets) == 0 || len(value) == 0 {
		return append([]byte(nil), value...)
	}
	result := make([]byte, 0, len(value))
	for position := 0; position < len(value); {
		bestStart, bestEnd := len(value), -1
		for _, secret := range secrets {
			if len(secret) == 0 {
				continue
			}
			index := bytes.Index(value[position:], secret)
			if index < 0 {
				continue
			}
			start := position + index
			end := start + len(secret)
			if start < bestStart || start == bestStart && end > bestEnd {
				bestStart, bestEnd = start, end
			}
		}
		if bestEnd < 0 {
			result = append(result, value[position:]...)
			break
		}
		result = append(result, value[position:bestStart]...)
		result = append(result, redactionMarker...)
		position = bestEnd
	}
	return result
}

func writeErrorIfShort(written, expected int, err error) error {
	if err != nil {
		return err
	}
	if written != expected {
		return io.ErrShortWrite
	}
	return nil
}
