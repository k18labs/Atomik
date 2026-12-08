//go:build windows

package backup

// Windows flushes each file before publication. Opening and flushing a
// directory handle is not supported by os.File.Sync on Windows.
func syncDir(string) error { return nil }
