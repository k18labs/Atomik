// Package paths contains shared local filesystem locations for Atomik tools.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// DefaultDataDir returns the shared default state directory used by atomik and
// atomikd. XDG_STATE_HOME takes precedence when it is set.
func DefaultDataDir() (string, error) {
	if stateHome := os.Getenv("XDG_STATE_HOME"); stateHome != "" {
		return filepath.Join(stateHome, "atomik"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find user home directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "atomik"), nil
}
