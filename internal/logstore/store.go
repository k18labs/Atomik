// Package logstore persists bounded stdout and stderr tails for workloads.
// It applies aggregate payload and file-count bounds and protects active
// process handles from retention pruning.
package logstore

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	ErrClosed       = errors.New("log store is closed")
	ErrNotFound     = errors.New("workload logs not found")
	ErrHandleActive = errors.New("workload handle is already active")
)

const (
	maxFileBytes     = int64(64 << 20)
	maxRotations     = 16
	maxTotalBytes    = int64(1 << 30)
	maxTotalLogFiles = 32768
)

// Options bounds each stream and the combined retained log payload. TotalBytes
// must reserve a complete stdout/stderr rotation set for every active handle;
// a fixed file-count ceiling also limits filesystem allocation overhead.
type Options struct {
	MaxFileBytes     int64
	Rotations        int
	TotalBytes       int64
	MaxActiveHandles int
}

type Store struct {
	mu        sync.Mutex
	root      string
	opts      Options
	active    map[string]struct{}
	writers   map[string]*handleWriters
	protected bool
	closed    bool
}

type handleWriters struct {
	stdout *streamWriter
	stderr *streamWriter
}

type streamWriter struct {
	store  *Store
	handle string
	stream string
	file   *os.File
	size   int64
	closed bool
}

type diskFile struct {
	name  string
	path  string
	index int
	size  int64
	mtime int64
}

// Open creates or validates a private log directory. It does not prune old
// groups until Protect is called, so the caller can first identify recovered
// or unknown live processes and pin their handles.
func Open(root string, opts Options) (*Store, error) {
	if err := validateOptions(opts); err != nil {
		return nil, err
	}
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("log directory is empty")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("inspect log directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("log path must be a real directory, not a symlink")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("secure log directory: %w", err)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve log directory: %w", err)
	}
	s := &Store{root: abs, opts: opts, active: map[string]struct{}{}, writers: map[string]*handleWriters{}}
	if err := s.normalizeExisting(); err != nil {
		return nil, err
	}
	return s, nil
}

func validateOptions(opts Options) error {
	if opts.MaxFileBytes < 1 || opts.MaxFileBytes > maxFileBytes {
		return fmt.Errorf("max file bytes must be between 1 and %d", maxFileBytes)
	}
	if opts.Rotations < 0 || opts.Rotations > maxRotations {
		return fmt.Errorf("rotations must be between 0 and %d", maxRotations)
	}
	if opts.TotalBytes < 1 || opts.TotalBytes > maxTotalBytes {
		return fmt.Errorf("total bytes must be between 1 and %d", maxTotalBytes)
	}
	if opts.MaxActiveHandles < 1 {
		return errors.New("max active handles must be positive")
	}
	footprint := int64(2) * opts.MaxFileBytes * int64(opts.Rotations+1)
	fileSlots := maxTotalLogFiles / (2 * (opts.Rotations + 1))
	if opts.MaxActiveHandles > fileSlots {
		return fmt.Errorf("max active handles must not exceed %d for the configured rotations", fileSlots)
	}
	if footprint <= 0 || opts.TotalBytes/footprint < int64(opts.MaxActiveHandles) {
		return fmt.Errorf("total bytes must cover %d active handle groups of %d bytes each", opts.MaxActiveHandles, footprint)
	}
	return nil
}

// Protect pins recovered or unknown live process IDs from pruning. Call this
// once after runtime recovery and before opening any new workload handle.
func (s *Store) Protect(handles []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.protected || len(s.writers) != 0 {
		return errors.New("log handle protection must be set once before new handles start")
	}
	if len(handles) > s.opts.MaxActiveHandles {
		return fmt.Errorf("%d protected handles exceed active handle limit %d", len(handles), s.opts.MaxActiveHandles)
	}
	active := make(map[string]struct{}, len(handles))
	for _, handle := range handles {
		if !validID(handle) {
			return fmt.Errorf("invalid workload handle %q", handle)
		}
		if _, exists := active[handle]; exists {
			return fmt.Errorf("duplicate protected workload handle %q", handle)
		}
		active[handle] = struct{}{}
	}
	s.active = active
	if err := s.applyRetentionLocked(); err != nil {
		s.active = map[string]struct{}{}
		return err
	}
	if err := s.pruneLocked(); err != nil {
		s.active = map[string]struct{}{}
		return err
	}
	s.protected = true
	return nil
}

// OpenHandle returns writers for a new process's stdout and stderr. It refuses
// to exceed the configured active-process limit.
func (s *Store) OpenHandle(id string) (io.WriteCloser, io.WriteCloser, error) {
	if !validID(id) {
		return nil, nil, errors.New("workload handle must be 32 lowercase hexadecimal characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, ErrClosed
	}
	if !s.protected {
		return nil, nil, errors.New("call Protect with recovered handles before starting workloads")
	}
	_, alreadyActive := s.active[id]
	if alreadyActive && s.writers[id] != nil {
		return nil, nil, ErrHandleActive
	}
	if !alreadyActive && len(s.active) >= s.opts.MaxActiveHandles {
		return nil, nil, fmt.Errorf("active workload handle limit %d reached", s.opts.MaxActiveHandles)
	}
	if !alreadyActive {
		s.active[id] = struct{}{}
	}
	if err := s.pruneLocked(); err != nil {
		if !alreadyActive {
			delete(s.active, id)
		}
		return nil, nil, err
	}
	stdout, err := s.openStreamLocked(id, "stdout")
	if err != nil {
		if !alreadyActive {
			delete(s.active, id)
		}
		return nil, nil, err
	}
	stderr, err := s.openStreamLocked(id, "stderr")
	if err != nil {
		_ = stdout.file.Close()
		stdout.closed = true
		if !alreadyActive {
			delete(s.active, id)
		}
		return nil, nil, err
	}
	s.writers[id] = &handleWriters{stdout: stdout, stderr: stderr}
	return stdout, stderr, nil
}

func (s *Store) openStreamLocked(id, stream string) (*streamWriter, error) {
	if err := s.trimStreamLocked(id, stream); err != nil {
		return nil, err
	}
	path := s.path(id, stream, 0)
	file, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect workload log: %w", err)
	}
	return &streamWriter{store: s, handle: id, stream: stream, file: file, size: info.Size()}, nil
}

func (w *streamWriter) Write(p []byte) (int, error) {
	s := w.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || w.closed {
		return 0, ErrClosed
	}
	original := len(p)
	streamCap := s.opts.MaxFileBytes * int64(s.opts.Rotations+1)
	if int64(len(p)) >= streamCap {
		p = p[int64(len(p))-streamCap:]
		if err := s.clearStreamLocked(w); err != nil {
			return 0, err
		}
	}
	for len(p) > 0 {
		if w.size == s.opts.MaxFileBytes {
			if err := s.rotateLocked(w); err != nil {
				return original - len(p), err
			}
		}
		room := s.opts.MaxFileBytes - w.size
		next := int64(len(p))
		if next > room {
			next = room
		}
		chunk := p[:int(next)]
		written, err := w.file.Write(chunk)
		w.size += int64(written)
		p = p[written:]
		if err != nil {
			return original - len(p), err
		}
		if written != len(chunk) {
			return original - len(p), io.ErrShortWrite
		}
	}
	return original, nil
}

func (w *streamWriter) Close() error {
	s := w.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return w.file.Close()
}

func (s *Store) rotateLocked(w *streamWriter) error {
	if err := w.file.Close(); err != nil {
		return fmt.Errorf("close workload log for rotation: %w", err)
	}
	if s.opts.Rotations == 0 {
		if err := os.Remove(s.path(w.handle, w.stream, 0)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("truncate rotated workload log: %w", err)
		}
	} else {
		oldest := s.path(w.handle, w.stream, s.opts.Rotations)
		if err := removeIfExistsRegular(oldest); err != nil {
			return err
		}
		for index := s.opts.Rotations - 1; index >= 1; index-- {
			from, to := s.path(w.handle, w.stream, index), s.path(w.handle, w.stream, index+1)
			if err := renameIfExistsRegular(from, to); err != nil {
				return err
			}
		}
		if err := os.Rename(s.path(w.handle, w.stream, 0), s.path(w.handle, w.stream, 1)); err != nil {
			return fmt.Errorf("rotate active workload log: %w", err)
		}
	}
	file, err := openAppend(s.path(w.handle, w.stream, 0))
	if err != nil {
		return fmt.Errorf("open rotated workload log: %w", err)
	}
	w.file, w.size = file, 0
	return nil
}

func (s *Store) clearStreamLocked(w *streamWriter) error {
	if err := w.file.Close(); err != nil {
		return fmt.Errorf("close workload log before truncation: %w", err)
	}
	for index := 0; index <= s.opts.Rotations; index++ {
		if err := removeIfExistsRegular(s.path(w.handle, w.stream, index)); err != nil {
			return err
		}
	}
	file, err := openAppend(s.path(w.handle, w.stream, 0))
	if err != nil {
		return fmt.Errorf("reopen workload log after truncation: %w", err)
	}
	w.file, w.size = file, 0
	return nil
}

// CloseHandle closes both stream writers and makes the handle eligible for
// retention pruning. Protected recovered handles can be closed without having
// writers attached.
func (s *Store) CloseHandle(id string) error {
	if !validID(id) {
		return errors.New("invalid workload handle")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if writers := s.writers[id]; writers != nil {
		var errs []error
		for _, writer := range []*streamWriter{writers.stdout, writers.stderr} {
			if writer != nil && !writer.closed {
				writer.closed = true
				if err := writer.file.Close(); err != nil {
					errs = append(errs, err)
				}
			}
		}
		delete(s.writers, id)
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}
	delete(s.active, id)
	return s.pruneLocked()
}

// ReadTail returns at most limit newest bytes from one stream, combining the
// oldest retained rotation through the active file.
func (s *Store) ReadTail(id, stream string, limit int) ([]byte, error) {
	if !validID(id) {
		return nil, errors.New("workload handle must be 32 lowercase hexadecimal characters")
	}
	if stream != "stdout" && stream != "stderr" {
		return nil, errors.New("log stream must be stdout or stderr")
	}
	if limit < 1 {
		return nil, errors.New("tail limit must be positive")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if !s.protected {
		return nil, errors.New("call Protect with recovered handles before reading workload logs")
	}
	streamLimit := s.opts.MaxFileBytes * int64(s.opts.Rotations+1)
	if int64(limit) > streamLimit {
		limit = int(streamLimit)
	}
	var chunks [][]byte
	remaining := limit
	found := false
	for index := 0; index <= s.opts.Rotations && remaining > 0; index++ {
		path := s.path(id, stream, index)
		file, err := openLogFile(path, os.O_RDONLY, 0)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read workload log: %w", err)
		}
		found = true
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("inspect workload log: %w", err)
		}
		if !info.Mode().IsRegular() {
			_ = file.Close()
			return nil, errors.New("refuse to read non-regular workload log")
		}
		readBytes := info.Size()
		if readBytes > int64(remaining) {
			readBytes = int64(remaining)
		}
		chunk := make([]byte, int(readBytes))
		if readBytes > 0 {
			_, err = file.ReadAt(chunk, info.Size()-readBytes)
		}
		closeErr := file.Close()
		if err != nil {
			return nil, fmt.Errorf("read workload log tail: %w", err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close workload log after read: %w", closeErr)
		}
		chunks = append(chunks, chunk)
		remaining -= len(chunk)
	}
	if !found {
		return nil, ErrNotFound
	}
	tail := make([]byte, 0, limit-remaining)
	for index := len(chunks) - 1; index >= 0; index-- {
		tail = append(tail, chunks[index]...)
	}
	return tail, nil
}

// Close closes attached writers. The caller should stop workloads before
// closing the store so no child output is lost during shutdown.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	for _, pair := range s.writers {
		for _, writer := range []*streamWriter{pair.stdout, pair.stderr} {
			if writer != nil && !writer.closed {
				writer.closed = true
				if err := writer.file.Close(); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	s.writers = map[string]*handleWriters{}
	s.active = map[string]struct{}{}
	return errors.Join(errs...)
}

func (s *Store) pruneLocked() error {
	slots := int(s.opts.TotalBytes / s.groupFootprint())
	fileSlots := maxTotalLogFiles / (2 * (s.opts.Rotations + 1))
	if fileSlots < slots {
		slots = fileSlots
	}
	keepInactive := slots - len(s.active)
	if keepInactive < 0 {
		return errors.New("active handles exceed aggregate log quota capacity")
	}
	groups, err := s.groupsLocked()
	if err != nil {
		return err
	}
	var inactive []groupInfo
	for _, group := range groups {
		if _, active := s.active[group.id]; !active {
			inactive = append(inactive, group)
		}
	}
	sort.Slice(inactive, func(i, j int) bool {
		if inactive[i].mtime == inactive[j].mtime {
			return inactive[i].id < inactive[j].id
		}
		return inactive[i].mtime < inactive[j].mtime
	})
	for len(inactive) > keepInactive {
		if err := s.removeGroupLocked(inactive[0].id); err != nil {
			return err
		}
		inactive = inactive[1:]
	}
	return nil
}

type groupInfo struct {
	id    string
	mtime int64
}

func (s *Store) groupsLocked() ([]groupInfo, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("list workload logs: %w", err)
	}
	ages := map[string]int64{}
	for _, entry := range entries {
		id, _, _, ok := parseFileName(entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect workload log: %w", err)
		}
		mtime := info.ModTime().UnixNano()
		if current, exists := ages[id]; !exists || mtime > current {
			ages[id] = mtime
		}
	}
	groups := make([]groupInfo, 0, len(ages))
	for id, mtime := range ages {
		groups = append(groups, groupInfo{id: id, mtime: mtime})
	}
	return groups, nil
}

func (s *Store) removeGroupLocked(id string) error {
	for _, stream := range []string{"stdout", "stderr"} {
		for index := 0; index <= maxRotations+1; index++ {
			path := s.path(id, stream, index)
			if err := removeIfExistsRegular(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) normalizeExisting() error {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return fmt.Errorf("list workload logs: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return fmt.Errorf("unexpected directory in log store: %q", entry.Name())
		}
		_, _, _, ok := parseFileName(entry.Name())
		if !ok {
			return fmt.Errorf("unexpected file in log store: %q", entry.Name())
		}
		info, err := os.Lstat(filepath.Join(s.root, entry.Name()))
		if err != nil {
			return fmt.Errorf("inspect workload log: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refuse non-regular workload log %q", entry.Name())
		}
		_ = info
	}
	return nil
}

func (s *Store) applyRetentionLocked() error {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return fmt.Errorf("list workload logs: %w", err)
	}
	for _, entry := range entries {
		id, stream, index, ok := parseFileName(entry.Name())
		if !ok {
			return fmt.Errorf("unexpected file in log store: %q", entry.Name())
		}
		path := filepath.Join(s.root, entry.Name())
		if index > s.opts.Rotations {
			if err := removeIfExistsRegular(path); err != nil {
				return err
			}
			continue
		}
		file, err := openLogFile(path, os.O_RDWR, 0o600)
		if err != nil {
			return fmt.Errorf("open retained workload log: %w", err)
		}
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return fmt.Errorf("inspect workload log: %w", err)
		}
		if !info.Mode().IsRegular() {
			_ = file.Close()
			return errors.New("refuse to modify non-regular workload log")
		}
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			return fmt.Errorf("secure workload log: %w", err)
		}
		if info.Size() > s.opts.MaxFileBytes {
			if err := trimFileToTail(file, s.opts.MaxFileBytes); err != nil {
				_ = file.Close()
				return err
			}
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close retained workload log: %w", err)
		}
		_ = id
		_ = stream
	}
	return nil
}

func (s *Store) trimStreamLocked(id, stream string) error {
	for index := 0; index <= s.opts.Rotations; index++ {
		path := s.path(id, stream, index)
		file, err := openLogFile(path, os.O_RDWR, 0o600)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open workload log for retention: %w", err)
		}
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return fmt.Errorf("inspect workload log: %w", err)
		}
		if !info.Mode().IsRegular() {
			_ = file.Close()
			return fmt.Errorf("refuse non-regular workload log %q", filepath.Base(path))
		}
		if info.Size() > s.opts.MaxFileBytes {
			if err := trimFileToTail(file, s.opts.MaxFileBytes); err != nil {
				_ = file.Close()
				return err
			}
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close workload log after retention: %w", err)
		}
	}
	return nil
}

func (s *Store) path(id, stream string, index int) string {
	name := id + "." + stream
	if index > 0 {
		name += "." + strconv.Itoa(index)
	}
	return filepath.Join(s.root, name)
}

func (s *Store) groupFootprint() int64 { return 2 * s.opts.MaxFileBytes * int64(s.opts.Rotations+1) }

func validID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func parseFileName(name string) (id, stream string, index int, ok bool) {
	parts := strings.Split(name, ".")
	if len(parts) < 2 || len(parts) > 3 || !validID(parts[0]) {
		return "", "", 0, false
	}
	if parts[1] != "stdout" && parts[1] != "stderr" {
		return "", "", 0, false
	}
	if len(parts) == 3 {
		parsed, err := strconv.Atoi(parts[2])
		if err != nil || parsed < 1 || parsed > maxRotations+1 || strconv.Itoa(parsed) != parts[2] {
			return "", "", 0, false
		}
		index = parsed
	}
	return parts[0], parts[1], index, true
}

func openAppend(path string) (*os.File, error) {
	file, err := openLogFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect opened workload log: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("refuse non-regular workload log")
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure workload log: %w", err)
	}
	return file, nil
}

func removeIfExistsRegular(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect workload log: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refuse to remove non-regular workload log")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove workload log: %w", err)
	}
	return nil
}

func renameIfExistsRegular(from, to string) error {
	info, err := os.Lstat(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect rotated workload log: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refuse to rotate non-regular workload log")
	}
	if err := os.Rename(from, to); err != nil {
		return fmt.Errorf("rotate workload log: %w", err)
	}
	return nil
}

func trimFileToTail(file *os.File, limit int64) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect over-limit workload log: %w", err)
	}
	if _, err := file.Seek(info.Size()-limit, io.SeekStart); err != nil {
		return fmt.Errorf("seek workload log tail: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return fmt.Errorf("read workload log tail: %w", err)
	}
	if err := file.Truncate(0); err != nil {
		return fmt.Errorf("truncate workload log: %w", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind workload log: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write trimmed workload log: %w", err)
	}
	return nil
}
