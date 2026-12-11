//go:build linux

package linux

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	network "github.com/k18labs/atomik/internal/network"
)

var ErrAddressInUse = errors.New("overlay address is already reserved")

// MemoryStateStore is intended for tests. Production callers must supply a
// durable StateStore implementation before enabling the provider.
type MemoryStateStore struct {
	mu       sync.Mutex
	entries  map[string]Reservation
	guard    chan struct{}
	peers    []network.NodePeer
	peerView int64
}

// FileStateStore durably journals assignment intent and exact fencing epochs.
// The state directory is local-only; every write is fsynced before returning.
type FileStateStore struct {
	mu   sync.Mutex
	path string
}

type stateJournal struct {
	Reservations map[string]Reservation `json:"reservations"`
	Peers        []network.NodePeer     `json:"peers,omitempty"`
	PeerView     int64                  `json:"peer_view,omitempty"`
}

func (s *FileStateStore) Lock(ctx context.Context) (func(), error) {
	f, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			f.Close()
			return nil, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			f.Close()
			return nil, err
		}
		time.Sleep(15 * time.Millisecond)
	}
}
func (s *FileStateStore) List(ctx context.Context) ([]Reservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	records, err := s.load()
	if err != nil {
		return nil, err
	}
	out := make([]Reservation, 0, len(records))
	for _, r := range records {
		out = append(out, r)
	}
	return out, nil
}
func NewFileStateStore(path string) (*FileStateStore, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("state journal path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	return &FileStateStore{path: path}, nil
}
func (s *FileStateStore) load() (map[string]Reservation, error) {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return map[string]Reservation{}, nil
	}
	if err != nil {
		return nil, err
	}
	var journal stateJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return nil, err
	}
	if journal.Reservations != nil {
		return journal.Reservations, nil
	}
	var legacy map[string]Reservation
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, err
	}
	return legacy, nil
}
func (s *FileStateStore) save(records map[string]Reservation) error {
	j, err := s.loadJournal()
	if err != nil {
		return err
	}
	j.Reservations = records
	return s.saveJournal(j)
}
func (s *FileStateStore) loadJournal() (stateJournal, error) {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return stateJournal{Reservations: map[string]Reservation{}}, nil
	}
	if err != nil {
		return stateJournal{}, err
	}
	var journal stateJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return stateJournal{}, err
	}
	if journal.Reservations == nil {
		journal.Reservations = make(map[string]Reservation)
		if err := json.Unmarshal(raw, &journal.Reservations); err != nil {
			return stateJournal{}, err
		}
	}
	return journal, nil
}
func (s *FileStateStore) saveJournal(journal stateJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".atomik-network-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (s *FileStateStore) PeerSnapshot(ctx context.Context) ([]network.NodePeer, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	j, err := s.loadJournal()
	return append([]network.NodePeer(nil), j.Peers...), j.PeerView, err
}
func (s *FileStateStore) SavePeerSnapshot(ctx context.Context, peers []network.NodePeer, view int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	j, err := s.loadJournal()
	if err != nil {
		return err
	}
	if view < j.PeerView || view < 1 {
		return network.ErrIdentityMismatch
	}
	if view == j.PeerView && !equalNodePeers(peers, j.Peers) {
		return network.ErrIdentityMismatch
	}
	j.Peers = append([]network.NodePeer(nil), peers...)
	j.PeerView = view
	return s.saveJournal(j)
}

func (s *MemoryStateStore) PeerSnapshot(ctx context.Context) ([]network.NodePeer, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	return append([]network.NodePeer(nil), s.peers...), s.peerView, nil
}
func (s *MemoryStateStore) SavePeerSnapshot(ctx context.Context, peers []network.NodePeer, view int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if view < s.peerView || view < 1 || view == s.peerView && !equalNodePeers(peers, s.peers) {
		return network.ErrIdentityMismatch
	}
	s.peers = append([]network.NodePeer(nil), peers...)
	s.peerView = view
	return nil
}
func equalNodePeers(a, b []network.NodePeer) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func (s *FileStateStore) Reserve(ctx context.Context, r Reservation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.load()
	if err != nil {
		return err
	}
	key := identityKey(r.Identity)
	if old, ok := records[key]; ok {
		if old.PolicyDigest == "" && old.Address == r.Address {
			records[key] = r
			return s.save(records)
		}
		if old.Address == r.Address && old.PolicyDigest == r.PolicyDigest {
			return nil
		}
		return network.ErrIdentityMismatch
	}
	for _, old := range records {
		if old.Address == r.Address {
			return ErrAddressInUse
		}
	}
	records[key] = r
	return s.save(records)
}
func (s *FileStateStore) ReserveAddress(ctx context.Context, id network.AssignmentIdentity, address, gateway netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.load()
	if err != nil {
		return err
	}
	key := identityKey(id)
	if old, ok := records[key]; ok {
		if old.Address == address && old.Gateway == gateway {
			return nil
		}
		return network.ErrIdentityMismatch
	}
	for _, old := range records {
		if old.Address == address {
			return ErrAddressInUse
		}
		if old.Gateway == gateway {
			return ErrAddressInUse
		}
	}
	records[key] = Reservation{Identity: id, Address: address, Gateway: gateway, Name: OpaqueName("ns", id)}
	return s.save(records)
}
func (s *FileStateStore) Gateway(id network.AssignmentIdentity) (netip.Addr, error) {
	r, err := s.Get(id)
	if err != nil {
		return netip.Addr{}, err
	}
	if !r.Gateway.IsValid() {
		return netip.Addr{}, ErrNotFound
	}
	return r.Gateway, nil
}
func (s *FileStateStore) Address(id network.AssignmentIdentity) (netip.Addr, error) {
	r, err := s.Get(id)
	if err != nil {
		return netip.Addr{}, err
	}
	if !r.Address.IsValid() {
		return netip.Addr{}, ErrNotFound
	}
	return r.Address, nil
}
func (s *FileStateStore) Get(id network.AssignmentIdentity) (Reservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.load()
	if err != nil {
		return Reservation{}, err
	}
	r, ok := records[identityKey(id)]
	if !ok {
		return Reservation{}, ErrNotFound
	}
	return r, nil
}
func (s *FileStateStore) MarkInstalled(ctx context.Context, id network.AssignmentIdentity, digest string, inode uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.load()
	if err != nil {
		return err
	}
	key := identityKey(id)
	r, ok := records[key]
	if !ok {
		return ErrNotFound
	}
	if r.PolicyDigest != digest || inode == 0 {
		return network.ErrIdentityMismatch
	}
	r.Installed = true
	r.NamespaceInode = inode
	records[key] = r
	return s.save(records)
}
func (s *FileStateStore) Release(ctx context.Context, id network.AssignmentIdentity, epoch int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.load()
	if err != nil {
		return err
	}
	key := identityKey(id)
	r, ok := records[key]
	if !ok {
		return nil
	}
	if r.Identity.FencingEpoch != epoch {
		return network.ErrIdentityMismatch
	}
	delete(records, key)
	return s.save(records)
}
func (s *FileStateStore) Update(ctx context.Context, next Reservation, expectedView int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.load()
	if err != nil {
		return err
	}
	key := identityKey(next.Identity)
	old, ok := records[key]
	if !ok {
		return ErrNotFound
	}
	if !old.Installed || old.Identity.FencingEpoch != next.Identity.FencingEpoch || old.Request.ViewVersion != expectedView || old.Address != next.Address || next.Request.ViewVersion < expectedView {
		return network.ErrIdentityMismatch
	}
	records[key] = next
	return s.save(records)
}

func NewMemoryStateStore() *MemoryStateStore {
	guard := make(chan struct{}, 1)
	guard <- struct{}{}
	return &MemoryStateStore{entries: make(map[string]Reservation), guard: guard}
}
func (s *MemoryStateStore) Lock(ctx context.Context) (func(), error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.guard:
		return func() { s.guard <- struct{}{} }, nil
	}
}
func (s *MemoryStateStore) List(ctx context.Context) ([]Reservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]Reservation, 0, len(s.entries))
	for _, r := range s.entries {
		out = append(out, r)
	}
	return out, nil
}
func (s *MemoryStateStore) Reserve(ctx context.Context, r Reservation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	key := identityKey(r.Identity)
	if old, ok := s.entries[key]; ok {
		if old.PolicyDigest == "" && old.Address == r.Address {
			s.entries[key] = r
			return nil
		}
		if old.Address == r.Address && old.PolicyDigest == r.PolicyDigest {
			return nil
		}
		return network.ErrIdentityMismatch
	}
	for _, old := range s.entries {
		if old.Address == r.Address {
			return ErrAddressInUse
		}
	}
	s.entries[key] = r
	return nil
}
func (s *MemoryStateStore) ReserveAddress(ctx context.Context, id network.AssignmentIdentity, address, gateway netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	key := identityKey(id)
	if old, ok := s.entries[key]; ok {
		if old.Address == address && old.Gateway == gateway {
			return nil
		}
		return network.ErrIdentityMismatch
	}
	for _, old := range s.entries {
		if old.Address == address {
			return ErrAddressInUse
		}
		if old.Gateway == gateway {
			return ErrAddressInUse
		}
	}
	s.entries[key] = Reservation{Identity: id, Address: address, Gateway: gateway, Name: OpaqueName("ns", id)}
	return nil
}
func (s *MemoryStateStore) Gateway(id network.AssignmentIdentity) (netip.Addr, error) {
	r, err := s.Get(id)
	if err != nil {
		return netip.Addr{}, err
	}
	if !r.Gateway.IsValid() {
		return netip.Addr{}, ErrNotFound
	}
	return r.Gateway, nil
}
func (s *MemoryStateStore) Address(id network.AssignmentIdentity) (netip.Addr, error) {
	r, err := s.Get(id)
	if err != nil {
		return netip.Addr{}, err
	}
	if !r.Address.IsValid() {
		return netip.Addr{}, ErrNotFound
	}
	return r.Address, nil
}
func (s *MemoryStateStore) Get(id network.AssignmentIdentity) (Reservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.entries[identityKey(id)]
	if !ok {
		return Reservation{}, ErrNotFound
	}
	return r, nil
}
func (s *MemoryStateStore) MarkInstalled(ctx context.Context, id network.AssignmentIdentity, digest string, inode uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	k := identityKey(id)
	r, ok := s.entries[k]
	if !ok {
		return ErrNotFound
	}
	if r.PolicyDigest != digest {
		return network.ErrIdentityMismatch
	}
	r.Installed = true
	r.NamespaceInode = inode
	s.entries[k] = r
	return nil
}
func (s *MemoryStateStore) Release(ctx context.Context, id network.AssignmentIdentity, epoch int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	k := identityKey(id)
	r, ok := s.entries[k]
	if !ok {
		return nil
	}
	if r.Identity.FencingEpoch != epoch {
		return network.ErrIdentityMismatch
	}
	delete(s.entries, k)
	return nil
}

func (s *MemoryStateStore) Update(ctx context.Context, next Reservation, expectedView int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	key := identityKey(next.Identity)
	current, ok := s.entries[key]
	if !ok {
		return ErrNotFound
	}
	if current.Identity.FencingEpoch != next.Identity.FencingEpoch || !current.Installed || current.Request.ViewVersion != expectedView || current.Address != next.Address || next.Request.ViewVersion < expectedView {
		return network.ErrIdentityMismatch
	}
	s.entries[key] = next
	return nil
}

type fakeKernelOps struct {
	objects      map[string]KernelObject
	removed      []KernelObject
	failAt       string
	verifyFailed bool
	applyFailed  bool
	deleteFailed bool
	failDeleteAt string
}

func newFakeKernelOps() *fakeKernelOps { return &fakeKernelOps{objects: make(map[string]KernelObject)} }
func (f *fakeKernelOps) Apply(_ context.Context, o KernelObject) error {
	if f.failAt == o.Kind && !f.applyFailed {
		f.applyFailed = true
		return errors.New("injected failure")
	}
	if o.Kind == "dns" {
		cfg := o.Payload.(DNSConfig)
		cfg.Gateway = netip.MustParseAddr("127.0.0.1")
		cfg.ListenAddress = netip.AddrPortFrom(cfg.Gateway, 0)
		cfg.InterfaceName = "lo"
		o.Payload = cfg
		if err := installDNSAuthorization(o); err != nil {
			return err
		}
	}
	f.objects[o.Kind+o.Name] = o
	return nil
}
func (f *fakeKernelOps) Inspect(_ context.Context, o KernelObject) (KernelObject, bool, error) {
	v, ok := f.objects[o.Kind+o.Name]
	if f.failAt == "verify" && o.Kind == "dns" && !f.verifyFailed {
		f.verifyFailed = true
		v.Owner = "foreign-owner"
	}
	if ok && o.Kind == "namespace" {
		info, err := os.Stat(os.DevNull)
		if err != nil {
			return KernelObject{}, false, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return KernelObject{}, false, errors.New("fake namespace inode is unavailable")
		}
		v.Payload = uint64(stat.Ino)
	}
	return v, ok, nil
}
func (f *fakeKernelOps) Delete(_ context.Context, o KernelObject) error {
	if f.failDeleteAt == o.Kind && !f.deleteFailed {
		f.deleteFailed = true
		return errors.New("injected delete failure")
	}
	v, ok := f.objects[o.Kind+o.Name]
	if ok && v.Owner == o.Owner && v.Identity == o.Identity {
		if o.Kind == "dns" {
			_ = removeDNSAuthorization(o)
		}
		delete(f.objects, o.Kind+o.Name)
		f.removed = append(f.removed, v)
	}
	return nil
}
func (f *fakeKernelOps) OpenNamespace(_ context.Context, _ network.AssignmentIdentity) (*os.File, error) {
	return os.Open(os.DevNull)
}

func newTestProvider(t interface{ Fatal(...any) }, ops KernelOps, store StateStore) *Provider {
	dir, err := os.MkdirTemp("/dev/shm", "atomik-network-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := NewLinuxProvider(Config{NodeID: "node-a", UnderlayAddress: netip.MustParseAddr("203.0.113.2"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.40.0.0/24"), StateDir: dir}, store, ops)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
