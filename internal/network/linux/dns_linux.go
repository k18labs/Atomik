//go:build linux

package linux

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	network "github.com/k18labs/atomik/internal/network"
	"github.com/miekg/dns"
)

// DNSResolver answers only names in the assignment's authorized endpoint view.
type DNSResolver struct {
	mu      sync.RWMutex
	records map[string][]netip.Addr
}

func NewDNSResolver() *DNSResolver { return &DNSResolver{records: map[string][]netip.Addr{}} }
func (r *DNSResolver) Replace(records map[string][]netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = make(map[string][]netip.Addr, len(records))
	for name, ips := range records {
		r.records[strings.ToLower(dns.Fqdn(name))] = append([]netip.Addr(nil), ips...)
	}
}
func (r *DNSResolver) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	reply := new(dns.Msg)
	reply.SetReply(request)
	reply.Authoritative = true
	if len(request.Question) > 0 {
		q := request.Question[0]
		r.mu.RLock()
		ips := append([]netip.Addr(nil), r.records[strings.ToLower(q.Name)]...)
		r.mu.RUnlock()
		if len(ips) == 0 {
			reply.Rcode = dns.RcodeNameError
		}
		for _, ip := range ips {
			if q.Qtype == dns.TypeA && ip.Is4() {
				reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IP(ip.AsSlice())})
			}
			if q.Qtype == dns.TypeAAAA && ip.Is6() {
				reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 1}, AAAA: net.IP(ip.AsSlice())})
			}
		}
	}
	_ = w.WriteMsg(reply)
}

type dnsService struct {
	resolver *DNSResolver
	udp, tcp *dns.Server
	address  net.Addr
}

func (s *dnsService) close() {
	if s.udp != nil {
		_ = s.udp.Shutdown()
	}
	if s.tcp != nil {
		_ = s.tcp.Shutdown()
	}
}

var dnsResolvers sync.Map

func installDNSAuthorization(object KernelObject) error {
	cfg, ok := object.Payload.(DNSConfig)
	if !ok {
		return errors.New("invalid DNS authorization policy")
	}
	records := map[string][]netip.Addr{}
	for _, rule := range cfg.Plan.Rules {
		name := rule.Service.Name + "." + rule.Service.Namespace + ".svc.atomik"
		records[name] = append(records[name], rule.Destinations...)
	}
	resolver := NewDNSResolver()
	resolver.Replace(records)
	if err := os.MkdirAll(filepath.Dir(cfg.ResolverPath), 0700); err != nil {
		return err
	}
	contents := []byte("nameserver " + cfg.Gateway.String() + "\noptions timeout:1 attempts:1\n")
	tmp, err := os.CreateTemp(filepath.Dir(cfg.ResolverPath), ".resolver-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(contents); err != nil {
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
	if err := os.Rename(tmpPath, cfg.ResolverPath); err != nil {
		return err
	}
	if existing, ok := dnsResolvers.Load(object.Name); ok {
		if service, ok := existing.(*dnsService); ok {
			service.resolver.Replace(records)
			return nil
		}
	}
	service, err := startDNSService(resolver, cfg.ListenAddress)
	if err != nil {
		return err
	}
	dnsResolvers.Store(object.Name, service)
	return nil
}
func removeDNSAuthorization(object KernelObject) error {
	if value, ok := dnsResolvers.LoadAndDelete(object.Name); ok {
		if service, ok := value.(*dnsService); ok {
			service.close()
		}
	}
	if cfg, ok := object.Payload.(DNSConfig); ok {
		_ = os.Remove(cfg.ResolverPath)
	}
	return nil
}
func ResolverForAssignment(id network.AssignmentIdentity) (*DNSResolver, bool) {
	value, ok := dnsResolvers.Load(OpaqueName("dns", id))
	if !ok {
		return nil, false
	}
	service, ok := value.(*dnsService)
	if !ok {
		return nil, false
	}
	return service.resolver, true
}
func DNSAddressForAssignment(id network.AssignmentIdentity) (net.Addr, bool) {
	value, ok := dnsResolvers.Load(OpaqueName("dns", id))
	if !ok {
		return nil, false
	}
	service, ok := value.(*dnsService)
	if !ok {
		return nil, false
	}
	return service.address, true
}
func startDNSService(resolver *DNSResolver, addr netip.AddrPort) (*dnsService, error) {
	host := net.JoinHostPort(addr.Addr().String(), strconv.Itoa(int(addr.Port())))
	tcp, err := net.Listen("tcp", host)
	if err != nil {
		return nil, fmt.Errorf("bind assignment DNS TCP: %w", err)
	}
	port := tcp.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenPacket("udp", net.JoinHostPort(addr.Addr().String(), strconv.Itoa(port)))
	if err != nil {
		tcp.Close()
		return nil, fmt.Errorf("bind assignment DNS UDP: %w", err)
	}
	ts := &dns.Server{Listener: tcp, Handler: resolver}
	us := &dns.Server{PacketConn: udp, Handler: resolver}
	go func() { _ = ts.ActivateAndServe() }()
	go func() { _ = us.ActivateAndServe() }()
	return &dnsService{resolver: resolver, tcp: ts, udp: us, address: udp.LocalAddr()}, nil
}
