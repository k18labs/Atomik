package network

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func bondRequest() InstallRequest {
	source := domain.ServiceIdentity{Namespace: "apps", Name: "backend"}
	destination := domain.ServiceIdentity{Namespace: "data", Name: "db"}
	local := AssignmentIdentity{AtomID: "atom-a", Generation: 2, Replica: 0, AssignmentID: "assignment-a", FencingEpoch: 3}
	remote := AssignmentIdentity{AtomID: "atom-db", Generation: 1, Replica: 0, AssignmentID: "assignment-db", FencingEpoch: 1}
	return InstallRequest{
		Spec: domain.AtomSpec{Namespace: source.Namespace, Name: source.Name, Runtime: domain.RuntimeNative, Replicas: 2,
			Security: domain.SecurityContract{Isolation: domain.IsolationTrusted},
			Network: domain.NetworkRequirement{Bonds: []domain.Bond{
				{Source: "apps/backend", Destination: "data/db", Protocol: "tcp", Ports: []uint16{5432, 5433}},
				{Source: "apps/backend", Destination: "data/db", Protocol: "udp", Ports: []uint16{5353}},
			}}},
		Identity: local, NodeID: "node-a", ViewVersion: 4,
		LocalEndpoint:        Endpoint{Identity: local, Service: source, NodeID: "node-a", OverlayAddress: netip.MustParseAddr("10.18.0.5")},
		DestinationEndpoints: []Endpoint{{Identity: remote, Service: destination, NodeID: "node-db", OverlayAddress: netip.MustParseAddr("10.19.0.5")}},
		Peers:                []NodePeer{{NodeID: "node-db", UnderlayAddress: netip.MustParseAddr("203.0.113.3"), ListenPort: 51820, OverlayCIDR: netip.MustParsePrefix("10.19.0.0/24"), PublicKey: base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))}},
	}
}

func TestInstallRequestRejectsInvalidIdentityOrDestination(t *testing.T) {
	if err := bondRequest().Validate(); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*InstallRequest)
		want   error
	}{
		{"OCI runtime", func(r *InstallRequest) { r.Spec.Runtime = domain.RuntimeOCI }, ErrInvalid},
		{"WASM runtime", func(r *InstallRequest) { r.Spec.Runtime = domain.RuntimeWASM }, ErrInvalid},
		{"public exposure", func(r *InstallRequest) { r.Spec.Network.Public = true }, ErrInvalid},
		{"invalid assignment id", func(r *InstallRequest) { r.Identity.AssignmentID = "../assignment-a" }, ErrInvalid},
		{"zero generation", func(r *InstallRequest) { r.Identity.Generation = 0 }, ErrInvalid},
		{"negative replica", func(r *InstallRequest) { r.Identity.Replica = -1 }, ErrInvalid},
		{"zero epoch", func(r *InstallRequest) { r.Identity.FencingEpoch = 0 }, ErrInvalid},
		{"wrong local epoch", func(r *InstallRequest) { r.LocalEndpoint.Identity.FencingEpoch++ }, ErrIdentityMismatch},
		{"wrong local service", func(r *InstallRequest) { r.LocalEndpoint.Service.Name = "other" }, ErrIdentityMismatch},
		{"wrong local node", func(r *InstallRequest) { r.LocalEndpoint.NodeID = "wrong-node" }, ErrIdentityMismatch},
		{"zero view version", func(r *InstallRequest) { r.ViewVersion = 0 }, ErrInvalid},
		{"unauthorized endpoint", func(r *InstallRequest) { r.DestinationEndpoints[0].Service.Name = "other" }, ErrInvalid},
		{"missing destination", func(r *InstallRequest) { r.DestinationEndpoints = nil }, ErrInvalid},
		{"conflicting address", func(r *InstallRequest) { r.DestinationEndpoints[0].OverlayAddress = r.LocalEndpoint.OverlayAddress }, ErrIdentityMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := bondRequest()
			tc.mutate(&request)
			if err := request.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("Validate() error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPolicyDigestCanonicalizesRulesAndBindsEndpointIdentity(t *testing.T) {
	base := bondRequest()
	second := base.DestinationEndpoints[0]
	second.Identity.Replica++
	second.Identity.AssignmentID = "assignment-db-2"
	second.OverlayAddress = netip.MustParseAddr("10.19.0.6")
	base.DestinationEndpoints = append(base.DestinationEndpoints, second)
	want, err := PolicyDigest(base)
	if err != nil || len(want) != 71 {
		t.Fatalf("PolicyDigest() = %q, %v", want, err)
	}
	reordered := bondRequest()
	reordered.DestinationEndpoints = []Endpoint{second, base.DestinationEndpoints[0]}
	reordered.Spec.Network.Bonds = []domain.Bond{
		{Source: "apps/backend", Destination: "data/db", Protocol: "UDP", Ports: []uint16{5353, 5353}},
		{Source: "apps/backend", Destination: "data/db", Protocol: "tcp", Ports: []uint16{5433}},
		{Source: "apps/backend", Destination: "data/db", Protocol: "tcp", Ports: []uint16{5432}},
	}
	if digest, err := PolicyDigest(reordered); err != nil || digest != want {
		t.Fatalf("equivalent policy digest = %q, %v, want %q", digest, err, want)
	}
	reordered.DestinationEndpoints[0].Identity.FencingEpoch++
	if digest, err := PolicyDigest(reordered); err != nil || digest == want {
		t.Fatalf("new destination epoch digest = %q, %v, want a change", digest, err)
	}
	reordered.DestinationEndpoints[0].Identity.FencingEpoch--
	reordered.Spec.Network.Bonds[1].Ports[0] = 5434
	if digest, err := PolicyDigest(reordered); err != nil || digest == want {
		t.Fatalf("changed port digest = %q, %v, want a change", digest, err)
	}
}

func TestEvidenceRejectsOtherEpochAndIncompleteProof(t *testing.T) {
	request := bondRequest()
	digest, err := PolicyDigest(request)
	if err != nil {
		t.Fatal(err)
	}
	evidence := Evidence{
		ProviderVersion: "wireguard/v1", Identity: request.Identity, NamespaceInode: 50,
		WorkloadAddress: request.LocalEndpoint.OverlayAddress, OverlayAddress: request.LocalEndpoint.OverlayAddress,
		PolicyDigest: digest, ViewVersion: request.ViewVersion, VerifiedAt: time.Unix(2000, 0).UTC(),
	}
	if err := evidence.ValidateFor(request.Identity); err != nil {
		t.Fatalf("valid evidence: %v", err)
	}
	stale := request.Identity
	stale.FencingEpoch++
	if err := evidence.ValidateFor(stale); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("ValidateFor(other epoch) = %v, want identity mismatch", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Evidence)
	}{
		{"no version", func(e *Evidence) { e.ProviderVersion = "" }},
		{"malformed version", func(e *Evidence) { e.ProviderVersion = " \t" }},
		{"no namespace", func(e *Evidence) { e.NamespaceInode = 0 }},
		{"no digest", func(e *Evidence) { e.PolicyDigest = "" }},
		{"no address", func(e *Evidence) { e.WorkloadAddress = netip.Addr{} }},
		{"no view", func(e *Evidence) { e.ViewVersion = 0 }},
		{"no time", func(e *Evidence) { e.VerifiedAt = time.Time{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := evidence
			tc.mutate(&broken)
			if err := broken.ValidateFor(request.Identity); !errors.Is(err, ErrInvalid) {
				t.Fatalf("incomplete evidence error = %v, want invalid evidence", err)
			}
		})
	}
}

func TestInstallRequestValidatesPeerAndCrossNodeRoutes(t *testing.T) {
	base := bondRequest()
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*InstallRequest)
		want   error
	}{{"self peer", func(r *InstallRequest) { r.Peers[0].NodeID = r.NodeID }, ErrInvalid}, {"zero UDP port", func(r *InstallRequest) { r.Peers[0].ListenPort = 0 }, ErrInvalid}, {"malformed public key", func(r *InstallRequest) { r.Peers[0].PublicKey = "not-a-key" }, ErrInvalid}, {"endpoint outside peer allocation", func(r *InstallRequest) { r.DestinationEndpoints[0].OverlayAddress = netip.MustParseAddr("10.20.0.5") }, ErrInvalid}, {"duplicate peer", func(r *InstallRequest) { r.Peers = append(r.Peers, r.Peers[0]) }, ErrInvalid}, {"overlapping peers", func(r *InstallRequest) {
		peer := r.Peers[0]
		peer.NodeID = "node-db-2"
		peer.OverlayCIDR = netip.MustParsePrefix("10.19.0.0/25")
		peer.PublicKey = base64.StdEncoding.EncodeToString([]byte("abcdef01234567890123456789012345"))
		r.Peers = append(r.Peers, peer)
	}, ErrInvalid}} {
		t.Run(tc.name, func(t *testing.T) {
			request := bondRequest()
			tc.mutate(&request)
			if err := request.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("Validate()=%v want %v", err, tc.want)
			}
		})
	}
}

func TestIngressRulesAreExactValidatedAndIncludedInPolicyDigest(t *testing.T) {
	base := bondRequest()
	now := time.Now().UTC()
	sourceIdentity := AssignmentIdentity{AtomID: "atom-client", Generation: 1, Replica: 2, AssignmentID: "assignment-client", FencingEpoch: 5}
	source := Endpoint{Identity: sourceIdentity, Service: domain.ServiceIdentity{Namespace: "apps", Name: "client"}, NodeID: "node-db", OverlayAddress: netip.MustParseAddr("10.19.0.9")}
	base.IngressRules = []IngressRule{{Source: source, Protocol: domain.BondTCP, Ports: []uint16{8080, 8443}, ValidUntil: now.Add(time.Minute)}}
	base.ViewValidUntil = now.Add(2 * time.Minute)
	if err := base.Validate(); err != nil {
		t.Fatalf("valid exact ingress: %v", err)
	}
	want, err := PolicyDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name   string
		mutate func(*InstallRequest)
	}{
		{"source identity", func(r *InstallRequest) { r.IngressRules[0].Source.Identity.FencingEpoch++ }},
		{"protocol", func(r *InstallRequest) { r.IngressRules[0].Protocol = domain.BondUDP }},
		{"ports", func(r *InstallRequest) { r.IngressRules[0].Ports = []uint16{8080} }},
		{"deadline", func(r *InstallRequest) { r.IngressRules[0].ValidUntil = r.IngressRules[0].ValidUntil.Add(time.Second) }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			changed := base
			changed.IngressRules = append([]IngressRule(nil), base.IngressRules...)
			changed.IngressRules[0].Ports = append([]uint16(nil), base.IngressRules[0].Ports...)
			tc.mutate(&changed)
			got, err := PolicyDigest(changed)
			if err != nil || got == want {
				t.Fatalf("changed ingress digest=%s err=%v", got, err)
			}
		})
	}
	changed := base
	changed.Peers = nil
	if err := changed.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-node ingress without peer error=%v", err)
	}
	changed = base
	changed.IngressRules = append([]IngressRule(nil), base.IngressRules...)
	changed.IngressRules[0].ValidUntil = base.ViewValidUntil.Add(time.Second)
	if err := changed.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ingress beyond view deadline error=%v", err)
	}
}
