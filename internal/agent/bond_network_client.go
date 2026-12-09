package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"github.com/k18labs/atomik/internal/state"
)

// BondNetworkView is a versioned, lease-bounded control-plane snapshot.
type BondNetworkView = state.BondNetworkView

var ErrBondNodeOverlayNotFound = errors.New("Bond node overlay not found")

// PublishNodeOverlay registers only public WireGuard peer information over
// the authenticated node channel. The key remains local to the provider.
func (c *Client) PublishNodeOverlay(ctx context.Context, nodeID string, expectedVersion int64, overlay state.NodeOverlay) (state.NodeOverlay, error) {
	if err := c.validateNodeID(nodeID); err != nil || expectedVersion < 0 || overlay.NodeID != nodeID || !overlay.UnderlayAddress.IsGlobalUnicast() || overlay.ListenPort == 0 || network.ValidateOverlayPrefix(overlay.OverlayCIDR) != nil {
		return state.NodeOverlay{}, errors.New("invalid Bond node overlay")
	}
	key, err := base64.StdEncoding.DecodeString(overlay.PublicKey)
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) || base64.StdEncoding.EncodeToString(key) != overlay.PublicKey {
		return state.NodeOverlay{}, errors.New("invalid Bond node public key")
	}
	body, err := json.Marshal(struct {
		ExpectedVersion int64             `json:"expected_version"`
		Overlay         state.NodeOverlay `json:"overlay"`
	}{ExpectedVersion: expectedVersion, Overlay: overlay})
	if err != nil || len(body) > maxBondPublicationBody {
		return state.NodeOverlay{}, errors.New("invalid Bond node overlay")
	}
	u := *c.serverURL
	u.Path, u.RawPath, u.RawQuery = "/v1/agent/bond-node-overlay", "", url.Values{"node_id": []string{nodeID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return state.NodeOverlay{}, errors.New("unable to create Bond node overlay request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return state.NodeOverlay{}, errors.New("Bond node overlay request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return state.NodeOverlay{}, fmt.Errorf("Bond node overlay request returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	var published state.NodeOverlay
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) >= 16<<10 || dec.Decode(&published) != nil || published.NodeID != nodeID || published.UnderlayAddress != overlay.UnderlayAddress || published.ListenPort != overlay.ListenPort || published.OverlayCIDR != overlay.OverlayCIDR || published.PublicKey != overlay.PublicKey || published.Version < expectedVersion {
		return state.NodeOverlay{}, errors.New("invalid Bond node overlay response")
	}
	return published, nil
}

func (c *Client) BondNodeOverlay(ctx context.Context, nodeID string) (state.NodeOverlay, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return state.NodeOverlay{}, err
	}
	u := *c.serverURL
	u.Path, u.RawPath, u.RawQuery = "/v1/agent/bond-node-overlay", "", url.Values{"node_id": []string{nodeID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return state.NodeOverlay{}, errors.New("unable to create Bond node overlay request")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return state.NodeOverlay{}, errors.New("Bond node overlay request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return state.NodeOverlay{}, ErrBondNodeOverlayNotFound
		}
		return state.NodeOverlay{}, fmt.Errorf("Bond node overlay request returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	var overlay state.NodeOverlay
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) >= 16<<10 || dec.Decode(&overlay) != nil || overlay.NodeID != nodeID || overlay.Version < 1 || !overlay.UnderlayAddress.IsGlobalUnicast() || overlay.ListenPort == 0 || network.ValidateOverlayPrefix(overlay.OverlayCIDR) != nil {
		return state.NodeOverlay{}, errors.New("invalid Bond node overlay response")
	}
	key, err := base64.StdEncoding.DecodeString(overlay.PublicKey)
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) || base64.StdEncoding.EncodeToString(key) != overlay.PublicKey {
		return state.NodeOverlay{}, errors.New("invalid Bond node overlay response")
	}
	return overlay, nil
}

func (c *Client) BondNodeOverlays(ctx context.Context, nodeID string) ([]state.NodeOverlay, int64, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return nil, 0, err
	}
	u := *c.serverURL
	u.Path, u.RawPath, u.RawQuery = "/v1/agent/bond-node-overlays", "", url.Values{"node_id": []string{nodeID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, errors.New("unable to create Bond node overlays request")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, errors.New("Bond node overlays request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("Bond node overlays request returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var response struct {
		Version  int64               `json:"version"`
		Overlays []state.NodeOverlay `json:"overlays"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) >= 1<<20 || dec.Decode(&response) != nil || response.Version < 1 || response.Overlays == nil || len(response.Overlays) > 4096 {
		return nil, 0, errors.New("invalid Bond node overlays response")
	}
	seen := make(map[string]struct{}, len(response.Overlays))
	for _, overlay := range response.Overlays {
		if overlay.NodeID == "" || overlay.Version < 1 || !overlay.UnderlayAddress.IsGlobalUnicast() || overlay.ListenPort == 0 || network.ValidateOverlayPrefix(overlay.OverlayCIDR) != nil {
			return nil, 0, errors.New("invalid Bond node overlays response")
		}
		key, err := base64.StdEncoding.DecodeString(overlay.PublicKey)
		if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) || base64.StdEncoding.EncodeToString(key) != overlay.PublicKey {
			return nil, 0, errors.New("invalid Bond node overlays response")
		}
		if _, ok := seen[overlay.NodeID]; ok {
			return nil, 0, errors.New("duplicate Bond node overlays response")
		}
		seen[overlay.NodeID] = struct{}{}
	}
	return response.Overlays, response.Version, nil
}

type bondViewCursor struct {
	version    int64
	digest     [32]byte
	validUntil time.Time
}

// GetBondNetworkView fetches the caller's authenticated, authorization-filtered
// peer and endpoint view. A response is rejected if it has expired or rolls
// the durable view version backward. Callers must discard the result at
// ValidUntil even when a refresh returns the same version.
func (c *Client) GetBondNetworkView(ctx context.Context, nodeID, atomID string, generation int64, minimumVersions ...int64) (BondNetworkView, error) {
	return BondNetworkView{}, errors.New("exact assignment identity is required for a Bond network view")
}

func (c *Client) GetBondNetworkViewForAssignment(ctx context.Context, nodeID string, identity network.AssignmentIdentity, minimumVersions ...int64) (BondNetworkView, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return BondNetworkView{}, err
	}
	if err := identity.Validate(); err != nil || len(minimumVersions) > 1 {
		return BondNetworkView{}, errors.New("invalid Bond network view identity")
	}
	minimumVersion := int64(0)
	if len(minimumVersions) == 1 {
		minimumVersion = minimumVersions[0]
		if minimumVersion < 0 {
			return BondNetworkView{}, errors.New("invalid Bond network view version")
		}
	}
	key := nodeID + "/" + identity.AssignmentID + "/" + strconv.FormatInt(identity.FencingEpoch, 10)
	c.bondViewMu.Lock()
	previous, seen := c.bondViews[key]
	c.bondViewMu.Unlock()
	if seen && previous.version > minimumVersion {
		minimumVersion = previous.version
	}
	u := *c.serverURL
	u.Path = "/v1/agent/bond-network-view"
	u.RawPath = ""
	query := url.Values{
		"node_id":       []string{nodeID},
		"atom_id":       []string{identity.AtomID},
		"generation":    []string{strconv.FormatInt(identity.Generation, 10)},
		"assignment_id": []string{identity.AssignmentID},
		"replica":       []string{strconv.Itoa(identity.Replica)},
		"fencing_epoch": []string{strconv.FormatInt(identity.FencingEpoch, 10)},
	}
	if minimumVersion > 0 {
		query.Set("min_version", strconv.FormatInt(minimumVersion, 10))
	}
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return BondNetworkView{}, errors.New("unable to create Bond network view request")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return BondNetworkView{}, errors.New("Bond network view request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return BondNetworkView{}, fmt.Errorf("Bond network view request returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAssignmentResponse+1))
	if err != nil || len(body) > maxAssignmentResponse {
		return BondNetworkView{}, errors.New("invalid Bond network view response")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var view BondNetworkView
	if err := dec.Decode(&view); err != nil {
		return BondNetworkView{}, errors.New("invalid Bond network view response")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return BondNetworkView{}, errors.New("invalid Bond network view response")
	}
	now := time.Now().UTC()
	if err := validateBondNetworkView(view, now); err != nil {
		return BondNetworkView{}, errors.New("Bond network view is expired or invalid")
	}
	if view.Version < minimumVersion {
		return BondNetworkView{}, errors.New("Bond network view is older than the requested minimum")
	}
	digest, err := bondViewDigest(view)
	if err != nil {
		return BondNetworkView{}, errors.New("invalid Bond network view response")
	}
	c.bondViewMu.Lock()
	defer c.bondViewMu.Unlock()
	if c.bondViews == nil {
		c.bondViews = make(map[string]bondViewCursor)
	}
	if previous, ok := c.bondViews[key]; ok {
		if view.Version < previous.version || (view.Version == previous.version && digest != previous.digest && now.Before(previous.validUntil)) {
			return BondNetworkView{}, errors.New("Bond network view is non-monotonic")
		}
	}
	if _, exists := c.bondViews[key]; !exists && len(c.bondViews) >= maxAssignmentsPerPoll {
		for cachedKey, cursor := range c.bondViews {
			if !now.Before(cursor.validUntil) {
				delete(c.bondViews, cachedKey)
			}
		}
		if len(c.bondViews) >= maxAssignmentsPerPoll {
			return BondNetworkView{}, errors.New("Bond network view cache is full")
		}
	}
	c.bondViews[key] = bondViewCursor{version: view.Version, digest: digest, validUntil: view.ValidUntil}
	return view, nil
}

func bondViewDigest(view BondNetworkView) ([32]byte, error) {
	payload, err := json.Marshal(struct {
		Version      int64                   `json:"version"`
		Peers        []state.NodeOverlay     `json:"peers"`
		Endpoints    []state.EndpointRecord  `json:"endpoints"`
		IngressRules []state.BondIngressRule `json:"ingress_rules"`
	}{Version: view.Version, Peers: view.Peers, Endpoints: view.Endpoints, IngressRules: view.IngressRules})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

func (c *Client) ClaimBondEndpoint(ctx context.Context, nodeID string, claim BondEndpointClaimRequest) (state.EndpointRecord, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return state.EndpointRecord{}, err
	}
	if claim.ExpectedVersion < 0 || claim.Endpoint.NodeID != nodeID || claim.Endpoint.Validate() != nil || claim.Evidence.ValidateFor(claim.Endpoint.Identity) != nil {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint claim")
	}
	body, err := json.Marshal(claim)
	if err != nil || len(body) > maxBondPublicationBody {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint claim")
	}
	u := *c.serverURL
	u.Path = "/v1/agent/bond-endpoint-claims"
	u.RawPath = ""
	u.RawQuery = url.Values{"node_id": []string{nodeID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return state.EndpointRecord{}, errors.New("unable to create Bond endpoint claim")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return state.EndpointRecord{}, errors.New("Bond endpoint claim request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return state.EndpointRecord{}, fmt.Errorf("Bond endpoint claim returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAssignmentResponse+1))
	if err != nil || len(data) > maxAssignmentResponse {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint claim response")
	}
	var record state.EndpointRecord
	if err := json.Unmarshal(data, &record); err != nil || record.State != state.EndpointClaimed || record.Ready || record.Endpoint != claim.Endpoint || record.Evidence == nil || !record.Evidence.Equal(claim.Evidence) {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint claim response")
	}
	return record, nil
}

// PublishBondEndpoint reports one exact-epoch endpoint after provider
// verification and health checks. A healthy=false request withdraws the
// endpoint and does not require a provider proof.
func (c *Client) PublishBondEndpoint(ctx context.Context, nodeID string, publication BondEndpointPublicationRequest) (state.EndpointRecord, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return state.EndpointRecord{}, err
	}
	if publication.ExpectedVersion < 0 || publication.Healthy == nil || publication.Endpoint.NodeID != nodeID || publication.Endpoint.Validate() != nil {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint publication")
	}
	if *publication.Healthy {
		if err := publication.Evidence.ValidateFor(publication.Endpoint.Identity); err != nil || publication.Evidence.ProviderVersion != network.SupportedBondProviderVersion || publication.Evidence.VerifiedAt.After(time.Now().UTC().Add(network.ProviderClockSkewTolerance)) || publication.Evidence.OverlayAddress != publication.Endpoint.OverlayAddress {
			return state.EndpointRecord{}, errors.New("invalid Bond provider evidence")
		}
	}
	body, err := json.Marshal(publication)
	if err != nil || len(body) > maxBondPublicationBody {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint publication")
	}
	u := *c.serverURL
	u.Path = "/v1/agent/bond-endpoints"
	u.RawPath = ""
	u.RawQuery = url.Values{"node_id": []string{nodeID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return state.EndpointRecord{}, errors.New("unable to create Bond endpoint request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return state.EndpointRecord{}, errors.New("Bond endpoint request failed")
	}
	defer resp.Body.Close()
	if !*publication.Healthy && resp.StatusCode == http.StatusNoContent {
		return state.EndpointRecord{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return state.EndpointRecord{}, fmt.Errorf("Bond endpoint request returned HTTP %d", resp.StatusCode)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil || len(body) >= 16<<10 {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint response")
	}
	var record state.EndpointRecord
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&record); err != nil || record.Endpoint != publication.Endpoint || !record.Ready || record.Version < publication.ExpectedVersion || record.PublishedAt.IsZero() || record.ValidUntil.IsZero() || !time.Now().UTC().Before(record.ValidUntil) || record.Evidence == nil || !record.Evidence.Equal(publication.Evidence) {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint response")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return state.EndpointRecord{}, errors.New("invalid Bond endpoint response")
	}
	return record, nil
}

// BondServiceDNSName maps a validated namespace/name identity to the local
// service discovery suffix used inside a workload network namespace.
func BondServiceDNSName(service domain.ServiceIdentity) (string, error) {
	if !domain.ValidServiceName(service.Namespace) || !domain.ValidServiceName(service.Name) {
		return "", errors.New("invalid Bond service identity")
	}
	return service.Name + "." + service.Namespace + ".svc.atomik", nil
}

func validateBondPeerOverlay(peer state.NodeOverlay) bool {
	publicKey, err := base64.StdEncoding.DecodeString(peer.PublicKey)
	return validToken(peer.NodeID, 128, false) && peer.Version > 0 && peer.UnderlayAddress.IsGlobalUnicast() && !peer.UnderlayAddress.Is4In6() && peer.UnderlayAddress.Zone() == "" &&
		peer.ListenPort != 0 && network.ValidateOverlayPrefix(peer.OverlayCIDR) == nil &&
		err == nil && len(publicKey) == 32
}

// ResolveBondService returns only ready endpoint addresses named by a Bond in
// spec. It is the policy-filtering primitive used by the local DNS resolver.
func ResolveBondService(spec domain.AtomSpec, view BondNetworkView, queryName string) []netip.Addr {
	if validateBondNetworkView(view, time.Now().UTC()) != nil {
		return []netip.Addr{}
	}
	queryName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(queryName)), ".")
	if len(queryName) == 0 || len(queryName) > 253 {
		return []netip.Addr{}
	}
	authorized := make(map[domain.ServiceIdentity]struct{})
	for _, bond := range spec.Network.Bonds {
		service, _, err := bond.ValidateFor(spec.ServiceIdentity())
		if err == nil {
			dnsName, _ := BondServiceDNSName(service)
			if queryName == dnsName {
				authorized[service] = struct{}{}
			}
		}
	}
	if len(authorized) == 0 {
		return []netip.Addr{}
	}
	addresses := make([]netip.Addr, 0)
	seen := make(map[netip.Addr]struct{})
	for _, endpoint := range view.Endpoints {
		if endpoint.State != state.EndpointReady || !endpoint.Ready || endpoint.Version < 1 || endpoint.PublishedAt.IsZero() || endpoint.Endpoint.Validate() != nil {
			continue
		}
		if endpoint.Evidence != nil && (endpoint.ValidUntil.IsZero() || !time.Now().UTC().Before(endpoint.ValidUntil)) {
			continue
		}
		if _, ok := authorized[endpoint.Endpoint.Service]; !ok || !endpoint.Endpoint.OverlayAddress.IsValid() {
			continue
		}
		if _, ok := seen[endpoint.Endpoint.OverlayAddress]; ok {
			continue
		}
		seen[endpoint.Endpoint.OverlayAddress] = struct{}{}
		addresses = append(addresses, endpoint.Endpoint.OverlayAddress)
	}
	slices.SortFunc(addresses, func(a, b netip.Addr) int { return strings.Compare(a.String(), b.String()) })
	return addresses
}
