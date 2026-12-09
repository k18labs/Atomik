package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

const clientTimeout = 30 * time.Second

// Client sends authenticated node heartbeats to an Atomik control plane.
type Client struct {
	serverURL  *url.URL
	http       *http.Client
	bondViewMu sync.Mutex
	bondViews  map[string]bondViewCursor
}

// NewClient validates the server URL and loads the mTLS client identity and
// trusted server CA bundle. The server URL must be an HTTPS origin.
func NewClient(serverURL, clientCertFile, clientKeyFile, serverCAFile string) (*Client, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid agent server URL")
	}
	cert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		return nil, errors.New("unable to load agent client identity")
	}
	caPEM, err := os.ReadFile(serverCAFile)
	if err != nil {
		return nil, errors.New("unable to load agent server CA bundle")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("agent server CA bundle contains no certificates")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
	}}
	return &Client{
		serverURL: u,
		http: &http.Client{
			Transport: transport,
			Timeout:   clientTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// SendHeartbeat sends one bounded, JSON encoded node heartbeat. Errors avoid
// including response bodies, request URLs, certificate data, or other secrets.
func (c *Client) SendHeartbeat(ctx context.Context, nodeID string, heartbeat state.NodeHeartbeat) error {
	if c == nil || c.serverURL == nil || c.http == nil {
		return errors.New("agent client is not configured")
	}
	if !validToken(nodeID, 128, false) || !validHeartbeat(heartbeat) {
		return errors.New("invalid agent heartbeat")
	}
	body, err := json.Marshal(heartbeat)
	if err != nil {
		return errors.New("unable to encode agent heartbeat")
	}
	if len(body) > maxHeartbeatBody {
		return errors.New("agent heartbeat exceeds size limit")
	}
	u := *c.serverURL
	u.Path = "/v1/agent/heartbeat"
	u.RawPath = ""
	query := url.Values{"node_id": []string{nodeID}}
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(string(body)))
	if err != nil {
		return errors.New("unable to create agent heartbeat request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("agent heartbeat request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("agent heartbeat returned HTTP %d", resp.StatusCode)
	}
	return nil
}
