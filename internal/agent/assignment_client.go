package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/k18labs/atomik/internal/state"
)

const maxAssignmentResponse = 64 << 20

// ListAssignments returns unresolved assignments for the authenticated node.
func (c *Client) ListAssignments(ctx context.Context, nodeID string) ([]state.AssignmentRecord, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return nil, err
	}
	req, err := c.assignmentRequest(ctx, http.MethodGet, nodeID, "", nil)
	if err != nil {
		return nil, errors.New("unable to create assignment request")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("agent assignment request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agent assignment request returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAssignmentResponse+1))
	if err != nil || len(body) > maxAssignmentResponse {
		return nil, errors.New("invalid agent assignment response")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var items []state.AssignmentRecord
	if err := dec.Decode(&items); err != nil {
		return nil, errors.New("invalid agent assignment response")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) || items == nil {
		return nil, errors.New("invalid agent assignment response")
	}
	return items, nil
}

// AcknowledgeAssignment confirms receipt of an assignment and its fencing epoch.
func (c *Client) AcknowledgeAssignment(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64) error {
	return c.transitionAssignment(ctx, nodeID, assignmentID, "ack", fencingEpoch)
}

// RenewAssignmentLease requests the server's fixed 30-second lease extension.
func (c *Client) RenewAssignmentLease(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64) error {
	return c.transitionAssignment(ctx, nodeID, assignmentID, "lease-renewal", fencingEpoch)
}

// MarkAssignmentStopped confirms that the node has stopped the assignment.
func (c *Client) MarkAssignmentStopped(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64) error {
	return c.transitionAssignment(ctx, nodeID, assignmentID, "stopped", fencingEpoch)
}

func (c *Client) transitionAssignment(ctx context.Context, nodeID, assignmentID, action string, fencingEpoch int64) error {
	if err := c.validateNodeID(nodeID); err != nil {
		return err
	}
	if !validToken(assignmentID, 128, false) || fencingEpoch <= 0 {
		return errors.New("invalid agent assignment transition")
	}
	body, err := json.Marshal(assignmentTransitionRequest{FencingEpoch: fencingEpoch})
	if err != nil {
		return errors.New("unable to encode agent assignment transition")
	}
	req, err := c.assignmentRequest(ctx, http.MethodPost, nodeID, "/"+url.PathEscape(assignmentID)+"/"+action, body)
	if err != nil {
		return errors.New("unable to create assignment request")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("agent assignment request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("agent assignment request returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) assignmentRequest(ctx context.Context, method, nodeID, suffix string, body []byte) (*http.Request, error) {
	if c == nil || c.serverURL == nil || c.http == nil {
		return nil, errors.New("agent client is not configured")
	}
	u := *c.serverURL
	u.Path = "/v1/agent/assignments" + suffix
	u.RawPath = ""
	u.RawQuery = url.Values{"node_id": []string{nodeID}}.Encode()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func (c *Client) validateNodeID(nodeID string) error {
	if c == nil || c.serverURL == nil || c.http == nil {
		return errors.New("agent client is not configured")
	}
	if !validToken(nodeID, 128, false) {
		return errors.New("invalid agent node ID")
	}
	return nil
}
