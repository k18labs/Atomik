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
	"strconv"

	"github.com/k18labs/atomik/internal/domain"
)

const maxAssignmentResponse = maxAssignmentPageBytes

const maxAssignmentsPerPoll = 100_000

// RecordRecoveryDecision submits a bounded execution recovery decision for
// durable audit by the control plane.
func (c *Client) RecordRecoveryDecision(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64, decision, reasonCode string) error {
	if err := c.validateNodeID(nodeID); err != nil {
		return err
	}
	if !validToken(assignmentID, 128, false) || fencingEpoch <= 0 {
		return errors.New("invalid agent recovery decision")
	}
	body, err := json.Marshal(assignmentRecoveryDecisionRequest{
		AssignmentID: assignmentID, FencingEpoch: fencingEpoch, Decision: decision, ReasonCode: reasonCode,
	})
	if err != nil {
		return errors.New("unable to encode agent recovery decision")
	}
	u := *c.serverURL
	u.Path = "/v1/agent/recovery-decisions"
	u.RawPath = ""
	u.RawQuery = url.Values{"node_id": []string{nodeID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("unable to create recovery decision request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("agent recovery decision request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("agent recovery decision request returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ListAssignments returns unresolved assignments for the authenticated node.
func (c *Client) ListAssignments(ctx context.Context, nodeID string) ([]AssignmentEnvelope, error) {
	if err := c.validateNodeID(nodeID); err != nil {
		return nil, err
	}
	items := make([]AssignmentEnvelope, 0)
	specs := make(map[string]*domain.AtomSpec)
	for offset := 0; ; {
		page, err := c.listAssignmentsPage(ctx, nodeID, offset)
		if err != nil {
			return nil, err
		}
		if len(page.Items) == 0 && page.HasMore || len(page.Items) > assignmentFeedPageSize || page.NextOffset != offset+len(page.Items) {
			return nil, errors.New("invalid agent assignment page")
		}
		if len(items)+len(page.Items) > maxAssignmentsPerPoll {
			return nil, errors.New("agent assignment count exceeds poll limit")
		}
		for i := range page.Items {
			item := page.Items[i]
			key := item.Assignment.AtomID + "/" + strconv.FormatInt(item.Assignment.Generation, 10)
			if item.SpecCurrent {
				if item.Spec != nil {
					spec := *item.Spec
					specs[key] = &spec
					item.Spec = specs[key]
				} else if spec := specs[key]; spec != nil {
					item.Spec = spec
				} else {
					return nil, errors.New("assignment page omitted a current workload spec")
				}
			} else {
				delete(specs, key)
				item.Spec = nil
			}
			page.Items[i] = item
		}
		items = append(items, page.Items...)
		if !page.HasMore {
			return items, nil
		}
		if page.NextOffset <= offset {
			return nil, errors.New("invalid agent assignment page cursor")
		}
		offset = page.NextOffset
	}
}

func (c *Client) listAssignmentsPage(ctx context.Context, nodeID string, offset int) (AssignmentPage, error) {
	req, err := c.assignmentRequest(ctx, http.MethodGet, nodeID, "", nil)
	if err != nil {
		return AssignmentPage{}, errors.New("unable to create assignment request")
	}
	query := req.URL.Query()
	query.Set("limit", strconv.Itoa(assignmentFeedPageSize))
	query.Set("offset", strconv.Itoa(offset))
	req.URL.RawQuery = query.Encode()
	resp, err := c.http.Do(req)
	if err != nil {
		return AssignmentPage{}, errors.New("agent assignment request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return AssignmentPage{}, fmt.Errorf("agent assignment request returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAssignmentResponse+1))
	if err != nil || len(body) > maxAssignmentResponse {
		return AssignmentPage{}, errors.New("invalid agent assignment response")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var page AssignmentPage
	if err := dec.Decode(&page); err != nil || page.Items == nil {
		return AssignmentPage{}, errors.New("invalid agent assignment response")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return AssignmentPage{}, errors.New("invalid agent assignment response")
	}
	return page, nil
}

// AcknowledgeAssignment confirms receipt of an assignment and its fencing epoch.
func (c *Client) AcknowledgeAssignment(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64) error {
	return c.transitionAssignment(ctx, nodeID, assignmentID, "ack", fencingEpoch)
}

// MarkAssignmentStarting claims the launch transition before the node starts a process.
func (c *Client) MarkAssignmentStarting(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64) error {
	return c.transitionAssignment(ctx, nodeID, assignmentID, "starting", fencingEpoch)
}

// MarkAssignmentStarted confirms that the process has started on the node.
func (c *Client) MarkAssignmentStarted(ctx context.Context, nodeID, assignmentID string, fencingEpoch int64) error {
	return c.transitionAssignment(ctx, nodeID, assignmentID, "started", fencingEpoch)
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
