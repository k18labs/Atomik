// Package observability provides bounded, process-local operational metrics.
package observability

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var durationBuckets = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type requestLabels struct {
	route  string
	method string
	status string
}

type requestStats struct {
	count    uint64
	duration float64
	buckets  [len(durationBuckets) + 1]uint64
}

// Metrics collects request count and duration with finite label values.
// Unknown routes, methods, and status codes are normalized before storage.
type Metrics struct {
	mu       sync.RWMutex
	requests map[requestLabels]requestStats
}

// NewMetrics constructs an empty request metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{requests: make(map[requestLabels]requestStats)}
}

// ObserveRequest records one request. Duration is clamped to zero if negative.
func (m *Metrics) ObserveRequest(route, method string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	labels := requestLabels{route: NormalizeRoute(route), method: NormalizeMethod(method), status: NormalizeStatus(status)}
	seconds := duration.Seconds()
	if seconds < 0 {
		seconds = 0
	}
	m.mu.Lock()
	stats := m.requests[labels]
	stats.count++
	stats.duration += seconds
	for i, bound := range durationBuckets {
		if seconds <= bound {
			stats.buckets[i]++
		}
	}
	stats.buckets[len(durationBuckets)]++ // The final bucket is +Inf.
	m.requests[labels] = stats
	m.mu.Unlock()
}

// Handler returns the Prometheus text exposition endpoint for this registry.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if m == nil {
			_, _ = w.Write([]byte("# TYPE atomik_http_requests_total counter\n"))
			return
		}
		_, _ = w.Write([]byte(m.Prometheus()))
	})
}

// Prometheus renders a stable Prometheus text exposition of observed requests.
func (m *Metrics) Prometheus() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	rows := make([]requestLabels, 0, len(m.requests))
	statsByLabels := make(map[requestLabels]requestStats, len(m.requests))
	for labels, stats := range m.requests {
		rows = append(rows, labels)
		statsByLabels[labels] = stats
	}
	m.mu.RUnlock()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].route != rows[j].route {
			return rows[i].route < rows[j].route
		}
		if rows[i].method != rows[j].method {
			return rows[i].method < rows[j].method
		}
		return rows[i].status < rows[j].status
	})

	var out strings.Builder
	out.WriteString("# HELP atomik_http_requests_total Total HTTP requests handled by Atomik.\n")
	out.WriteString("# TYPE atomik_http_requests_total counter\n")
	out.WriteString("# HELP atomik_http_request_duration_seconds HTTP request duration in seconds.\n")
	out.WriteString("# TYPE atomik_http_request_duration_seconds histogram\n")
	for _, labels := range rows {
		stats := statsByLabels[labels]
		fmt.Fprintf(&out, "atomik_http_requests_total%s %d\n", labels.prometheus(), stats.count)
		for i, bound := range durationBuckets {
			fmt.Fprintf(&out, "atomik_http_request_duration_seconds_bucket%s %d\n", labels.withLE(strconv.FormatFloat(bound, 'f', -1, 64)), stats.buckets[i])
		}
		fmt.Fprintf(&out, "atomik_http_request_duration_seconds_bucket%s %d\n", labels.withLE("+Inf"), stats.buckets[len(durationBuckets)])
		fmt.Fprintf(&out, "atomik_http_request_duration_seconds_sum%s %s\n", labels.prometheus(), strconv.FormatFloat(stats.duration, 'g', -1, 64))
		fmt.Fprintf(&out, "atomik_http_request_duration_seconds_count%s %d\n", labels.prometheus(), stats.count)
	}
	return out.String()
}

func (l requestLabels) prometheus() string {
	return `{route="` + escapeLabel(l.route) + `",method="` + escapeLabel(l.method) + `",status="` + escapeLabel(l.status) + `"}`
}

func (l requestLabels) withLE(bound string) string {
	return `{route="` + escapeLabel(l.route) + `",method="` + escapeLabel(l.method) + `",status="` + escapeLabel(l.status) + `",le="` + escapeLabel(bound) + `"}`
}

func escapeLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return value
}

// NormalizeRoute maps API paths to a fixed set of route labels.
func NormalizeRoute(path string) string {
	path = strings.TrimSuffix(path, "/")
	switch path {
	case "/livez", "/readyz", "/metrics", "/v1/capabilities", "/v1/nodes", "/v1/atoms", "/v1/deployments", "/v1/audit":
		return path
	}
	parts := strings.Split(path, "/")
	if len(parts) == 4 && parts[0] == "" && parts[1] == "v1" && parts[2] == "deployments" && parts[3] != "" {
		return "/v1/deployments/{id}"
	}
	if len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "deployments" && parts[3] != "" {
		switch parts[4] {
		case "scale", "stop", "rollback":
			return "/v1/deployments/{id}/" + parts[4]
		}
	}
	return "other"
}

// NormalizeMethod limits method labels to the standard methods Atomik handles.
func NormalizeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

// NormalizeStatus reduces response codes to one of six bounded status labels.
func NormalizeStatus(status int) string {
	if status < 100 || status > 599 {
		return "unknown"
	}
	return strconv.Itoa(status/100) + "xx"
}
