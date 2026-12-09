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

type operationStats struct {
	count    uint64
	duration float64
	buckets  [len(durationBuckets) + 1]uint64
}

// Metrics collects request count and duration with finite label values.
// Unknown routes, methods, and status codes are normalized before storage.
type Metrics struct {
	mu              sync.RWMutex
	requests        map[requestLabels]requestStats
	reconciliations map[string]operationStats
	scheduling      map[string]operationStats
	standalone      standaloneStats
}

// standaloneStats contains only bounded, single-node capacity and health data.
type standaloneStats struct {
	available bool
	online    bool
	capacity  [3]int64
	reserved  [3]int64
	count     int64
}

// NewMetrics constructs an empty request metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		requests:        make(map[requestLabels]requestStats),
		reconciliations: make(map[string]operationStats),
		scheduling:      make(map[string]operationStats),
	}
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

// ObserveReconciliation records one full reconciliation cycle with a bounded
// success/error result label and its duration.
func (m *Metrics) ObserveReconciliation(success bool, duration time.Duration) {
	if m == nil {
		return
	}
	result := operationResult(success)
	m.mu.Lock()
	if m.reconciliations == nil {
		m.reconciliations = make(map[string]operationStats)
	}
	m.reconciliations[result] = observeOperation(m.reconciliations[result], duration)
	m.mu.Unlock()
}

// ObserveScheduling records one scheduling decision with a bounded
// success/error result label and its duration.
func (m *Metrics) ObserveScheduling(success bool, duration time.Duration) {
	if m == nil {
		return
	}
	result := operationResult(success)
	m.mu.Lock()
	if m.scheduling == nil {
		m.scheduling = make(map[string]operationStats)
	}
	m.scheduling[result] = observeOperation(m.scheduling[result], duration)
	m.mu.Unlock()
}

// SetStandaloneState publishes the latest local node health and reservation
// snapshot. Resource values are gauges, not claims that native limits are
// enforced by the runtime.
func (m *Metrics) SetStandaloneState(online bool, capacity, reserved [3]int64, count int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.standalone = standaloneStats{available: true, online: online, capacity: capacity, reserved: reserved, count: count}
	m.mu.Unlock()
}

func operationResult(success bool) string {
	if success {
		return "success"
	}
	return "error"
}

func observeOperation(stats operationStats, duration time.Duration) operationStats {
	seconds := duration.Seconds()
	if seconds < 0 {
		seconds = 0
	}
	stats.count++
	stats.duration += seconds
	for i, bound := range durationBuckets {
		if seconds <= bound {
			stats.buckets[i]++
		}
	}
	stats.buckets[len(durationBuckets)]++
	return stats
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
	reconciliations := make(map[string]operationStats, len(m.reconciliations))
	scheduling := make(map[string]operationStats, len(m.scheduling))
	standalone := m.standalone
	for labels, stats := range m.requests {
		rows = append(rows, labels)
		statsByLabels[labels] = stats
	}
	for result, stats := range m.reconciliations {
		reconciliations[result] = stats
	}
	for result, stats := range m.scheduling {
		scheduling[result] = stats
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
	writeOperationMetrics(&out, "atomik_reconciliations_total", "Number of completed reconciliation cycles.", "atomik_reconciliation_duration_seconds", "Reconciliation cycle duration in seconds.", reconciliations)
	writeOperationMetrics(&out, "atomik_scheduling_decisions_total", "Number of completed scheduling decisions.", "atomik_scheduling_decision_duration_seconds", "Scheduling decision duration in seconds.", scheduling)
	if standalone.available {
		online := 0
		if standalone.online {
			online = 1
		}
		fmt.Fprintf(&out, "# HELP atomik_standalone_node_online Whether the local standalone node is available to schedule workloads.\n# TYPE atomik_standalone_node_online gauge\natomik_standalone_node_online %d\n", online)
		out.WriteString("# HELP atomik_standalone_resource_capacity Local node capacity by resource.\n# TYPE atomik_standalone_resource_capacity gauge\n")
		out.WriteString("# HELP atomik_standalone_resource_reserved Locally reserved workload resources; native resource enforcement is platform-dependent.\n# TYPE atomik_standalone_resource_reserved gauge\n")
		for i, resource := range []string{"cpu_millicores", "memory_bytes", "pids"} {
			fmt.Fprintf(&out, "atomik_standalone_resource_capacity{resource=\"%s\"} %d\n", resource, standalone.capacity[i])
			fmt.Fprintf(&out, "atomik_standalone_resource_reserved{resource=\"%s\"} %d\n", resource, standalone.reserved[i])
		}
		fmt.Fprintf(&out, "# HELP atomik_standalone_reservations Number of active local workload reservations.\n# TYPE atomik_standalone_reservations gauge\natomik_standalone_reservations %d\n", standalone.count)
	}
	return out.String()
}

func writeOperationMetrics(out *strings.Builder, counterName, counterHelp, histogramName, histogramHelp string, operations map[string]operationStats) {
	fmt.Fprintf(out, "# HELP %s %s\n", counterName, counterHelp)
	fmt.Fprintf(out, "# TYPE %s counter\n", counterName)
	fmt.Fprintf(out, "# HELP %s %s\n", histogramName, histogramHelp)
	fmt.Fprintf(out, "# TYPE %s histogram\n", histogramName)
	for _, result := range []string{"error", "success"} {
		stats, ok := operations[result]
		if !ok {
			continue
		}
		labels := `{result="` + result + `"}`
		fmt.Fprintf(out, "%s%s %d\n", counterName, labels, stats.count)
		for i, bound := range durationBuckets {
			bucketLabels := `{result="` + result + `",le="` + strconv.FormatFloat(bound, 'f', -1, 64) + `"}`
			fmt.Fprintf(out, "%s_bucket%s %d\n", histogramName, bucketLabels, stats.buckets[i])
		}
		fmt.Fprintf(out, "%s_bucket{result=\"%s\",le=\"+Inf\"} %d\n", histogramName, result, stats.buckets[len(durationBuckets)])
		fmt.Fprintf(out, "%s_sum%s %s\n", histogramName, labels, strconv.FormatFloat(stats.duration, 'g', -1, 64))
		fmt.Fprintf(out, "%s_count%s %d\n", histogramName, labels, stats.count)
	}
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
	case "/livez", "/readyz", "/metrics", "/v1/capabilities", "/v1/nodes", "/v1/atoms", "/v1/deployments", "/v1/audit", "/v1/policy-decisions", "/v1/node-audit", "/v1/assignments", "/v1/assignment-events":
		return path
	}
	parts := strings.Split(path, "/")
	if len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "assignments" && parts[3] != "" && (parts[4] == "cancel" || parts[4] == "unknown") {
		return "/v1/assignments/{id}/" + parts[4]
	}
	if len(parts) == 4 && parts[0] == "" && parts[1] == "v1" && parts[2] == "deployments" && parts[3] != "" {
		return "/v1/deployments/{id}"
	}
	if len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "deployments" && parts[3] != "" {
		switch parts[4] {
		case "scale", "stop", "rollback":
			return "/v1/deployments/{id}/" + parts[4]
		}
	}
	if len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "nodes" && parts[3] != "" && parts[4] == "revoke" {
		return "/v1/nodes/{id}/revoke"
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
