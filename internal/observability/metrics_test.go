package observability

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPrometheusOutputRecordsBoundedRequestMetrics(t *testing.T) {
	m := NewMetrics()
	m.ObserveRequest("/v1/deployments/abc123/scale", "POST", 202, 25*time.Millisecond)
	m.ObserveRequest("/v1/deployments/another-id/scale", "POST", 409, 75*time.Millisecond)
	m.ObserveRequest("/private/token-value", "TRACE", 799, time.Second)

	r := httptest.NewRecorder()
	m.Handler().ServeHTTP(r, httptest.NewRequest("GET", "/metrics", nil))
	body := r.Body.String()
	if r.Code != 200 || !strings.Contains(r.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics response status=%d content-type=%q", r.Code, r.Header().Get("Content-Type"))
	}
	for _, want := range []string{
		`atomik_http_requests_total{route="/v1/deployments/{id}/scale",method="POST",status="2xx"} 1`,
		`atomik_http_requests_total{route="/v1/deployments/{id}/scale",method="POST",status="4xx"} 1`,
		`atomik_http_requests_total{route="other",method="OTHER",status="unknown"} 1`,
		`atomik_http_request_duration_seconds_count{route="/v1/deployments/{id}/scale",method="POST",status="2xx"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "abc123") || strings.Contains(body, "another-id") || strings.Contains(body, "token-value") || strings.Contains(body, "TRACE") {
		t.Fatalf("metrics leaked an unbounded or sensitive label:\n%s", body)
	}
}

func TestRouteNormalizationSupportsKnownRoutesOnly(t *testing.T) {
	for input, expected := range map[string]string{
		"/livez":                                     "/livez",
		"/readyz":                                    "/readyz",
		"/v1/capabilities":                           "/v1/capabilities",
		"/v1/nodes":                                  "/v1/nodes",
		"/v1/atoms":                                  "/v1/atoms",
		"/v1/audit":                                  "/v1/audit",
		"/v1/policy-decisions":                       "/v1/policy-decisions",
		"/v1/node-audit":                             "/v1/node-audit",
		"/v1/assignments":                            "/v1/assignments",
		"/v1/assignment-events":                      "/v1/assignment-events",
		"/v1/assignments/secret-id/cancel":           "/v1/assignments/{id}/cancel",
		"/v1/assignments/secret-id/unknown":          "/v1/assignments/{id}/unknown",
		"/v1/nodes/edge-a/revoke":                    "/v1/nodes/{id}/revoke",
		"/v1/deployments":                            "/v1/deployments",
		"/v1/deployments/atom-1":                     "/v1/deployments/{id}",
		"/v1/deployments/atom-1/rollback":            "/v1/deployments/{id}/rollback",
		"/v1/deployments/atom-1/scale":               "/v1/deployments/{id}/scale",
		"/v1/deployments/atom-1/stop":                "/v1/deployments/{id}/stop",
		"/v1/deployments/atom-1/unknown":             "other",
		"/v1/deployments/atom-1/scale/secret-suffix": "other",
		"/v1/atoms/private-value":                    "other",
		"/other":                                     "other",
	} {
		if got := NormalizeRoute(input); got != expected {
			t.Errorf("NormalizeRoute(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestMetricsConcurrentObservationsAreRaceSafe(t *testing.T) {
	m := NewMetrics()
	const observations = 1000
	var wg sync.WaitGroup
	for range observations {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.ObserveRequest("/v1/atoms", "GET", 200, time.Millisecond)
		}()
	}
	wg.Wait()
	r := httptest.NewRecorder()
	m.Handler().ServeHTTP(r, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(r.Body.String(), `atomik_http_requests_total{route="/v1/atoms",method="GET",status="2xx"} 1000`) {
		t.Fatalf("concurrent counter is incorrect:\n%s", r.Body.String())
	}
}

func TestMethodAndStatusNormalizationAreBounded(t *testing.T) {
	for input, expected := range map[string]string{
		"GET": "GET", "POST": "POST", "PATCH": "PATCH", "DELETE": "DELETE", "TRACE": "OTHER", "get": "OTHER", "": "OTHER",
	} {
		if got := NormalizeMethod(input); got != expected {
			t.Errorf("NormalizeMethod(%q) = %q, want %q", input, got, expected)
		}
	}
	for input, expected := range map[int]string{100: "1xx", 200: "2xx", 302: "3xx", 404: "4xx", 503: "5xx", 99: "unknown", 600: "unknown"} {
		if got := NormalizeStatus(input); got != expected {
			t.Errorf("NormalizeStatus(%d) = %q, want %q", input, got, expected)
		}
	}
}

func TestControlPlaneMetricsHaveBoundedResultsAndDurations(t *testing.T) {
	m := NewMetrics()
	m.ObserveReconciliation(true, 25*time.Millisecond)
	m.ObserveReconciliation(false, 15*time.Second)
	m.ObserveScheduling(true, -time.Second)
	m.ObserveScheduling(false, 2*time.Second)
	output := m.Prometheus()
	for _, want := range []string{
		`atomik_reconciliations_total{result="success"} 1`,
		`atomik_reconciliations_total{result="error"} 1`,
		`atomik_reconciliation_duration_seconds_count{result="success"} 1`,
		`atomik_reconciliation_duration_seconds_bucket{result="error",le="+Inf"} 1`,
		`atomik_scheduling_decisions_total{result="success"} 1`,
		`atomik_scheduling_decisions_total{result="error"} 1`,
		`atomik_scheduling_decision_duration_seconds_sum{result="success"} 0`,
		`atomik_scheduling_decision_duration_seconds_count{result="error"} 1`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("Prometheus output missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "atom_id") || strings.Contains(output, "namespace") || strings.Contains(output, "success=true") {
		t.Fatalf("control-plane metrics included an unbounded label:\n%s", output)
	}
}

func TestZeroValueMetricsAcceptControlPlaneObservations(t *testing.T) {
	var m Metrics
	m.ObserveReconciliation(true, time.Millisecond)
	m.ObserveScheduling(false, time.Second)
	output := m.Prometheus()
	if !strings.Contains(output, `atomik_reconciliations_total{result="success"} 1`) || !strings.Contains(output, `atomik_scheduling_decisions_total{result="error"} 1`) {
		t.Fatalf("zero-value metrics did not record observations:\n%s", output)
	}
}

func TestStandaloneReservationAndNodeHealthGauges(t *testing.T) {
	m := NewMetrics()
	m.SetStandaloneState(true, [3]int64{4000, 8 * 1024 * 1024, 4096}, [3]int64{500, 1024, 2}, 3)
	output := m.Prometheus()
	for _, want := range []string{
		"atomik_standalone_node_online 1",
		`atomik_standalone_resource_capacity{resource="cpu_millicores"} 4000`,
		`atomik_standalone_resource_reserved{resource="memory_bytes"} 1024`,
		`atomik_standalone_reservations 3`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("standalone metrics missing %q:\n%s", want, output)
		}
	}
	m.SetStandaloneState(false, [3]int64{}, [3]int64{}, 0)
	if !strings.Contains(m.Prometheus(), "atomik_standalone_node_online 0") {
		t.Fatal("offline state was not reflected")
	}
}
