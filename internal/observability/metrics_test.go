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
		"/v1/capabilities":                           "/v1/capabilities",
		"/v1/nodes":                                  "/v1/nodes",
		"/v1/atoms":                                  "/v1/atoms",
		"/v1/audit":                                  "/v1/audit",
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
