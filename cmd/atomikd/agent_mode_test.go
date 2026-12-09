package main

import (
	"strings"
	"testing"
)

func TestBuildLocalAgentHeartbeatReportsOnlyDetectedNativeCapacity(t *testing.T) {
	heartbeat, err := buildLocalAgentHeartbeat("linux", "arm64", 4, []byte("MemTotal: 2097152 kB\nMemAvailable: 1048576 kB\n"), "zone-a")
	if err != nil {
		t.Fatalf("buildLocalAgentHeartbeat(): %v", err)
	}
	if heartbeat.OS != "linux" || heartbeat.Architecture != "arm64" || heartbeat.Capacity.CPUMilli != 4000 || heartbeat.Capacity.MemoryBytes != 1<<30 || heartbeat.Capacity.PIDs <= 0 {
		t.Fatalf("heartbeat capacity=%#v", heartbeat)
	}
	if len(heartbeat.Runtimes) != 1 || heartbeat.Runtimes[0] != "native" || heartbeat.FailureDomain != "zone-a" || len(heartbeat.Capabilities.Isolation) != 1 || heartbeat.Capabilities.Isolation[0] != "trusted" {
		t.Fatalf("heartbeat capabilities=%#v", heartbeat)
	}
}

func TestBuildLocalAgentHeartbeatRejectsUnsupportedAndInvalidCapacity(t *testing.T) {
	for _, tc := range []struct {
		name, os, arch string
		cpus           int
		mem            string
	}{
		{"unsupported OS", "windows", "amd64", 4, "MemAvailable: 100 kB\n"},
		{"unsupported arch", "linux", "386", 4, "MemAvailable: 100 kB\n"},
		{"no CPUs", "linux", "amd64", 0, "MemAvailable: 100 kB\n"},
		{"missing memory", "linux", "amd64", 2, "MemTotal: 100 kB\n"},
		{"invalid memory", "linux", "amd64", 2, "MemAvailable: nope kB\n"},
		{"negative memory", "linux", "amd64", 2, "MemAvailable: -1 kB\n"},
		{"oversized failure domain", "linux", "amd64", 2, "MemAvailable: 100 kB\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domain := ""
			if strings.Contains(tc.name, "oversized") {
				domain = strings.Repeat("z", 129)
			}
			if _, err := buildLocalAgentHeartbeat(tc.os, tc.arch, tc.cpus, []byte(tc.mem), domain); err == nil {
				t.Fatal("buildLocalAgentHeartbeat() succeeded with invalid host capacity")
			}
		})
	}
}
