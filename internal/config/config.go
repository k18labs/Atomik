// Package config loads and validates Atomik workload manifests.
package config

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/k18labs/atomik/internal/domain"
)

// Result contains the validated desired specification and optional integrations
// which are configured but unavailable in this build. Degraded integrations
// are never reported as enforced.
type Result struct {
	Spec     domain.AtomSpec
	Degraded []string
}

type manifest struct {
	SchemaVersion int                 `toml:"schema_version"`
	Atom          *atomManifest       `toml:"atom"`
	Resources     *resourceManifest   `toml:"resources"`
	Security      *securityManifest   `toml:"security"`
	Network       *networkManifest    `toml:"network"`
	Health        *healthManifest     `toml:"health"`
	Restart       *restartManifest    `toml:"restart"`
	Deployment    *deploymentManifest `toml:"deployment"`
}

type atomManifest struct {
	Name        string            `toml:"name"`
	Namespace   string            `toml:"namespace"`
	Runtime     string            `toml:"runtime"`
	Artifact    string            `toml:"artifact"`
	Replicas    int               `toml:"replicas"`
	Args        []string          `toml:"args"`
	WorkingDir  string            `toml:"working_dir"`
	Environment map[string]string `toml:"environment"`
	Digest      string            `toml:"digest"`
}

type resourceManifest struct {
	CPUMilli    int64 `toml:"cpu_millicores"`
	MemoryBytes int64 `toml:"memory_bytes"`
	PIDs        int64 `toml:"pids"`
}

type securityManifest struct {
	Isolation       string                  `toml:"isolation"`
	VerifySignature bool                    `toml:"verify_signature"`
	Privileged      bool                    `toml:"privileged"`
	Memory          *memorySecurityManifest `toml:"memory"`
}

type memorySecurityManifest struct {
	Provider string `toml:"provider"`
	Profile  string `toml:"profile"`
	Required bool   `toml:"required"`
}

type networkManifest struct {
	Provider string         `toml:"provider"`
	Network  string         `toml:"network"`
	Required bool           `toml:"required"`
	Public   bool           `toml:"public"`
	Bonds    []bondManifest `toml:"bonds"`
}

type bondManifest struct {
	Source      string   `toml:"source"`
	Destination string   `toml:"destination"`
	Protocol    string   `toml:"protocol"`
	Ports       []uint16 `toml:"ports"`
}

type healthManifest struct {
	Kind     string `toml:"kind"`
	Target   string `toml:"target"`
	Interval string `toml:"interval"`
	Timeout  string `toml:"timeout"`
}

type restartManifest struct {
	Mode          string `toml:"mode"`
	MaxRetries    int    `toml:"max_retries"`
	BackoffMillis int64  `toml:"backoff_millis"`
}

type deploymentManifest struct {
	Strategy          string `toml:"strategy"`
	MaxUnavailable    int    `toml:"max_unavailable"`
	RollbackOnFailure bool   `toml:"rollback_on_failure"`
}

var namePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var sha256Pattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// LoadFile reads, strictly decodes, and validates a TOML manifest.
func LoadFile(path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("open manifest %q: %w", path, err)
	}
	defer f.Close()
	return Parse(f)
}

// Parse decodes and validates one TOML manifest. Unknown keys are errors so
// misspelled security or resource settings cannot silently be ignored.
func Parse(r io.Reader) (Result, error) {
	var raw manifest
	metadata, err := toml.NewDecoder(r).Decode(&raw)
	if err != nil {
		return Result{}, fmt.Errorf("decode manifest: %w", err)
	}
	if unknown := metadata.Undecoded(); len(unknown) > 0 {
		return Result{}, fmt.Errorf("unknown manifest field %q", unknown[0].String())
	}
	return validate(raw)
}

func validate(m manifest) (Result, error) {
	if m.SchemaVersion != domain.CurrentSchemaVersion {
		return Result{}, fmt.Errorf("schema_version must be %d", domain.CurrentSchemaVersion)
	}
	if m.Atom == nil {
		return Result{}, fmt.Errorf("[atom] is required")
	}
	if m.Resources == nil {
		return Result{}, fmt.Errorf("[resources] is required")
	}
	if m.Security == nil {
		return Result{}, fmt.Errorf("[security] is required")
	}
	a := m.Atom
	if !validName(a.Name) {
		return Result{}, fmt.Errorf("atom.name must be 1-63 lowercase letters, digits, or hyphens and start/end with a letter or digit")
	}
	namespace := a.Namespace
	if namespace == "" {
		namespace = "default"
	}
	if !validName(namespace) {
		return Result{}, fmt.Errorf("atom.namespace must be a valid DNS-style name")
	}
	if domain.RuntimeKind(a.Runtime) != domain.RuntimeNative {
		return Result{}, fmt.Errorf("atom.runtime %q is not available in this build; supported runtime: native", a.Runtime)
	}
	if strings.TrimSpace(a.Artifact) == "" || strings.ContainsRune(a.Artifact, '\x00') {
		return Result{}, fmt.Errorf("atom.artifact must be a non-empty executable path")
	}
	if a.Replicas < 1 || a.Replicas > 10000 {
		return Result{}, fmt.Errorf("atom.replicas must be between 1 and 10000")
	}
	if a.Digest != "" && !sha256Pattern.MatchString(a.Digest) {
		return Result{}, fmt.Errorf("atom.digest must use the immutable sha256:<64 lowercase hex> format")
	}
	for k, v := range a.Environment {
		if !validEnvName(k) {
			return Result{}, fmt.Errorf("atom.environment contains invalid variable name %q", k)
		}
		if strings.ContainsRune(v, '\x00') {
			return Result{}, fmt.Errorf("atom.environment[%q] contains a NUL byte", k)
		}
	}
	if strings.ContainsRune(a.WorkingDir, '\x00') {
		return Result{}, fmt.Errorf("atom.working_dir contains a NUL byte")
	}
	for _, arg := range a.Args {
		if strings.ContainsRune(arg, '\x00') {
			return Result{}, fmt.Errorf("atom.args contains a NUL byte")
		}
	}

	r := m.Resources
	if r.CPUMilli <= 0 || r.CPUMilli > 1_000_000_000 {
		return Result{}, fmt.Errorf("resources.cpu_millicores must be between 1 and 1000000000")
	}
	if r.MemoryBytes <= 0 || r.MemoryBytes > 1<<50 {
		return Result{}, fmt.Errorf("resources.memory_bytes must be between 1 and 1125899906842624")
	}
	if r.PIDs < 0 || r.PIDs > 1_000_000 {
		return Result{}, fmt.Errorf("resources.pids must be between 0 and 1000000")
	}

	s := m.Security
	isolation := domain.IsolationClass(s.Isolation)
	if isolation != domain.IsolationTrusted {
		return Result{}, fmt.Errorf("security.isolation %q is unsupported by the native runtime; native processes are trusted host processes, not sandboxes", s.Isolation)
	}
	if s.VerifySignature {
		return Result{}, fmt.Errorf("security.verify_signature is required but no artifact signature verifier is configured")
	}
	if s.Privileged {
		return Result{}, fmt.Errorf("security.privileged=true is unsupported")
	}

	spec := domain.AtomSpec{
		SchemaVersion: m.SchemaVersion,
		Name:          a.Name,
		Namespace:     namespace,
		Runtime:       domain.RuntimeNative,
		Artifact:      a.Artifact,
		Replicas:      a.Replicas,
		Resources:     domain.ResourceRequest{CPUMilli: r.CPUMilli, MemoryBytes: r.MemoryBytes, PIDs: r.PIDs},
		Security:      domain.SecurityContract{Isolation: isolation, VerifySignature: s.VerifySignature, Privileged: s.Privileged},
		Args:          append([]string(nil), a.Args...),
		WorkingDir:    a.WorkingDir,
		Environment:   cloneMap(a.Environment),
		Digest:        a.Digest,
	}
	var degraded []string
	if s.Memory != nil {
		spec.Security.MemoryProvider = s.Memory.Provider
		spec.Security.MemoryProfile = s.Memory.Profile
		spec.Security.MemoryRequired = s.Memory.Required
		if s.Memory.Required {
			return Result{}, fmt.Errorf("security.memory.required=true but provider %q is unavailable", s.Memory.Provider)
		}
		if s.Memory.Provider != "" {
			degraded = append(degraded, fmt.Sprintf("optional memory provider %q is not installed; memory hardening is not enforced", s.Memory.Provider))
		}
	}
	if m.Network != nil {
		n := m.Network
		spec.Network = domain.NetworkRequirement{Provider: n.Provider, Network: n.Network, Required: n.Required, Public: n.Public}
		spec.Security.NetworkProvider = n.Provider
		spec.Security.NetworkRequired = n.Required
		if n.Required {
			return Result{}, fmt.Errorf("network.required=true but provider %q is unavailable", n.Provider)
		}
		if n.Public {
			return Result{}, fmt.Errorf("network.public=true is unsupported without a network exposure controller")
		}
		if n.Provider != "" {
			degraded = append(degraded, fmt.Sprintf("optional network provider %q is not installed; network policy is not enforced", n.Provider))
		}
		for i, b := range n.Bonds {
			if !validName(b.Source) || !validName(b.Destination) {
				return Result{}, fmt.Errorf("network.bonds[%d] source and destination must be valid names", i)
			}
			protocol := strings.ToLower(b.Protocol)
			if protocol != "tcp" && protocol != "udp" {
				return Result{}, fmt.Errorf("network.bonds[%d].protocol must be tcp or udp", i)
			}
			if len(b.Ports) == 0 {
				return Result{}, fmt.Errorf("network.bonds[%d].ports must contain at least one port", i)
			}
			spec.Network.Bonds = append(spec.Network.Bonds, domain.Bond{Source: b.Source, Destination: b.Destination, Protocol: protocol, Ports: append([]uint16(nil), b.Ports...)})
		}
		if len(n.Bonds) > 0 && n.Provider == "" {
			return Result{}, fmt.Errorf("network.bonds require an explicit network.provider")
		}
	}
	if m.Health != nil {
		h := m.Health
		kind := h.Kind
		if kind == "" {
			kind = "process"
		}
		if kind != "process" && kind != "http" && kind != "exec" {
			return Result{}, fmt.Errorf("health.kind must be process, http, or exec")
		}
		if (kind == "http" || kind == "exec") && strings.TrimSpace(h.Target) == "" {
			return Result{}, fmt.Errorf("health.target is required for %s health checks", kind)
		}
		interval, err := time.ParseDuration(h.Interval)
		if err != nil || interval <= 0 {
			return Result{}, fmt.Errorf("health.interval must be a positive duration")
		}
		timeout, err := time.ParseDuration(h.Timeout)
		if err != nil || timeout <= 0 || timeout > interval {
			return Result{}, fmt.Errorf("health.timeout must be positive and no greater than health.interval")
		}
		spec.Health = domain.HealthCheck{Kind: kind, Target: h.Target, Interval: interval, Timeout: timeout}
	}
	if m.Restart != nil {
		x := m.Restart
		mode := x.Mode
		if mode == "" {
			mode = "on-failure"
		}
		if mode != "never" && mode != "on-failure" && mode != "always" {
			return Result{}, fmt.Errorf("restart.mode must be never, on-failure, or always")
		}
		if x.MaxRetries < 0 || x.MaxRetries > 100 {
			return Result{}, fmt.Errorf("restart.max_retries must be between 0 and 100")
		}
		if x.BackoffMillis < 0 || x.BackoffMillis > 86_400_000 {
			return Result{}, fmt.Errorf("restart.backoff_millis must be between 0 and 86400000")
		}
		spec.Restart = domain.RestartPolicy{Mode: mode, MaxRetries: x.MaxRetries, BackoffMillis: x.BackoffMillis}
	} else {
		spec.Restart = domain.RestartPolicy{Mode: "on-failure", MaxRetries: 3, BackoffMillis: 1000}
	}
	if m.Deployment != nil {
		x := m.Deployment
		strategy := x.Strategy
		if strategy == "" {
			strategy = "rolling"
		}
		if strategy != "rolling" && strategy != "recreate" {
			return Result{}, fmt.Errorf("deployment.strategy must be rolling or recreate")
		}
		if x.MaxUnavailable < 0 || x.MaxUnavailable > a.Replicas {
			return Result{}, fmt.Errorf("deployment.max_unavailable must be between 0 and replicas")
		}
		spec.Deployment = domain.DeploymentPolicy{Strategy: strategy, MaxUnavailable: x.MaxUnavailable, RollbackOnFailure: x.RollbackOnFailure}
	} else {
		spec.Deployment = domain.DeploymentPolicy{Strategy: "rolling", MaxUnavailable: 1, RollbackOnFailure: true}
	}
	return Result{Spec: spec, Degraded: degraded}, nil
}

func validName(s string) bool { return namePattern.MatchString(s) }
func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
