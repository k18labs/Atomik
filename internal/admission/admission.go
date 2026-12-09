// Package admission validates desired workload state against the capabilities
// an execution target can actually enforce. It never treats an unsupported
// requirement as satisfied.
package admission

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/runtime/native"
)

const (
	maxVolumeClaims      = 8
	maxVolumeMountPath   = 1024
	maxVolumePathSegment = 255
	maxNameLength        = 63
	maxReplicas          = 10000
	maxCPURequest        = int64(1_000_000_000)
	maxMemoryRequest     = int64(1 << 50)
	maxPIDRequest        = int64(1_000_000)
	maxCPULimit          = int64(1_000_000_000)
	maxMemoryLimit       = int64(1 << 50)
	maxPIDLimit          = int64(1_000_000)
	maxArtifactPathSize  = 4096
	minWASMMemoryLimit   = int64(64 << 10)
	maxWASMMemoryLimit   = int64(4 << 30)
)

type Code string

const (
	CodeInvalidSpec           Code = "invalid_spec"
	CodeUnsupportedRuntime    Code = "unsupported_runtime"
	CodeUnsupportedCapability Code = "unsupported_capability"
	CodePolicyViolation       Code = "policy_violation"
)

// Error identifies the exact field and reason admission rejected a spec.
type Error struct {
	Code    Code
	Field   string
	Message string
}

func (e *Error) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

func IsCode(err error, code Code) bool {
	var admissionErr *Error
	return errors.As(err, &admissionErr) && admissionErr.Code == code
}

type RuntimeCapabilities struct {
	Available            bool
	IsolationClasses     map[domain.IsolationClass]bool
	VerifySignatures     bool
	AllowPrivileged      bool
	EnforcesCPU          bool
	EnforcesMemory       bool
	EnforcesPIDs         bool
	HealthChecks         map[string]bool
	SupportsLocalVolumes bool
}

type NetworkProviderCapabilities struct {
	Available      bool
	EnforcesBonds  bool
	SupportsPublic bool
	Protocols      map[string]bool
}

// Capabilities are facts reported by the selected runtime and installed
// providers. False or absent entries mean unsupported, never implied support.
type Capabilities struct {
	Runtimes                  map[domain.RuntimeKind]RuntimeCapabilities
	SecretReferences          bool
	ArtifactSignatureVerifier bool
	MemoryProviders           map[string]bool
	NetworkProviders          map[string]NetworkProviderCapabilities
	PublicExposure            bool
}

type Result struct {
	Spec             domain.AtomSpec
	Conditions       []domain.Condition
	ReadinessBlocked bool
}

var (
	namePattern            = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	providerNamePattern    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	digestPattern          = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	selectorNamePattern    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)
	selectorPrefixPattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	secretReferencePattern = regexp.MustCompile(`^secret://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// NativeCapabilities describes the current native adapter truthfully:
// explicitly trusted host processes. Hard resource controls are available only
// when the configured delegated cgroup v2 root passes its launch probe.
func NativeCapabilities() Capabilities {
	resourceLimits := native.CgroupResourceLimitsAvailable(os.Getenv("ATOMIK_CGROUP_ROOT"))
	healthChecks := map[string]bool{"process": true, "http": true}
	if runtime.GOOS == "linux" {
		healthChecks["exec"] = true
	}
	return Capabilities{
		Runtimes: map[domain.RuntimeKind]RuntimeCapabilities{
			domain.RuntimeNative: {
				Available:        true,
				IsolationClasses: map[domain.IsolationClass]bool{domain.IsolationTrusted: true},
				VerifySignatures: false,
				AllowPrivileged:  false,
				EnforcesCPU:      resourceLimits,
				EnforcesMemory:   resourceLimits,
				EnforcesPIDs:     resourceLimits,
				HealthChecks:     healthChecks,
			},
		},
		ArtifactSignatureVerifier: false,
		SecretReferences:          true,
		MemoryProviders:           map[string]bool{},
		NetworkProviders:          map[string]NetworkProviderCapabilities{},
		PublicExposure:            false,
	}
}

// WASMRuntimeCapabilities describes the in-process WASI runtime. It enforces
// guest linear memory only; CPU and PID ceilings are not advertised.
func WASMRuntimeCapabilities() RuntimeCapabilities {
	return RuntimeCapabilities{
		Available:        true,
		IsolationClasses: map[domain.IsolationClass]bool{domain.IsolationTrusted: true},
		EnforcesMemory:   true,
		HealthChecks:     map[string]bool{"process": true},
	}
}

// WithRuntimeCapabilities returns a copy of the configured capability set with
// one explicitly selected runtime added or replaced. Callers must supply facts
// from the initialized runtime; this helper never infers support.
func WithRuntimeCapabilities(base Capabilities, kind domain.RuntimeKind, runtimeCaps RuntimeCapabilities) Capabilities {
	if base.Runtimes == nil {
		base.Runtimes = make(map[domain.RuntimeKind]RuntimeCapabilities)
	} else {
		runtimes := make(map[domain.RuntimeKind]RuntimeCapabilities, len(base.Runtimes)+1)
		for existingKind, existingCaps := range base.Runtimes {
			runtimes[existingKind] = existingCaps
		}
		base.Runtimes = runtimes
	}
	base.Runtimes[kind] = runtimeCaps
	return base
}

// Validate applies structural and semantic admission rules. Unknown TOML or
// JSON keys must be rejected by the decoder before calling this function.
// Optional provider gaps return conditions; required capability gaps return a
// typed Error. A Bond that cannot be enforced sets ReadinessBlocked so a caller
// cannot report Ready while that intent remains unenforced.
func Validate(spec domain.AtomSpec, capabilities Capabilities) (Result, error) {
	if spec.SchemaVersion != domain.CurrentSchemaVersion {
		return Result{}, invalid("schema_version", "must equal %d", domain.CurrentSchemaVersion)
	}
	if !validName(spec.Name) {
		return Result{}, invalid("name", "must be a lowercase DNS-style name of 1 to %d characters", maxNameLength)
	}
	if spec.Namespace == "" {
		spec.Namespace = "default"
	}
	if !validName(spec.Namespace) {
		return Result{}, invalid("namespace", "must be a lowercase DNS-style name of 1 to %d characters", maxNameLength)
	}
	if spec.Replicas < 1 || spec.Replicas > maxReplicas {
		return Result{}, invalid("replicas", "must be between 1 and %d", maxReplicas)
	}
	if len(spec.Volumes) > maxVolumeClaims {
		return Result{}, invalid("volumes", "at most 8 local persistent volume claims are allowed")
	}
	seenVolumeNames := make(map[string]struct{}, len(spec.Volumes))
	seenMountPaths := make(map[string]struct{}, len(spec.Volumes))
	volumeMountPaths := make([]string, 0, len(spec.Volumes))
	for _, volume := range spec.Volumes {
		if !validName(volume.Name) {
			return Result{}, invalid("volumes.name", "must be a lowercase DNS-style claim name")
		}
		if _, exists := seenVolumeNames[volume.Name]; exists {
			return Result{}, invalid("volumes.name", "claim names must be unique")
		}
		seenVolumeNames[volume.Name] = struct{}{}
		if !path.IsAbs(volume.MountPath) || path.Clean(volume.MountPath) != volume.MountPath || volume.MountPath == "/" || len(volume.MountPath) > maxVolumeMountPath || strings.ContainsAny(volume.MountPath, ",=\\\x00\r\n") {
			return Result{}, invalid("volumes.mount_path", "must be a clean absolute container path under 1024 bytes, not /, and contain no commas or control characters")
		}
		for _, component := range strings.Split(strings.TrimPrefix(volume.MountPath, "/"), "/") {
			if len(component) > maxVolumePathSegment {
				return Result{}, invalid("volumes.mount_path", "path components must be under 256 bytes")
			}
		}
		if _, exists := seenMountPaths[volume.MountPath]; exists {
			return Result{}, invalid("volumes.mount_path", "mount paths must be unique")
		}
		seenMountPaths[volume.MountPath] = struct{}{}
		for _, existing := range volumeMountPaths {
			if strings.HasPrefix(volume.MountPath, existing+"/") || strings.HasPrefix(existing, volume.MountPath+"/") {
				return Result{}, invalid("volumes.mount_path", "mount paths must not overlap")
			}
		}
		volumeMountPaths = append(volumeMountPaths, volume.MountPath)
	}
	if strings.TrimSpace(spec.Artifact) == "" || strings.ContainsRune(spec.Artifact, '\x00') || len(spec.Artifact) > maxArtifactPathSize {
		return Result{}, invalid("artifact", "must be a non-empty path of at most %d bytes without NUL bytes", maxArtifactPathSize)
	}
	if spec.Digest != "" && !digestPattern.MatchString(spec.Digest) {
		return Result{}, invalid("digest", "must use sha256:<64 lowercase hex characters>")
	}
	if spec.Security.VerifySignature && spec.Digest == "" {
		return Result{}, invalid("digest", "is required when signature verification is requested")
	}
	if spec.Security.VerifySignature && (strings.TrimSpace(spec.Security.SignaturePath) == "" || len(spec.Security.SignaturePath) > 4096 || strings.ContainsRune(spec.Security.SignaturePath, '\x00')) {
		return Result{}, invalid("security.signature_path", "must name a detached Seal file signature of at most 4096 bytes")
	}
	if !spec.Security.VerifySignature && spec.Security.SignaturePath != "" {
		return Result{}, invalid("security.signature_path", "requires verify_signature = true")
	}
	if spec.Resources.CPUMilli < 1 || spec.Resources.CPUMilli > maxCPURequest {
		return Result{}, invalid("resources.cpu_millicores", "must be between 1 and %d", maxCPURequest)
	}
	if spec.Resources.MemoryBytes < 1 || spec.Resources.MemoryBytes > maxMemoryRequest {
		return Result{}, invalid("resources.memory_bytes", "must be between 1 and %d", maxMemoryRequest)
	}
	if spec.Resources.PIDs < 0 || spec.Resources.PIDs > maxPIDRequest {
		return Result{}, invalid("resources.pids", "must be between 0 and %d", maxPIDRequest)
	}
	limits := domain.ResourceLimits{}
	if spec.Resources.Limits != nil {
		limits = *spec.Resources.Limits
		if limits.CPUMilli == 0 && limits.MemoryBytes == 0 && limits.PIDs == 0 {
			return Result{}, invalid("resources.limits", "must specify at least one hard resource limit")
		}
	}
	if limits.CPUMilli < 0 || limits.CPUMilli > maxCPULimit {
		return Result{}, invalid("resources.limits.cpu_millicores", "must be between 0 and %d", maxCPULimit)
	}
	if limits.MemoryBytes < 0 || limits.MemoryBytes > maxMemoryLimit {
		return Result{}, invalid("resources.limits.memory_bytes", "must be between 0 and %d", maxMemoryLimit)
	}
	if limits.PIDs < 0 || limits.PIDs > maxPIDLimit {
		return Result{}, invalid("resources.limits.pids", "must be between 0 and %d", maxPIDLimit)
	}
	if spec.Resources.CPUMilli > 0 && limits.CPUMilli > 0 && limits.CPUMilli < spec.Resources.CPUMilli {
		return Result{}, invalid("resources.limits.cpu_millicores", "must be at least the CPU scheduling request")
	}
	if spec.Resources.MemoryBytes > 0 && limits.MemoryBytes > 0 && limits.MemoryBytes < spec.Resources.MemoryBytes {
		return Result{}, invalid("resources.limits.memory_bytes", "must be at least the memory scheduling request")
	}
	if spec.Resources.PIDs > 0 && limits.PIDs > 0 && limits.PIDs < spec.Resources.PIDs {
		return Result{}, invalid("resources.limits.pids", "must be at least the PID scheduling request")
	}
	runtimeLimitCaps := capabilities.Runtimes[spec.Runtime]
	if limits.CPUMilli > 0 && !runtimeLimitCaps.EnforcesCPU {
		return Result{}, unsupported("resources.limits.cpu_millicores", "runtime %q cannot enforce a hard CPU limit", spec.Runtime)
	}
	if limits.MemoryBytes > 0 && !runtimeLimitCaps.EnforcesMemory {
		return Result{}, unsupported("resources.limits.memory_bytes", "runtime %q cannot enforce a hard memory limit", spec.Runtime)
	}
	if limits.PIDs > 0 && !runtimeLimitCaps.EnforcesPIDs {
		return Result{}, unsupported("resources.limits.pids", "runtime %q cannot enforce a hard PID limit", spec.Runtime)
	}
	if spec.Runtime == domain.RuntimeWASM {
		if limits.MemoryBytes == 0 {
			return Result{}, unsupported("resources.limits.memory_bytes", "WASM workloads require an explicit guest memory ceiling")
		}
		if limits.MemoryBytes < minWASMMemoryLimit {
			return Result{}, invalid("resources.limits.memory_bytes", "WASM guest memory ceiling must be at least %d bytes", minWASMMemoryLimit)
		}
		if limits.MemoryBytes > maxWASMMemoryLimit {
			return Result{}, invalid("resources.limits.memory_bytes", "WASM guest memory ceiling cannot exceed %d bytes", maxWASMMemoryLimit)
		}
		if spec.Digest == "" {
			return Result{}, invalid("digest", "WASM workloads require a pinned SHA-256 artifact digest")
		}
		if spec.WorkingDir != "" {
			return Result{}, unsupported("working_dir", "WASM guests have no host filesystem or working directory")
		}
		if spec.Security.NetworkProvider != "" || spec.Security.NetworkRequired || spec.Network.Provider != "" || spec.Network.Network != "" || spec.Network.Required || spec.Network.Public || len(spec.Network.Bonds) > 0 {
			return Result{}, unsupported("network", "WASM guests have no network socket access")
		}
	}
	seenArchitectures := make(map[string]struct{}, len(spec.Placement.Architectures))
	for _, architecture := range spec.Placement.Architectures {
		if architecture != "amd64" && architecture != "arm64" {
			return Result{}, invalid("placement.architectures", "contains unsupported architecture %q; supported values are amd64 and arm64", architecture)
		}
		if _, exists := seenArchitectures[architecture]; exists {
			return Result{}, invalid("placement.architectures", "contains duplicate architecture %q", architecture)
		}
		seenArchitectures[architecture] = struct{}{}
	}
	for key, value := range spec.Placement.NodeSelector {
		if !validSelectorKey(key) {
			return Result{}, invalid("placement.node_selector", "contains an invalid key")
		}
		if strings.TrimSpace(value) == "" || !validSelectorValue(value) {
			return Result{}, invalid("placement.node_selector", "contains an empty or invalid value for key %q", key)
		}
	}
	if strings.ContainsRune(spec.WorkingDir, '\x00') {
		return Result{}, invalid("working_dir", "must not contain NUL bytes")
	}
	for key, value := range spec.Environment {
		if !validEnvName(key) || strings.ContainsRune(value, '\x00') {
			return Result{}, invalid("environment", "contains an invalid key or NUL byte")
		}
	}
	if len(spec.SecretRefs) > 0 && !capabilities.SecretReferences {
		return Result{}, unsupported("secret_refs", "protected secret references are unavailable")
	}
	for key, reference := range spec.SecretRefs {
		if !validEnvName(key) {
			return Result{}, invalid("secret_refs", "contains an invalid environment variable name")
		}
		if _, exists := spec.Environment[key]; exists {
			return Result{}, invalid("secret_refs", "an environment variable cannot have both a literal and secret value")
		}
		if !secretReferencePattern.MatchString(reference) {
			return Result{}, invalid("secret_refs", "values must use secret://<lowercase-name> references")
		}
	}
	for _, arg := range spec.Args {
		if strings.ContainsRune(arg, '\x00') {
			return Result{}, invalid("args", "arguments must not contain NUL bytes")
		}
	}

	runtimeCaps, ok := capabilities.Runtimes[spec.Runtime]
	if !ok || !runtimeCaps.Available {
		return Result{}, &Error{Code: CodeUnsupportedRuntime, Field: "runtime", Message: fmt.Sprintf("runtime %q is unavailable", spec.Runtime)}
	}
	if len(spec.Volumes) > 0 {
		if spec.Runtime != domain.RuntimeOCI || !runtimeCaps.SupportsLocalVolumes {
			return Result{}, unsupported("volumes", "local persistent volumes are supported only by standalone OCI when an operator-configured volume root is available")
		}
	}
	if spec.Security.Isolation != domain.IsolationTrusted && spec.Security.Isolation != domain.IsolationRestricted && spec.Security.Isolation != domain.IsolationStrong {
		return Result{}, invalid("security.isolation", "must be trusted, restricted, or strong")
	}
	if !runtimeCaps.IsolationClasses[spec.Security.Isolation] {
		return Result{}, unsupported("security.isolation", "runtime %q cannot enforce isolation class %q", spec.Runtime, spec.Security.Isolation)
	}
	if spec.Security.Privileged && !runtimeCaps.AllowPrivileged {
		return Result{}, unsupported("security.privileged", "runtime %q cannot enforce privileged workload policy", spec.Runtime)
	}
	if spec.Security.VerifySignature && (!runtimeCaps.VerifySignatures || !capabilities.ArtifactSignatureVerifier) {
		return Result{}, unsupported("security.verify_signature", "artifact signature verification is required but unavailable")
	}
	seenProviders := make(map[string]struct{}, len(spec.Security.AllowedProviders))
	for _, provider := range spec.Security.AllowedProviders {
		if !providerNamePattern.MatchString(provider) {
			return Result{}, invalid("security.allowed_providers", "provider names must be lowercase identifiers")
		}
		if _, exists := seenProviders[provider]; exists {
			return Result{}, invalid("security.allowed_providers", "provider %q is listed more than once", provider)
		}
		seenProviders[provider] = struct{}{}
	}
	if len(spec.Security.AllowedProviders) > 0 {
		if spec.Security.MemoryProvider != "" && !contains(spec.Security.AllowedProviders, spec.Security.MemoryProvider) {
			return Result{}, policy("security.memory.provider", "provider %q is not in the security contract allowlist", spec.Security.MemoryProvider)
		}
		if spec.Security.NetworkProvider != "" && !contains(spec.Security.AllowedProviders, spec.Security.NetworkProvider) {
			return Result{}, policy("security.network.provider", "provider %q is not in the security contract allowlist", spec.Security.NetworkProvider)
		}
	}
	for field, provider := range map[string]string{
		"security.memory.provider":  spec.Security.MemoryProvider,
		"security.network.provider": spec.Security.NetworkProvider,
		"network.provider":          spec.Network.Provider,
	} {
		if provider != "" && !providerNamePattern.MatchString(provider) {
			return Result{}, invalid(field, "must be a lowercase provider identifier")
		}
	}

	result := Result{Conditions: []domain.Condition{}}
	now := time.Now().UTC()
	if spec.Security.MemoryProfile != "" && spec.Security.MemoryProvider == "" {
		return Result{}, invalid("security.memory.profile", "requires security.memory.provider")
	}
	if spec.Security.MemoryProvider != "" {
		if !capabilities.MemoryProviders[spec.Security.MemoryProvider] {
			if spec.Security.MemoryRequired {
				return Result{}, unsupported("security.memory.provider", "required provider %q is unavailable", spec.Security.MemoryProvider)
			}
			result.Conditions = append(result.Conditions, condition("Degraded", "True", "OptionalMemoryProviderUnavailable", fmt.Sprintf("optional memory provider %q is unavailable; memory hardening is not enforced", spec.Security.MemoryProvider), now))
		}
	} else if spec.Security.MemoryRequired {
		return Result{}, unsupported("security.memory.provider", "memory hardening is required but no provider is configured")
	}

	if spec.Health.Kind != "" {
		if spec.Health.Kind != "process" && spec.Health.Kind != "http" && spec.Health.Kind != "exec" {
			return Result{}, invalid("health.kind", "must be process, http, or exec")
		}
		if spec.Health.Interval <= 0 || spec.Health.Timeout <= 0 || spec.Health.Timeout > spec.Health.Interval {
			return Result{}, invalid("health", "timeout and interval must be positive and timeout cannot exceed interval")
		}
		if (spec.Health.Kind == "http" || spec.Health.Kind == "exec") && strings.TrimSpace(spec.Health.Target) == "" {
			return Result{}, invalid("health.target", "is required for http and exec checks")
		}
		if len(spec.Health.Target) > maxArtifactPathSize || strings.ContainsRune(spec.Health.Target, '\x00') {
			return Result{}, invalid("health.target", "must be at most %d bytes and contain no NUL characters", maxArtifactPathSize)
		}
		if spec.Health.Kind == "process" && spec.Health.Target != "" {
			return Result{}, invalid("health.target", "must be empty for process checks")
		}
		if spec.Health.Kind == "http" {
			target, err := url.ParseRequestURI(spec.Health.Target)
			if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil || target.Fragment != "" {
				return Result{}, invalid("health.target", "must be an absolute http or https URL without credentials or a fragment")
			}
		}
		if spec.Health.Kind == "exec" && (!path.IsAbs(spec.Health.Target) || path.Clean(spec.Health.Target) != spec.Health.Target) {
			return Result{}, invalid("health.target", "must be a clean absolute executable path")
		}
		if spec.Health.Interval > 24*time.Hour || spec.Health.Timeout > 2*time.Second {
			return Result{}, invalid("health", "interval cannot exceed 24h and timeout cannot exceed 2s")
		}
		if spec.Health.FailureThreshold < 0 || spec.Health.FailureThreshold > 100 {
			return Result{}, invalid("health.failure_threshold", "must be omitted or between 1 and 100")
		}
		if spec.Health.FailureThreshold == 0 {
			spec.Health.FailureThreshold = 3
		}
		if !runtimeCaps.HealthChecks[spec.Health.Kind] {
			return Result{}, unsupported("health.kind", "runtime %q cannot enforce %q health checks", spec.Runtime, spec.Health.Kind)
		}
	} else if spec.Health.Target != "" || spec.Health.Interval != 0 || spec.Health.Timeout != 0 {
		return Result{}, invalid("health", "kind is required when health-check fields are set")
	}

	if err := validateRestart(spec.Restart); err != nil {
		return Result{}, err
	}
	if err := validateDeployment(spec.Deployment, spec.Replicas); err != nil {
		return Result{}, err
	}
	if spec.Restart.Mode == "" {
		spec.Restart.Mode = "on-failure"
		if spec.Restart.MaxRetries == 0 && spec.Restart.BackoffMillis == 0 {
			spec.Restart.MaxRetries = 3
			spec.Restart.BackoffMillis = 1000
		}
	}
	if spec.Deployment.Strategy == "" {
		spec.Deployment.Strategy = "recreate"
	}
	if spec.Network.Provider != "" && spec.Security.NetworkProvider != "" && spec.Network.Provider != spec.Security.NetworkProvider {
		return Result{}, invalid("network.provider", "does not match security.network.provider")
	}
	if spec.Network.Network != "" && spec.Network.Provider == "" {
		return Result{}, invalid("network.network", "requires network.provider")
	}
	networkProvider := firstNonEmpty(spec.Network.Provider, spec.Security.NetworkProvider)
	if networkProvider == "" && (spec.Network.Required || spec.Security.NetworkRequired) {
		return Result{}, unsupported("network.provider", "network policy is required but no provider is configured")
	}
	providerCaps, providerAvailable := capabilities.NetworkProviders[networkProvider]
	providerAvailable = networkProvider != "" && providerAvailable && providerCaps.Available
	if networkProvider != "" && !providerAvailable {
		if spec.Network.Required || spec.Security.NetworkRequired {
			return Result{}, unsupported("network.provider", "required provider %q is unavailable", networkProvider)
		}
		result.Conditions = append(result.Conditions, condition("Degraded", "True", "OptionalNetworkProviderUnavailable", fmt.Sprintf("optional network provider %q is unavailable; network policy is not enforced", networkProvider), now))
	}
	if spec.Network.Public {
		if !capabilities.PublicExposure || !providerAvailable || !providerCaps.SupportsPublic {
			if spec.Network.Required || spec.Security.NetworkRequired {
				return Result{}, unsupported("network.public", "required public exposure is unavailable")
			}
			result.Conditions = append(result.Conditions, condition("Degraded", "True", "PublicExposureUnavailable", "public exposure was requested but no capable provider is available", now))
		}
	}
	for index, bond := range spec.Network.Bonds {
		field := fmt.Sprintf("network.bonds[%d]", index)
		if !validName(bond.Source) || !validName(bond.Destination) {
			return Result{}, invalid(field, "source and destination must be lowercase DNS-style names")
		}
		protocol := strings.ToLower(bond.Protocol)
		if protocol != "tcp" && protocol != "udp" {
			return Result{}, invalid(field+".protocol", "must be tcp or udp")
		}
		if len(bond.Ports) == 0 {
			return Result{}, invalid(field+".ports", "must contain at least one port")
		}
		for _, port := range bond.Ports {
			if port == 0 {
				return Result{}, invalid(field+".ports", "port 0 is not valid")
			}
		}
		if !providerAvailable || !providerCaps.EnforcesBonds || !providerCaps.Protocols[protocol] {
			result.ReadinessBlocked = true
			reason := "BondPolicyNotEnforced"
			message := fmt.Sprintf("Bond %d is stored as intent; provider %q does not advertise enforceable %s policy", index, networkProvider, protocol)
			result.Conditions = append(result.Conditions, condition("NetworkPolicyEnforced", "False", reason, message, now))
			if (spec.Network.Required || spec.Security.NetworkRequired) && providerAvailable {
				return Result{}, unsupported(field, "required provider %q cannot enforce %s Bonds", networkProvider, protocol)
			}
		}
	}

	// The resource fields in AtomSpec are requests for placement. They are not
	// limits. Keep that distinction explicit for runtimes that do not enforce
	// hard CPU or memory limits.
	if spec.Resources.CPUMilli > 0 && !runtimeCaps.EnforcesCPU {
		result.Conditions = append(result.Conditions, condition("Degraded", "True", "CPURequestNotEnforced", "CPU millicores are a scheduling request; this runtime does not enforce a hard CPU limit", now))
	}
	if spec.Resources.MemoryBytes > 0 && !runtimeCaps.EnforcesMemory {
		result.Conditions = append(result.Conditions, condition("Degraded", "True", "MemoryRequestNotEnforced", "memory bytes are a scheduling request; this runtime does not enforce a hard memory limit", now))
	}
	if spec.Resources.PIDs > 0 && !runtimeCaps.EnforcesPIDs {
		result.Conditions = append(result.Conditions, condition("Degraded", "True", "PIDRequestNotEnforced", "PIDs are a scheduling request; this runtime does not enforce a hard process limit", now))
	}
	result.Spec = spec
	return result, nil
}

func validateRestart(policy domain.RestartPolicy) error {
	if policy.Mode != "" && policy.Mode != "never" && policy.Mode != "on-failure" && policy.Mode != "always" {
		return invalid("restart.mode", "must be never, on-failure, or always")
	}
	if policy.MaxRetries < 0 || policy.MaxRetries > 100 {
		return invalid("restart.max_retries", "must be between 0 and 100")
	}
	if policy.BackoffMillis < 0 || policy.BackoffMillis > 86_400_000 {
		return invalid("restart.backoff_millis", "must be between 0 and 86400000")
	}
	return nil
}

func validateDeployment(policy domain.DeploymentPolicy, replicas int) error {
	if policy.Strategy != "" && policy.Strategy != "rolling" && policy.Strategy != "recreate" {
		return invalid("deployment.strategy", "must be rolling or recreate")
	}
	if policy.MaxUnavailable < 0 || policy.MaxUnavailable > replicas {
		return invalid("deployment.max_unavailable", "must be between 0 and replicas")
	}
	return nil
}

func condition(kind, status, reason, message string, at time.Time) domain.Condition {
	return domain.Condition{Type: kind, Status: status, Reason: reason, Message: message, LastTransitionTime: at}
}

func validName(value string) bool { return namePattern.MatchString(value) }
func validEnvName(value string) bool {
	if value == "" {
		return false
	}
	for index, char := range value {
		if !(char == '_' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || index > 0 && char >= '0' && char <= '9') {
			return false
		}
	}
	return true
}
func validSelectorKey(key string) bool {
	if len(key) == 0 || len(key) > 317 {
		return false
	}
	parts := strings.Split(key, "/")
	if len(parts) > 2 || !selectorNamePattern.MatchString(parts[len(parts)-1]) {
		return false
	}
	if len(parts) == 2 && (len(parts[0]) == 0 || len(parts[0]) > 253 || !selectorPrefixPattern.MatchString(parts[0])) {
		return false
	}
	return true
}
func validSelectorValue(value string) bool {
	return len(value) <= 63 && selectorNamePattern.MatchString(value)
}
func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
func invalid(field, format string, args ...any) error {
	return &Error{Code: CodeInvalidSpec, Field: field, Message: fmt.Sprintf(format, args...)}
}
func unsupported(field, format string, args ...any) error {
	return &Error{Code: CodeUnsupportedCapability, Field: field, Message: fmt.Sprintf(format, args...)}
}
func policy(field, format string, args ...any) error {
	return &Error{Code: CodePolicyViolation, Field: field, Message: fmt.Sprintf(format, args...)}
}
