// Command atomik is the Atomik management client.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/admission"
	"github.com/k18labs/atomik/internal/artifact"
	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/backup"
	"github.com/k18labs/atomik/internal/config"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/paths"
	"github.com/k18labs/atomik/internal/secrets"
	"github.com/k18labs/atomik/internal/state"
)

var version = "dev"

const defaultEndpoint = "http://127.0.0.1:7681"
const defaultAtomPageLimit = 100
const maxAtomPageLimit = 500

type cli struct {
	endpoint string
	token    string
	http     *http.Client
	out      io.Writer
	errOut   io.Writer
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errOut io.Writer) int {
	c := &cli{out: out, errOut: errOut}
	endpoint := strings.TrimRight(os.Getenv("ATOMIK_ENDPOINT"), "/")
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	c.endpoint = endpoint
	c.token = os.Getenv("ATOMIK_TOKEN")
	c.http = &http.Client{Timeout: 10 * time.Second, CheckRedirect: checkRedirect}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage(out)
		return 0
	}

	var err error
	switch args[0] {
	case "init":
		err = c.initCommand(args[1:])
	case "auth":
		err = c.authCommand(args[1:])
	case "backup":
		err = c.backupCommand(args[1:])
	case "artifact":
		err = c.artifactCommand(args[1:])
	case "secret":
		err = c.secretCommand(args[1:])
	case "version":
		_, err = fmt.Fprintf(out, "atomik %s\n", version)
	case "validate":
		err = c.validateCommand(args[1:], false)
	case "plan":
		err = c.validateCommand(args[1:], true)
	case "deploy":
		err = c.deployCommand(args[1:])
	case "atoms":
		err = c.atomsCommand(args[1:])
	case "inspect":
		err = c.inspectCommand(args[1:])
	case "logs":
		err = c.logsCommand(args[1:])
	case "stop":
		err = c.stopCommand(args[1:])
	case "scale":
		err = c.scaleCommand(args[1:])
	case "rollback":
		err = c.rollbackCommand(args[1:])
	case "status":
		err = c.statusCommand(args[1:])
	case "nodes":
		err = c.nodesCommand(args[1:])
	case "doctor":
		err = c.doctorCommand(args[1:])
	default:
		err = fmt.Errorf("unknown command %q; run `atomik help` for usage", args[0])
	}
	if err != nil {
		fmt.Fprintf(errOut, "atomik: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `atomik - secure workload orchestration

Usage:
  atomik init [--data-dir <path>]
  atomik auth rotate-admin [--data-dir <path>]
  atomik backup create --output <file> [--data-dir <path>]
  atomik backup restore --input <file> --data-dir <new-path>
  atomik artifact import [--data-dir <path>] <file>
  atomik secret set [--data-dir <path>] --from-file <file> <name>
  atomik version
  atomik validate <manifest.toml>
  atomik plan <manifest.toml>
  atomik deploy <manifest.toml>
  atomik atoms list
  atomik inspect <id|namespace/name>
  atomik logs <id|namespace/name> [--replica 0] [--tail 16384]
  atomik stop <id|namespace/name>
  atomik scale <id|namespace/name> --replicas N
  atomik rollback <id|namespace/name> [--revision N]
  atomik status
  atomik nodes list
  atomik doctor

Remote management commands use ATOMIK_ENDPOINT (default http://127.0.0.1:7681)
and ATOMIK_TOKEN. Validate, plan, secret management, backup, and credential recovery run locally;
backup and recovery need direct access to the data directory.`)
}

func (c *cli) authCommand(args []string) error {
	if len(args) == 0 || args[0] != "rotate-admin" {
		return errors.New("usage: atomik auth rotate-admin [--data-dir <path>]")
	}
	fs := flag.NewFlagSet("auth rotate-admin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dataDirFlag := fs.String("data-dir", "", "Atomik local state directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: atomik auth rotate-admin [--data-dir <path>]")
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		var err error
		dataDir, err = defaultDataDir()
		if err != nil {
			return err
		}
	}
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	info, err := os.Stat(dataDir)
	if err != nil {
		return fmt.Errorf("inspect data directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("data directory is not a directory")
	}
	dbInfo, err := os.Lstat(filepath.Join(dataDir, "atomik.db"))
	if err != nil {
		return fmt.Errorf("inspect local state database: %w", err)
	}
	if !dbInfo.Mode().IsRegular() || dbInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("local state database must be a regular file")
	}
	lock, err := paths.AcquireDataDirLock(dataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	manager, err := auth.Open(filepath.Join(dataDir, "credentials.json"))
	if err != nil {
		return fmt.Errorf("open local credentials: %w", err)
	}
	previous := manager.List()
	identity, token, err := manager.Create("local-admin-recovered", auth.RoleAdmin, "*")
	if err != nil {
		return fmt.Errorf("create recovery administrator: %w", err)
	}
	for _, old := range previous {
		if err := manager.Revoke(old.ID); err != nil {
			return fmt.Errorf("revoke previous credential %s: %w", old.ID, err)
		}
	}
	if _, err := fmt.Fprintf(c.out, "Administrator credential rotated: %s (%s)\n", identity.Name, identity.ID); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(c.out, "Save this bearer token now. It is shown once and is never stored in plaintext:"); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.out, "ATOMIK_TOKEN=%s\n", token)
	return err
}

func (c *cli) backupCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: atomik backup create|restore [flags]")
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("backup create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dataDirFlag := fs.String("data-dir", "", "Atomik local state directory")
		output := fs.String("output", "", "backup bundle file to create")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *output == "" {
			return errors.New("usage: atomik backup create --output <file> [--data-dir <path>]")
		}
		dataDir := *dataDirFlag
		if dataDir == "" {
			var err error
			dataDir, err = defaultDataDir()
			if err != nil {
				return err
			}
		}
		dataDir, err := filepath.Abs(dataDir)
		if err != nil {
			return fmt.Errorf("resolve data directory: %w", err)
		}
		lock, err := paths.AcquireDataDirLock(dataDir)
		if err != nil {
			return err
		}
		defer lock.Close()
		databasePath := filepath.Join(dataDir, "atomik.db")
		databaseInfo, err := os.Lstat(databasePath)
		if err != nil {
			return fmt.Errorf("inspect local state database: %w", err)
		}
		if !databaseInfo.Mode().IsRegular() || databaseInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("local state database must be a regular file")
		}
		credentialsPath := filepath.Join(dataDir, "credentials.json")
		credentialsInfo, err := os.Lstat(credentialsPath)
		if err != nil {
			return fmt.Errorf("inspect local credentials: %w", err)
		}
		if !credentialsInfo.Mode().IsRegular() || credentialsInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("local credentials must be a regular file")
		}
		store, err := state.Open(databasePath)
		if err != nil {
			return fmt.Errorf("open local state: %w", err)
		}
		defer store.Close()
		if err := backup.Create(context.Background(), store, credentialsPath, *output); err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.out, "Atomik backup created: %s\n", *output)
		return err
	case "restore":
		fs := flag.NewFlagSet("backup restore", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		input := fs.String("input", "", "backup bundle file to restore")
		restoreDir := fs.String("data-dir", "", "new Atomik local state directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *input == "" || *restoreDir == "" {
			return errors.New("usage: atomik backup restore --input <file> --data-dir <new-path>")
		}
		dataDir, err := filepath.Abs(*restoreDir)
		if err != nil {
			return fmt.Errorf("resolve restore directory: %w", err)
		}
		if err := backup.Restore(context.Background(), *input, dataDir); err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.out, "Atomik backup restored to: %s\n", dataDir)
		return err
	default:
		return errors.New("usage: atomik backup create|restore [flags]")
	}
}

func (c *cli) artifactCommand(args []string) error {
	if len(args) == 0 || args[0] != "import" {
		return errors.New("usage: atomik artifact import [--data-dir <path>] <file>")
	}
	fs := flag.NewFlagSet("artifact import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dataDirFlag := fs.String("data-dir", "", "Atomik local state directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: atomik artifact import [--data-dir <path>] <file>")
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		var err error
		dataDir, err = paths.DefaultDataDir()
		if err != nil {
			return err
		}
	}
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	info, err := os.Lstat(dataDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("artifact data directory must be a real directory")
	}
	store, err := artifact.Open(filepath.Join(dataDir, "artifacts"))
	if err != nil {
		return err
	}
	digest, err := store.Import(fs.Arg(0))
	if err != nil {
		return err
	}
	file, err := store.OpenDigest(digest)
	if err != nil {
		return err
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		return fmt.Errorf("close imported artifact: %w", err)
	}
	if _, err := fmt.Fprintf(c.out, "Artifact imported\nDigest: %s\nPath: %s\n", digest, path); err != nil {
		return err
	}
	return nil
}

func (c *cli) secretCommand(args []string) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New("usage: atomik secret set [--data-dir <path>] --from-file <file> <name>")
	}
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dataDirFlag := fs.String("data-dir", "", "Atomik local state directory")
	source := fs.String("from-file", "", "file containing the secret value")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 || *source == "" {
		return errors.New("usage: atomik secret set [--data-dir <path>] --from-file <file> <name>")
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		var err error
		dataDir, err = paths.DefaultDataDir()
		if err != nil {
			return err
		}
	}
	store, err := secrets.Open(filepath.Join(dataDir, "secrets"))
	if err != nil {
		return err
	}
	reference, err := store.SetFromFile(fs.Arg(0), *source)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.out, "Secret reference created: %s\nUse a new name to rotate this value. The secret contents were not displayed.\n", reference)
	return err
}

func (c *cli) initCommand(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dataDirFlag := fs.String("data-dir", "", "Atomik local state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: atomik init [--data-dir <path>]")
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		defaultDir, err := paths.DefaultDataDir()
		if err != nil {
			return err
		}
		dataDir = defaultDir
	}
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dataDir, 0700); err != nil {
			return fmt.Errorf("set data directory permissions: %w", err)
		}
		info, err := os.Stat(dataDir)
		if err != nil {
			return fmt.Errorf("inspect data directory: %w", err)
		}
		if info.Mode().Perm()&0077 != 0 {
			return errors.New("data directory is not private; require mode 0700")
		}
	}
	credentialsPath := filepath.Join(dataDir, "credentials.json")
	manager, err := auth.Open(credentialsPath)
	if err != nil {
		return fmt.Errorf("open local credentials: %w", err)
	}
	if identities := manager.List(); len(identities) > 0 {
		return fmt.Errorf("local credentials already exist in %s; set ATOMIK_TOKEN to an existing token", dataDir)
	}
	store, err := state.Open(filepath.Join(dataDir, "atomik.db"))
	if err != nil {
		return fmt.Errorf("initialize local state: %w", err)
	}
	if err := store.Close(); err != nil {
		return fmt.Errorf("close initialized state: %w", err)
	}
	identity, token, err := manager.Create("local-admin", auth.RoleAdmin, "*")
	if err != nil {
		return fmt.Errorf("create initial admin credential: %w", err)
	}
	if _, err := fmt.Fprintf(c.out, "Atomik local state initialized: %s\n", dataDir); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(c.out, "Initial administrator identity: %s (%s)\n", identity.Name, identity.ID); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(c.out, "Save this bearer token now. It is shown once and is never stored in plaintext:"); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.out, "ATOMIK_TOKEN=%s\n", token)
	return err
}

func (c *cli) validateCommand(args []string, plan bool) error {
	command := "validate"
	if plan {
		command = "plan"
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ociEnabled := fs.Bool("oci", false, "validate for the supported OCI runtime policy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: atomik %s <manifest.toml>", command)
	}
	capabilities := manifestCapabilities(*ociEnabled)
	if c.token != "" {
		serverCapabilities, err := c.serverManifestCapabilities(*ociEnabled)
		if err != nil {
			return fmt.Errorf("read daemon workload capabilities: %w", err)
		}
		capabilities = serverCapabilities
	}
	result, err := config.LoadFileWithCapabilities(fs.Arg(0), capabilities)
	if err != nil {
		return err
	}
	spec := result.Spec
	if _, err := fmt.Fprintf(c.out, "Manifest valid\nName: %s/%s\nRuntime: %s\nArtifact: %s\nReplicas: %d\nCPU request: %dm\nMemory request: %d bytes\nIsolation: %s\n",
		spec.Namespace, spec.Name, spec.Runtime, spec.Artifact, spec.Replicas, spec.Resources.CPUMilli, spec.Resources.MemoryBytes, spec.Security.Isolation); err != nil {
		return err
	}
	for _, warning := range result.Degraded {
		if _, err := fmt.Fprintf(c.out, "Degraded: %s\n", warning); err != nil {
			return err
		}
	}
	if plan {
		if spec.Runtime == domain.RuntimeOCI {
			fmt.Fprintln(c.out, "Plan: local OCI image container, digest-pinned, network disabled")
		} else if spec.Runtime == domain.RuntimeWASM {
			fmt.Fprintln(c.out, "Plan: in-process WASI Preview 1 module, host filesystem and network disabled")
		} else {
			fmt.Fprintln(c.out, "Plan: standalone native trusted-host processes")
		}
		fmt.Fprintln(c.out, "[resources] values are scheduling requests, not hard limits.")
		if spec.Resources.Limits != nil {
			if spec.Runtime == domain.RuntimeOCI {
				fmt.Fprintf(c.out, "[resources.limits] requests container-engine limits: CPU %dm, memory %d bytes, PIDs %d.\n", spec.Resources.Limits.CPUMilli, spec.Resources.Limits.MemoryBytes, spec.Resources.Limits.PIDs)
			} else if spec.Runtime == domain.RuntimeWASM {
				fmt.Fprintf(c.out, "[resources.limits] enforces guest linear memory up to %d bytes; hard CPU/PID ceilings are unsupported.\n", spec.Resources.Limits.MemoryBytes)
			} else {
				fmt.Fprintf(c.out, "[resources.limits] requests hard cgroup v2 ceilings: CPU %dm, memory %d bytes, PIDs %d.\n", spec.Resources.Limits.CPUMilli, spec.Resources.Limits.MemoryBytes, spec.Resources.Limits.PIDs)
			}
		}
		fmt.Fprintln(c.out, "Network policy and Bonds are not enforced without a configured provider.")
		if result.ReadinessBlocked {
			fmt.Fprintln(c.out, "Readiness blocked: requested Bonds policy is not enforced.")
		}
		fmt.Fprintln(c.out, "No workload has been started.")
	}
	return nil
}

func manifestCapabilities(ociEnabled bool) admission.Capabilities {
	capabilities := admission.NativeCapabilities()
	capabilities = admission.WithRuntimeCapabilities(capabilities, domain.RuntimeWASM, admission.WASMRuntimeCapabilities())
	if !ociEnabled {
		return capabilities
	}
	return admission.WithRuntimeCapabilities(capabilities, domain.RuntimeOCI, admission.RuntimeCapabilities{
		Available: true,
		IsolationClasses: map[domain.IsolationClass]bool{
			domain.IsolationTrusted:    true,
			domain.IsolationRestricted: true,
		},
		EnforcesCPU: true, EnforcesMemory: true, EnforcesPIDs: true,
		HealthChecks: map[string]bool{"process": true},
	})
}

func (c *cli) serverManifestCapabilities(ociEnabled bool) (admission.Capabilities, error) {
	data, err := c.request(context.Background(), http.MethodGet, "/v1/capabilities", nil, true)
	if err != nil {
		return admission.Capabilities{}, err
	}
	var response struct {
		Features map[string]bool `json:"features"`
		Runtimes map[string]struct {
			VerifySignatures bool `json:"verify_signatures"`
			LocalVolumes     bool `json:"local_volumes"`
		} `json:"runtimes"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return admission.Capabilities{}, fmt.Errorf("decode daemon capabilities: %w", err)
	}
	capabilities := manifestCapabilities(ociEnabled)
	for name, kind := range map[string]domain.RuntimeKind{
		"native": domain.RuntimeNative,
		"oci":    domain.RuntimeOCI,
		"wasm":   domain.RuntimeWASM,
	} {
		runtimeCaps, ok := capabilities.Runtimes[kind]
		if !ok {
			continue
		}
		runtimeCaps.VerifySignatures = response.Runtimes[name].VerifySignatures
		runtimeCaps.SupportsLocalVolumes = kind == domain.RuntimeOCI && response.Runtimes[name].LocalVolumes
		capabilities.Runtimes[kind] = runtimeCaps
	}
	capabilities.ArtifactSignatureVerifier = response.Features["signature_verification"]
	return capabilities, nil
}

func (c *cli) deployCommand(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ociEnabled := fs.Bool("oci", false, "validate for the OCI runtime enabled on the daemon")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: atomik deploy <manifest.toml>")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	capabilities, err := c.serverManifestCapabilities(*ociEnabled)
	if err != nil {
		return fmt.Errorf("read daemon workload capabilities: %w", err)
	}
	result, err := config.LoadFileWithCapabilities(fs.Arg(0), capabilities)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Spec domain.AtomSpec `json:"spec"`
	}{Spec: result.Spec})
	if err != nil {
		return fmt.Errorf("encode deployment: %w", err)
	}
	data, err := c.request(context.Background(), http.MethodPost, "/v1/deployments", body, true)
	if err != nil {
		return err
	}
	return printJSON(c.out, data)
}

func (c *cli) atomsCommand(args []string) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: atomik atoms list")
	}
	fs := flag.NewFlagSet("atoms list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	limit := fs.Int("limit", defaultAtomPageLimit, "number of atoms to return (1-500)")
	offset := fs.Int("offset", 0, "zero-based result offset")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: atomik atoms list [--limit 100] [--offset 0]")
	}
	if *limit < 1 || *limit > maxAtomPageLimit {
		return fmt.Errorf("--limit must be between 1 and %d", maxAtomPageLimit)
	}
	if *offset < 0 {
		return errors.New("--offset must be zero or greater")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	page, err := c.fetchAtomPage(context.Background(), *limit, *offset)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "ID\tNAMESPACE/NAME\tRUNTIME\tPHASE\tREADY/DESIRED")
	for _, atom := range page.Items {
		fmt.Fprintf(c.out, "%s\t%s/%s\t%s\t%s\t%d/%d\n", atom.Metadata.ID, atom.Metadata.Namespace, atom.Metadata.Name, atom.Spec.Runtime, atom.Status.Phase, atom.Status.ReadyReplicas, atom.Status.DesiredReplicas)
	}
	if page.Count == 0 {
		fmt.Fprintln(c.out, "No atoms on this page.")
	}
	fmt.Fprintf(c.out, "Page: offset %d, %d returned of %d total (limit %d).\n", page.Offset, page.Count, page.Total, page.Limit)
	if page.NextOffset != nil {
		fmt.Fprintf(c.out, "Next offset: %d\nContinue with: atomik atoms list --limit %d --offset %d\n", *page.NextOffset, page.Limit, *page.NextOffset)
	} else {
		fmt.Fprintln(c.out, "End of results.")
	}
	return nil
}

func (c *cli) inspectCommand(args []string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("usage: atomik inspect <id|namespace/name>")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	identifier := args[0]
	if strings.Contains(identifier, "/") {
		atom, err := c.findAtomByName(context.Background(), identifier)
		if err != nil {
			return err
		}
		if atom == nil {
			return fmt.Errorf("atom %q was not found", args[0])
		}
		identifier = atom.Metadata.ID
	}
	data, err := c.request(context.Background(), http.MethodGet, "/v1/deployments/"+url.PathEscape(identifier), nil, true)
	if err != nil {
		return err
	}
	return printJSON(c.out, data)
}

func (c *cli) logsCommand(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	replica := fs.Int("replica", 0, "replica index")
	tailBytes := fs.Int("tail", 16<<10, "bytes to return per output stream (maximum 65536)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" || *replica < 0 || *tailBytes < 1 || *tailBytes > 64<<10 {
		return errors.New("usage: atomik logs <id|namespace/name> [--replica 0] [--tail 16384]")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	identifier := fs.Arg(0)
	if strings.Contains(identifier, "/") {
		atom, err := c.findAtomByName(context.Background(), identifier)
		if err != nil {
			return err
		}
		if atom == nil {
			return fmt.Errorf("atom %q was not found", identifier)
		}
		identifier = atom.Metadata.ID
	}
	path := fmt.Sprintf("/v1/deployments/%s/logs?replica=%d&tail=%d", url.PathEscape(identifier), *replica, *tailBytes)
	data, err := c.request(context.Background(), http.MethodGet, path, nil, true)
	if err != nil {
		return err
	}
	return printJSON(c.out, data)
}

func (c *cli) stopCommand(args []string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("usage: atomik stop <id|namespace/name>")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	identifier := args[0]
	var atom domain.Atom
	if strings.Contains(identifier, "/") {
		found, err := c.findAtomByName(context.Background(), identifier)
		if err != nil {
			return err
		}
		if found == nil {
			return fmt.Errorf("atom %q was not found", identifier)
		}
		atom, identifier = *found, found.Metadata.ID
	} else {
		data, err := c.request(context.Background(), http.MethodGet, "/v1/deployments/"+url.PathEscape(identifier), nil, true)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &atom); err != nil {
			return fmt.Errorf("decode deployment: %w", err)
		}
	}
	body, err := json.Marshal(map[string]int64{
		"expected_generation":       atom.Metadata.Generation,
		"expected_resource_version": atom.Metadata.ResourceVersion,
	})
	if err != nil {
		return fmt.Errorf("encode stop request: %w", err)
	}
	data, err := c.request(context.Background(), http.MethodPost, "/v1/deployments/"+url.PathEscape(identifier)+"/stop", body, true)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Stop requested; the daemon will stop replicas and confirm the Stopped status.")
	return printJSON(c.out, data)
}

func (c *cli) scaleCommand(args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("usage: atomik scale <id|namespace/name> --replicas N")
	}
	identifier := args[0]
	fs := flag.NewFlagSet("scale", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	replicas := fs.Int("replicas", 0, "desired replica count")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *replicas < 1 {
		return errors.New("usage: atomik scale <id|namespace/name> --replicas N")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	var atom domain.Atom
	if strings.Contains(identifier, "/") {
		found, err := c.findAtomByName(context.Background(), identifier)
		if err != nil {
			return err
		}
		if found == nil {
			return fmt.Errorf("atom %q was not found", identifier)
		}
		atom, identifier = *found, found.Metadata.ID
	} else {
		data, err := c.request(context.Background(), http.MethodGet, "/v1/deployments/"+url.PathEscape(identifier), nil, true)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &atom); err != nil {
			return fmt.Errorf("decode deployment: %w", err)
		}
	}
	body, err := json.Marshal(map[string]int64{
		"replicas":                  int64(*replicas),
		"expected_generation":       atom.Metadata.Generation,
		"expected_resource_version": atom.Metadata.ResourceVersion,
	})
	if err != nil {
		return fmt.Errorf("encode scale request: %w", err)
	}
	path := "/v1/deployments/" + url.PathEscape(identifier) + "/scale"
	data, err := c.request(context.Background(), http.MethodPost, path, body, true)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Scale requested; the daemon will reconcile using the recreate strategy.")
	return printJSON(c.out, data)
}

func (c *cli) rollbackCommand(args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("usage: atomik rollback <id|namespace/name> [--revision N]")
	}
	identifier := args[0]
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	revision := fs.Int64("revision", 0, "immutable revision to restore (default: previous revision)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *revision < 0 {
		return errors.New("usage: atomik rollback <id|namespace/name> [--revision N]")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	var atom domain.Atom
	if strings.Contains(identifier, "/") {
		found, err := c.findAtomByName(context.Background(), identifier)
		if err != nil {
			return err
		}
		if found == nil {
			return fmt.Errorf("atom %q was not found", identifier)
		}
		atom, identifier = *found, found.Metadata.ID
	} else {
		data, err := c.request(context.Background(), http.MethodGet, "/v1/deployments/"+url.PathEscape(identifier), nil, true)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &atom); err != nil {
			return fmt.Errorf("decode deployment: %w", err)
		}
	}
	body, err := json.Marshal(map[string]int64{
		"revision":                  *revision,
		"expected_generation":       atom.Metadata.Generation,
		"expected_resource_version": atom.Metadata.ResourceVersion,
	})
	if err != nil {
		return fmt.Errorf("encode rollback request: %w", err)
	}
	path := "/v1/deployments/" + url.PathEscape(identifier) + "/rollback"
	data, err := c.request(context.Background(), http.MethodPost, path, body, true)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Rollback restores desired configuration only; it cannot undo external side effects and may resume workloads.")
	return printJSON(c.out, data)
}

func (c *cli) statusCommand(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: atomik status")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	atoms, _, err := c.listAllAtoms(context.Background())
	if err != nil {
		return err
	}
	ready, failed := 0, 0
	for _, atom := range atoms {
		ready += atom.Status.ReadyReplicas
		if atom.Status.Phase == domain.PhaseFailed {
			failed++
		}
	}
	fmt.Fprintf(c.out, "Atoms: %d\nReady replicas: %d\nFailed atoms: %d\n", len(atoms), ready, failed)
	return nil
}

func (c *cli) nodesCommand(args []string) error {
	if len(args) != 1 || args[0] != "list" {
		return errors.New("usage: atomik nodes list")
	}
	if err := c.requireToken(); err != nil {
		return err
	}
	data, err := c.request(context.Background(), http.MethodGet, "/v1/nodes", nil, true)
	if err != nil {
		return err
	}
	return printJSON(c.out, data)
}

func (c *cli) doctorCommand(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: atomik doctor")
	}
	data, err := c.request(context.Background(), http.MethodGet, "/livez", nil, false)
	if err != nil {
		return fmt.Errorf("daemon liveness check failed: %w", err)
	}
	fmt.Fprintln(c.out, "Daemon liveness: OK")
	if c.token == "" {
		fmt.Fprintln(c.out, "Management auth: not checked (ATOMIK_TOKEN is unset)")
		return nil
	}
	data, err = c.request(context.Background(), http.MethodGet, "/v1/capabilities", nil, true)
	if err != nil {
		return fmt.Errorf("authenticated API check failed: %w", err)
	}
	fmt.Fprintln(c.out, "Management API: OK")
	return printJSON(c.out, data)
}

func (c *cli) requireToken() error {
	if c.token == "" {
		return errors.New("ATOMIK_TOKEN is unset; initialize local credentials and set the token in this shell")
	}
	u, err := url.Parse(c.endpoint)
	if err := validateEndpoint(u, err); err != nil {
		return err
	}
	return validateBearerTransport(u)
}

func (c *cli) request(ctx context.Context, method, path string, body []byte, authenticated bool) ([]byte, error) {
	if authenticated {
		if err := c.requireToken(); err != nil {
			return nil, err
		}
	}
	u, err := url.Parse(c.endpoint)
	if err := validateEndpoint(u, err); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.endpoint, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create API request: %w", err)
	}
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to Atomik API at %s: %w", c.endpoint, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, fmt.Errorf("read API response: %w", err)
	}
	if len(data) > 1<<20 {
		return nil, errors.New("API response exceeded 1 MiB limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("API returned %s: %s", resp.Status, apiErrorMessage(data))
	}
	return data, nil
}

func validateEndpoint(u *url.URL, parseErr error) error {
	if parseErr != nil || u == nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("ATOMIK_ENDPOINT must be an HTTP(S) URL without embedded credentials, query, or fragment")
	}
	return nil
}

func validateBearerTransport(u *url.URL) error {
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme != "http" {
		return errors.New("management endpoints must use HTTPS unless they are loopback HTTP")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("refusing to send ATOMIK_TOKEN over remote HTTP; use HTTPS (plain HTTP is allowed only for a loopback IP such as 127.0.0.1 or ::1)")
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 API redirects")
	}
	if req.Header.Get("Authorization") != "" {
		u := req.URL
		if err := validateBearerTransport(u); err != nil {
			return fmt.Errorf("refusing unsafe API redirect: %w", err)
		}
	}
	return nil
}

func defaultDataDir() (string, error) { return paths.DefaultDataDir() }

func apiErrorMessage(data []byte) string {
	var value struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(data, &value) == nil {
		if value.Message != "" {
			return value.Message
		}
		if len(value.Error) > 0 {
			var message string
			if json.Unmarshal(value.Error, &message) == nil && message != "" {
				return message
			}
			var detail struct {
				Message string `json:"message"`
				Code    string `json:"code"`
			}
			if json.Unmarshal(value.Error, &detail) == nil {
				if detail.Message != "" {
					return detail.Message
				}
				if detail.Code != "" {
					return detail.Code
				}
			}
		}
	}
	if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
		return trimmed
	}
	return "no error details returned"
}

type atomPage struct {
	Items      []domain.Atom `json:"items"`
	Count      int           `json:"count"`
	Total      int64         `json:"total"`
	Limit      int           `json:"limit"`
	Offset     int           `json:"offset"`
	NextOffset *int          `json:"next_offset"`
}

func (c *cli) fetchAtomPage(ctx context.Context, limit, offset int) (atomPage, error) {
	query := url.Values{}
	query.Set("limit", fmt.Sprint(limit))
	query.Set("offset", fmt.Sprint(offset))
	data, err := c.request(ctx, http.MethodGet, "/v1/atoms?"+query.Encode(), nil, true)
	if err != nil {
		return atomPage{}, err
	}
	var page atomPage
	if err := json.Unmarshal(data, &page); err != nil {
		return atomPage{}, fmt.Errorf("decode atom page: %w", err)
	}
	if page.Items == nil {
		page.Items = []domain.Atom{}
	}
	if page.Count != len(page.Items) || page.Total < 0 || page.Limit != limit || page.Offset != offset {
		return atomPage{}, errors.New("API returned inconsistent atom pagination metadata")
	}
	if page.NextOffset != nil {
		wantNext := offset + len(page.Items)
		if *page.NextOffset != wantNext || *page.NextOffset <= offset || int64(*page.NextOffset) >= page.Total {
			return atomPage{}, errors.New("API returned an invalid next_offset for atom page")
		}
	}
	return page, nil
}

func (c *cli) findAtomByName(ctx context.Context, name string) (*domain.Atom, error) {
	offset := 0
	for {
		page, err := c.fetchAtomPage(ctx, defaultAtomPageLimit, offset)
		if err != nil {
			return nil, err
		}
		for i := range page.Items {
			if name == page.Items[i].Metadata.Namespace+"/"+page.Items[i].Metadata.Name {
				return &page.Items[i], nil
			}
		}
		if page.NextOffset == nil {
			return nil, nil
		}
		offset = *page.NextOffset
	}
}

func (c *cli) listAllAtoms(ctx context.Context) ([]domain.Atom, int64, error) {
	var atoms []domain.Atom
	offset := 0
	var total int64
	first := true
	for {
		page, err := c.fetchAtomPage(ctx, defaultAtomPageLimit, offset)
		if err != nil {
			return nil, 0, err
		}
		if first {
			total = page.Total
			first = false
		} else if page.Total != total {
			return nil, 0, errors.New("atom collection changed while pages were being read; retry status")
		}
		atoms = append(atoms, page.Items...)
		if page.NextOffset == nil {
			if int64(len(atoms)) < total {
				return nil, 0, errors.New("API ended atom pagination before the reported total; retry status")
			}
			return atoms, total, nil
		}
		offset = *page.NextOffset
	}
}

func printJSON(w io.Writer, data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("decode API response: %w", err)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
