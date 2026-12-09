// Command atomik-etcd-recovery manages the Etcd execution fence used during
// operator-led restores. It does not start Atomik or configure HA mode.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/state"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "atomik-etcd-recovery:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("use 'fence' or 'acknowledge'")
	}
	command := args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	var endpoints, caPath, certPath, keyPath string
	fs.StringVar(&endpoints, "endpoints", "", "comma-separated https Etcd endpoints")
	fs.StringVar(&caPath, "tls-ca", "", "Etcd CA certificate PEM")
	fs.StringVar(&certPath, "tls-cert", "", "operator client certificate PEM")
	fs.StringVar(&keyPath, "tls-key", "", "operator client private key PEM")
	var recoveryID, sourceID, restoredID, snapshot string
	var credentialsRotated, workloadsReconciled bool
	if command == "fence" {
		fs.StringVar(&recoveryID, "recovery-id", "", "unique recovery identifier")
		fs.StringVar(&sourceID, "source-cluster-id", "", "optional source cluster ID in lowercase hexadecimal, checked against imported state")
		fs.StringVar(&restoredID, "restored-cluster-id", "", "optional restored cluster ID in lowercase hexadecimal, checked against Etcd")
		fs.StringVar(&snapshot, "snapshot", "", "snapshot file used for restore")
	} else if command == "acknowledge" {
		fs.StringVar(&recoveryID, "recovery-id", "", "exact active recovery identifier")
		fs.BoolVar(&credentialsRotated, "credentials-rotated", false, "confirm old node credentials were rotated/revoked")
		fs.BoolVar(&workloadsReconciled, "workloads-reconciled", false, "confirm old workloads were stopped or reconciled")
	} else {
		return fmt.Errorf("unknown command %q", command)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(endpoints) == "" || caPath == "" || certPath == "" || keyPath == "" {
		return fmt.Errorf("Etcd endpoints and all TLS file paths are required")
	}
	if command == "fence" {
		if recoveryID == "" || snapshot == "" {
			return fmt.Errorf("fence requires a recovery ID and snapshot path")
		}
		if (sourceID == "") != (restoredID == "") {
			return fmt.Errorf("source and restored cluster IDs must both be supplied or both omitted")
		}
		if sourceID != "" && sourceID == restoredID {
			return fmt.Errorf("restored Etcd cluster identity must differ from the source identity")
		}
	} else if recoveryID == "" || !credentialsRotated || !workloadsReconciled {
		return fmt.Errorf("acknowledge requires recovery ID plus both explicit safety confirmations")
	}
	store, err := openStore(endpoints, caPath, certPath, keyPath)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if command == "fence" {
		digest, err := digestFile(snapshot)
		if err != nil {
			return err
		}
		if err := installAndVerifyFence(ctx, store, state.EtcdRecoveryFence{RecoveryID: recoveryID, SourceClusterID: sourceID, RestoredClusterID: restoredID, SnapshotDigest: digest, CreatedAt: time.Now().UTC()}); err != nil {
			return err
		}
		fmt.Printf("Recovery fence %s is active on restored cluster %s. Keep Atomik stopped until credentials are rotated and old workloads reconciled.\n", recoveryID, store.ClusterIDHex())
		return nil
	}
	if err := store.AcknowledgeEtcdRecovery(ctx, recoveryID, credentialsRotated, workloadsReconciled); err != nil {
		return err
	}
	fmt.Printf("Recovery fence %s cleared after both operator confirmations.\n", recoveryID)
	return nil
}

type recoveryFenceInstaller interface {
	InstallEtcdRecoveryFence(context.Context, state.EtcdRecoveryFence) error
	VerifyEtcdRecoveryFence(context.Context, string) error
}

func installAndVerifyFence(ctx context.Context, store recoveryFenceInstaller, fence state.EtcdRecoveryFence) error {
	if err := store.InstallEtcdRecoveryFence(ctx, fence); err != nil {
		return err
	}
	if err := store.VerifyEtcdRecoveryFence(ctx, fence.RecoveryID); err != nil {
		return fmt.Errorf("recovery fence installation could not be verified: %w", err)
	}
	return nil
}

func openStore(endpoints, caPath, certPath, keyPath string) (*state.EtcdStore, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("Etcd CA file contains no valid certificates")
	}
	clientCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return state.OpenEtcd(context.Background(), state.EtcdOptions{Endpoints: strings.Split(endpoints, ","), TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, DialTimeout: 5 * time.Second, MaxTxnOps: 32, MaxTxnBytes: 64 << 10})
}

func digestFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read snapshot: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("hash snapshot: %w", err)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}
