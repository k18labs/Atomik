// atomikd runs the local Atomik management API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/k18labs/atomik/internal/api"
	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/controller"
	"github.com/k18labs/atomik/internal/paths"
	"github.com/k18labs/atomik/internal/runtime/native"
	"github.com/k18labs/atomik/internal/state"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("atomikd stopped", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Printf("atomikd %s\n", version)
		return nil
	}
	mode := "standalone"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode, args = args[0], args[1:]
	}
	if mode != "standalone" && mode != "server" {
		return fmt.Errorf("mode %q is not available; supported modes: standalone, server", mode)
	}
	flags := flag.NewFlagSet("atomikd "+mode, flag.ContinueOnError)
	dataDirDefault, err := defaultDataDir()
	if err != nil {
		return err
	}
	dataDir := flags.String("data-dir", dataDirDefault, "private directory for local state and credentials")
	listen := flags.String("listen", "127.0.0.1:7681", "local management API address (loopback only)")
	logLimit := flags.Int("log-limit-bytes", native.DefaultLogLimitBytes, "maximum in-memory stdout and stderr tail bytes per process stream (1-65536)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if err := validateLogLimit(*logLimit); err != nil {
		return err
	}
	if !isLoopbackAddress(*listen) {
		return errors.New("the local server only accepts loopback addresses; remote operation requires authenticated TLS agent mode, which is not available yet")
	}
	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(*dataDir, 0700); err != nil && runtimeIsUnix() {
		return fmt.Errorf("secure data directory: %w", err)
	}
	credentials, err := auth.Open(filepath.Join(*dataDir, "credentials.json"))
	if err != nil {
		return err
	}
	if len(credentials.List()) == 0 {
		return errors.New("no local operator credential exists; run `atomik init` first")
	}
	store, err := state.Open(filepath.Join(*dataDir, "atomik.db"))
	if err != nil {
		return err
	}
	defer store.Close()

	nativeRuntime := native.New(
		native.WithLogLimit(*logLimit),
		native.WithCgroupRoot(os.Getenv("ATOMIK_CGROUP_ROOT")),
		native.WithRecoveryFile(filepath.Join(*dataDir, "processes.json")),
	)
	reconciler := controller.New(store, nativeRuntime)

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		_ = nativeRuntime.Close()
		return fmt.Errorf("listen on local API: %w", err)
	}
	defer listener.Close()
	server := &http.Server{
		Addr:              listener.Addr().String(),
		Handler:           api.New(store, credentials, reconciler).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	controllerDone := make(chan error, 1)
	go func() { controllerDone <- reconciler.Run(ctx) }()
	errCh := make(chan error, 1)
	go func() {
		slog.Info("local API listening", "address", listener.Addr().String(), "mode", mode)
		errCh <- server.Serve(listener)
	}()
	select {
	case err := <-errCh:
		stop()
		controllerErr := <-controllerDone
		runtimeErr := nativeRuntime.Close()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		} else if err != nil {
			err = fmt.Errorf("serve local API: %w", err)
		}
		return errors.Join(err, controllerErr, runtimeErr)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		shutdownErr := server.Shutdown(shutdownCtx)
		cancel()
		stop()
		controllerErr := <-controllerDone
		runtimeErr := nativeRuntime.Close()
		if shutdownErr != nil {
			shutdownErr = fmt.Errorf("graceful API shutdown: %w", shutdownErr)
		}
		serveErr := <-errCh
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		} else if serveErr != nil {
			serveErr = fmt.Errorf("serve local API: %w", serveErr)
		}
		return errors.Join(shutdownErr, serveErr, controllerErr, runtimeErr)
	}
}

func defaultDataDir() (string, error) {
	return paths.DefaultDataDir()
}

func isLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runtimeIsUnix() bool { return os.PathSeparator == '/' }

func validateLogLimit(bytes int) error {
	if bytes < 1 || bytes > native.MaxLogLimitBytes {
		return fmt.Errorf("log-limit-bytes must be between 1 and %d", native.MaxLogLimitBytes)
	}
	return nil
}
