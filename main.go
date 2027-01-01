// Command k8s-mcp-server gives AI agents safe access to a Kubernetes cluster
// over the Model Context Protocol, using stdio.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pssgen/k8s-mcp-server/internal/config"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
	"github.com/pssgen/k8s-mcp-server/internal/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	err := run(os.Args[1:])
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "k8s-mcp-server:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Parse(args, os.Stderr)
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		fmt.Println(version)
		return nil
	}
	clusters, err := kube.Load(cfg.Kubeconfig, cfg.Context, "k8s-mcp-server/"+version)
	if err != nil {
		return err
	}
	if err := cfg.CheckClusters(clusters.Has); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Stdout belongs to the protocol, so every log line goes to stderr.
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	log.Info("starting", "version", version, "remediation", cfg.EnableRemediation, "remediation_namespaces", cfg.RemediationNamespaces)
	err = server.New(clusters, cfg, version, log).Run(ctx, &mcp.StdioTransport{})
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
