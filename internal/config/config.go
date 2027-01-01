// Package config parses and validates command-line options.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
)

// ProtectedNamespace can never be a remediation target.
const ProtectedNamespace = "kube-system"

// Config holds the server's validated options.
type Config struct {
	Kubeconfig            string
	Context               string
	EnableRemediation     bool
	RemediationNamespaces []string
	MaxReplicas           int
	RequestTimeout        time.Duration
	ShowVersion           bool
}

const usage = `k8s-mcp-server lets MCP clients inspect and diagnose a Kubernetes cluster.

Usage: k8s-mcp-server [flags]

No flags are needed: it uses your current kubeconfig context, read-only.

Common:
  --context NAME                  kubeconfig context to use
  --version                       print the version and exit

Allow changes (off by default):
  --enable-remediation            expose the tools that can change the cluster
  --remediation-namespaces A,B    namespaces they may touch (required)
  --max-replicas N                highest count to scale up to (default 50)

Advanced:
  --kubeconfig PATH               default: $KUBECONFIG, ~/.kube/config, then in-cluster
  --request-timeout DURATION      time limit for one tool call (default 30s)

Docs: https://github.com/pssgen/k8s-mcp-server
`

// Parse reads args (without the program name). Usage and errors go to out,
// which must not be stdout: stdout carries the MCP protocol.
func Parse(args []string, out io.Writer) (Config, error) {
	var c Config
	var namespaces string
	fs := flag.NewFlagSet("k8s-mcp-server", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&c.Kubeconfig, "kubeconfig", "", "")
	fs.StringVar(&c.Context, "context", "", "")
	fs.BoolVar(&c.EnableRemediation, "enable-remediation", false, "")
	fs.StringVar(&namespaces, "remediation-namespaces", "", "")
	fs.IntVar(&c.MaxReplicas, "max-replicas", 50, "")
	fs.DurationVar(&c.RequestTimeout, "request-timeout", 30*time.Second, "")
	fs.BoolVar(&c.ShowVersion, "version", false, "")
	fs.Usage = func() { fmt.Fprint(out, usage) }
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, ns := range strings.Split(namespaces, ",") {
		if ns = strings.TrimSpace(ns); ns != "" && !slices.Contains(c.RemediationNamespaces, ns) {
			c.RemediationNamespaces = append(c.RemediationNamespaces, ns)
		}
	}
	return c, c.validate()
}

func (c Config) validate() error {
	if c.RequestTimeout <= 0 {
		return errors.New("--request-timeout must be positive")
	}
	if c.MaxReplicas < 1 || c.MaxReplicas > math.MaxInt32 {
		return errors.New("--max-replicas must be a positive 32-bit number")
	}
	if c.EnableRemediation && len(c.RemediationNamespaces) == 0 {
		return errors.New("--enable-remediation requires --remediation-namespaces")
	}
	if !c.EnableRemediation && len(c.RemediationNamespaces) > 0 {
		return errors.New("--remediation-namespaces has no effect without --enable-remediation")
	}
	for _, ns := range c.RemediationNamespaces {
		if ns == ProtectedNamespace {
			return fmt.Errorf("%s can never be a remediation namespace", ProtectedNamespace)
		}
		if strings.ContainsAny(ns, "*? /") {
			return fmt.Errorf("remediation namespace %q: wildcards are not supported, list each namespace by name", ns)
		}
	}
	return nil
}
