// Package kube wraps client-go with permission checks, bounded reads and
// redaction. Nothing in it ever reads a Secret.
package kube

import (
	"fmt"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// Client is a connection to one cluster.
type Client struct {
	API              kubernetes.Interface
	DefaultNamespace string
}

// Connect builds a client from a kubeconfig, or from the in-cluster service
// account when no kubeconfig exists. It does not contact the cluster.
func Connect(kubeconfig, contextName, userAgent string) (*Client, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = kubeconfig
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules,
		&clientcmd.ConfigOverrides{CurrentContext: contextName})
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load Kubernetes configuration: %w", err)
	}
	ns, _, err := loader.Namespace()
	if err != nil {
		return nil, fmt.Errorf("read default namespace: %w", err)
	}
	cfg.UserAgent = userAgent
	cfg.QPS, cfg.Burst = 50, 100
	api, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	return &Client{API: api, DefaultNamespace: ns}, nil
}
