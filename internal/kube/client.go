// Package kube wraps client-go with permission checks, bounded reads and
// redaction. Nothing in it ever reads a Secret.
package kube

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// inCluster names the only cluster when there is no kubeconfig.
const inCluster = "in-cluster"

// Client is a connection to one cluster.
type Client struct {
	Name             string
	DefaultNamespace string
	API              kubernetes.Interface
	Dynamic          dynamic.Interface
	REST             rest.Interface
	Mapper           meta.RESTMapper

	resetMapper func()
	resetMu     sync.Mutex
	lastReset   time.Time

	grantMu sync.Mutex
	grants  map[Permission]time.Time // when each remembered grant expires
}

// ClusterInfo describes a configured cluster without contacting it.
type ClusterInfo struct {
	Name             string `json:"name"`
	Default          bool   `json:"default"`
	Server           string `json:"server,omitempty"`
	DefaultNamespace string `json:"default_namespace"`
}

// Clusters holds the clusters the server may talk to. Connections are made
// on first use, so an unreachable cluster does not affect the others.
type Clusters struct {
	infos   []ClusterInfo
	def     string
	connect func(name string) (*Client, error)

	mu      sync.Mutex
	clients map[string]*Client
}

// Load reads the kubeconfig. With contextName set, the server is limited to
// that context; otherwise every context is available and the current one is
// the default. Without a kubeconfig it uses the in-cluster service account.
func Load(kubeconfig, contextName, userAgent string) (*Clusters, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = kubeconfig
	raw, err := rules.Load()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	cs := &Clusters{clients: map[string]*Client{}}
	cs.connect = func(name string) (*Client, error) {
		if name == inCluster && raw.Contexts[name] == nil {
			name = ""
		}
		return connect(rules, name, userAgent)
	}
	switch {
	case contextName != "":
		if raw.Contexts[contextName] == nil {
			return nil, fmt.Errorf("context %q is not in the kubeconfig; it has: %s", contextName, strings.Join(slices.Sorted(maps.Keys(raw.Contexts)), ", "))
		}
		cs.def = contextName
		cs.infos = []ClusterInfo{describeContext(raw, contextName, true)}
	case len(raw.Contexts) == 0:
		cs.def = inCluster
		cs.infos = []ClusterInfo{{Name: inCluster, Default: true}}
	default:
		if raw.Contexts[raw.CurrentContext] != nil {
			cs.def = raw.CurrentContext
		}
		for _, name := range slices.Sorted(maps.Keys(raw.Contexts)) {
			cs.infos = append(cs.infos, describeContext(raw, name, name == cs.def))
		}
	}
	// Report an unusable default at startup rather than on the first call.
	if cs.def != "" {
		c, err := cs.Get("")
		if err != nil {
			return nil, err
		}
		for i := range cs.infos {
			if cs.infos[i].Default {
				cs.infos[i].DefaultNamespace = c.DefaultNamespace
			}
		}
	}
	return cs, nil
}

func describeContext(raw *clientcmdapi.Config, name string, def bool) ClusterInfo {
	info := ClusterInfo{Name: name, Default: def, DefaultNamespace: "default"}
	c := raw.Contexts[name]
	if c.Namespace != "" {
		info.DefaultNamespace = c.Namespace
	}
	if cl := raw.Clusters[c.Cluster]; cl != nil {
		info.Server = Redact(cl.Server)
	}
	return info
}

// NewClusters wraps existing clients; the first one is the default.
func NewClusters(clients ...*Client) *Clusters {
	cs := &Clusters{clients: map[string]*Client{}, def: clients[0].Name}
	cs.connect = func(name string) (*Client, error) { return nil, fmt.Errorf("no connection for %q", name) }
	for i, c := range clients {
		cs.infos = append(cs.infos, ClusterInfo{Name: c.Name, Default: i == 0, DefaultNamespace: c.DefaultNamespace})
		cs.clients[c.Name] = c
	}
	return cs
}

// List returns every available cluster.
func (cs *Clusters) List() []ClusterInfo { return cs.infos }

// Default is the name of the default cluster, or "" if there is none.
func (cs *Clusters) Default() string { return cs.def }

// Has reports whether name is an available cluster.
func (cs *Clusters) Has(name string) bool {
	return slices.ContainsFunc(cs.infos, func(i ClusterInfo) bool { return i.Name == name })
}

// Get returns the client for a cluster; "" means the default one.
func (cs *Clusters) Get(name string) (*Client, error) {
	if name == "" {
		name = cs.def
	}
	if name == "" || !cs.Has(name) {
		names := make([]string, len(cs.infos))
		for i, c := range cs.infos {
			names[i] = c.Name
		}
		msg := fmt.Sprintf("unknown cluster %q", name)
		if name == "" {
			msg = "the kubeconfig has no current context, so cluster is required"
		}
		return nil, NewError(CodeInvalidInput, msg, "Available clusters: "+strings.Join(names, ", "))
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if c := cs.clients[name]; c != nil {
		return c, nil
	}
	c, err := cs.connect(name)
	if err != nil {
		return nil, err
	}
	c.Name = name
	cs.clients[name] = c
	return c, nil
}

// connect builds a client without contacting the cluster.
func connect(rules *clientcmd.ClientConfigLoadingRules, contextName, userAgent string) (*Client, error) {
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
	// One call reads many things at once. The API server has its own fairness
	// limits, so these only need to stop runaway loops.
	cfg.QPS, cfg.Burst = 100, 200
	// Deprecation warnings would otherwise be printed for every call.
	cfg.WarningHandler = rest.NoWarnings{}
	return NewClient(cfg, ns)
}

// NewClient builds a client from a REST configuration.
func NewClient(cfg *rest.Config, defaultNamespace string) (*Client, error) {
	// Built-in types travel as protobuf, which is smaller and faster to parse.
	typed := rest.CopyConfig(cfg)
	typed.ContentType = "application/vnd.kubernetes.protobuf"
	typed.AcceptContentTypes = "application/vnd.kubernetes.protobuf,application/json"
	api, err := kubernetes.NewForConfig(typed)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create dynamic client: %w", err)
	}
	cached := memory.NewMemCacheClient(api.Discovery())
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(cached)
	return &Client{
		DefaultNamespace: defaultNamespace, API: api, Dynamic: dyn, REST: api.CoreV1().RESTClient(),
		Mapper:      restmapper.NewShortcutExpander(mapper, cached, nil),
		resetMapper: mapper.Reset,
	}, nil
}
