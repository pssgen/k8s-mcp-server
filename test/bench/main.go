// Command bench measures the real server: startup, and for each tool its
// response time, API calls, bytes read from the API and bytes returned. It
// puts a counting proxy in front of a kind cluster that the end-to-end tests
// have prepared, and can delay each call like a remote cluster would.
//
//	go run ./test/bench -kubeconfig e2e.kubeconfig -server bin/k8s-mcp-server -delay 40ms
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type counter struct {
	mu    sync.Mutex
	calls int
	bytes int64
	paths map[string]int
}

func (c *counter) reset() (calls int, bytes int64, paths map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls, bytes, paths = c.calls, c.bytes, c.paths
	c.calls, c.bytes, c.paths = 0, 0, map[string]int{}
	return calls, bytes, paths
}

type countingBody struct {
	io.ReadCloser
	c *counter
}

func (b countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.c.mu.Lock()
	b.c.bytes += int64(n)
	b.c.mu.Unlock()
	return n, err
}

func main() {
	kubeconfig := flag.String("kubeconfig", "", "admin kubeconfig of a kind cluster")
	server := flag.String("server", "", "server binary")
	delay := flag.Duration("delay", 0, "added to every API call")
	runs := flag.Int("runs", 5, "timed runs per tool")
	verbose := flag.Bool("v", false, "list the API calls of each tool")
	flag.Parse()
	raw, err := clientcmd.LoadFromFile(*kubeconfig)
	check(err)
	if !strings.HasPrefix(raw.CurrentContext, "kind-") {
		log.Fatalf("refusing to run: %q is not a kind cluster", raw.CurrentContext)
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	check(err)
	transport, err := rest.TransportFor(cfg)
	check(err)
	target, err := url.Parse(cfg.Host)
	check(err)
	count := &counter{paths: map[string]int{}}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	proxy.ModifyResponse = func(r *http.Response) error { r.Body = countingBody{r.Body, count}; return nil }
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.mu.Lock()
		count.calls++
		count.paths[r.Method+" "+r.URL.Path]++
		count.mu.Unlock()
		time.Sleep(*delay)
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()

	dir, err := os.MkdirTemp("", "bench")
	check(err)
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "config")
	check(os.WriteFile(path, fmt.Appendf(nil, `{"apiVersion":"v1","kind":"Config","current-context":"b","clusters":[{"name":"b","cluster":{"server":%q}}],"contexts":[{"name":"b","context":{"cluster":"b","namespace":"mcp-e2e"}}]}`, front.URL), 0o600))

	ctx := context.Background()
	connect := func() *mcp.ClientSession {
		c, err := mcp.NewClient(&mcp.Implementation{Name: "bench"}, nil).Connect(ctx, &mcp.CommandTransport{Command: exec.Command(*server, "--kubeconfig", path)}, nil)
		check(err)
		return c
	}
	var starts []time.Duration
	for range *runs {
		t := time.Now()
		c := connect()
		starts = append(starts, time.Since(t))
		c.Close()
	}
	fmt.Printf("startup to first answer: %s (median of %d), %s delay per API call\n\n", median(starts), *runs, *delay)

	c := connect()
	defer c.Close()
	call := func(tool string, args map[string]any) (string, time.Duration) {
		t := time.Now()
		r, err := c.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		check(err)
		d := time.Since(t)
		text := r.Content[0].(*mcp.TextContent).Text
		if r.IsError {
			log.Fatalf("%s %v: %s", tool, args, text)
		}
		return text, d
	}
	podOf := func(app string) string {
		text, _ := call("list_pods", map[string]any{"label_selector": "app=" + app})
		var out struct{ Pods []struct{ Name string } }
		check(json.Unmarshal([]byte(text), &out))
		return out.Pods[0].Name
	}
	crash := podOf("crash")
	fmt.Printf("%-34s %8s %8s %6s %9s %9s\n", "tool", "first", "median", "calls", "API KiB", "reply KiB")
	for _, x := range []struct {
		label, tool string
		args        map[string]any
	}{
		{"cluster_overview", "cluster_overview", nil},
		{"diagnose_workload crash", "diagnose_workload", map[string]any{"name": "crash"}},
		{"diagnose_workload healthy", "diagnose_workload", map[string]any{"name": "healthy"}},
		{"diagnose_service crash", "diagnose_service", map[string]any{"name": "crash"}},
		{"diagnose_service good", "diagnose_service", map[string]any{"name": "good"}},
		{"what_changed namespace", "what_changed", nil},
		{"what_changed crash", "what_changed", map[string]any{"name": "crash"}},
		{"diagnose_pod_failure crash", "diagnose_pod_failure", map[string]any{"pod": crash}},
		{"diagnose_pod_failure unbound", "diagnose_pod_failure", map[string]any{"pod": "unbound"}},
		{"list_pods", "list_pods", nil},
		{"list_pods all", "list_pods", map[string]any{"all_namespaces": true}},
		{"get_pod_logs", "get_pod_logs", map[string]any{"pod": podOf("healthy")}},
		{"describe_workload", "describe_workload", map[string]any{"name": "healthy"}},
		{"inspect_node", "inspect_node", map[string]any{"name": strings.TrimPrefix(raw.CurrentContext, "kind-") + "-control-plane"}},
		{"inspect_events", "inspect_events", nil},
		{"resource_usage", "resource_usage", nil},
		{"list_resources services", "list_resources", map[string]any{"kind": "services"}},
		{"get_resource configmap", "get_resource", map[string]any{"kind": "configmap", "name": "settings"}},
		{"check_permissions", "check_permissions", nil},
	} {
		count.reset()
		_, first := call(x.tool, x.args)
		count.reset()
		var times []time.Duration
		text := ""
		for range *runs {
			var d time.Duration
			text, d = call(x.tool, x.args)
			times = append(times, d)
		}
		calls, bytes, paths := count.reset()
		fmt.Printf("%-34s %8s %8s %6d %9.1f %9.1f\n", x.label, round(first), median(times), calls / *runs, float64(bytes)/float64(*runs)/1024, float64(len(text))/1024)
		if *verbose {
			for p, n := range paths {
				fmt.Printf("    %5.1f  %s\n", float64(n)/float64(*runs), p)
			}
		}
	}
}

func median(d []time.Duration) time.Duration {
	slices.Sort(d)
	return round(d[len(d)/2])
}

func round(d time.Duration) time.Duration { return d.Round(time.Millisecond) }

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
