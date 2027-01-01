//go:build e2e

// Package e2e drives the real binary over stdio against a kind cluster.
// Run it with K8S_MCP_E2E_KUBECONFIG pointing at an admin kubeconfig.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const ns = "mcp-e2e"

const metricsServer = "https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.2/components.yaml"

var (
	admin  string // admin kubeconfig, used only to prepare the cluster
	scoped string // kubeconfig of the server's service account
	binary string
)

func TestMain(m *testing.M) { os.Exit(setup(m)) }

func setup(m *testing.M) int {
	fail := func(what string, err error) int {
		println(what+":", err.Error())
		return 1
	}
	admin = os.Getenv("K8S_MCP_E2E_KUBECONFIG")
	raw, err := clientcmd.LoadFromFile(admin)
	if err != nil {
		return fail("K8S_MCP_E2E_KUBECONFIG", err)
	}
	// Never run against a real cluster by accident.
	if !strings.HasPrefix(raw.CurrentContext, "kind-") {
		println("refusing to run: current context is not a kind cluster:", raw.CurrentContext)
		return 1
	}
	dir, err := os.MkdirTemp("", "k8s-mcp-e2e")
	if err != nil {
		return fail("temp dir", err)
	}
	defer os.RemoveAll(dir)
	binary = filepath.Join(dir, "k8s-mcp-server")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", binary, "../..").CombinedOutput(); err != nil {
		return fail("build: "+string(out), err)
	}
	for _, args := range [][]string{
		{"apply", "-f", "../../deploy/rbac-readonly.yaml", "-f", "testdata/broken.yaml", "-f", "testdata/paths.yaml", "-f", "testdata/crd.yaml", "-f", metricsServer},
		{"wait", "--for=condition=Established", "crd/widgets.e2e.example.com", "--timeout=30s"},
		{"apply", "-f", "testdata/widget.yaml"},
		// kind's kubelets use self-signed certificates.
		{"patch", "deploy/metrics-server", "-n", "kube-system", "--type=json", "-p",
			`[{"op":"replace","path":"/spec/template/spec/containers/0/args","value":["--cert-dir=/tmp","--secure-port=10250","--kubelet-insecure-tls","--kubelet-preferred-address-types=InternalIP","--metric-resolution=15s"]}]`},
		// TestReadOnlyIdentity needs the remediation role to be absent.
		{"delete", "rolebinding,role", "k8s-mcp-server-remediation", "-n", ns, "--ignore-not-found"},
		{"delete", "clusterrolebinding,clusterrole", "k8s-mcp-server-nodes", "--ignore-not-found"},
	} {
		if out, err := kubectl(args...); err != nil {
			return fail(out, err)
		}
	}
	token, err := kubectl("create", "token", "k8s-mcp-server", "-n", "k8s-mcp", "--duration=1h")
	if err != nil {
		return fail(token, err)
	}
	c := raw.Contexts[raw.CurrentContext]
	sa := clientcmdapi.NewConfig()
	sa.Clusters["kind"] = raw.Clusters[c.Cluster]
	sa.AuthInfos["sa"] = &clientcmdapi.AuthInfo{Token: strings.TrimSpace(token)}
	sa.Contexts["sa"] = &clientcmdapi.Context{Cluster: "kind", AuthInfo: "sa", Namespace: ns}
	sa.CurrentContext = "sa"
	// A second context, to the same cluster, for the multi-cluster tests.
	sa.Contexts["other/sa"] = &clientcmdapi.Context{Cluster: "kind", AuthInfo: "sa", Namespace: "kube-system"}
	scoped = filepath.Join(dir, "sa.kubeconfig")
	if err := clientcmd.WriteToFile(*sa, scoped); err != nil {
		return fail("write kubeconfig", err)
	}
	return m.Run()
}

func kubectl(args ...string) (string, error) {
	out, err := exec.Command("kubectl", append([]string{"--kubeconfig", admin}, args...)...).CombinedOutput()
	return string(out), err
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *safeBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func start(t *testing.T, args ...string) (*mcp.ClientSession, *safeBuffer) {
	t.Helper()
	return startAs(t, nil, args...)
}

func startAs(t *testing.T, client *mcp.ClientOptions, args ...string) (*mcp.ClientSession, *safeBuffer) {
	t.Helper()
	cmd := exec.Command(binary, append([]string{"--kubeconfig", scoped}, args...)...)
	stderr := &safeBuffer{}
	cmd.Stderr = stderr
	c, err := mcp.NewClient(&mcp.Implementation{Name: "e2e"}, client).Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect: %v\n%s", err, stderr)
	}
	t.Cleanup(func() { c.Close() })
	return c, stderr
}

func call(t *testing.T, c *mcp.ClientSession, tool string, args map[string]any) (out map[string]any, text string, isErr bool) {
	t.Helper()
	r, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	text = r.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, "hunter2") {
		t.Errorf("%s leaks a credential: %s", tool, text)
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: not JSON: %s", tool, text)
	}
	return out, text, r.IsError
}

// eventually retries check until it returns "" or time runs out.
func eventually(t *testing.T, limit time.Duration, check func() string) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		problem := check()
		if problem == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(problem)
		}
		time.Sleep(time.Second)
	}
}

func podNamed(t *testing.T, c *mcp.ClientSession, app string) string {
	t.Helper()
	name := ""
	eventually(t, time.Minute, func() string {
		out, text, _ := call(t, c, "list_pods", map[string]any{"label_selector": "app=" + app})
		for _, p := range out["pods"].([]any) {
			if p := p.(map[string]any); p["status"] != "Terminating" && p["status"] != "Pending" && p["status"] != "ContainerCreating" {
				name = p["name"].(string)
				return ""
			}
		}
		return "no started pod for " + app + ": " + text
	})
	return name
}

func TestReadOnlyIdentity(t *testing.T) {
	cfg, err := clientcmd.BuildConfigFromFlags("", scoped)
	if err != nil {
		t.Fatal(err)
	}
	api := kubernetes.NewForConfigOrDie(cfg)
	ctx := context.Background()
	dry := []string{metav1.DryRunAll}
	_, secretErr := api.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{})
	_, patchErr := api.AppsV1().Deployments(ns).Patch(ctx, "healthy", "application/merge-patch+json", []byte(`{}`), metav1.PatchOptions{DryRun: dry})
	for what, err := range map[string]error{
		"list secrets":     secretErr,
		"patch deployment": patchErr,
		"delete pod":       api.CoreV1().Pods(ns).Delete(ctx, "oom", metav1.DeleteOptions{DryRun: dry}),
	} {
		if !apierrors.IsForbidden(err) {
			t.Errorf("%s: want forbidden, got %v", what, err)
		}
	}

	c, _ := start(t)
	tools, err := c.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range tools.Tools {
		if !x.Annotations.ReadOnlyHint {
			t.Errorf("default mode exposes %s", x.Name)
		}
	}
	// Remediation switched on, but RBAC still says no.
	c, _ = start(t, "--enable-remediation", "--remediation-namespaces="+ns)
	if _, text, isErr := call(t, c, "restart_workload", map[string]any{"namespace": ns, "name": "healthy"}); !isErr || !strings.Contains(text, `"verb":"patch"`) {
		t.Errorf("restart without RBAC: %s", text)
	}
}

func TestReadTools(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	pod := podNamed(t, c, "healthy")
	for _, tt := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"list_pods", map[string]any{"all_namespaces": true}, `"namespace":"kube-system"`},
		{"list_pods", map[string]any{"problems_only": true}, `"healthy":false`},
		{"get_pod_logs", map[string]any{"pod": pod}, "password=[REDACTED]"},
		{"describe_workload", map[string]any{"name": "healthy"}, "API_TOKEN=[REDACTED]"},
		{"describe_workload", map[string]any{"kind": "StatefulSet", "name": "db"}, `"revisions":[{`},
		{"describe_workload", map[string]any{"kind": "DaemonSet", "name": "agent"}, `"revisions":[{`},
		{"describe_workload", map[string]any{"kind": "CronJob", "name": "nightly"}, `"schedule":"0 3 * * *"`},
		{"list_resources", map[string]any{"kind": "nodes"}, `"columns":["Name","Status"`},
		{"list_resources", map[string]any{"kind": "deploy", "all_namespaces": true}, `["kube-system","coredns"`},
		{"list_resources", map[string]any{"kind": "widgets.e2e.example.com"}, `["one","teal"]`},
		{"get_resource", map[string]any{"kind": "wd", "name": "one"}, `"apiToken":"[REDACTED]"`},
		{"get_resource", map[string]any{"kind": "ConfigMap", "name": "settings"}, `"mode":"fast"`},
		{"list_clusters", nil, `"name":"other/sa"`},
		{"list_pods", map[string]any{"cluster": "other/sa"}, `"scope":"kube-system"`},
		{"inspect_events", map[string]any{"warnings_only": true}, `"type":"Warning"`},
		{"check_permissions", nil, "system:serviceaccount:k8s-mcp:k8s-mcp-server"},
	} {
		out, text, isErr := call(t, c, tt.tool, tt.args)
		if isErr || !strings.Contains(text, tt.want) || out["gaps"] != nil {
			t.Errorf("%s %v: want %s without gaps, got %s", tt.tool, tt.args, tt.want, text)
		}
	}
	for tool, args := range map[string]map[string]any{"list_resources": {"kind": "secrets"}, "get_resource": {"kind": "secrets", "name": "creds"}} {
		if _, text, isErr := call(t, c, tool, args); !isErr || !strings.Contains(text, "refused_by_policy") {
			t.Errorf("%s served a Secret: %s", tool, text)
		}
	}
	if _, text, isErr := call(t, c, "get_pod_logs", map[string]any{"pod": "gone"}); !isErr || !strings.Contains(text, `"code":"not_found"`) {
		t.Errorf("missing pod: %s", text)
	}
}

func TestDiagnoseBrokenPods(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	for pod, cause := range map[string]string{
		"crash": "CrashLoopBackOff", "oom": "OOMKilled", "bad-image": "ImagePullError", "bad-command": "ContainerStartError",
		"too-big": "Unschedulable", "no-secret": "MissingConfigOrSecret", "no-config-volume": "MissingConfigOrSecret",
		"unbound": "UnboundVolume", "not-ready": "ReadinessProbeFailing", "not-live": "LivenessProbeFailing",
		"no-gpu": "Unschedulable",
	} {
		t.Run(pod, func(t *testing.T) {
			t.Parallel()
			name := pod
			if pod == "crash" {
				name = podNamed(t, c, "crash")
			}
			eventually(t, 90*time.Second, func() string {
				out, text, isErr := call(t, c, "diagnose_pod_failure", map[string]any{"pod": name})
				f, _ := out["findings"].([]any)
				if isErr || len(f) == 0 || f[0].(map[string]any)["cause"] != cause || out["gaps"] != nil {
					return "want " + cause + " first, got " + text
				}
				if pod == "no-gpu" && !strings.Contains(text, "not enough free nvidia.com/gpu") {
					return "the GPU shortage is not named: " + text
				}
				if pod == "crash" && !(strings.Contains(text, "cannot reach database") && strings.Contains(text, `"workload":"Deployment/crash"`)) {
					return "crash evidence lacks the log or the workload: " + text
				}
				return ""
			})
		})
	}
}

// topCause waits until a diagnosis ranks cause first and its output contains
// text. An empty cause means no findings.
func topCause(t *testing.T, c *mcp.ClientSession, tool string, args map[string]any, cause, contains string) {
	t.Helper()
	eventually(t, 90*time.Second, func() string {
		out, text, isErr := call(t, c, tool, args)
		if strings.Contains(text, `"code":"invalid_input"`) || strings.Contains(text, `"code":"internal_error"`) {
			t.Fatalf("%s %v: %s", tool, args, text) // waiting cannot help
		}
		f, _ := out["findings"].([]any)
		if isErr || out["gaps"] != nil || !strings.Contains(text, contains) || cause == "" && len(f) != 0 ||
			cause != "" && (len(f) == 0 || f[0].(map[string]any)["cause"] != cause) {
			return fmt.Sprintf("%s %v: want %q first with %q and no gaps, got %s", tool, args, cause, contains, text)
		}
		return ""
	})
}

func TestDiagnoseWorkloads(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	for _, tt := range []struct{ kind, namespace, name, cause, contains string }{
		{"Deployment", ns, "healthy", "", `"healthy":true`},
		{"DaemonSet", ns, "agent", "", `"healthy":true`},
		{"CronJob", ns, "nightly", "", `"healthy":true`},
		{"Deployment", ns, "crash", "CrashLoopBackOff", `"affected_pods":1`},
		{"Job", ns, "failed-job", "ContainerFailed", `"cause":"JobFailed"`},
		{"Deployment", "mcp-e2e-limits", "greedy", "QuotaExceeded", "small"},
		{"Deployment", "mcp-e2e-strict", "rootful", "PodSecurityViolation", "runAsNonRoot"},
		{"Deployment", ns, "always-full", "DisruptionBudgetBlocksDrain", `"healthy":true`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			topCause(t, c, "diagnose_workload", map[string]any{"kind": tt.kind, "namespace": tt.namespace, "name": tt.name}, tt.cause, tt.contains)
		})
	}
	t.Run("dns in the log", func(t *testing.T) {
		t.Parallel()
		topCause(t, c, "diagnose_pod_failure", map[string]any{"pod": "bad-dns"}, "CrashLoopBackOff", "DNS lookup of nope.invalid")
	})
}

func TestDiagnoseServices(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	for _, tt := range []struct{ kind, name, cause, contains string }{
		{"Service", "healthy-typo", "SelectorMatchesNoPods", "app=healthy"},
		{"Service", "bad-port", "TargetPortMissing", "named \\\"web\\\""},
		{"Service", "crash", "CrashLoopBackOff", "NoReadyPods"},
		{"Service", "db", "BlockedByNetworkPolicy", "deny-db"},
		{"Service", "good", "IngressClassMissing", "endpoints are ready"},
		{"Ingress", "front", "IngressClassMissing", "absent"},
		{"Ingress", "lost", "BackendServiceMissing", "gone"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			topCause(t, c, "diagnose_service", map[string]any{"kind": tt.kind, "name": tt.name}, tt.cause, tt.contains)
		})
	}
	t.Run("coredns", func(t *testing.T) {
		t.Parallel()
		topCause(t, c, "diagnose_service", map[string]any{"namespace": "kube-system", "name": "kube-dns"}, "", "looks intact")
	})
}

func TestWhatChanged(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	run := func(args ...string) {
		t.Helper()
		if out, err := kubectl(args...); err != nil {
			t.Fatal(out)
		}
	}
	run("delete", "deploy", "changing", "-n", ns, "--ignore-not-found")
	run("create", "deploy", "changing", "-n", ns, "--image=busybox:1.37", "--", "sleep", "100000")
	run("rollout", "status", "deploy/changing", "-n", ns, "--timeout=60s")
	time.Sleep(1100 * time.Millisecond) // timestamps have whole seconds
	run("set", "env", "deploy/changing", "-n", ns, "MODE=slow", "DB_PASS=hunter2")
	run("rollout", "status", "deploy/changing", "-n", ns, "--timeout=60s")
	time.Sleep(1100 * time.Millisecond)
	run("set", "image", "deploy/changing", "-n", ns, "*=registry.k8s.io/pause:no-such-tag")
	eventually(t, time.Minute, func() string {
		out, text, isErr := call(t, c, "what_changed", map[string]any{"name": "changing"})
		trigger, _ := out["likely_trigger"].(map[string]any)
		if isErr || out["gaps"] != nil || trigger == nil || trigger["type"] != "rollout" || !strings.Contains(fmt.Sprint(trigger["diff"]), "to:registry.k8s.io/pause:no-such-tag") {
			return "the bad image is not named as the trigger: " + text
		}
		if !strings.Contains(text, `env[MODE]`) || !strings.Contains(text, "first rollout") {
			return "the earlier rollouts are missing: " + text
		}
		return ""
	})
	run("rollout", "undo", "deploy/changing", "-n", ns)
	eventually(t, 30*time.Second, func() string {
		if _, text, _ := call(t, c, "what_changed", map[string]any{"name": "changing"}); !strings.Contains(text, "rolled back") {
			return "the rollback is missing: " + text
		}
		return ""
	})
	if _, text, isErr := call(t, c, "what_changed", nil); isErr || !strings.Contains(text, `"type":"config"`) {
		t.Errorf("namespace timeline: %s", text)
	}
}

func TestOverview(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	eventually(t, time.Minute, func() string {
		out, text, isErr := call(t, c, "cluster_overview", nil)
		if isErr || out["gaps"] != nil {
			return "overview has an error or gaps: " + text
		}
		got := map[string]string{}
		for _, p := range out["problems"].([]any) {
			p := p.(map[string]any)
			if p["namespace"] == ns {
				got[p["kind"].(string)+"/"+p["name"].(string)] = p["severity"].(string)
			}
		}
		for name, severity := range map[string]string{
			"Deployment/crash": "critical", "Pod/oom": "warning", "Pod/bad-image": "warning", "Pod/too-big": "warning",
			"Job/failed-job": "warning", "PersistentVolumeClaim/stuck": "warning",
		} {
			if got[name] != severity {
				return fmt.Sprintf("%s is %q, want %s: %s", name, got[name], severity, text)
			}
		}
		for _, healthy := range []string{"Deployment/healthy", "StatefulSet/db", "DaemonSet/agent", "CronJob/nightly"} {
			if got[healthy] == "critical" || got[healthy] == "warning" {
				return healthy + " is reported as a problem: " + text
			}
		}
		return ""
	})
}

func TestUsage(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	// metrics-server needs to start and to take two samples.
	eventually(t, 2*time.Minute, func() string {
		pods, text, isErr := call(t, c, "resource_usage", map[string]any{"sort_by": "memory"})
		if isErr || pods["gaps"] != nil || !strings.Contains(text, `"name":"db-0"`) || !strings.Contains(text, `"memory_percent"`) {
			return "pod usage: " + text
		}
		nodes, text, isErr := call(t, c, "resource_usage", map[string]any{"of": "nodes"})
		if isErr || nodes["matched"] != 2.0 || !strings.Contains(text, `"cpu_percent"`) {
			return "node usage: " + text
		}
		name := nodes["usage"].([]any)[0].(map[string]any)["name"]
		if _, text, isErr := call(t, c, "inspect_node", map[string]any{"name": name}); isErr || !strings.Contains(text, `"used":"`) {
			return "node use in inspect_node: " + text
		}
		return ""
	})
}

func TestRecoveredPodIsNotBlamedOnItsProbe(t *testing.T) {
	t.Parallel()
	c, _ := start(t)
	eventually(t, time.Minute, func() string {
		out, text, _ := call(t, c, "diagnose_pod_failure", map[string]any{"pod": "recovered"})
		f, _ := out["findings"].([]any)
		if p := out["pod"].(map[string]any); p["healthy"] != true || p["restarts"] != 1.0 || len(f) == 0 {
			return "pod has not recovered from its one restart yet: " + text
		}
		for _, x := range f {
			if x.(map[string]any)["confidence"] != "low" {
				return "recovered pod has a confident finding: " + text
			}
		}
		return ""
	})
}

func TestRemediation(t *testing.T) {
	if out, err := kubectl("apply", "-n", ns, "-f", "../../deploy/rbac-remediation.yaml"); err != nil {
		t.Fatal(out)
	}
	c, stderr := start(t, "--enable-remediation", "--remediation-namespaces="+ns, "--watch-timeout=3s") // fixes_test.go covers watching
	target := func(name string, extra map[string]any) map[string]any {
		m := map[string]any{"namespace": ns, "name": name}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	// apply previews and then confirms, checking that the preview changed nothing.
	apply := func(tool, name string, extra map[string]any, state ...string) {
		t.Helper()
		before, _ := kubectl(state...)
		var out map[string]any
		eventually(t, 15*time.Second, func() string { // RBAC grants take a moment to propagate
			var text string
			var isErr bool
			if out, text, isErr = call(t, c, tool, target(name, extra)); isErr {
				return tool + " preview: " + text
			}
			return ""
		})
		if after, _ := kubectl(state...); out["applied"] != false || after != before {
			t.Fatalf("%s preview changed the cluster: %q -> %q", tool, before, after)
		}
		args := target(name, extra)
		args["confirmation_token"] = out["confirmation_token"]
		out, text, isErr := call(t, c, tool, args)
		if isErr || out["applied"] != true {
			t.Fatalf("%s apply: %s", tool, text)
		}
		eventually(t, 30*time.Second, func() string {
			if after, _ := kubectl(state...); after == before {
				return tool + " had no effect: " + after
			}
			return ""
		})
		if _, text, isErr := call(t, c, tool, args); !isErr || !strings.Contains(text, "confirmation_token_invalid") {
			t.Errorf("%s token was accepted twice: %s", tool, text)
		}
	}
	replicas := []string{"get", "deploy", "healthy", "-n", ns, "-o", "jsonpath={.spec.replicas}"}
	apply("scale_workload", "healthy", map[string]any{"replicas": 2}, replicas...)
	apply("restart_workload", "healthy", nil, "get", "deploy", "healthy", "-n", ns, "-o", "jsonpath={.spec.template.metadata.annotations}")
	if out, err := kubectl("rollout", "status", "deploy/healthy", "-n", ns, "--timeout=60s"); err != nil {
		t.Fatal(out)
	}
	pod := podNamed(t, c, "healthy")
	apply("delete_pod", pod, nil, "get", "pod", pod, "-n", ns, "--ignore-not-found", "-o", "jsonpath={.metadata.name}{.metadata.deletionTimestamp}")

	stamp := "jsonpath={.spec.template.metadata.annotations}"
	apply("restart_workload", "db", map[string]any{"kind": "StatefulSet"}, "get", "sts", "db", "-n", ns, "-o", stamp)
	apply("restart_workload", "agent", map[string]any{"kind": "DaemonSet"}, "get", "ds", "agent", "-n", ns, "-o", stamp)
	apply("scale_workload", "db", map[string]any{"kind": "StatefulSet", "replicas": 2}, "get", "sts", "db", "-n", ns, "-o", "jsonpath={.spec.replicas}")

	// A change made by someone else after the preview blocks the apply.
	out, text, isErr := call(t, c, "scale_workload", target("healthy", map[string]any{"replicas": 4}))
	if isErr {
		t.Fatal(text)
	}
	if out, err := kubectl("scale", "deploy/healthy", "-n", ns, "--replicas=1"); err != nil {
		t.Fatal(out)
	}
	if _, text, isErr := call(t, c, "scale_workload", target("healthy", map[string]any{"replicas": 4, "confirmation_token": out["confirmation_token"]})); !isErr || !strings.Contains(text, `"code":"conflict"`) {
		t.Errorf("stale preview was applied: %s", text)
	}
	if n, _ := kubectl(replicas...); n != "1" {
		t.Errorf("replicas = %s, want 1", n)
	}

	if _, text, isErr := call(t, c, "scale_workload", target("healthy", map[string]any{"replicas": 100000})); !isErr || !strings.Contains(text, "refused_by_policy") {
		t.Errorf("huge scale was not refused: %s", text)
	}
	for _, args := range []map[string]any{{"namespace": "kube-system", "name": "coredns"}, {"namespace": "default", "name": "x"}, {"cluster": "other/sa", "namespace": ns, "name": "healthy"}} {
		if _, text, isErr := call(t, c, "restart_workload", args); !isErr || !strings.Contains(text, "refused_by_policy") {
			t.Errorf("%v was not refused: %s", args, text)
		}
	}
	if _, text, isErr := call(t, c, "delete_pod", target("oom", nil)); !isErr || !strings.Contains(text, "refused_by_policy") {
		t.Errorf("bare pod was not refused: %s", text)
	}
	log := stderr.String()
	for _, want := range []string{"scale_workload", "restart_workload", "delete_pod", `"phase":"apply"`, `"outcome":"failed"`} {
		if !slices.ContainsFunc(strings.Split(log, "\n"), func(l string) bool { return strings.Contains(l, `"msg":"remediation"`) && strings.Contains(l, want) }) {
			t.Errorf("audit log lacks %s", want)
		}
	}
}
