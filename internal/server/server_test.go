package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/pssgen/k8s-mcp-server/internal/config"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

var controller = true

func objects() []runtime.Object {
	one := int32(1)
	labels := map[string]string{"app": "web"}
	now := metav1.Now()
	crashing := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-rs-1", Namespace: "app", UID: "p1", Labels: map[string]string{"app": "web", "pod-template-hash": "rs"}, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-rs", UID: "rs1", Controller: &controller}}},
		Spec:       corev1.PodSpec{NodeName: "n1", Containers: []corev1.Container{{Name: "app", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m"), "nvidia.com/gpu": resource.MustParse("1")}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", RestartCount: 7,
			State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error", Message: "password=hunter2"}}}}},
	}
	healthy := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "ok", Namespace: "app", UID: "p2"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
	failed := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "report-1", Namespace: "app", UID: "j1", OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: "report", UID: "c1", Controller: &controller}}},
		Status: batchv1.JobStatus{Failed: 3, Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Reason: "BackoffLimitExceeded"}}}}
	return []runtime.Object{crashing, healthy, failed,
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "report", Namespace: "app", UID: "c1"}, Spec: batchv1.CronJobSpec{Schedule: "0 3 * * *"}},
		&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "app", UID: "s1"}, Spec: appsv1.StatefulSetSpec{Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}},
			Status: appsv1.StatefulSetStatus{Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app"}, Spec: corev1.ServiceSpec{Selector: labels, Ports: []corev1.ServicePort{{Port: 80}}}},
		&netv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "front", Namespace: "app"}, Spec: netv1.IngressSpec{DefaultBackend: &netv1.IngressBackend{Service: &netv1.IngressServiceBackend{Name: "gone"}}}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "app"}, Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Status: corev1.NodeStatus{
			Capacity:    corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("4")},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2"), "nvidia.com/gpu": resource.MustParse("4")},
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}, {Type: corev1.NodeDiskPressure, Status: corev1.ConditionTrue}}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app", UID: "d1"}, Spec: appsv1.DeploymentSpec{Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "web:1", Args: []string{"--token", "hunter2"},
				Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "hunter2"}, {Name: "MODE", Value: "prod"}}}}}}}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: now, Name: "web-rs", Namespace: "app", UID: "rs1", Labels: labels, Annotations: map[string]string{"deployment.kubernetes.io/revision": "3"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web", UID: "d1", Controller: &controller}}}},
		&corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e1", Namespace: "app"}, Type: "Warning", Reason: "BackOff", Message: "token=hunter2", LastTimestamp: now,
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "web-rs-1", UID: "p1", Namespace: "app"}},
		&corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e2", Namespace: "app"}, Type: "Normal", Reason: "Pulled", LastTimestamp: now,
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "ok", UID: "p2", Namespace: "app"}},
	}
}

// connect runs the real server over an in-memory transport. denied lists
// "verb resource" pairs that RBAC refuses.
func connect(t *testing.T, cfg config.Config, denied ...string) (*mcp.ClientSession, *fake.Clientset) {
	t.Helper()
	return connectTo(t, cfg, nil, denied...)
}

func connectTo(t *testing.T, cfg config.Config, others []*kube.Client, denied ...string) (*mcp.ClientSession, *fake.Clientset) {
	t.Helper()
	return connectAs(t, cfg, others, nil, "", denied...)
}

// connectAs chooses how the client answers questions to the user, and the
// protocol version it speaks.
func connectAs(t *testing.T, cfg config.Config, others []*kube.Client, client *mcp.ClientOptions, protocol string, denied ...string) (*mcp.ClientSession, *fake.Clientset) {
	t.Helper()
	api := fake.NewClientset(objects()...)
	api.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		r := a.(k8stesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		ra := r.Spec.ResourceAttributes
		r.Status.Allowed = !slices.Contains(denied, ra.Verb+" "+ra.Resource)
		return true, r, nil
	})
	cfg.RequestTimeout = 10 * time.Second
	api.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if r := a.GetResource(); slices.Contains(denied, a.GetVerb()+" "+r.Resource) {
			return true, nil, apierrors.NewForbidden(r.GroupResource(), "", errors.New("no RBAC rule"))
		}
		return false, nil, nil
	})
	usage := func(kind, ns, name string, body map[string]any) *unstructured.Unstructured {
		body["apiVersion"], body["kind"], body["metadata"] = "metrics.k8s.io/v1beta1", kind, map[string]any{"name": name, "namespace": ns}
		return &unstructured.Unstructured{Object: body}
	}
	metrics := schema.GroupVersionResource{Group: "metrics.k8s.io", Version: "v1beta1"}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		metrics.GroupVersion().WithResource("pods"): "PodMetricsList", metrics.GroupVersion().WithResource("nodes"): "NodeMetricsList"})
	for what, u := range map[string]*unstructured.Unstructured{
		"pods": usage("PodMetrics", "app", "web-rs-1", map[string]any{"containers": []any{
			map[string]any{"name": "a", "usage": map[string]any{"cpu": "100m", "memory": "32Mi"}}, map[string]any{"name": "b", "usage": map[string]any{"cpu": "50m", "memory": "32Mi"}}}}),
		"nodes": usage("NodeMetrics", "", "n1", map[string]any{"usage": map[string]any{"cpu": "500m", "memory": "1Gi"}}),
	} {
		gvr := metrics
		gvr.Resource = what
		if err := dyn.Tracker().Create(gvr, u, u.GetNamespace()); err != nil {
			t.Fatal(err)
		}
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(corev1.SchemeGroupVersion.WithKind("Secret"), meta.RESTScopeNamespace)
	s := New(kube.NewClusters(append([]*kube.Client{{Name: "dev", API: api, Dynamic: dyn, Mapper: mapper, DefaultNamespace: "app"}}, others...)...), cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(t.Context(), st, nil); err != nil {
		t.Fatal(err)
	}
	c, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, client).Connect(t.Context(), ct, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, api
}

// call returns the tool's JSON output as a map, and whether it is an error.
func call(t *testing.T, c *mcp.ClientSession, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	r, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	text := r.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, "hunter2") {
		t.Errorf("%s leaks a credential: %s", name, text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: output is not JSON: %s", name, text)
	}
	return out, r.IsError
}

func toolNames(t *testing.T, c *mcp.ClientSession) []string {
	t.Helper()
	r, err := c.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range r.Tools {
		names = append(names, x.Name)
		if changes := slices.Contains(changing, x.Name); x.Annotations.ReadOnlyHint == changes {
			t.Errorf("%s has the wrong readOnlyHint", x.Name)
		}
	}
	return names
}

var changing = []string{"restart_workload", "scale_workload", "delete_pod", "rollback_workload", "set_image", "set_resources", "cordon_node", "uncordon_node", "drain_node"}

func TestRemediationToolsAreOptIn(t *testing.T) {
	c, _ := connect(t, config.Config{})
	if n := toolNames(t, c); len(n) != 14 || slices.Contains(n, "delete_pod") {
		t.Errorf("default tools = %v", n)
	}
	c, _ = connect(t, config.Config{EnableRemediation: true, RemediationNamespaces: []string{"app"}})
	if n := toolNames(t, c); len(n) != 20 || slices.Contains(n, "drain_node") {
		t.Errorf("tools with remediation = %v", n)
	}
	c, _ = connect(t, config.Config{EnableRemediation: true, RemediationNamespaces: []string{"app"}, EnableNodeActions: true})
	if n := toolNames(t, c); len(n) != 23 {
		t.Errorf("tools with node actions = %v", n)
	}
}

func TestReadTools(t *testing.T) {
	c, api := connect(t, config.Config{})
	tests := []struct {
		tool string
		args map[string]any
		want []string // substrings of the output
	}{
		{"list_pods", map[string]any{"problems_only": true}, []string{`"matched":1`, `"status":"CrashLoopBackOff"`, `"restarts":7`}},
		{"list_pods", map[string]any{"all_namespaces": true, "limit": 1}, []string{`"matched":2`, `"truncated":true`}},
		{"inspect_events", map[string]any{"warnings_only": true}, []string{`"matched":1`, `"reason":"BackOff"`}},
		{"inspect_events", map[string]any{"kind": "pod", "name": "ok"}, []string{`"matched":1`, `"reason":"Pulled"`}},
		{"inspect_node", map[string]any{"name": "n1"}, []string{`"healthy":false`, "DiskPressure=True", `"used":"500m"`, `"requested":"500m"`, `"requested_percent":25`, `"pod_count":1`, `"requested":"1","requested_percent":25,"resource":"nvidia.com/gpu"`}},
		{"cluster_overview", nil, []string{`"cluster":"dev"`, "1 critical and 3 warning", `"example_pod":"web-rs-1"`, "0 of 1 pods available; unhealthy pods: 1 CrashLoopBackOff", "BackoffLimitExceeded", "DiskPressure=True", "claim is Pending", `"pods":{"healthy":1,"total":2}`}},
		{"cluster_overview", map[string]any{"namespace": "other"}, []string{"No problems found."}},
		{"diagnose_workload", map[string]any{"name": "web"}, []string{`"healthy":false`, `"cause":"CrashLoopBackOff"`, `"example_pod":"web-rs-1"`, "fake logs"}},
		{"diagnose_workload", map[string]any{"kind": "sts", "name": "db"}, []string{`"healthy":true`, `"findings":[]`}},
		{"diagnose_workload", map[string]any{"kind": "CronJob", "name": "report"}, []string{`"healthy":false`, `"cause":"JobFailed"`}},
		{"diagnose_service", map[string]any{"name": "web"}, []string{`"cause":"CrashLoopBackOff"`, `"cause":"NoReadyPods"`, `"step":"pods"`, `"status":"broken"`}},
		{"diagnose_service", map[string]any{"kind": "Ingress", "name": "front"}, []string{`"cause":"BackendServiceMissing"`, "services here: web"}},
		{"what_changed", map[string]any{"name": "web"}, []string{`"object":"Deployment/web"`, `"type":"warning"`}},
		{"resource_usage", nil, []string{`"cpu":"150m"`, `"memory":"64Mi"`}},
		{"describe_workload", map[string]any{"kind": "sts", "name": "db"}, []string{`"kind":"StatefulSet"`, `"rolled_out":true`}},
		{"describe_workload", map[string]any{"kind": "CronJob", "name": "report"}, []string{`"schedule":"0 3 * * *"`, `"name":"report-1"`, `"state":"Failed"`}},
		{"describe_workload", map[string]any{"kind": "job", "name": "report-1"}, []string{`"failed_pods":3`}},
		{"describe_workload", map[string]any{"name": "web"}, []string{`"rolled_out":false`, `"revision":3`, `"name":"web-rs-1"`, "MODE=prod", "DB_PASSWORD=[REDACTED]"}},
		{"get_pod_logs", map[string]any{"pod": "web-rs-1"}, []string{`"container":"app"`, "fake logs"}},
		{"diagnose_pod_failure", map[string]any{"pod": "web-rs-1"}, []string{`"workload":"Deployment/web"`, `"cause":"CrashLoopBackOff"`, "[REDACTED]", "fake logs"}},
		{"diagnose_pod_failure", map[string]any{"pod": "ok"}, []string{`"findings":[]`}},
		{"check_permissions", nil, []string{`"remediation_enabled":false`, `"tool":"delete_pod"`, `"status":"disabled"`}},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			out, isErr := call(t, c, tt.tool, tt.args)
			b, _ := json.Marshal(out)
			if isErr {
				t.Fatalf("error: %s", b)
			}
			for _, w := range tt.want {
				if !strings.Contains(string(b), w) {
					t.Errorf("output lacks %s:\n%s", w, b)
				}
			}
		})
	}
	for _, a := range api.Actions() {
		if a.GetResource().Resource == "secrets" || !slices.Contains([]string{"get", "list"}, a.GetVerb()) && !strings.HasPrefix(a.GetResource().Resource, "selfsubject") {
			t.Errorf("read tools performed %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}

func TestErrorsAreStructured(t *testing.T) {
	c, _ := connect(t, config.Config{}, "list pods", "get nodes", "list events")
	tests := []struct {
		tool string
		args map[string]any
		code string
	}{
		{"list_pods", nil, kube.CodeForbidden},
		{"diagnose_pod_failure", map[string]any{"pod": "gone"}, kube.CodeNotFound},
		{"get_pod_logs", map[string]any{"pod": "ok", "container": "nope"}, kube.CodeInvalidInput},
		{"get_pod_logs", map[string]any{"pod": "ok", "tail_lines": 100000}, kube.CodeInvalidInput},
		{"list_pods", map[string]any{"namespace": "a", "all_namespaces": true}, kube.CodeInvalidInput},
		{"list_pods", map[string]any{"label_selector": "=="}, kube.CodeInvalidInput},
		{"get_resource", map[string]any{"kind": "Secret", "name": "x"}, kube.CodeRefused},
		{"list_resources", map[string]any{"kind": "secrets"}, kube.CodeRefused},
		{"list_resources", map[string]any{"kind": "widgets"}, kube.CodeInvalidInput},
		{"describe_workload", map[string]any{"kind": "Service", "name": "x"}, kube.CodeInvalidInput},
	}
	for _, tt := range tests {
		out, isErr := call(t, c, tt.tool, tt.args)
		e, _ := out["error"].(map[string]any)
		if !isErr || e["code"] != tt.code {
			t.Errorf("%s %v: want %s, got %v", tt.tool, tt.args, tt.code, out)
		}
		if tt.code == kube.CodeForbidden {
			if b, _ := json.Marshal(e["missing_permissions"]); string(b) != `[{"namespace":"app","resource":"pods","verb":"list"}]` {
				t.Errorf("missing_permissions = %s", b)
			}
		}
	}
	blind, _ := connect(t, config.Config{}, "list pods", "list endpointslices")
	if out, _ := call(t, blind, "diagnose_service", map[string]any{"name": "web"}); !strings.Contains(fmt.Sprint(out["verdict"]), "could not be checked") {
		t.Errorf("a path that could not be read must not look intact: %v", out["verdict"])
	}
	// Optional data that is denied becomes a stated gap, not a failure.
	out, isErr := call(t, c, "diagnose_pod_failure", map[string]any{"pod": "web-rs-1"})
	if g, _ := out["gaps"].([]any); isErr || len(g) != 2 {
		t.Errorf("want gaps for events and node, got %v", out["gaps"])
	}
	if b, _ := json.Marshal(out["gaps"]); string(b) != `["events unavailable: missing permission to list events in namespace app","node unavailable: missing permission to get nodes (cluster-wide)"]` {
		t.Errorf("gaps must name the permission, in a stable order: %s", b)
	}
}

func TestClusterArgument(t *testing.T) {
	schemaHasCluster := func(c *mcp.ClientSession) (any, bool) {
		r, err := c.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range r.Tools {
			if x.Name == "list_pods" {
				props := x.InputSchema.(map[string]any)["properties"].(map[string]any)
				return props["namespace"], props["cluster"] != nil
			}
		}
		t.Fatal("no list_pods")
		return nil, false
	}
	one, _ := connect(t, config.Config{})
	if ns, has := schemaHasCluster(one); has || ns == nil {
		t.Error("with one cluster the argument must be hidden, and only that one")
	}
	empty := fake.NewClientset()
	empty.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &authv1.SelfSubjectAccessReview{Status: authv1.SubjectAccessReviewStatus{Allowed: true}}, nil
	})
	two, _ := connectTo(t, config.Config{EnableRemediation: true, RemediationNamespaces: []string{"app"}}, []*kube.Client{{Name: "prod", API: empty, DefaultNamespace: "app"}})
	if _, has := schemaHasCluster(two); !has {
		t.Error("with two clusters the argument must be offered")
	}
	for cluster, want := range map[string]float64{"": 2, "dev": 2, "prod": 0} {
		args := map[string]any{}
		if cluster != "" {
			args["cluster"] = cluster
		}
		if out, isErr := call(t, two, "list_pods", args); isErr || out["matched"] != want {
			t.Errorf("cluster %q: want %v pods, got %v", cluster, want, out)
		}
	}
	if out, isErr := call(t, two, "list_clusters", nil); isErr || len(out["clusters"].([]any)) != 2 {
		t.Errorf("list_clusters = %v", out)
	}
	if out, isErr := call(t, two, "list_pods", map[string]any{"cluster": "nope"}); !isErr {
		t.Errorf("unknown cluster was accepted: %v", out)
	}
	out, isErr := call(t, two, "restart_workload", map[string]any{"cluster": "prod", "namespace": "app", "name": "web"})
	if e, _ := out["error"].(map[string]any); !isErr || e["code"] != kube.CodeRefused {
		t.Errorf("remediation reached a cluster that is not on the allowlist: %v", out)
	}
}

func TestPanicIsContained(t *testing.T) {
	c, api := connect(t, config.Config{})
	api.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) { panic("boom") })
	out, isErr := call(t, c, "list_pods", nil)
	if e, _ := out["error"].(map[string]any); !isErr || e["code"] != kube.CodeInternal {
		t.Errorf("want an internal error, got %v", out)
	}
	if _, isErr := call(t, c, "check_permissions", nil); isErr {
		t.Error("the server did not survive")
	}
	// The overview reads in parallel, outside the handler's own goroutine.
	if out, isErr := call(t, c, "cluster_overview", nil); isErr || out["gaps"] == nil {
		t.Errorf("a failing part must become a gap: %v", out)
	}
}
