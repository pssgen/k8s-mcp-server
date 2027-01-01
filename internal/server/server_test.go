package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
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
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "app", UID: "p1", Labels: labels, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-rs", UID: "rs1", Controller: &controller}}},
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
	return []runtime.Object{crashing, healthy,
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Status: corev1.NodeStatus{
			Capacity:    corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("4")},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2"), "nvidia.com/gpu": resource.MustParse("4")},
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}, {Type: corev1.NodeDiskPressure, Status: corev1.ConditionTrue}}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app", UID: "d1"}, Spec: appsv1.DeploymentSpec{Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "web:1", Args: []string{"--token", "hunter2"},
				Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "hunter2"}, {Name: "MODE", Value: "prod"}}}}}}}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "web-rs", Namespace: "app", UID: "rs1", Labels: labels, Annotations: map[string]string{"deployment.kubernetes.io/revision": "3"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web", UID: "d1", Controller: &controller}}}},
		&corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e1", Namespace: "app"}, Type: "Warning", Reason: "BackOff", Message: "token=hunter2", LastTimestamp: now,
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "web-1", UID: "p1", Namespace: "app"}},
		&corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e2", Namespace: "app"}, Type: "Normal", Reason: "Pulled", LastTimestamp: now,
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "ok", UID: "p2", Namespace: "app"}},
	}
}

// connect runs the real server over an in-memory transport. denied lists
// "verb resource" pairs that RBAC refuses.
func connect(t *testing.T, cfg config.Config, denied ...string) (*mcp.ClientSession, *fake.Clientset) {
	t.Helper()
	api := fake.NewClientset(objects()...)
	api.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		r := a.(k8stesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		ra := r.Spec.ResourceAttributes
		r.Status.Allowed = !slices.Contains(denied, ra.Verb+" "+ra.Resource)
		return true, r, nil
	})
	cfg.RequestTimeout = 10 * time.Second
	s := New(&kube.Client{API: api, DefaultNamespace: "app"}, cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(t.Context(), st, nil); err != nil {
		t.Fatal(err)
	}
	c, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(t.Context(), ct, nil)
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
		if changes := slices.Contains([]string{"restart_deployment", "scale_deployment", "delete_pod"}, x.Name); x.Annotations.ReadOnlyHint == changes {
			t.Errorf("%s has the wrong readOnlyHint", x.Name)
		}
	}
	return names
}

func TestRemediationToolsAreOptIn(t *testing.T) {
	c, _ := connect(t, config.Config{})
	if n := toolNames(t, c); len(n) != 7 || slices.Contains(n, "delete_pod") {
		t.Errorf("default tools = %v", n)
	}
	c, _ = connect(t, config.Config{EnableRemediation: true, RemediationNamespaces: []string{"app"}})
	if n := toolNames(t, c); len(n) != 10 {
		t.Errorf("tools with remediation = %v", n)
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
		{"inspect_node", map[string]any{"name": "n1"}, []string{`"healthy":false`, "DiskPressure=True", `"requested":"500m"`, `"requested_percent":25`, `"pod_count":1`, `"requested":"1","requested_percent":25,"resource":"nvidia.com/gpu"`}},
		{"describe_deployment", map[string]any{"name": "web"}, []string{`"rolled_out":false`, `"revision":"3"`, `"name":"web-1"`, "MODE=prod", "DB_PASSWORD=[REDACTED]"}},
		{"get_pod_logs", map[string]any{"pod": "web-1"}, []string{`"container":"app"`, "fake logs"}},
		{"diagnose_pod_failure", map[string]any{"pod": "web-1"}, []string{`"workload":"Deployment/web"`, `"cause":"CrashLoopBackOff"`, "[REDACTED]", "fake logs"}},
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
	// Optional data that is denied becomes a stated gap, not a failure.
	out, isErr := call(t, c, "diagnose_pod_failure", map[string]any{"pod": "web-1"})
	if g, _ := out["gaps"].([]any); isErr || len(g) != 2 {
		t.Errorf("want gaps for events and node, got %v", out["gaps"])
	}
}
