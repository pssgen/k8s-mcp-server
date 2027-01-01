package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/pssgen/k8s-mcp-server/internal/config"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

func init() { pollEvery, holdFor = 5*time.Millisecond, 30*time.Millisecond }

var changeable = config.Config{EnableRemediation: true, RemediationNamespaces: []string{"app"}, MaxReplicas: 50, WatchTimeout: 300 * time.Millisecond}

// answering is a client whose user always gives the same answer.
func answering(action string, asked *[]string) *mcp.ClientOptions {
	return &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		*asked = append(*asked, r.Params.Message)
		switch action {
		case "accept":
			return &mcp.ElicitResult{Action: action, Content: map[string]any{"approve": true}}, nil
		case "unticked":
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": false}}, nil
		}
		return &mcp.ElicitResult{Action: action}, nil
	}}
}

// The client and server negotiate how questions travel, so both ways count.
var protocols = map[string]string{"latest protocol": "", "older protocol": "2025-06-18"}

func TestUserApprovesInTheClient(t *testing.T) {
	db := map[string]any{"namespace": "app", "kind": "StatefulSet", "name": "db"}
	for name, protocol := range protocols {
		t.Run(name, func(t *testing.T) {
			var asked []string
			c, _ := connectAs(t, changeable, nil, answering("accept", &asked), protocol)
			out, isErr := call(t, c, "restart_workload", db)
			if isErr || out["applied"] != true || !strings.Contains(fmt.Sprint(out["approval"]), "by the user") {
				t.Fatalf("restart = %v", out)
			}
			if o := out["outcome"].(map[string]any); o["status"] != worked {
				t.Errorf("outcome = %v", o)
			}
			if len(asked) != 1 || !strings.Contains(asked[0], "StatefulSet app/db") || !strings.Contains(asked[0], "expect downtime") {
				t.Errorf("asked %q", asked)
			}
			if p, _ := call(t, c, "check_permissions", nil); !strings.Contains(fmt.Sprint(p["approval"]), "waits for their answer") {
				t.Errorf("check_permissions = %v", p["approval"])
			}
		})
	}
}

func TestUserSaysNo(t *testing.T) {
	for name, protocol := range protocols {
		for _, answer := range []string{"decline", "cancel", "unticked"} {
			t.Run(name+" "+answer, func(t *testing.T) {
				var asked []string
				c, api := connectAs(t, changeable, nil, answering(answer, &asked), protocol)
				api.PrependReactor("patch", "statefulsets", func(a k8stesting.Action) (bool, runtime.Object, error) {
					if len(a.(k8stesting.PatchActionImpl).PatchOptions.DryRun) == 0 {
						t.Error("the change was made")
					}
					return false, nil, nil
				})
				out, isErr := call(t, c, "restart_workload", map[string]any{"namespace": "app", "kind": "StatefulSet", "name": "db"})
				if e, _ := out["error"].(map[string]any); !isErr || e["code"] != kube.CodeDeclined || len(asked) != 1 {
					t.Errorf("got %v, asked %d times", out, len(asked))
				}
			})
		}
	}
}

func TestClientWithoutQuestionsGetsAToken(t *testing.T) {
	c, _ := connect(t, changeable)
	args := map[string]any{"namespace": "app", "kind": "StatefulSet", "name": "db"}
	out, isErr := call(t, c, "restart_workload", args)
	if isErr || out["applied"] != false || out["confirmation_token"] == nil {
		t.Fatalf("preview = %v", out)
	}
	args["confirmation_token"] = out["confirmation_token"]
	out, isErr = call(t, c, "restart_workload", args)
	if isErr || out["applied"] != true || !strings.Contains(fmt.Sprint(out["approval"]), "cannot ask the user") {
		t.Errorf("apply = %v", out)
	}
}

func TestOutcomeOfABadChange(t *testing.T) {
	restart := map[string]any{"namespace": "app", "name": "web"}
	var asked []string
	// The workload was broken before, and the change does not help.
	c, _ := connectAs(t, changeable, nil, answering("accept", &asked), "")
	out, isErr := call(t, c, "restart_workload", restart)
	o, _ := out["outcome"].(map[string]any)
	if isErr || o["status"] != inProgress || !strings.Contains(fmt.Sprint(o["findings"]), "CrashLoopBackOff") {
		t.Errorf("outcome = %v", out)
	}

	// A new pod cannot start: no need to wait for the time limit.
	slow := changeable
	slow.WatchTimeout = time.Minute
	c, api := connectAs(t, slow, nil, answering("accept", &asked), "")
	api.PrependReactor("update", "deployments", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "scale" && len(a.(k8stesting.UpdateActionImpl).UpdateOptions.DryRun) == 0 {
			bad := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-rs-2", Namespace: "app", UID: "new", Labels: map[string]string{"app": "web", "pod-template-hash": "rs"},
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-rs", UID: "rs1", Controller: &controller}}},
				Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}}}}}
			_ = api.Tracker().Add(bad)
		}
		return true, a.(k8stesting.UpdateAction).GetObject(), nil
	})
	out, isErr = call(t, c, "scale_workload", map[string]any{"namespace": "app", "name": "web", "replicas": 2})
	o, _ = out["outcome"].(map[string]any)
	if isErr || o["status"] != failing || !strings.Contains(fmt.Sprint(o["summary"]), "web-rs-2 is in ImagePullBackOff") {
		t.Errorf("outcome = %v", out)
	}
	undo, _ := out["undo"].(map[string]any)
	if undo["tool"] != "scale_workload" || fmt.Sprint(undo["arguments"]) != "map[kind:Deployment name:web namespace:app replicas:1]" {
		t.Errorf("undo = %v", undo)
	}
	if !strings.Contains(fmt.Sprint(out["next_step"]), "only if they agree") {
		t.Errorf("next_step = %v", out["next_step"])
	}
}

func TestEmptyAcceptanceIsNotApproval(t *testing.T) {
	c, api := connectAs(t, changeable, nil, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "accept"}, nil
	}}, "")
	r, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: "scale_workload", Arguments: map[string]any{"namespace": "app", "kind": "StatefulSet", "name": "db", "replicas": 3}})
	if err == nil && !r.IsError {
		t.Error("an acceptance without an answer was taken for approval")
	}
	for _, a := range api.Actions() {
		if u, ok := a.(k8stesting.UpdateActionImpl); ok && len(u.UpdateOptions.DryRun) == 0 {
			t.Error("the change was made")
		}
	}
}
