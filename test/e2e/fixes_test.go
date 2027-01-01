//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// user stands in for the person in front of the MCP client.
type user struct {
	answer string
	asked  []string
}

func (u *user) options() *mcp.ClientOptions {
	return &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		u.asked = append(u.asked, r.Params.Message)
		if u.answer == "accept" {
			return &mcp.ElicitResult{Action: u.answer, Content: map[string]any{"approve": true}}, nil
		}
		return &mcp.ElicitResult{Action: u.answer}, nil
	}}
}

func must(t *testing.T, args ...string) string {
	t.Helper()
	out, err := kubectl(args...)
	if err != nil {
		t.Fatal(out)
	}
	return out
}

// change makes an approved change and returns its outcome and undo call.
func change(t *testing.T, c *mcp.ClientSession, tool string, args map[string]any, status, contains string) map[string]any {
	t.Helper()
	out, text, isErr := call(t, c, tool, args)
	o, _ := out["outcome"].(map[string]any)
	if isErr || out["applied"] != true || o["status"] != status || !strings.Contains(text, contains) {
		t.Fatalf("%s %v: want %s with %q, got %s", tool, args, status, contains, text)
	}
	undo, _ := out["undo"].(map[string]any)
	return undo
}

func allow(t *testing.T, file string, args ...string) {
	t.Helper()
	must(t, append([]string{"apply", "-f", "../../deploy/" + file}, args...)...)
	// RBAC grants take a moment to propagate.
	eventually(t, 15*time.Second, func() string {
		check := []string{"auth", "can-i", "--as=system:serviceaccount:k8s-mcp:k8s-mcp-server"}
		if file == "rbac-nodes.yaml" {
			check = append(check, "patch", "nodes")
		} else {
			check = append(append(check, "patch", "deployments"), args...)
		}
		if out, err := kubectl(check...); err != nil {
			return "no access yet: " + out
		}
		return ""
	})
}

func TestFixesThatTheUserApproves(t *testing.T) {
	allow(t, "rbac-remediation.yaml", "-n", ns)
	must(t, "delete", "deploy", "fixable", "hungry", "late-crash", "-n", ns, "--ignore-not-found")
	must(t, "apply", "-f", "testdata/fixes.yaml")
	must(t, "rollout", "status", "deploy/fixable", "-n", ns, "--timeout=90s")
	u := &user{answer: "decline"}
	c, stderr := startAs(t, u.options(), "--enable-remediation", "--remediation-namespaces="+ns)
	target := func(name string, more ...any) map[string]any {
		m := map[string]any{"namespace": ns, "name": name}
		for i := 0; i < len(more); i += 2 {
			m[more[i].(string)] = more[i+1]
		}
		return m
	}
	image := []string{"get", "deploy", "fixable", "-n", ns, "-o", "jsonpath={.spec.template.spec.containers[0].image}"}

	bad := target("fixable", "image", "busybox:no-such-tag")
	if _, text, isErr := call(t, c, "set_image", bad); !isErr || !strings.Contains(text, "declined_by_user") || len(u.asked) != 1 {
		t.Fatalf("declined change: %s (asked %d times)", text, len(u.asked))
	}
	if got := must(t, image...); got != "busybox:1.37" {
		t.Fatalf("a declined change was made: image is %s", got)
	}
	if _, text, isErr := call(t, c, "set_image", target("fixable", "image", "nginx:1")); !isErr || !strings.Contains(text, "refused_by_policy") || len(u.asked) != 1 {
		t.Errorf("another repository: %s", text)
	}

	u.answer = "accept"
	undo := change(t, c, "set_image", bad, "failing", "ImagePull")
	if got := must(t, image...); got != "busybox:no-such-tag" {
		t.Errorf("the change was undone without being asked: %s", got)
	}
	if undo["tool"] != "rollback_workload" {
		t.Fatalf("undo = %v", undo)
	}
	change(t, c, "rollback_workload", undo["arguments"].(map[string]any), "worked", "busybox:1.37")
	if got := must(t, image...); got != "busybox:1.37" {
		t.Errorf("after the rollback the image is %s", got)
	}

	change(t, c, "set_resources", target("hungry", "memory_limit", "256Mi"), "worked", "memory limit from 16Mi to 256Mi")
	// A pod that crashes soon after it starts must not count as a success.
	if out, text, _ := call(t, c, "restart_workload", target("late-crash")); out["applied"] != true || strings.Contains(text, `"status":"worked"`) {
		t.Errorf("late crash: %s", text)
	}
	// A StatefulSet keeps its revisions elsewhere.
	sts := target("db", "kind", "StatefulSet")
	sts["memory_limit"] = fmt.Sprintf("%dMi", 65+time.Now().Unix()%100)
	undo = change(t, c, "set_resources", sts, "worked", "")
	change(t, c, "rollback_workload", undo["arguments"].(map[string]any), "worked", "")
	if log := stderr.String(); !strings.Contains(log, "approved by the user in the MCP client") || !strings.Contains(log, `"outcome":"declined"`) {
		t.Errorf("audit log: %s", log)
	}
}

func TestDrain(t *testing.T) {
	const space = "mcp-e2e-drain"
	nodes := strings.Fields(must(t, "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}"))
	if len(nodes) != 2 {
		t.Fatalf("this test needs the cluster from kind.yaml, got nodes %v", nodes)
	}
	victim, other := nodes[1], nodes[0]
	if !strings.HasSuffix(victim, "-worker") {
		victim, other = other, victim
	}
	t.Cleanup(func() { _, _ = kubectl("uncordon", victim, other) })
	// Cordoning the other node puts every pod on the victim.
	must(t, "delete", "ns", space, "--ignore-not-found")
	must(t, "uncordon", victim)
	must(t, "cordon", other)
	must(t, "apply", "-f", "testdata/drain.yaml")
	must(t, "wait", "--for=condition=Ready", "pod", "--all", "-n", space, "--timeout=90s")
	must(t, "uncordon", other)
	allow(t, "rbac-remediation.yaml", "-n", space)
	allow(t, "rbac-nodes.yaml")
	on := func(app string) string {
		return must(t, "get", "pod", "-n", space, "-l", "app="+app, "--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].spec.nodeName}")
	}
	cordoned := func() string { return must(t, "get", "node", victim, "-o", "jsonpath={.spec.unschedulable}") }

	u := &user{answer: "accept"}
	c, _ := startAs(t, u.options(), "--enable-remediation", "--remediation-namespaces="+space, "--enable-node-actions", "--watch-timeout=12s")
	change(t, c, "cordon_node", map[string]any{"name": victim}, "worked", "uncordon_node")
	if cordoned() != "true" {
		t.Error("the node is not cordoned")
	}
	change(t, c, "uncordon_node", map[string]any{"name": victim}, "worked", "")
	if cordoned() != "" {
		t.Error("the node is still cordoned")
	}

	before := must(t, "get", "pods", "-A", "--field-selector=spec.nodeName="+victim, "-o", "jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name} {end}")
	out, text, isErr := call(t, c, "drain_node", map[string]any{"name": victim})
	d, _ := out["drain"].(map[string]any)
	if isErr || d == nil || len(d["evicted"].([]any)) != 1 || d["empty"] != false ||
		!strings.Contains(fmt.Sprint(d["blocked"]), space+"/guarded") || !strings.Contains(fmt.Sprint(d["blocked"]), "disruption budget") ||
		!strings.Contains(fmt.Sprint(d["staying"]), space+"/single: no controller") {
		t.Fatalf("drain: %s", text)
	}
	question := u.asked[len(u.asked)-1]
	if !strings.Contains(question, "evict 2 pods") || !strings.Contains(question, "guarded") || !strings.Contains(question, "cannot be evicted right now") {
		t.Errorf("question = %s", question)
	}
	if on("movable") != other || on("guarded") != victim || cordoned() != "true" {
		t.Errorf("movable on %s, guarded on %s, cordoned %s", on("movable"), on("guarded"), cordoned())
	}
	// Pods outside the allowlist must not have moved.
	after := must(t, "get", "pods", "-A", "--field-selector=spec.nodeName="+victim, "-o", "jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name} {end}")
	for _, pod := range strings.Fields(before) {
		if !strings.HasPrefix(pod, space+"/") && !strings.Contains(after, pod) {
			t.Errorf("the drain removed %s", pod)
		}
	}
	// Once the budget allows it, a second drain finishes the job.
	must(t, "delete", "pdb", "guarded", "-n", space)
	eventually(t, time.Minute, func() string {
		out, text, isErr := call(t, c, "drain_node", map[string]any{"name": victim})
		if d, _ := out["drain"].(map[string]any); isErr || d["blocked"] != nil {
			return "second drain: " + text
		}
		return ""
	})
	if on("guarded") != other {
		t.Errorf("guarded runs on %s", on("guarded"))
	}
	// Without the switch the tool does not exist.
	c, _ = start(t, "--enable-remediation", "--remediation-namespaces="+space)
	if r, err := c.ListTools(context.Background(), nil); err != nil {
		t.Error(err)
	} else {
		for _, x := range r.Tools {
			if strings.HasSuffix(x.Name, "_node") && x.Name != "inspect_node" {
				t.Errorf("%s is offered without --enable-node-actions", x.Name)
			}
		}
	}
}
