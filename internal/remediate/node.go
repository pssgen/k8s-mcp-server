package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// Drain reports what became of the pods on a drained node.
type Drain struct {
	Evicted     []string `json:"evicted" jsonschema:"pods that left the node"`
	Terminating []string `json:"terminating,omitempty" jsonschema:"evicted pods that are still shutting down"`
	Blocked     []string `json:"blocked,omitempty" jsonschema:"pods that could not be evicted, and why"`
	Staying     []string `json:"staying,omitempty" jsonschema:"pods this server may not evict, and why; they still run on the node"`
	// Empty excludes DaemonSet and static pods, which belong to the node.
	Empty bool `json:"empty" jsonschema:"true if only DaemonSet and static pods remain, so the node can be taken down"`
	// Moved are the pods that left, for finding out whether they came back.
	Moved []corev1.Pod `json:"-"`
}

func (m *Manager) nodeAction(ctx context.Context, t Target, name string, more []kube.Permission, edit func(ctx context.Context, c *kube.Client, n *corev1.Node, p *plan) (unschedulable bool, err error)) (Result, error) {
	t.Namespace = ""
	return m.execute(ctx, t, action{
		name: name, kind: "Node", node: true,
		permissions: append([]kube.Permission{kube.NodesGet(), kube.NodesPatch()}, more...),
		load: func(ctx context.Context, c *kube.Client) (*plan, error) {
			n, err := c.API.CoreV1().Nodes().Get(ctx, t.Name, metav1.GetOptions{})
			if err != nil {
				return nil, err
			}
			p := &plan{fingerprint: fmt.Sprintf("%s/%v", n.UID, n.Spec.Unschedulable)}
			off, err := edit(ctx, c, n, p)
			if err != nil {
				return nil, err
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				if n.Spec.Unschedulable != off {
					patch, err := json.Marshal(map[string]any{
						"metadata": map[string]any{"uid": n.UID, "resourceVersion": n.ResourceVersion},
						"spec":     map[string]any{"unschedulable": off},
					})
					if err != nil {
						return err
					}
					if _, err := c.API.CoreV1().Nodes().Patch(ctx, n.Name, types.StrategicMergePatchType, patch, metav1.PatchOptions{DryRun: dryRun}); err != nil {
						return err
					}
				}
				if len(dryRun) == 0 {
					return nil
				}
				for i := range p.evict {
					if blocked, err := evict(ctx, c, &p.evict[i], dryRun); err != nil {
						return err
					} else if blocked != "" {
						p.warnings = append(p.warnings, fmt.Sprintf("%s cannot be evicted right now: %s", podName(&p.evict[i]), blocked))
					}
				}
				return nil
			}
			return p, nil
		},
	})
}

// Cordon stops new pods from being scheduled on a node, or allows them again.
func (m *Manager) Cordon(ctx context.Context, t Target, on bool) (Result, error) {
	name, undo := "cordon_node", "uncordon_node"
	if !on {
		name, undo = undo, name
	}
	return m.nodeAction(ctx, t, name, nil, func(_ context.Context, _ *kube.Client, n *corev1.Node, p *plan) (bool, error) {
		if n.Spec.Unschedulable == on {
			state := "already cordoned"
			if !on {
				state = "not cordoned"
			}
			return false, kube.NewError(kube.CodeInvalidInput, "the node is "+state, "")
		}
		p.undo = &Undo{Tool: undo, Arguments: map[string]any{"name": n.Name}, Effect: "allow new pods on the node again"}
		p.change = "stop scheduling new pods on the node; running pods stay"
		if !on {
			p.undo.Effect = "stop scheduling new pods on the node"
			p.change = "allow new pods on the node again"
			if !ready(n) {
				p.warnings = append(p.warnings, "The node is not ready, so new pods will not run on it until it recovers.")
			}
		}
		return on, nil
	})
}

func ready(n *corev1.Node) bool {
	return slices.ContainsFunc(n.Status.Conditions, func(c corev1.NodeCondition) bool {
		return c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue
	})
}

func podName(p *corev1.Pod) string { return p.Namespace + "/" + p.Name }

// DrainNode cordons a node and evicts its pods through the eviction API,
// which honors disruption budgets. It never evicts pods outside the namespace
// allowlist, nor pods that nothing would recreate.
func (m *Manager) DrainNode(ctx context.Context, t Target) (Result, error) {
	return m.nodeAction(ctx, t, "drain_node", []kube.Permission{kube.PodsList(""), kube.NodesList()}, func(ctx context.Context, c *kube.Client, n *corev1.Node, p *plan) (bool, error) {
		pods, incomplete, err := c.ListPods(ctx, "", metav1.ListOptions{FieldSelector: "spec.nodeName=" + n.Name})
		if err != nil {
			return false, err
		}
		if incomplete {
			return false, kube.NewError(kube.CodeRefused, "the node has too many pods to drain safely", "")
		}
		var names, scratch, uids, spaces []string
		p.evict = []corev1.Pod{}
		for _, pod := range pods {
			switch why := m.stays(&pod, c.Name); {
			case pod.Spec.NodeName != n.Name || finished(&pod) || belongsToNode(&pod):
			case why != "":
				p.stay = append(p.stay, pod)
				p.warnings = append(p.warnings, podName(&pod)+" stays on the node: "+why)
			default:
				p.evict = append(p.evict, pod)
				names, uids = append(names, podName(&pod)), append(uids, string(pod.UID))
				if slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.EmptyDir != nil }) {
					scratch = append(scratch, podName(&pod))
				}
				if !slices.Contains(spaces, pod.Namespace) {
					spaces = append(spaces, pod.Namespace)
				}
			}
		}
		if len(p.evict) == 0 {
			why := "no pod on the node can be evicted"
			if len(p.stay) > 0 {
				why += "; " + strings.Join(p.warnings, "; ")
			}
			return false, kube.NewError(kube.CodeInvalidInput, why, "Use cordon_node to keep new pods away.")
		}
		var perms []kube.Permission
		for _, ns := range spaces {
			perms = append(perms, kube.PodsEvict(ns))
		}
		if err := c.RequireFresh(ctx, perms...); err != nil {
			return false, err
		}
		if len(scratch) > 0 {
			p.warnings = append(p.warnings, "These pods lose the data in their emptyDir volumes: "+strings.Join(scratch, ", "))
		}
		nodes, err := c.API.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		if err != nil {
			return false, err
		}
		if !slices.ContainsFunc(nodes.Items, func(o corev1.Node) bool {
			return o.Name != n.Name && !o.Spec.Unschedulable && ready(&o) &&
				!slices.ContainsFunc(o.Spec.Taints, func(t corev1.Taint) bool { return t.Effect != corev1.TaintEffectPreferNoSchedule })
		}) {
			p.warnings = append(p.warnings, "No other node is ready for ordinary pods, so the evicted pods may have nowhere to run.")
		}
		slices.Sort(uids)
		// The user approves exactly these pods.
		p.fingerprint += "/" + strings.Join(uids, ",")
		p.change = fmt.Sprintf("cordon the node and evict %d pods: %s", len(names), strings.Join(names, ", "))
		if !n.Spec.Unschedulable {
			p.undo = &Undo{Tool: "uncordon_node", Arguments: map[string]any{"name": n.Name}, Effect: "allow new pods on the node again; evicted pods do not move back by themselves"}
		}
		return true, nil
	})
}

func finished(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

// belongsToNode reports DaemonSet and static pods, which a drain leaves alone.
func belongsToNode(p *corev1.Pod) bool {
	o := metav1.GetControllerOf(p)
	return p.Annotations[corev1.MirrorPodAnnotationKey] != "" || o != nil && (o.Kind == kube.DaemonSet || o.Kind == "Node")
}

// stays says why a pod must not be evicted, or "".
func (m *Manager) stays(p *corev1.Pod, cluster string) string {
	switch {
	case !m.cfg.MayChange(cluster, m.clusters.Default(), p.Namespace):
		return "its namespace is not on the allowlist"
	case metav1.GetControllerOf(p) == nil:
		return "no controller would recreate it"
	}
	return ""
}

// evict asks for one eviction. blocked says why it is refused for now.
func evict(ctx context.Context, c *kube.Client, p *corev1.Pod, dryRun []string) (blocked string, err error) {
	// The client waits by itself if the server names a delay; do not let one
	// pod hold up the others.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = c.API.CoreV1().Pods(p.Namespace).EvictV1(ctx, &policyv1.Eviction{
		ObjectMeta:    metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace},
		DeleteOptions: &metav1.DeleteOptions{DryRun: dryRun, Preconditions: &metav1.Preconditions{UID: &p.UID}},
	})
	switch {
	case err == nil, apierrors.IsNotFound(err), apierrors.IsConflict(err): // gone, or replaced by a pod of the same name
		return "", nil
	case apierrors.IsTooManyRequests(err), apierrors.IsInternalError(err): // a budget, or several that overlap
		msg := err.Error()
		if s, ok := err.(apierrors.APIStatus); ok && s.Status().Details != nil {
			for _, cause := range s.Status().Details.Causes {
				msg += " " + cause.Message
			}
		}
		return kube.Redact(msg), nil
	}
	return "", err
}

// pollEvery is how often a drain looks again.
var pollEvery = 2 * time.Second

// evictAll evicts the approved pods and waits for them to go, for as long as
// the watch timeout allows. The node stays cordoned whatever happens.
func (m *Manager) evictAll(ctx context.Context, c *kube.Client, node string, p *plan) *Drain {
	d := &Drain{Evicted: []string{}}
	for i := range p.stay {
		d.Staying = append(d.Staying, podName(&p.stay[i])+": "+m.stays(&p.stay[i], c.Name))
	}
	ctx, cancel := context.WithTimeout(ctx, max(m.cfg.WatchTimeout, pollEvery))
	defer cancel()
	const waiting, leaving, gone = 0, 1, 2
	state, why := make([]int, len(p.evict)), make([]string, len(p.evict))
	for {
		for i := range p.evict {
			if state[i] != waiting || ctx.Err() != nil {
				continue
			}
			blocked, err := evict(ctx, c, &p.evict[i], nil)
			switch {
			case err != nil && ctx.Err() == nil:
				why[i] = kube.WrapError(err).Message
			case blocked != "":
				why[i] = blocked
			case err == nil:
				state[i], why[i] = leaving, ""
				m.audit.Info("remediation", "action", "drain_node", "cluster", c.Name, "phase", "evict", "object", "Pod "+podName(&p.evict[i]), "node", node, "outcome", "ok")
			}
		}
		if here, _, err := c.ListPods(ctx, "", metav1.ListOptions{FieldSelector: "spec.nodeName=" + node}); err == nil {
			for i := range p.evict {
				if !slices.ContainsFunc(here, func(x corev1.Pod) bool { return x.UID == p.evict[i].UID && !finished(&x) }) {
					state[i] = gone
				}
			}
		}
		if !slices.ContainsFunc(state, func(s int) bool { return s != gone }) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(pollEvery):
			continue
		}
		break
	}
	for i := range p.evict {
		name := podName(&p.evict[i])
		switch state[i] {
		case gone:
			d.Evicted = append(d.Evicted, name)
			d.Moved = append(d.Moved, p.evict[i])
		case leaving:
			d.Terminating = append(d.Terminating, name)
			d.Moved = append(d.Moved, p.evict[i])
		default:
			if why[i] == "" {
				why[i] = "there was no time left to evict it"
			}
			d.Blocked = append(d.Blocked, name+": "+why[i])
		}
	}
	d.Empty = len(d.Terminating)+len(d.Blocked)+len(d.Staying) == 0
	return d
}
