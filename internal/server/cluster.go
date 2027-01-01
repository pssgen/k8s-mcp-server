package server

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type eventSummary struct {
	LastSeen  string `json:"last_seen"`
	Type      string `json:"type"`
	Reason    string `json:"reason"`
	Object    string `json:"object"`
	Namespace string `json:"namespace,omitempty"`
	Count     int32  `json:"count"`
	Message   string `json:"message"`
}

func summarizeEvents(events []corev1.Event, limit int) []eventSummary {
	out := []eventSummary{}
	for i := range events[:min(limit, len(events))] {
		e := &events[i]
		out = append(out, eventSummary{
			LastSeen: kube.EventTime(e).UTC().Format(time.RFC3339), Type: e.Type, Reason: e.Reason,
			Object: e.InvolvedObject.Kind + "/" + e.InvolvedObject.Name, Namespace: e.InvolvedObject.Namespace,
			Count: kube.EventCount(e), Message: kube.Redact(e.Message),
		})
	}
	return out
}

type eventsInput struct {
	ClusterArg
	Namespace     string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	AllNamespaces bool   `json:"all_namespaces,omitempty" jsonschema:"search every namespace"`
	Kind          string `json:"kind,omitempty" jsonschema:"only events about this kind, e.g. Pod or PersistentVolumeClaim"`
	Name          string `json:"name,omitempty" jsonschema:"only events about the object with this name"`
	WarningsOnly  bool   `json:"warnings_only,omitempty" jsonschema:"leave out Normal events"`
	Limit         int    `json:"limit,omitempty" jsonschema:"maximum events to return, 1-200; default 50"`
}

type eventsOutput struct {
	Notice    string         `json:"notice"`
	Scope     string         `json:"scope"`
	Matched   int            `json:"matched" jsonschema:"events that matched before the limit was applied"`
	Truncated bool           `json:"truncated"`
	Events    []eventSummary `json:"events"`
}

func (t *tools) inspectEvents(ctx context.Context, in eventsInput) (eventsOutput, error) {
	out := eventsOutput{Notice: untrusted}
	limit, err := limitOr(in.Limit, 50, 200)
	if err != nil {
		return out, err
	}
	ns, err := t.scope(in.Namespace, in.AllNamespaces)
	if err != nil {
		return out, err
	}
	if err := t.client.Require(ctx, kube.EventsList(ns)); err != nil {
		return out, err
	}
	f := kube.EventFilter{Namespace: ns, Kind: in.Kind, Name: in.Name}
	if in.WarningsOnly {
		f.Type = corev1.EventTypeWarning
	}
	events, incomplete, err := t.client.ListEvents(ctx, f)
	if err != nil {
		return out, err
	}
	out.Scope, out.Matched = cmp.Or(ns, "all namespaces"), len(events)
	out.Events = summarizeEvents(events, limit)
	out.Truncated = incomplete || len(events) > limit
	return out, nil
}

type nodeInput struct {
	ClusterArg
	Name string `json:"name" jsonschema:"node name"`
}

type nodeResource struct {
	Resource         string `json:"resource"`
	Capacity         string `json:"capacity"`
	Allocatable      string `json:"allocatable"`
	Requested        string `json:"requested,omitempty" jsonschema:"sum of requests of the pods on the node"`
	RequestedPercent int64  `json:"requested_percent,omitempty" jsonschema:"requested as a share of allocatable"`
	Used             string `json:"used,omitempty" jsonschema:"current use, if metrics-server is installed"`
}

type nodeOutput struct {
	Notice         string           `json:"notice"`
	Name           string           `json:"name"`
	Healthy        bool             `json:"healthy"`
	Problems       []string         `json:"problems,omitempty"`
	Schedulable    bool             `json:"schedulable"`
	KubeletVersion string           `json:"kubelet_version"`
	OS             string           `json:"os"`
	Architecture   string           `json:"architecture"`
	Age            string           `json:"age"`
	Conditions     []kube.Condition `json:"conditions"`
	Taints         []string         `json:"taints,omitempty"`
	Resources      []nodeResource   `json:"resources"`
	PodCount       int              `json:"pod_count"`
	UnhealthyPods  []podSummary     `json:"unhealthy_pods,omitempty"`
	Events         []eventSummary   `json:"events,omitempty"`
	Gaps           gaps             `json:"gaps,omitempty"`
}

func (t *tools) inspectNode(ctx context.Context, in nodeInput) (nodeOutput, error) {
	out := nodeOutput{Notice: untrusted, Conditions: []kube.Condition{}, Resources: []nodeResource{}}
	if in.Name == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "name is required", "list_pods shows which node each pod runs on.")
	}
	if err := t.client.Require(ctx, kube.NodesGet()); err != nil {
		return out, err
	}
	n, err := t.client.API.CoreV1().Nodes().Get(ctx, in.Name, metav1.GetOptions{})
	if err != nil {
		return out, err
	}
	out.Name, out.Schedulable, out.Age = n.Name, !n.Spec.Unschedulable, age(n.CreationTimestamp)
	out.KubeletVersion, out.OS, out.Architecture = n.Status.NodeInfo.KubeletVersion, n.Status.NodeInfo.OSImage, n.Status.NodeInfo.Architecture
	for _, c := range n.Status.Conditions {
		out.Conditions = append(out.Conditions, kube.Condition{Type: string(c.Type), Status: string(c.Status), Reason: c.Reason, Message: kube.Redact(c.Message)})
	}
	_, out.Problems = nodeProblems(n)
	out.Healthy = len(out.Problems) == 0
	for _, x := range n.Spec.Taints {
		out.Taints = append(out.Taints, x.ToString())
	}

	names := []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory, corev1.ResourceEphemeralStorage}
	// Extended resources such as nvidia.com/gpu always contain a slash.
	for _, name := range slices.Sorted(maps.Keys(n.Status.Capacity)) {
		if strings.Contains(string(name), "/") {
			names = append(names, name)
		}
	}
	requested := corev1.ResourceList{}
	counted := false
	out.Gaps.try(ctx, t.client, "pods on the node", kube.PodsList(""), func() error {
		pods, incomplete, err := t.client.ListPods(ctx, "", metav1.ListOptions{FieldSelector: "spec.nodeName=" + n.Name})
		if err != nil {
			return err
		}
		for i := range pods {
			p := &pods[i]
			if p.Spec.NodeName != n.Name {
				continue
			}
			out.PodCount++
			if s := summarize(p); !s.Healthy && len(out.UnhealthyPods) < 20 {
				out.UnhealthyPods = append(out.UnhealthyPods, s)
			}
			if p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
				addRequests(requested, p, names)
			}
		}
		counted = !incomplete
		return nil
	})
	used := map[corev1.ResourceName]string{}
	out.Gaps.try(ctx, t.client, "current usage", kube.MetricsPermission("get", "nodes", ""), func() error {
		u, err := t.client.NodeUsage(ctx, n.Name)
		if err == nil {
			used[corev1.ResourceCPU], used[corev1.ResourceMemory] = formatCPU(u.CPU), formatMemory(u.Memory)
		}
		return err
	})
	for _, name := range append(names, corev1.ResourcePods) {
		capacity, alloc := n.Status.Capacity[name], n.Status.Allocatable[name]
		r := nodeResource{Resource: string(name), Capacity: capacity.String(), Allocatable: alloc.String(), Used: used[name]}
		if req := requested[name]; counted {
			r.Requested = req.String()
			if a := alloc.MilliValue(); a > 0 {
				r.RequestedPercent = int64(float64(req.MilliValue()) / float64(a) * 100)
			}
		}
		out.Resources = append(out.Resources, r)
	}
	// Events about nodes are stored in the default namespace.
	out.Gaps.try(ctx, t.client, "node events", kube.EventsList(metav1.NamespaceDefault), func() error {
		events, _, err := t.client.ListEvents(ctx, kube.EventFilter{Namespace: metav1.NamespaceDefault, Kind: "Node", Name: n.Name})
		out.Events = summarizeEvents(events, 10)
		return err
	})
	return out, nil
}

// addRequests adds a pod's effective requests: the larger of its regular
// containers together with sidecars, and its biggest init step, plus overhead.
func addRequests(total corev1.ResourceList, p *corev1.Pod, names []corev1.ResourceName) {
	for _, name := range names {
		var main, sidecars, initPeak resource.Quantity
		for _, c := range p.Spec.Containers {
			main.Add(c.Resources.Requests[name])
		}
		for _, c := range p.Spec.InitContainers {
			step := sidecars.DeepCopy()
			step.Add(c.Resources.Requests[name])
			if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
				sidecars = step
			}
			if step.Cmp(initPeak) > 0 {
				initPeak = step
			}
		}
		main.Add(sidecars)
		if initPeak.Cmp(main) > 0 {
			main = initPeak
		}
		main.Add(p.Spec.Overhead[name])
		sum := total[name]
		sum.Add(main)
		total[name] = sum
	}
	pods := total[corev1.ResourcePods]
	pods.Add(*resource.NewQuantity(1, resource.DecimalSI))
	total[corev1.ResourcePods] = pods
}

// nodeProblems explains what is wrong with a node, if anything.
func nodeProblems(n *corev1.Node) (ready bool, problems []string) {
	for _, c := range n.Status.Conditions {
		// Ready should be True; every other condition reports trouble.
		good := corev1.ConditionFalse
		if c.Type == corev1.NodeReady {
			good = corev1.ConditionTrue
			ready = c.Status == good
		}
		if c.Status != good && (c.Type == corev1.NodeReady || c.Status == corev1.ConditionTrue) {
			problems = append(problems, fmt.Sprintf("%s=%s: %s", c.Type, c.Status, kube.Redact(c.Message)))
		}
	}
	if !ready && len(problems) == 0 {
		problems = append(problems, "the node reports no Ready condition")
	}
	return ready, problems
}
