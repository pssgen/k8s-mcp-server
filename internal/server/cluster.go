package server

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authnv1 "k8s.io/api/authentication/v1"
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
	Name string `json:"name" jsonschema:"node name"`
}

type condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

type nodeResource struct {
	Resource         string `json:"resource"`
	Capacity         string `json:"capacity"`
	Allocatable      string `json:"allocatable"`
	Requested        string `json:"requested,omitempty" jsonschema:"sum of requests of the pods on the node"`
	RequestedPercent int64  `json:"requested_percent,omitempty" jsonschema:"requested as a share of allocatable"`
}

type nodeOutput struct {
	Notice         string         `json:"notice"`
	Name           string         `json:"name"`
	Healthy        bool           `json:"healthy"`
	Problems       []string       `json:"problems,omitempty"`
	Schedulable    bool           `json:"schedulable"`
	KubeletVersion string         `json:"kubelet_version"`
	OS             string         `json:"os"`
	Architecture   string         `json:"architecture"`
	Age            string         `json:"age"`
	Conditions     []condition    `json:"conditions"`
	Taints         []string       `json:"taints,omitempty"`
	Resources      []nodeResource `json:"resources"`
	PodCount       int            `json:"pod_count"`
	UnhealthyPods  []podSummary   `json:"unhealthy_pods,omitempty"`
	Events         []eventSummary `json:"events,omitempty"`
	Gaps           gaps           `json:"gaps,omitempty"`
}

func (t *tools) inspectNode(ctx context.Context, in nodeInput) (nodeOutput, error) {
	out := nodeOutput{Notice: untrusted, Conditions: []condition{}, Resources: []nodeResource{}}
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
	sawReady := false
	for _, c := range n.Status.Conditions {
		out.Conditions = append(out.Conditions, condition{string(c.Type), string(c.Status), c.Reason, kube.Redact(c.Message)})
		// Ready should be True; every other condition reports trouble.
		sawReady = sawReady || c.Type == corev1.NodeReady
		if c.Type == corev1.NodeReady && c.Status != corev1.ConditionTrue || c.Type != corev1.NodeReady && c.Status == corev1.ConditionTrue {
			out.Problems = append(out.Problems, fmt.Sprintf("%s=%s: %s", c.Type, c.Status, kube.Redact(c.Message)))
		}
	}
	if !sawReady {
		out.Problems = append(out.Problems, "the node reports no Ready condition")
	}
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
	for _, name := range append(names, corev1.ResourcePods) {
		capacity, alloc := n.Status.Capacity[name], n.Status.Allocatable[name]
		r := nodeResource{Resource: string(name), Capacity: capacity.String(), Allocatable: alloc.String()}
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

type deploymentInput struct {
	Namespace string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	Name      string `json:"name" jsonschema:"deployment name"`
}

type replicaCounts struct {
	Desired   int32 `json:"desired"`
	Updated   int32 `json:"updated"`
	Ready     int32 `json:"ready"`
	Available int32 `json:"available"`
}

type containerSummary struct {
	Name     string            `json:"name"`
	Init     bool              `json:"init,omitempty"`
	Image    string            `json:"image"`
	Command  []string          `json:"command,omitempty"`
	Env      []string          `json:"env,omitempty" jsonschema:"each entry is NAME=value or NAME and where its value comes from; likely credentials are redacted"`
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
	Probes   []string          `json:"probes,omitempty"`
}

type revision struct {
	Revision   string `json:"revision"`
	ReplicaSet string `json:"replica_set"`
	Replicas   int32  `json:"replicas"`
	Ready      int32  `json:"ready"`
	Age        string `json:"age"`
}

type deploymentOutput struct {
	Notice        string             `json:"notice"`
	Namespace     string             `json:"namespace"`
	Name          string             `json:"name"`
	RolledOut     bool               `json:"rolled_out" jsonschema:"true if every desired replica is updated and available"`
	Paused        bool               `json:"paused,omitempty"`
	Strategy      string             `json:"strategy"`
	Age           string             `json:"age"`
	Selector      string             `json:"selector"`
	Replicas      replicaCounts      `json:"replicas"`
	Conditions    []condition        `json:"conditions"`
	Containers    []containerSummary `json:"containers"`
	Revisions     []revision         `json:"revisions,omitempty" jsonschema:"newest first, at most 5"`
	UnhealthyPods []podSummary       `json:"unhealthy_pods,omitempty"`
	Events        []eventSummary     `json:"events,omitempty"`
	Gaps          gaps               `json:"gaps,omitempty"`
}

func (t *tools) describeDeployment(ctx context.Context, in deploymentInput) (deploymentOutput, error) {
	ns := t.namespace(in.Namespace)
	out := deploymentOutput{Notice: untrusted, Namespace: ns, Name: in.Name, Conditions: []condition{}, Containers: []containerSummary{}}
	if in.Name == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "name is required", "")
	}
	if err := t.client.Require(ctx, kube.DeploymentsGet(ns)); err != nil {
		return out, err
	}
	d, err := t.client.API.AppsV1().Deployments(ns).Get(ctx, in.Name, metav1.GetOptions{})
	if err != nil {
		return out, err
	}
	desired := int32(1)
	if d.Spec.Replicas != nil {
		desired = *d.Spec.Replicas
	}
	out.Replicas = replicaCounts{desired, d.Status.UpdatedReplicas, d.Status.ReadyReplicas, d.Status.AvailableReplicas}
	out.RolledOut = d.Status.ObservedGeneration >= d.Generation && d.Status.UpdatedReplicas == desired &&
		d.Status.Replicas == desired && d.Status.AvailableReplicas == desired
	out.Paused, out.Strategy, out.Age = d.Spec.Paused, string(d.Spec.Strategy.Type), age(d.CreationTimestamp)
	out.Selector = metav1.FormatLabelSelector(d.Spec.Selector)
	for _, c := range d.Status.Conditions {
		out.Conditions = append(out.Conditions, condition{string(c.Type), string(c.Status), c.Reason, kube.Redact(c.Message)})
	}
	for _, c := range d.Spec.Template.Spec.InitContainers {
		s := summarizeContainer(c)
		s.Init = true
		out.Containers = append(out.Containers, s)
	}
	for _, c := range d.Spec.Template.Spec.Containers {
		out.Containers = append(out.Containers, summarizeContainer(c))
	}

	owned := map[string]bool{}
	out.Gaps.try(ctx, t.client, "revisions", kube.ReplicaSetsList(ns), func() error {
		sets, err := t.client.API.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{LabelSelector: out.Selector})
		if err != nil {
			return err
		}
		mine := slices.DeleteFunc(sets.Items, func(rs appsv1.ReplicaSet) bool { return !metav1.IsControlledBy(&rs, d) })
		number := func(rs appsv1.ReplicaSet) int {
			n, _ := strconv.Atoi(rs.Annotations["deployment.kubernetes.io/revision"])
			return n
		}
		slices.SortFunc(mine, func(a, b appsv1.ReplicaSet) int { return cmp.Compare(number(b), number(a)) })
		for i, rs := range mine {
			owned[string(rs.UID)] = true
			if i < 5 {
				out.Revisions = append(out.Revisions, revision{strconv.Itoa(number(rs)), rs.Name, rs.Status.Replicas, rs.Status.ReadyReplicas, age(rs.CreationTimestamp)})
			}
		}
		return nil
	})
	// Without the ReplicaSets, ownership of the pods cannot be established.
	if len(owned) > 0 {
		out.Gaps.try(ctx, t.client, "pods", kube.PodsList(ns), func() error {
			pods, _, err := t.client.ListPods(ctx, ns, metav1.ListOptions{LabelSelector: out.Selector})
			for i := range pods {
				o := metav1.GetControllerOf(&pods[i])
				if s := summarize(&pods[i]); o != nil && owned[string(o.UID)] && !s.Healthy && len(out.UnhealthyPods) < 20 {
					out.UnhealthyPods = append(out.UnhealthyPods, s)
				}
			}
			return err
		})
	}
	out.Gaps.try(ctx, t.client, "events", kube.EventsList(ns), func() error {
		events, _, err := t.client.ListEvents(ctx, kube.EventFilter{Namespace: ns, Kind: "Deployment", Name: d.Name})
		out.Events = summarizeEvents(events, 10)
		return err
	})
	return out, nil
}

func summarizeContainer(c corev1.Container) containerSummary {
	s := containerSummary{Name: c.Name, Image: c.Image, Requests: quantities(c.Resources.Requests), Limits: quantities(c.Resources.Limits),
		Command: kube.RedactArgs(append(slices.Clone(c.Command), c.Args...))}
	for _, e := range c.Env {
		s.Env = append(s.Env, describeEnv(e))
	}
	for _, f := range c.EnvFrom {
		switch {
		case f.SecretRef != nil:
			s.Env = append(s.Env, "all keys of Secret "+f.SecretRef.Name)
		case f.ConfigMapRef != nil:
			s.Env = append(s.Env, "all keys of ConfigMap "+f.ConfigMapRef.Name)
		}
	}
	for _, p := range []struct {
		name  string
		probe *corev1.Probe
	}{{"startup", c.StartupProbe}, {"liveness", c.LivenessProbe}, {"readiness", c.ReadinessProbe}} {
		if p.probe != nil {
			s.Probes = append(s.Probes, p.name+": "+describeProbe(p.probe))
		}
	}
	return s
}

func describeEnv(e corev1.EnvVar) string {
	if v := e.ValueFrom; v != nil {
		switch {
		case v.SecretKeyRef != nil:
			return fmt.Sprintf("%s from Secret %s key %s", e.Name, v.SecretKeyRef.Name, v.SecretKeyRef.Key)
		case v.ConfigMapKeyRef != nil:
			return fmt.Sprintf("%s from ConfigMap %s key %s", e.Name, v.ConfigMapKeyRef.Name, v.ConfigMapKeyRef.Key)
		case v.FieldRef != nil:
			return fmt.Sprintf("%s from field %s", e.Name, v.FieldRef.FieldPath)
		}
		return e.Name + " from another source"
	}
	return e.Name + "=" + kube.RedactEnv(e.Name, e.Value)
}

func describeProbe(p *corev1.Probe) string {
	what := "custom"
	switch {
	case p.HTTPGet != nil:
		what = fmt.Sprintf("HTTP GET :%s%s", p.HTTPGet.Port.String(), kube.Redact(p.HTTPGet.Path))
	case p.TCPSocket != nil:
		what = "TCP :" + p.TCPSocket.Port.String()
	case p.GRPC != nil:
		what = fmt.Sprintf("gRPC :%d", p.GRPC.Port)
	case p.Exec != nil:
		what = fmt.Sprintf("exec %v", kube.RedactArgs(p.Exec.Command))
	}
	return fmt.Sprintf("%s, delay %ds, every %ds, timeout %ds, %d failures allowed", what, p.InitialDelaySeconds, p.PeriodSeconds, p.TimeoutSeconds, p.FailureThreshold)
}

func quantities(l corev1.ResourceList) map[string]string {
	out := map[string]string{}
	for k, v := range l {
		out[string(k)] = v.String()
	}
	return out
}

type permissionsInput struct {
	Namespace     string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	AllNamespaces bool   `json:"all_namespaces,omitempty" jsonschema:"check cluster-wide access instead of one namespace"`
}

type toolAccess struct {
	Tool            string            `json:"tool"`
	Status          string            `json:"status" jsonschema:"available, limited (works with less detail), denied by RBAC, or disabled by the server's settings"`
	MissingRequired []kube.Permission `json:"missing_required,omitempty"`
	MissingOptional []kube.Permission `json:"missing_optional,omitempty"`
}

type permissionsOutput struct {
	Identity              string       `json:"identity" jsonschema:"Kubernetes user this server acts as"`
	Scope                 string       `json:"scope"`
	RemediationEnabled    bool         `json:"remediation_enabled"`
	RemediationNamespaces []string     `json:"remediation_namespaces,omitempty"`
	Tools                 []toolAccess `json:"tools"`
}

func (t *tools) checkPermissions(ctx context.Context, in permissionsInput) (permissionsOutput, error) {
	out := permissionsOutput{Identity: "unknown", RemediationEnabled: t.cfg.EnableRemediation, RemediationNamespaces: t.cfg.RemediationNamespaces}
	ns, err := t.scope(in.Namespace, in.AllNamespaces)
	if err != nil {
		return out, err
	}
	out.Scope = cmp.Or(ns, "all namespaces")
	if r, err := t.client.API.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authnv1.SelfSubjectReview{}, metav1.CreateOptions{}); err == nil {
		out.Identity = r.Status.UserInfo.Username
	}
	type perms = []kube.Permission
	needs := []struct {
		tool               string
		required, optional perms
		changes            bool
	}{
		{tool: "list_pods", required: perms{kube.PodsList(ns)}},
		{tool: "inspect_node", required: perms{kube.NodesGet()}, optional: perms{kube.PodsList(""), kube.EventsList(metav1.NamespaceDefault)}},
		{tool: "get_pod_logs", required: perms{kube.PodsGet(ns), kube.PodLogs(ns)}},
		{tool: "describe_deployment", required: perms{kube.DeploymentsGet(ns)}, optional: perms{kube.ReplicaSetsList(ns), kube.PodsList(ns), kube.EventsList(ns)}},
		{tool: "inspect_events", required: perms{kube.EventsList(ns)}},
		{tool: "diagnose_pod_failure", required: perms{kube.PodsGet(ns)}, optional: perms{kube.EventsList(ns), kube.PodLogs(ns), kube.NodesGet(), kube.PVCsGet(ns), kube.ReplicaSetsGet(ns)}},
		{tool: "restart_deployment", required: perms{kube.DeploymentsGet(ns), kube.DeploymentsPatch(ns)}, changes: true},
		{tool: "scale_deployment", required: perms{kube.DeploymentsGet(ns), kube.DeploymentsScale(ns)}, changes: true},
		{tool: "delete_pod", required: perms{kube.PodsGet(ns), kube.PodsDelete(ns)}, changes: true},
	}
	var all perms
	for _, n := range needs {
		for _, p := range slices.Concat(n.required, n.optional) {
			if !slices.Contains(all, p) {
				all = append(all, p)
			}
		}
	}
	missing, err := t.client.Missing(ctx, all...)
	if err != nil {
		return out, err
	}
	lacking := func(want perms) (l perms) {
		for _, p := range want {
			if slices.Contains(missing, p) {
				l = append(l, p)
			}
		}
		return l
	}
	for _, n := range needs {
		a := toolAccess{Tool: n.tool, Status: "available", MissingRequired: lacking(n.required), MissingOptional: lacking(n.optional)}
		switch {
		case n.changes && (!t.cfg.EnableRemediation || !slices.Contains(t.cfg.RemediationNamespaces, ns)):
			a = toolAccess{Tool: n.tool, Status: "disabled"}
		case len(a.MissingRequired) > 0:
			a.Status = "denied"
		case len(a.MissingOptional) > 0:
			a.Status = "limited"
		}
		out.Tools = append(out.Tools, a)
	}
	return out, nil
}
