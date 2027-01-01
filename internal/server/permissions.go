package server

import (
	"cmp"
	"context"
	"slices"

	authnv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type permissionsInput struct {
	ClusterArg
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
	Cluster               string       `json:"cluster"`
	Scope                 string       `json:"scope"`
	RemediationEnabled    bool         `json:"remediation_enabled"`
	RemediationNamespaces []string     `json:"remediation_namespaces,omitempty"`
	Approval              string       `json:"approval,omitempty" jsonschema:"who approves changes when they come through this client"`
	Tools                 []toolAccess `json:"tools" jsonschema:"list_resources and get_resource are left out because their access depends on the kind"`
}

func (t *tools) checkPermissions(ctx context.Context, in permissionsInput) (permissionsOutput, error) {
	out := permissionsOutput{Identity: "unknown", Cluster: t.client.Name, RemediationEnabled: t.cfg.EnableRemediation, RemediationNamespaces: t.cfg.RemediationNamespaces}
	if t.cfg.EnableRemediation {
		out.Approval = "The agent confirms changes with a token, because this client cannot ask the user. Rely on the client's own tool prompts."
		if t.asksUser {
			out.Approval = "This client says it can ask the user, so every change waits for their answer there."
		}
	}
	ns, err := t.scope(in.Namespace, in.AllNamespaces)
	if err != nil {
		return out, err
	}
	out.Scope = cmp.Or(ns, "all namespaces")
	if r, err := t.client.API.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authnv1.SelfSubjectReview{}, metav1.CreateOptions{}); err == nil {
		out.Identity = r.Status.UserInfo.Username
	}
	type perms = []kube.Permission
	work := func(verb, sub string, kinds ...string) (p perms) {
		for _, k := range kinds {
			p = append(p, kube.WorkloadPermission(verb, k, sub, ns))
		}
		return p
	}
	rolling := []string{kube.Deployment, kube.StatefulSet, kube.DaemonSet}
	needs := []struct {
		tool               string
		required, optional perms
		changes, node      bool
	}{
		{tool: "cluster_overview", optional: slices.Concat(perms{kube.PodsList(ns), kube.NodesList(), kube.PVCsList(ns), kube.EventsList(ns)}, work("list", "", append(rolling, kube.Job)...))},
		{tool: "diagnose_workload", required: work("get", "", kube.Deployment), optional: slices.Concat(work("get", "", kube.StatefulSet, kube.DaemonSet, kube.Job, kube.CronJob),
			perms{kube.PodsList(ns), kube.PodLogs(ns), kube.EventsList(ns), kube.ReplicaSetsList(ns), kube.NodesGet(), kube.PVCsGet(ns), quotasList(ns), budgetsList(ns), autoscalersList(ns)})},
		{tool: "diagnose_service", required: perms{servicesPermission("get", ns)}, optional: perms{kube.PodsList(ns), kube.PodsList(metav1.NamespaceSystem), kube.Permission{Verb: "list", Group: "discovery.k8s.io", Resource: "endpointslices", Namespace: ns},
			netPermission("list", "networkpolicies", ns), netPermission("list", "ingresses", ns), netPermission("list", "ingressclasses", "")}},
		{tool: "what_changed", optional: slices.Concat(work("list", "", rolling...), perms{kube.ReplicaSetsList(ns), kube.Permission{Verb: "list", Group: "apps", Resource: "controllerrevisions", Namespace: ns}, kube.EventsList(ns),
			kube.Permission{Verb: "list", Resource: "configmaps", Namespace: ns}})},
		{tool: "list_pods", required: perms{kube.PodsList(ns)}},
		{tool: "diagnose_pod_failure", required: perms{kube.PodsGet(ns)}, optional: perms{kube.EventsList(ns), kube.PodLogs(ns), kube.NodesGet(), kube.PVCsGet(ns), kube.ReplicaSetsGet(ns)}},
		{tool: "get_pod_logs", required: perms{kube.PodsGet(ns), kube.PodLogs(ns)}},
		{tool: "describe_workload", required: work("get", "", kube.Deployment),
			optional: slices.Concat(work("get", "", kube.StatefulSet, kube.DaemonSet, kube.Job, kube.CronJob), perms{kube.ReplicaSetsList(ns), kube.PodsList(ns), kube.EventsList(ns)})},
		{tool: "inspect_node", required: perms{kube.NodesGet()}, optional: perms{kube.PodsList(""), kube.EventsList(metav1.NamespaceDefault), kube.MetricsPermission("get", "nodes", "")}},
		{tool: "inspect_events", required: perms{kube.EventsList(ns)}},
		{tool: "resource_usage", required: perms{kube.MetricsPermission("list", "pods", ns)}, optional: perms{kube.MetricsPermission("list", "nodes", ""), kube.PodsList(ns), kube.NodesList()}},
		{tool: "restart_workload", required: slices.Concat(work("get", "", kube.Deployment), work("patch", "", kube.Deployment)),
			optional: slices.Concat(work("get", "", rolling[1:]...), work("patch", "", rolling[1:]...)), changes: true},
		{tool: "scale_workload", required: slices.Concat(work("get", "", kube.Deployment), work("update", "scale", kube.Deployment)),
			optional: slices.Concat(work("get", "", kube.StatefulSet), work("update", "scale", kube.StatefulSet)), changes: true},
		{tool: "rollback_workload", required: slices.Concat(work("get", "", kube.Deployment), work("patch", "", kube.Deployment), perms{kube.ReplicaSetsList(ns)}),
			optional: slices.Concat(work("get", "", rolling[1:]...), work("patch", "", rolling[1:]...), perms{kube.RevisionsList(kube.StatefulSet, ns)}), changes: true},
		{tool: "set_image", required: slices.Concat(work("get", "", kube.Deployment), work("patch", "", kube.Deployment), perms{kube.ReplicaSetsList(ns)}),
			optional: slices.Concat(work("get", "", rolling[1:]...), work("patch", "", rolling[1:]...), perms{kube.RevisionsList(kube.StatefulSet, ns)}), changes: true},
		{tool: "set_resources", required: slices.Concat(work("get", "", kube.Deployment), work("patch", "", kube.Deployment), perms{kube.ReplicaSetsList(ns)}),
			optional: slices.Concat(work("get", "", rolling[1:]...), work("patch", "", rolling[1:]...), perms{kube.RevisionsList(kube.StatefulSet, ns)}), changes: true},
		{tool: "cordon_node", required: perms{kube.NodesGet(), kube.NodesPatch()}, node: true},
		{tool: "uncordon_node", required: perms{kube.NodesGet(), kube.NodesPatch()}, node: true},
		{tool: "drain_node", required: perms{kube.NodesGet(), kube.NodesPatch(), kube.NodesList(), kube.PodsList(""), kube.PodsEvict(ns)}, node: true},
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
		case n.changes && !t.cfg.MayChange(t.client.Name, t.clusters.Default(), ns), n.node && !t.cfg.MayChangeNodes(t.client.Name, t.clusters.Default()):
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
