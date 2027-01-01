package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type listClustersOutput struct {
	Clusters []kube.ClusterInfo `json:"clusters"`
}

func (t *tools) listClusters(context.Context, struct{ ClusterArg }) (listClustersOutput, error) {
	return listClustersOutput{t.clusters.List()}, nil
}

type listResourcesInput struct {
	ClusterArg
	Kind          string `json:"kind" jsonschema:"resource type, e.g. nodes, services, deploy, or certificates.cert-manager.io for custom resources"`
	Namespace     string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace; ignored for cluster-wide types"`
	AllNamespaces bool   `json:"all_namespaces,omitempty" jsonschema:"list across every namespace"`
	LabelSelector string `json:"label_selector,omitempty" jsonschema:"label selector, e.g. app=web"`
	Limit         int    `json:"limit,omitempty" jsonschema:"maximum objects to return, 1-500; default 50"`
}

type listResourcesOutput struct {
	Notice    string     `json:"notice"`
	Kind      string     `json:"kind"`
	Scope     string     `json:"scope"`
	Columns   []string   `json:"columns"`
	Rows      [][]string `json:"rows" jsonschema:"one list of cells per object, in column order"`
	Truncated bool       `json:"truncated"`
	Remaining int64      `json:"remaining,omitempty" jsonschema:"objects not shown, if known"`
}

func (t *tools) listResources(ctx context.Context, in listResourcesInput) (listResourcesOutput, error) {
	out := listResourcesOutput{Notice: untrusted}
	limit, err := limitOr(in.Limit, 50, 500)
	if err != nil {
		return out, err
	}
	ns, err := t.scope(in.Namespace, in.AllNamespaces)
	if err != nil {
		return out, err
	}
	if _, err := labels.Parse(in.LabelSelector); err != nil {
		return out, kube.NewError(kube.CodeInvalidInput, "invalid label_selector: "+err.Error(), "")
	}
	r, err := t.client.Resolve(in.Kind)
	if err != nil {
		return out, err
	}
	out.Kind, out.Scope = r.Kind, cmp.Or(ns, "all namespaces")
	if !r.Namespaced {
		ns, out.Scope = "", "cluster"
	}
	if err := t.client.Require(ctx, r.Permission("list", ns)); err != nil {
		return out, err
	}
	table, err := t.client.ListTable(ctx, r, ns, in.LabelSelector, limit)
	if err != nil {
		return out, err
	}
	out.Columns, out.Rows, out.Truncated, out.Remaining = table.Columns, table.Rows, table.More, table.Remaining
	return out, nil
}

type getResourceInput struct {
	ClusterArg
	Kind      string `json:"kind" jsonschema:"resource type, e.g. Service, ingress, or certificates.cert-manager.io for custom resources"`
	Namespace string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace; ignored for cluster-wide types"`
	Name      string `json:"name" jsonschema:"object name"`
}

type getResourceOutput struct {
	Notice    string         `json:"notice"`
	Truncated bool           `json:"truncated" jsonschema:"true if long values were shortened"`
	Object    map[string]any `json:"object"`
}

func (t *tools) getResource(ctx context.Context, in getResourceInput) (getResourceOutput, error) {
	out := getResourceOutput{Notice: untrusted}
	if in.Name == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "name is required", "list_resources shows the names.")
	}
	r, err := t.client.Resolve(in.Kind)
	if err != nil {
		return out, err
	}
	ns := ""
	if r.Namespaced {
		ns = t.namespace(in.Namespace)
	}
	if err := t.client.Require(ctx, r.Permission("get", ns)); err != nil {
		return out, err
	}
	out.Object, out.Truncated, err = t.client.GetObject(ctx, r, ns, in.Name)
	return out, err
}

type usageInput struct {
	ClusterArg
	Of            string `json:"of,omitempty" jsonschema:"pods (default) or nodes"`
	Namespace     string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	AllNamespaces bool   `json:"all_namespaces,omitempty" jsonschema:"include pods of every namespace"`
	SortBy        string `json:"sort_by,omitempty" jsonschema:"cpu (default) or memory"`
	Limit         int    `json:"limit,omitempty" jsonschema:"maximum entries to return, 1-200; default 20"`
}

type usageEntry struct {
	Namespace     string `json:"namespace,omitempty"`
	Name          string `json:"name"`
	CPU           string `json:"cpu"`
	Memory        string `json:"memory"`
	CPUPercent    *int64 `json:"cpu_percent,omitempty" jsonschema:"share of the CPU limit for pods, of allocatable CPU for nodes"`
	MemoryPercent *int64 `json:"memory_percent,omitempty" jsonschema:"share of the memory limit for pods, of allocatable memory for nodes; near 100 a pod risks an OOM kill"`
}

type usageOutput struct {
	Scope     string       `json:"scope"`
	Matched   int          `json:"matched"`
	Truncated bool         `json:"truncated"`
	Usage     []usageEntry `json:"usage" jsonschema:"highest use first"`
	Gaps      gaps         `json:"gaps,omitempty"`
}

func (t *tools) resourceUsage(ctx context.Context, in usageInput) (usageOutput, error) {
	out := usageOutput{Usage: []usageEntry{}}
	limit, err := limitOr(in.Limit, 20, 200)
	if err != nil {
		return out, err
	}
	what := cmp.Or(in.Of, "pods")
	sortBy := cmp.Or(in.SortBy, "cpu")
	if what != "pods" && what != "nodes" || sortBy != "cpu" && sortBy != "memory" {
		return out, kube.NewError(kube.CodeInvalidInput, "of must be pods or nodes, and sort_by must be cpu or memory", "")
	}
	ns, err := t.scope(in.Namespace, in.AllNamespaces)
	if err != nil {
		return out, err
	}
	out.Scope = cmp.Or(ns, "all namespaces")
	if what == "nodes" {
		ns, out.Scope = "", "cluster"
	}
	if err := t.client.Require(ctx, kube.MetricsPermission("list", what, ns)); err != nil {
		return out, err
	}
	b := t.batch()
	var usage []kube.Usage
	var usageErr error
	b.run(func(*gaps) { usage, usageErr = t.client.ListUsage(ctx, what, ns) })
	// ceilings holds what each pod or node may use at most.
	type ceiling struct{ cpu, memory resource.Quantity }
	ceilings := map[string]ceiling{}
	if what == "nodes" {
		b.try("allocatable resources", kube.NodesList(), func() error {
			nodes, err := t.client.API.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
			if err != nil {
				return err
			}
			for _, n := range nodes.Items {
				ceilings["/"+n.Name] = ceiling{*n.Status.Allocatable.Cpu(), *n.Status.Allocatable.Memory()}
			}
			return nil
		})
	} else {
		b.try("limits", kube.PodsList(ns), func() error {
			pods, _, err := t.client.ListPods(ctx, ns, metav1.ListOptions{})
			for i := range pods {
				ceilings[pods[i].Namespace+"/"+pods[i].Name] = ceiling{podLimit(&pods[i], corev1.ResourceCPU), podLimit(&pods[i], corev1.ResourceMemory)}
			}
			return err
		})
	}
	b.wait(&out.Gaps)
	if usageErr != nil {
		return out, usageErr
	}
	slices.SortFunc(usage, func(a, b kube.Usage) int {
		byUse := b.CPU.Cmp(a.CPU)
		if sortBy == "memory" {
			byUse = b.Memory.Cmp(a.Memory)
		}
		return cmp.Or(byUse, cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	out.Matched, out.Truncated = len(usage), len(usage) > limit
	for _, u := range usage[:min(limit, len(usage))] {
		c := ceilings[u.Namespace+"/"+u.Name]
		out.Usage = append(out.Usage, usageEntry{Namespace: u.Namespace, Name: u.Name, CPU: formatCPU(u.CPU), Memory: formatMemory(u.Memory),
			CPUPercent: percent(u.CPU, c.cpu), MemoryPercent: percent(u.Memory, c.memory)})
	}
	return out, nil
}

// podLimit sums a pod's container limits. If any container has none, the pod
// as a whole has none, which is reported as zero.
func podLimit(p *corev1.Pod, name corev1.ResourceName) resource.Quantity {
	var sum resource.Quantity
	containers := slices.Clone(p.Spec.Containers)
	for _, c := range p.Spec.InitContainers {
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			containers = append(containers, c)
		}
	}
	for _, c := range containers {
		q, ok := c.Resources.Limits[name]
		if !ok {
			return resource.Quantity{}
		}
		sum.Add(q)
	}
	return sum
}

func percent(part, whole resource.Quantity) *int64 {
	if whole.IsZero() {
		return nil
	}
	p := int64(part.AsApproximateFloat64() / whole.AsApproximateFloat64() * 100)
	return &p
}

func formatCPU(q resource.Quantity) string    { return fmt.Sprintf("%dm", q.MilliValue()) }
func formatMemory(q resource.Quantity) string { return fmt.Sprintf("%dMi", q.Value()>>20) }
