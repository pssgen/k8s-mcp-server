package kube

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Usage is the CPU and memory one pod or node uses right now.
type Usage struct {
	Namespace, Name string
	CPU, Memory     resource.Quantity
}

func metricsGVR(what string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: "metrics.k8s.io", Version: "v1beta1", Resource: what}
}

// MetricsPermission returns the permission for a verb on "pods" or "nodes"
// usage.
func MetricsPermission(verb, what, ns string) Permission {
	return Permission{Verb: verb, Group: "metrics.k8s.io", Resource: what, Namespace: ns}
}

// ListUsage reads current usage of "pods" or "nodes" from metrics-server.
func (c *Client) ListUsage(ctx context.Context, what, ns string) ([]Usage, error) {
	list, err := c.Dynamic.Resource(metricsGVR(what)).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, metricsError(err)
	}
	out := make([]Usage, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, parseUsage(&list.Items[i]))
	}
	return out, nil
}

// NodeUsage reads one node's current usage.
func (c *Client) NodeUsage(ctx context.Context, name string) (Usage, error) {
	u, err := c.Dynamic.Resource(metricsGVR("nodes")).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return Usage{}, metricsError(err)
	}
	return parseUsage(u), nil
}

func metricsError(err error) error {
	switch {
	case apierrors.IsNotFound(err):
		return NewError(CodeUnavailable, "no usage data: metrics-server is not installed, or has none for this object yet", "Requests and limits are still shown by inspect_node and describe_workload.")
	case apierrors.IsServiceUnavailable(err):
		return NewError(CodeUnavailable, "metrics-server is installed but not answering", "Check its pods in kube-system with list_pods.")
	}
	return err
}

func parseUsage(u *unstructured.Unstructured) Usage {
	out := Usage{Namespace: u.GetNamespace(), Name: u.GetName()}
	add := func(usage map[string]string) {
		for k, sum := range map[corev1.ResourceName]*resource.Quantity{corev1.ResourceCPU: &out.CPU, corev1.ResourceMemory: &out.Memory} {
			if q, err := resource.ParseQuantity(usage[string(k)]); err == nil {
				sum.Add(q)
			}
		}
	}
	if m, ok, _ := unstructured.NestedStringMap(u.Object, "usage"); ok {
		add(m)
	}
	containers, _, _ := unstructured.NestedSlice(u.Object, "containers")
	for _, x := range containers {
		if x, ok := x.(map[string]any); ok {
			if m, ok, _ := unstructured.NestedStringMap(x, "usage"); ok {
				add(m)
			}
		}
	}
	return out
}
