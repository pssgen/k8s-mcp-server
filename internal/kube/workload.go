package kube

import (
	"context"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Workload kinds.
const (
	Deployment  = "Deployment"
	StatefulSet = "StatefulSet"
	DaemonSet   = "DaemonSet"
	Job         = "Job"
	CronJob     = "CronJob"
)

// Condition is the common shape of every status condition.
type Condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// Workload is the common view of Deployments, StatefulSets, DaemonSets, Jobs
// and CronJobs.
type Workload struct {
	metav1.ObjectMeta
	Kind       string
	Selector   *metav1.LabelSelector
	Template   corev1.PodTemplateSpec
	Conditions []Condition

	// Set for Deployments, StatefulSets and DaemonSets.
	Strategy                           string
	Paused                             bool
	Desired, Updated, Ready, Available int32
	RolledOut                          bool
	// Observed means the status describes the current spec. Settled means every
	// wanted pod is available, whatever its revision.
	Observed, Settled bool

	Job     *batchv1.Job
	CronJob *batchv1.CronJob
}

// Scalable reports whether the kind has replicas to set.
func (w *Workload) Scalable() bool { return w.Kind == Deployment || w.Kind == StatefulSet }

// Rolling reports whether the kind runs pods continuously.
func (w *Workload) Rolling() bool { return w.Scalable() || w.Kind == DaemonSet }

// WorkloadKind normalizes what people write; "" means Deployment.
func WorkloadKind(s string) (string, error) {
	switch strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), "s") {
	case "", "deployment", "deploy":
		return Deployment, nil
	case "statefulset", "st": // "sts" without its final s
		return StatefulSet, nil
	case "daemonset", "d": // "ds" without its final s
		return DaemonSet, nil
	case "job":
		return Job, nil
	case "cronjob", "cj":
		return CronJob, nil
	}
	return "", NewError(CodeInvalidInput, fmt.Sprintf("%q is not a workload kind", s), "Use Deployment, StatefulSet, DaemonSet, Job or CronJob. For other kinds use get_resource.")
}

// WorkloadPermission returns the permission for a verb on a workload kind.
func WorkloadPermission(verb, kind, subresource, ns string) Permission {
	group := "apps"
	if kind == Job || kind == CronJob {
		group = "batch"
	}
	return Permission{Verb: verb, Group: group, Resource: strings.ToLower(kind) + "s", Subresource: subresource, Namespace: ns}
}

// GetWorkload reads one workload. kind must be normalized.
func (c *Client) GetWorkload(ctx context.Context, kind, ns, name string) (*Workload, error) {
	get := metav1.GetOptions{}
	switch kind {
	case Deployment:
		d, err := c.API.AppsV1().Deployments(ns).Get(ctx, name, get)
		if err != nil {
			return nil, err
		}
		return FromDeployment(d), nil
	case StatefulSet:
		s, err := c.API.AppsV1().StatefulSets(ns).Get(ctx, name, get)
		if err != nil {
			return nil, err
		}
		return FromStatefulSet(s), nil
	case DaemonSet:
		d, err := c.API.AppsV1().DaemonSets(ns).Get(ctx, name, get)
		if err != nil {
			return nil, err
		}
		return FromDaemonSet(d), nil
	case Job:
		j, err := c.API.BatchV1().Jobs(ns).Get(ctx, name, get)
		if err != nil {
			return nil, err
		}
		w := &Workload{ObjectMeta: j.ObjectMeta, Kind: Job, Selector: j.Spec.Selector, Template: j.Spec.Template, Job: j}
		for _, x := range j.Status.Conditions {
			w.Conditions = append(w.Conditions, Condition{string(x.Type), string(x.Status), x.Reason, Redact(x.Message)})
		}
		return w, nil
	case CronJob:
		j, err := c.API.BatchV1().CronJobs(ns).Get(ctx, name, get)
		if err != nil {
			return nil, err
		}
		return &Workload{ObjectMeta: j.ObjectMeta, Kind: CronJob, Template: j.Spec.JobTemplate.Spec.Template, CronJob: j}, nil
	}
	return nil, NewError(CodeInvalidInput, fmt.Sprintf("%q is not a workload kind", kind), "")
}

func orOne(n *int32) int32 {
	if n == nil {
		return 1
	}
	return *n
}

// FromDeployment converts a Deployment.
func FromDeployment(d *appsv1.Deployment) *Workload {
	s := d.Status
	w := &Workload{ObjectMeta: d.ObjectMeta, Kind: Deployment, Selector: d.Spec.Selector, Template: d.Spec.Template,
		Strategy: string(d.Spec.Strategy.Type), Paused: d.Spec.Paused,
		Desired: orOne(d.Spec.Replicas), Updated: s.UpdatedReplicas, Ready: s.ReadyReplicas, Available: s.AvailableReplicas}
	w.Observed = s.ObservedGeneration >= d.Generation
	w.Settled = w.Observed && s.Replicas == w.Desired && w.Available == w.Desired
	w.RolledOut = w.Settled && w.Updated == w.Desired
	for _, x := range s.Conditions {
		w.Conditions = append(w.Conditions, Condition{string(x.Type), string(x.Status), x.Reason, Redact(x.Message)})
	}
	return w
}

// FromStatefulSet converts a StatefulSet.
func FromStatefulSet(d *appsv1.StatefulSet) *Workload {
	s := d.Status
	w := &Workload{ObjectMeta: d.ObjectMeta, Kind: StatefulSet, Selector: d.Spec.Selector, Template: d.Spec.Template,
		Strategy: string(d.Spec.UpdateStrategy.Type),
		Desired:  orOne(d.Spec.Replicas), Updated: s.UpdatedReplicas, Ready: s.ReadyReplicas, Available: s.AvailableReplicas}
	// A partition deliberately keeps the lower ordinals on the old revision.
	target := w.Desired
	if r := d.Spec.UpdateStrategy.RollingUpdate; r != nil && r.Partition != nil {
		target = max(0, w.Desired-*r.Partition)
	}
	w.Observed = s.ObservedGeneration >= d.Generation
	w.Settled = w.Observed && s.Replicas == w.Desired && w.Available == w.Desired
	w.RolledOut = w.Settled && w.Updated >= target
	for _, x := range s.Conditions {
		w.Conditions = append(w.Conditions, Condition{string(x.Type), string(x.Status), x.Reason, Redact(x.Message)})
	}
	return w
}

// FromDaemonSet converts a DaemonSet.
func FromDaemonSet(d *appsv1.DaemonSet) *Workload {
	s := d.Status
	w := &Workload{ObjectMeta: d.ObjectMeta, Kind: DaemonSet, Selector: d.Spec.Selector, Template: d.Spec.Template,
		Strategy: string(d.Spec.UpdateStrategy.Type),
		Desired:  s.DesiredNumberScheduled, Updated: s.UpdatedNumberScheduled, Ready: s.NumberReady, Available: s.NumberAvailable}
	w.Observed = s.ObservedGeneration >= d.Generation
	w.Settled = w.Observed && w.Available == w.Desired
	w.RolledOut = w.Settled && w.Updated == w.Desired
	for _, x := range s.Conditions {
		w.Conditions = append(w.Conditions, Condition{string(x.Type), string(x.Status), x.Reason, Redact(x.Message)})
	}
	return w
}

// JobFailed returns the failure reason if the job has failed for good.
func JobFailed(j *batchv1.Job) (string, bool) {
	for _, c := range j.Status.Conditions {
		if c.Type == batchv1.JobFailed && c.Status == corev1.ConditionTrue {
			return c.Reason + ": " + Redact(c.Message), true
		}
	}
	return "", false
}

// ListWorkloads lists Deployments, StatefulSets or DaemonSets, up to MaxScan.
func (c *Client) ListWorkloads(ctx context.Context, kind, ns string) ([]*Workload, error) {
	apps := c.API.AppsV1()
	all, _, err := ListAll(metav1.ListOptions{}, func(o metav1.ListOptions) ([]*Workload, string, error) {
		switch kind {
		case Deployment:
			l, err := apps.Deployments(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return convert(l.Items, FromDeployment), l.Continue, nil
		case StatefulSet:
			l, err := apps.StatefulSets(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return convert(l.Items, FromStatefulSet), l.Continue, nil
		case DaemonSet:
			l, err := apps.DaemonSets(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return convert(l.Items, FromDaemonSet), l.Continue, nil
		}
		return nil, "", NewError(CodeInvalidInput, kind+" cannot be listed as a workload", "")
	})
	return all, err
}

func convert[T any](items []T, f func(*T) *Workload) []*Workload {
	out := make([]*Workload, len(items))
	for i := range items {
		out[i] = f(&items[i])
	}
	return out
}
