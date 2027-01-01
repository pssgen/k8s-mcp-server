package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/pssgen/k8s-mcp-server/internal/diagnose"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type diagnoseWorkloadOutput struct {
	Notice    string             `json:"notice"`
	Kind      string             `json:"kind"`
	Namespace string             `json:"namespace"`
	Name      string             `json:"name"`
	Healthy   bool               `json:"healthy"`
	Verdict   string             `json:"verdict"`
	Replicas  *replicaCounts     `json:"replicas,omitempty"`
	Findings  []diagnose.Finding `json:"findings" jsonschema:"probable causes, root cause first; a healthy workload can still have low-confidence advice"`
	Gaps      gaps               `json:"gaps,omitempty" jsonschema:"data that could not be read and may hide a cause"`
}

func (t *tools) diagnoseWorkload(ctx context.Context, in workloadInput) (diagnoseWorkloadOutput, error) {
	ns := t.namespace(in.Namespace)
	out := diagnoseWorkloadOutput{Notice: untrusted, Namespace: ns, Name: in.Name, Findings: []diagnose.Finding{}}
	if in.Name == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "name is required", "cluster_overview names the workloads with problems.")
	}
	kind, err := kube.WorkloadKind(in.Kind)
	if err != nil {
		return out, err
	}
	if err := t.client.Require(ctx, kube.WorkloadPermission("get", kind, "", ns)); err != nil {
		return out, err
	}
	w, err := t.client.GetWorkload(ctx, kind, ns, in.Name)
	if err != nil {
		return out, err
	}
	out.Kind = kind
	if w.Rolling() {
		out.Replicas = &replicaCounts{w.Desired, w.Updated, w.Ready, w.Available}
	}
	data := t.collectWorkload(ctx, w, &out.Gaps)
	out.Healthy = diagnose.WorkloadHealthy(data)
	out.Findings = append(out.Findings, redactFindings(diagnose.Workload(data))...)
	switch {
	case out.Healthy && len(out.Findings) == 0:
		out.Verdict = "Healthy."
	case out.Healthy:
		out.Verdict = "Healthy, with something to note: " + out.Findings[0].Summary
	default:
		out.Verdict = fmt.Sprintf("%s (%s confidence): %s", out.Findings[0].Cause, out.Findings[0].Confidence, out.Findings[0].Summary)
	}
	return out, nil
}

// maxGroups bounds how many differently failing pods are examined.
const maxGroups = 4

func (t *tools) collectWorkload(ctx context.Context, w *kube.Workload, g *gaps) diagnose.WorkloadInput {
	api, ns := t.client.API, w.Namespace
	in := diagnose.WorkloadInput{Now: time.Now(), Workload: w}

	// owners are the UIDs whose pods count as the workload's; makers are the
	// objects whose events explain why pods are not created.
	owners := map[string]bool{string(w.UID): true}
	makers := map[string]bool{string(w.UID): true}
	selector := ""
	if w.Selector != nil {
		selector = metav1.FormatLabelSelector(w.Selector)
	}
	b := t.batch()
	var pods []corev1.Pod
	listPods := func() {
		b.try("pods", kube.PodsList(ns), func() (err error) {
			pods, _, err = t.client.ListPods(ctx, ns, metav1.ListOptions{LabelSelector: selector})
			return err
		})
	}
	var events []corev1.Event
	b.try("events", kube.EventsList(ns), func() (err error) {
		events, _, err = t.client.ListEvents(ctx, kube.EventFilter{Namespace: ns})
		return err
	})
	if selector != "" {
		listPods()
	}
	switch w.Kind {
	case kube.Deployment:
		b.try("replica sets", kube.ReplicaSetsList(ns), func() error {
			sets, err := t.replicaSets(ctx, w)
			for _, rs := range sets {
				owners[string(rs.UID)], makers[string(rs.UID)] = true, true
			}
			return err
		})
	case kube.CronJob:
		b.try("jobs", kube.WorkloadPermission("list", kube.Job, "", ns), func() error {
			l, err := api.BatchV1().Jobs(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return err
			}
			in.Jobs = slices.DeleteFunc(l.Items, func(j batchv1.Job) bool { return !metav1.IsControlledBy(&j, w) })
			slices.SortFunc(in.Jobs, func(a, b batchv1.Job) int { return b.CreationTimestamp.Compare(a.CreationTimestamp.Time) })
			if len(in.Jobs) > 0 {
				// Only the latest run tells how the CronJob does now.
				owners[string(in.Jobs[0].UID)], makers[string(in.Jobs[0].UID)] = true, true
				if s := in.Jobs[0].Spec.Selector; s != nil {
					selector = metav1.FormatLabelSelector(s)
				}
			}
			return nil
		})
	}
	b.try("quotas", quotasList(ns), func() error {
		l, err := api.CoreV1().ResourceQuotas(ns).List(ctx, metav1.ListOptions{})
		if err == nil {
			in.Quotas = l.Items
		}
		return err
	})
	if w.Rolling() {
		b.try("disruption budgets", budgetsList(ns), func() error {
			l, err := api.PolicyV1().PodDisruptionBudgets(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return err
			}
			for _, b := range l.Items {
				if s, err := metav1.LabelSelectorAsSelector(b.Spec.Selector); err == nil && s.Matches(labels.Set(w.Template.Labels)) {
					in.Budgets = append(in.Budgets, b)
				}
			}
			return nil
		})
	}
	if w.Scalable() {
		b.try("autoscalers", autoscalersList(ns), func() error {
			l, err := api.AutoscalingV2().HorizontalPodAutoscalers(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return err
			}
			for i, h := range l.Items {
				if h.Spec.ScaleTargetRef.Kind == w.Kind && h.Spec.ScaleTargetRef.Name == w.Name {
					in.HPA = &l.Items[i]
				}
			}
			return nil
		})
	}
	b.wait(g)
	if w.CronJob != nil && selector != "" { // known only from the latest job
		listPods()
		b.wait(g)
	}
	for _, e := range events {
		if makers[string(e.InvolvedObject.UID)] {
			in.Events = append(in.Events, e)
		}
	}
	pods = slices.DeleteFunc(pods, func(p corev1.Pod) bool {
		o := metav1.GetControllerOf(&p)
		return o == nil || !owners[string(o.UID)]
	})
	in.Groups = t.diagnoseGroups(ctx, pods, g)
	return in
}

// diagnoseGroups groups unhealthy pods by status and examines the newest pod
// of each group, since it reflects the latest revision.
func (t *tools) diagnoseGroups(ctx context.Context, pods []corev1.Pod, g *gaps) []diagnose.PodGroup {
	groups := map[string]*diagnose.PodGroup{}
	newest := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		s := summarize(p)
		// Pods that a rollout is replacing go away by themselves.
		if s.Healthy || p.DeletionTimestamp != nil && time.Since(p.DeletionTimestamp.Time) < time.Minute {
			continue
		}
		if groups[s.Status] == nil {
			groups[s.Status] = &diagnose.PodGroup{Status: s.Status}
		}
		groups[s.Status].Count++
		if n := newest[s.Status]; n == nil || p.CreationTimestamp.After(n.CreationTimestamp.Time) {
			newest[s.Status] = p
		}
	}
	var out []diagnose.PodGroup
	for status, group := range groups {
		group.Example = newest[status].Name
		out = append(out, *group)
	}
	slices.SortFunc(out, func(a, b diagnose.PodGroup) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Status, b.Status))
	})
	if len(out) > maxGroups {
		*g = append(*g, fmt.Sprintf("pods fail in %d different ways; only the %d most common were examined", len(out), maxGroups))
		out = out[:maxGroups]
	}
	b := t.batch()
	for i := range out {
		b.run(func(g *gaps) { out[i].Findings = diagnose.Diagnose(t.collectPod(ctx, newest[out[i].Status], g)) })
	}
	b.wait(g)
	return out
}

func quotasList(ns string) kube.Permission {
	return kube.Permission{Verb: "list", Resource: "resourcequotas", Namespace: ns}
}
func budgetsList(ns string) kube.Permission {
	return kube.Permission{Verb: "list", Group: "policy", Resource: "poddisruptionbudgets", Namespace: ns}
}
func autoscalersList(ns string) kube.Permission {
	return kube.Permission{Verb: "list", Group: "autoscaling", Resource: "horizontalpodautoscalers", Namespace: ns}
}
