package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/pssgen/k8s-mcp-server/internal/changes"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type changesInput struct {
	ClusterArg
	Namespace string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	Kind      string `json:"kind,omitempty" jsonschema:"with name: Deployment (default), StatefulSet or DaemonSet"`
	Name      string `json:"name,omitempty" jsonschema:"only changes that concern this workload; omit for the whole namespace"`
	Hours     int    `json:"hours,omitempty" jsonschema:"how far back to look, 1-720; default 24"`
}

type changesOutput struct {
	Notice        string          `json:"notice"`
	Namespace     string          `json:"namespace"`
	Since         string          `json:"since"`
	LikelyTrigger *changes.Entry  `json:"likely_trigger,omitempty" jsonschema:"last change before the newest failure began that could concern it; a lead, not proof"`
	Timeline      []changes.Entry `json:"timeline" jsonschema:"newest first"`
	Omitted       int             `json:"omitted,omitempty"`
	Limits        string          `json:"limits"`
	Gaps          gaps            `json:"gaps,omitempty"`
}

const maxTimeline = 60

// limitsOfHistory keeps agents from reading silence as proof.
const limitsOfHistory = "Kubernetes keeps events for about an hour and only the last writer of each field, so older warnings and overwritten edits are missing. Secrets are not checked."

func (t *tools) whatChanged(ctx context.Context, in changesInput) (changesOutput, error) {
	ns := t.namespace(in.Namespace)
	out := changesOutput{Notice: untrusted, Namespace: ns, Timeline: []changes.Entry{}, Limits: limitsOfHistory}
	hours := cmp.Or(in.Hours, 24)
	if hours < 1 || hours > 720 {
		return out, kube.NewError(kube.CodeInvalidInput, "hours must be between 1 and 720", "")
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour)
	out.Since = since.UTC().Format(time.RFC3339)
	kinds := []string{kube.Deployment, kube.StatefulSet, kube.DaemonSet}
	var workloads []*kube.Workload
	if in.Name != "" {
		kind, err := kube.WorkloadKind(in.Kind)
		if err != nil {
			return out, err
		}
		if !slices.Contains(kinds, kind) {
			return out, kube.NewError(kube.CodeInvalidInput, kind+" has no revisions", "Use Deployment, StatefulSet or DaemonSet, or leave name out.")
		}
		if err := t.client.Require(ctx, kube.WorkloadPermission("get", kind, "", ns)); err != nil {
			return out, err
		}
		w, err := t.client.GetWorkload(ctx, kind, ns, in.Name)
		if err != nil {
			return out, err
		}
		workloads = []*kube.Workload{w}
	} else {
		lists := make([][]*kube.Workload, len(kinds))
		b := t.batch()
		for i, kind := range kinds {
			b.try(strings.ToLower(kind)+"s", kube.WorkloadPermission("list", kind, "", ns), func() (err error) {
				lists[i], err = t.client.ListWorkloads(ctx, kind, ns)
				return err
			})
		}
		b.wait(&out.Gaps)
		workloads = slices.Concat(lists...)
	}
	var all []changes.Entry
	parts := make([][]changes.Entry, 3)
	b := t.batch()
	b.run(func(g *gaps) { parts[0] = t.rollouts(ctx, ns, workloads, g) })
	b.run(func(g *gaps) { parts[1] = t.edits(ctx, ns, in.Name, workloads, g) })
	b.run(func(g *gaps) { parts[2] = t.eventEntries(ctx, ns, in.Name, workloads, g) })
	b.wait(&out.Gaps)
	all = slices.Concat(parts...)
	all = slices.DeleteFunc(all, func(e changes.Entry) bool { return e.Time.Before(since) })
	for i := range all {
		all[i].Time = all[i].Time.UTC()
	}
	changes.Sort(all)
	out.LikelyTrigger = changes.Trigger(all)
	if n := len(all); n > maxTimeline {
		all, out.Omitted = all[:maxTimeline], n-maxTimeline
	}
	out.Timeline = append(out.Timeline, all...)
	return out, nil
}

// rollouts turns stored revisions into entries that say what each changed.
func (t *tools) rollouts(ctx context.Context, ns string, workloads []*kube.Workload, g *gaps) []changes.Entry {
	type rev struct {
		number   int64
		created  time.Time
		written  time.Time
		template corev1.PodTemplateSpec
	}
	revs := map[string][]rev{} // by workload UID
	want := map[string]*kube.Workload{}
	deployments, others := false, false
	for _, w := range workloads {
		want[string(w.UID)] = w
		deployments = deployments || w.Kind == kube.Deployment
		others = others || w.Kind != kube.Deployment
	}
	if deployments {
		g.try("deployment revisions", kube.ReplicaSetsList(ns), func() error {
			l, err := t.client.API.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return err
			}
			for i := range l.Items {
				if o := metav1.GetControllerOf(&l.Items[i]); o != nil && want[string(o.UID)] != nil {
					revs[string(o.UID)] = append(revs[string(o.UID)], rev{revisionOf(&l.Items[i]), l.Items[i].CreationTimestamp.Time, writeTime(l.Items[i].ManagedFields), l.Items[i].Spec.Template})
				}
			}
			return nil
		})
	}
	if others {
		g.try("other revisions", kube.Permission{Verb: "list", Group: "apps", Resource: "controllerrevisions", Namespace: ns}, func() error {
			l, err := t.client.API.AppsV1().ControllerRevisions(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				return err
			}
			for _, r := range l.Items {
				o := metav1.GetControllerOf(&r)
				if o == nil || want[string(o.UID)] == nil {
					continue
				}
				if tpl, err := revisionTemplate(&r); err == nil {
					revs[string(o.UID)] = append(revs[string(o.UID)], rev{r.Revision, r.CreationTimestamp.Time, writeTime(r.ManagedFields), tpl})
				}
			}
			return nil
		})
	}
	var out []changes.Entry
	for uid, rs := range revs {
		w := want[uid]
		object := w.Kind + "/" + w.Name
		slices.SortFunc(rs, func(a, b rev) int { return cmp.Compare(a.number, b.number) })
		for i, r := range rs {
			e := changes.Entry{Time: r.created, Type: "rollout", Object: object, Summary: fmt.Sprintf("revision %d rolled out", r.number)}
			if i == 0 {
				if r.number > 1 {
					e.Summary += "; the one before is no longer stored"
				} else {
					e.Summary = "first rollout"
				}
				out = append(out, e)
				continue
			}
			diff, restarted, err := changes.Templates(rs[i-1].template, r.template)
			switch {
			case err != nil:
				*g = append(*g, fmt.Sprintf("revisions of %s could not be compared: %v", object, err))
			case restarted && len(diff) == 0:
				e.Summary = "restarted, with no other change"
			case rs[i-1].created.After(r.created):
				// A rollback gives the old revision a new number. Its last write
				// is the best record of when: later scaling also counts.
				e.Time = r.written
				if e.Time.Before(rs[i-1].created) {
					e.Time = rs[i-1].created
				}
				e.Summary = fmt.Sprintf("rolled back to an older template as revision %d, at about this time or earlier", r.number)
			}
			e.Diff = diff
			out = append(out, e)
		}
	}
	return out
}

// revisionTemplate reads the pod template stored in a ControllerRevision.
func revisionTemplate(r *appsv1.ControllerRevision) (corev1.PodTemplateSpec, error) {
	var patch struct {
		Spec struct {
			Template corev1.PodTemplateSpec `json:"template"`
		} `json:"spec"`
	}
	err := json.Unmarshal(r.Data.Raw, &patch)
	return patch.Spec.Template, err
}

// edited lists the types whose edits can break a workload. Workloads are left
// out because their revisions say more.
var edited = []string{"configmaps", "services", "ingresses.networking.k8s.io", "networkpolicies.networking.k8s.io",
	"horizontalpodautoscalers.autoscaling", "resourcequotas", "limitranges", "persistentvolumeclaims"}

// edits finds when objects were last written, and by what, from their field
// ownership. Contents are not read.
func (t *tools) edits(ctx context.Context, ns, only string, workloads []*kube.Workload, g *gaps) []changes.Entry {
	if t.client.Mapper == nil {
		return nil
	}
	refs := map[string]bool{}
	for _, w := range workloads {
		for _, name := range configRefs(w.Template.Spec) {
			refs[name] = true
		}
	}
	found := make([][]changes.Entry, len(edited))
	b := t.batch()
	for i, kind := range edited {
		r, err := t.client.Resolve(kind)
		if err != nil {
			*g = append(*g, kind+" unavailable: "+kube.WrapError(err).Message)
			continue
		}
		b.try(kind, r.Permission("list", ns), func() error {
			objects, err := t.client.ListMetadata(ctx, r, ns)
			for _, o := range objects {
				if o.Name == "kube-root-ca.crt" || only != "" && r.Kind == "ConfigMap" && !refs[o.Name] ||
					only != "" && r.Kind == "PersistentVolumeClaim" && !refs["pvc/"+o.Name] {
					continue
				}
				e := changes.Entry{Time: o.CreationTimestamp.Time, Type: "other_change", Object: r.Kind + "/" + o.Name, Summary: "created"}
				if r.Kind == "ConfigMap" {
					e.Type = "config"
				}
				found[i] = append(found[i], e)
				if last, by := lastWrite(o.ManagedFields); last.Sub(o.CreationTimestamp.Time) > time.Second {
					e.Time, e.Summary = last, "changed by "+by
					if r.Kind == "ConfigMap" {
						e.Summary += "; pods that read it as environment variables keep the old values until they restart"
					}
					found[i] = append(found[i], e)
				}
			}
			return err
		})
	}
	b.wait(g)
	return slices.Concat(found...)
}

// lastWrite returns the newest write that is not a status update.
func lastWrite(fields []metav1.ManagedFieldsEntry) (when time.Time, by string) {
	for _, f := range fields {
		if f.Subresource == "" && f.Time != nil && f.Time.After(when) {
			when, by = f.Time.Time, f.Manager
		}
	}
	return when, by
}

// configRefs names the ConfigMaps a pod uses, and its claims as "pvc/name".
func configRefs(p corev1.PodSpec) []string {
	var out []string
	for _, v := range p.Volumes {
		if v.ConfigMap != nil {
			out = append(out, v.ConfigMap.Name)
		}
		if v.PersistentVolumeClaim != nil {
			out = append(out, "pvc/"+v.PersistentVolumeClaim.ClaimName)
		}
		if v.Projected != nil {
			for _, s := range v.Projected.Sources {
				if s.ConfigMap != nil {
					out = append(out, s.ConfigMap.Name)
				}
			}
		}
	}
	for _, c := range append(slices.Clone(p.InitContainers), p.Containers...) {
		for _, e := range c.EnvFrom {
			if e.ConfigMapRef != nil {
				out = append(out, e.ConfigMapRef.Name)
			}
		}
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil {
				out = append(out, e.ValueFrom.ConfigMapKeyRef.Name)
			}
		}
	}
	return out
}

// eventEntries adds scaling, node trouble, and when each warning began.
func (t *tools) eventEntries(ctx context.Context, ns, only string, workloads []*kube.Workload, g *gaps) []changes.Entry {
	var out []changes.Entry
	concerns := func(name string) bool {
		if only == "" {
			return true
		}
		// Pods and ReplicaSets are named after their workload.
		return slices.ContainsFunc(workloads, func(w *kube.Workload) bool { return name == w.Name || strings.HasPrefix(name, w.Name+"-") })
	}
	b := t.batch()
	b.try("events", kube.EventsList(ns), func() error {
		events, _, err := t.client.ListEvents(ctx, kube.EventFilter{Namespace: ns})
		seen := map[string]int{}
		for i := range events {
			e := &events[i]
			o := e.InvolvedObject
			if !concerns(o.Name) {
				continue
			}
			// Events of a deleted workload of the same name live on.
			if only != "" && kube.EventTime(e).Before(workloads[0].CreationTimestamp.Time) {
				continue
			}
			entry := changes.Entry{Time: firstSeen(e), Object: o.Kind + "/" + o.Name, Summary: e.Reason + ": " + kube.Redact(e.Message)}
			switch {
			case e.Type == corev1.EventTypeWarning:
				entry.Type = "warning"
				// Many pods with the same trouble make one entry.
				// Pods of different revisions stay apart, so that each
				// rollout's own trouble shows.
				group := o.Name
				if i := strings.LastIndexByte(group, '-'); i > 0 && o.Kind == "Pod" {
					group = group[:i]
				}
				key := e.Reason + "/" + o.Kind + "/" + group
				if j, ok := seen[key]; ok {
					if entry.Time.Before(out[j].Time) {
						out[j] = entry
					}
					continue
				}
				seen[key] = len(out)
			case e.Reason == "SuccessfulRescale" || e.Reason == "ScalingReplicaSet" && !strings.Contains(e.Message, " from "):
				entry.Type = "scaling"
			default:
				continue
			}
			out = append(out, entry)
		}
		return err
	})
	var nodes []changes.Entry
	b.try("node events", kube.EventsList(metav1.NamespaceDefault), func() error {
		events, _, err := t.client.ListEvents(ctx, kube.EventFilter{Namespace: metav1.NamespaceDefault, Kind: "Node"})
		for i := range events {
			if e := &events[i]; e.Type == corev1.EventTypeWarning || e.Reason == "NodeNotReady" || e.Reason == "NodeNotSchedulable" {
				nodes = append(nodes, changes.Entry{Time: firstSeen(e), Type: "node", Object: "Node/" + e.InvolvedObject.Name, Summary: e.Reason + ": " + kube.Redact(e.Message)})
			}
		}
		return err
	})
	b.wait(g)
	return append(out, nodes...)
}

func firstSeen(e *corev1.Event) time.Time {
	if !e.FirstTimestamp.IsZero() {
		return e.FirstTimestamp.Time
	}
	if !e.EventTime.IsZero() {
		return e.EventTime.Time
	}
	return kube.EventTime(e)
}

func writeTime(fields []metav1.ManagedFieldsEntry) time.Time {
	t, _ := lastWrite(fields)
	return t
}
