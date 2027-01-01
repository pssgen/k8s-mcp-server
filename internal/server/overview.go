package server

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type overviewInput struct {
	ClusterArg
	Namespace string `json:"namespace,omitempty" jsonschema:"look at one namespace only; default is the whole cluster"`
}

type problem struct {
	Severity  string `json:"severity" jsonschema:"critical, warning or info"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Summary   string `json:"summary"`
	Example   string `json:"example_pod,omitempty" jsonschema:"an affected pod to pass to diagnose_pod_failure"`
}

type tally struct {
	Total   int `json:"total"`
	Healthy int `json:"healthy"`
}

type warningGroup struct {
	Reason   string `json:"reason"`
	Object   string `json:"object"`
	Count    int32  `json:"count"`
	LastSeen string `json:"last_seen"`
	Message  string `json:"message"`
}

type overviewOutput struct {
	Notice    string           `json:"notice"`
	Cluster   string           `json:"cluster"`
	Version   string           `json:"version,omitempty"`
	Scope     string           `json:"scope"`
	Verdict   string           `json:"verdict"`
	Problems  []problem        `json:"problems" jsonschema:"worst first"`
	Omitted   int              `json:"problems_omitted,omitempty"`
	Totals    map[string]tally `json:"totals"`
	Warnings  []warningGroup   `json:"recent_warnings,omitempty" jsonschema:"warning events of the last hour, grouped"`
	Truncated []string         `json:"truncated,omitempty" jsonschema:"object types too numerous to read in full"`
	Gaps      gaps             `json:"gaps,omitempty"`
}

const maxProblems = 30

// survey gathers problems. Its parts run concurrently, each into its own
// survey, and are merged afterwards.
type survey struct {
	problems  []problem
	totals    map[string]tally
	warnings  []warningGroup
	truncated []string
	gaps      gaps
}

func (s *survey) count(what string, healthy bool) {
	t := s.totals[what]
	t.Total++
	if healthy {
		t.Healthy++
	}
	s.totals[what] = t
}

func (s *survey) incomplete(what string, yes bool) {
	if yes {
		s.truncated = append(s.truncated, what)
	}
}

func (t *tools) clusterOverview(ctx context.Context, in overviewInput) (overviewOutput, error) {
	ns := in.Namespace
	out := overviewOutput{Notice: untrusted, Cluster: t.client.Name, Scope: cmp.Or(ns, "all namespaces"), Problems: []problem{}, Totals: map[string]tally{}}
	// One early call, so that an unreachable cluster is an error rather than
	// a report made of gaps.
	v, err := t.client.API.Discovery().ServerVersion()
	if err != nil {
		return out, err
	}
	out.Version = v.GitVersion

	var broken brokenPods
	parts := []func(*survey){
		func(s *survey) { t.surveyPods(ctx, ns, s, &broken) },
		func(s *survey) { t.surveyWorkloads(ctx, ns, s) },
		func(s *survey) { t.surveyJobs(ctx, ns, s) },
		func(s *survey) { t.surveyClaims(ctx, ns, s) },
		func(s *survey) { t.surveyWarnings(ctx, ns, s) },
	}
	if ns == "" {
		parts = append(parts, func(s *survey) { t.surveyNodes(ctx, s) })
	}
	results := make([]survey, len(parts))
	var wg sync.WaitGroup
	for i, part := range parts {
		results[i].totals = map[string]tally{}
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					t.log.Error("overview panicked", "panic", r, "stack", string(debug.Stack()))
					results[i].gaps = append(results[i].gaps, "part of the overview failed unexpectedly; the server log has the details")
				}
			}()
			part(&results[i])
		})
	}
	wg.Wait()
	for _, r := range results {
		out.Problems = append(out.Problems, r.problems...)
		maps.Copy(out.Totals, r.totals)
		out.Warnings = append(out.Warnings, r.warnings...)
		out.Truncated = append(out.Truncated, r.truncated...)
		out.Gaps = append(out.Gaps, r.gaps...)
	}
	out.Problems = broken.attach(out.Problems)
	rank := map[string]int{"critical": 0, "warning": 1, "info": 2}
	slices.SortStableFunc(out.Problems, func(a, b problem) int {
		return cmp.Or(cmp.Compare(rank[a.Severity], rank[b.Severity]), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	out.Verdict = verdict(out)
	if n := len(out.Problems); n > maxProblems {
		out.Problems, out.Omitted = out.Problems[:maxProblems], n-maxProblems
	}
	return out, nil
}

func verdict(o overviewOutput) string {
	n := map[string]int{}
	for _, p := range o.Problems {
		n[p.Severity]++
	}
	s := fmt.Sprintf("%d critical and %d warning problems.", n["critical"], n["warning"])
	if n["critical"]+n["warning"] == 0 {
		s = "No problems found."
	}
	if len(o.Gaps) > 0 {
		s += " Some data could not be read, so problems may be missing; see gaps."
	}
	return s
}

// owner identifies the workload a pod belongs to.
type owner struct{ kind, namespace, name string }

// brokenPods groups unhealthy pods by workload.
type brokenPods struct {
	order  []owner
	groups map[owner]*podGroup
}

type podGroup struct {
	statuses map[string]int
	example  string
	starting bool // every pod is merely new
}

func podOwner(p *corev1.Pod) owner {
	o := metav1.GetControllerOf(p)
	if o == nil {
		return owner{"Pod", p.Namespace, p.Name}
	}
	// ReplicaSets of a Deployment are named after it plus the template hash.
	if hash := p.Labels[appsv1.DefaultDeploymentUniqueLabelKey]; o.Kind == "ReplicaSet" && hash != "" {
		if name, ok := strings.CutSuffix(o.Name, "-"+hash); ok {
			return owner{kube.Deployment, p.Namespace, name}
		}
	}
	return owner{o.Kind, p.Namespace, o.Name}
}

func (b *brokenPods) add(p *corev1.Pod, s podSummary) {
	o := podOwner(p)
	if b.groups == nil {
		b.groups = map[owner]*podGroup{}
	}
	g := b.groups[o]
	if g == nil {
		g = &podGroup{statuses: map[string]int{}, example: p.Name, starting: true}
		b.groups[o] = g
		b.order = append(b.order, o)
	}
	g.statuses[s.Status]++
	fresh := time.Since(p.CreationTimestamp.Time) < time.Minute && s.Restarts == 0 &&
		slices.Contains([]string{"Pending", "ContainerCreating", "PodInitializing", "Running"}, s.Status)
	g.starting = g.starting && fresh
}

func (g *podGroup) String() string {
	var parts []string
	for _, s := range slices.Sorted(maps.Keys(g.statuses)) {
		parts = append(parts, fmt.Sprintf("%d %s", g.statuses[s], s))
	}
	return "unhealthy pods: " + strings.Join(parts, ", ")
}

// attach adds pod details to the problems of their workloads, and reports
// the remaining groups on their own.
func (b *brokenPods) attach(problems []problem) []problem {
	for i := range problems {
		p := &problems[i]
		if g := b.groups[owner{p.Kind, p.Namespace, p.Name}]; g != nil {
			p.Summary += "; " + g.String()
			p.Example = g.example
			if g.starting && p.Severity != "info" {
				p.Severity = "info"
				p.Summary += " (started less than a minute ago)"
			}
			delete(b.groups, owner{p.Kind, p.Namespace, p.Name})
		}
	}
	for _, o := range b.order {
		if g := b.groups[o]; g != nil {
			p := problem{Severity: "warning", Kind: o.kind, Namespace: o.namespace, Name: o.name, Summary: g.String(), Example: g.example}
			if g.starting {
				p.Severity = "info"
				p.Summary += " (started less than a minute ago)"
			}
			problems = append(problems, p)
		}
	}
	return problems
}

func (t *tools) surveyPods(ctx context.Context, ns string, s *survey, broken *brokenPods) {
	s.gaps.try(ctx, t.client, "pods", kube.PodsList(ns), func() error {
		pods, more, err := t.client.ListPods(ctx, ns, metav1.ListOptions{})
		s.incomplete("pods", more)
		for i := range pods {
			sum := summarize(&pods[i])
			s.count("pods", sum.Healthy)
			// A finished job's failed attempts are covered by the job.
			if o := metav1.GetControllerOf(&pods[i]); !sum.Healthy && !(o != nil && o.Kind == kube.Job && pods[i].Status.Phase == corev1.PodFailed) {
				broken.add(&pods[i], sum)
			}
		}
		return err
	})
}

func (t *tools) surveyWorkloads(ctx context.Context, ns string, s *survey) {
	apps := t.client.API.AppsV1()
	check := func(what string, w *kube.Workload) {
		ok := w.Available >= w.Desired
		s.count(what, ok)
		if ok {
			return
		}
		p := problem{Severity: "warning", Kind: w.Kind, Namespace: w.Namespace, Name: w.Name, Summary: fmt.Sprintf("%d of %d pods available", w.Available, w.Desired)}
		if w.Available == 0 {
			p.Severity = "critical"
		}
		for _, c := range w.Conditions {
			// Quota and admission failures leave no pod behind to look at.
			if c.Type == string(appsv1.DeploymentReplicaFailure) && c.Status == "True" {
				p.Summary += "; pods cannot be created: " + c.Message
			}
		}
		s.problems = append(s.problems, p)
	}
	for _, x := range []struct {
		kind string
		list func(metav1.ListOptions) ([]*kube.Workload, string, error)
	}{
		{kube.Deployment, func(o metav1.ListOptions) ([]*kube.Workload, string, error) {
			l, err := apps.Deployments(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return convert(l.Items, kube.FromDeployment), l.Continue, nil
		}},
		{kube.StatefulSet, func(o metav1.ListOptions) ([]*kube.Workload, string, error) {
			l, err := apps.StatefulSets(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return convert(l.Items, kube.FromStatefulSet), l.Continue, nil
		}},
		{kube.DaemonSet, func(o metav1.ListOptions) ([]*kube.Workload, string, error) {
			l, err := apps.DaemonSets(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return convert(l.Items, kube.FromDaemonSet), l.Continue, nil
		}},
	} {
		what := strings.ToLower(x.kind) + "s"
		s.gaps.try(ctx, t.client, what, kube.WorkloadPermission("list", x.kind, "", ns), func() error {
			all, more, err := kube.ListAll(metav1.ListOptions{}, x.list)
			s.incomplete(what, more)
			for _, w := range all {
				check(what, w)
			}
			return err
		})
	}
}

func convert[T any](items []T, f func(*T) *kube.Workload) []*kube.Workload {
	out := make([]*kube.Workload, len(items))
	for i := range items {
		out[i] = f(&items[i])
	}
	return out
}

func (t *tools) surveyJobs(ctx context.Context, ns string, s *survey) {
	s.gaps.try(ctx, t.client, "jobs", kube.WorkloadPermission("list", kube.Job, "", ns), func() error {
		jobs, more, err := kube.ListAll(metav1.ListOptions{}, func(o metav1.ListOptions) ([]batchv1.Job, string, error) {
			l, err := t.client.API.BatchV1().Jobs(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return l.Items, l.Continue, nil
		})
		s.incomplete("jobs", more)
		for i := range jobs {
			why, failed := kube.JobFailed(&jobs[i])
			s.count("jobs", !failed)
			if failed {
				s.problems = append(s.problems, problem{Severity: "warning", Kind: kube.Job, Namespace: jobs[i].Namespace, Name: jobs[i].Name, Summary: "job failed: " + why})
			}
		}
		return err
	})
}

func (t *tools) surveyClaims(ctx context.Context, ns string, s *survey) {
	s.gaps.try(ctx, t.client, "volume claims", kube.PVCsList(ns), func() error {
		claims, more, err := kube.ListAll(metav1.ListOptions{}, func(o metav1.ListOptions) ([]corev1.PersistentVolumeClaim, string, error) {
			l, err := t.client.API.CoreV1().PersistentVolumeClaims(ns).List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return l.Items, l.Continue, nil
		})
		s.incomplete("volume claims", more)
		for _, c := range claims {
			bound := c.Status.Phase == corev1.ClaimBound
			s.count("volume_claims", bound)
			if bound {
				continue
			}
			p := problem{Severity: "warning", Kind: "PersistentVolumeClaim", Namespace: c.Namespace, Name: c.Name, Summary: fmt.Sprintf("claim is %s", c.Status.Phase)}
			if c.Status.Phase == corev1.ClaimPending {
				p.Summary += "; normal only while no pod uses it, if its storage class waits for the first consumer"
			}
			s.problems = append(s.problems, p)
		}
		return err
	})
}

func (t *tools) surveyNodes(ctx context.Context, s *survey) {
	s.gaps.try(ctx, t.client, "nodes", kube.NodesList(), func() error {
		nodes, more, err := kube.ListAll(metav1.ListOptions{}, func(o metav1.ListOptions) ([]corev1.Node, string, error) {
			l, err := t.client.API.CoreV1().Nodes().List(ctx, o)
			if err != nil {
				return nil, "", err
			}
			return l.Items, l.Continue, nil
		})
		s.incomplete("nodes", more)
		for i := range nodes {
			n := &nodes[i]
			ready, problems := nodeProblems(n)
			s.count("nodes", len(problems) == 0)
			if len(problems) > 0 {
				p := problem{Severity: "warning", Kind: "Node", Name: n.Name, Summary: strings.Join(problems, "; ")}
				if !ready {
					p.Severity = "critical"
				}
				s.problems = append(s.problems, p)
			} else if n.Spec.Unschedulable {
				s.problems = append(s.problems, problem{Severity: "info", Kind: "Node", Name: n.Name, Summary: "cordoned: no new pods are scheduled here"})
			}
		}
		return err
	})
}

func (t *tools) surveyWarnings(ctx context.Context, ns string, s *survey) {
	s.gaps.try(ctx, t.client, "events", kube.EventsList(ns), func() error {
		events, more, err := t.client.ListEvents(ctx, kube.EventFilter{Namespace: ns, Type: corev1.EventTypeWarning})
		s.incomplete("events", more)
		index := map[string]int{}
		for i := range events { // newest first
			e := &events[i]
			if time.Since(kube.EventTime(e)) > time.Hour {
				break
			}
			o := e.InvolvedObject
			object := strings.Trim(o.Namespace+"/"+o.Kind+"/"+o.Name, "/")
			key := e.Reason + " " + object
			if j, ok := index[key]; ok {
				s.warnings[j].Count += kube.EventCount(e)
				continue
			}
			if len(s.warnings) == 15 {
				continue
			}
			index[key] = len(s.warnings)
			s.warnings = append(s.warnings, warningGroup{Reason: e.Reason, Object: object, Count: kube.EventCount(e),
				LastSeen: kube.EventTime(e).UTC().Format(time.RFC3339), Message: kube.Redact(e.Message)})
		}
		return err
	})
}
