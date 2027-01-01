package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type workloadInput struct {
	ClusterArg
	Kind      string `json:"kind,omitempty" jsonschema:"Deployment (default), StatefulSet, DaemonSet, Job or CronJob"`
	Namespace string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	Name      string `json:"name" jsonschema:"workload name"`
}

type replicaCounts struct {
	Desired   int32 `json:"desired"`
	Updated   int32 `json:"updated"`
	Ready     int32 `json:"ready"`
	Available int32 `json:"available"`
}

type revision struct {
	Revision int64  `json:"revision"`
	Name     string `json:"name"`
	Current  bool   `json:"current,omitempty"`
	Replicas *int32 `json:"replicas,omitempty"`
	Age      string `json:"age"`
	Images   string `json:"images,omitempty"`
}

type jobStatus struct {
	Name        string `json:"name,omitempty"`
	State       string `json:"state" jsonschema:"Running, Complete, Failed, Suspended or Pending"`
	Completions string `json:"completions" jsonschema:"succeeded / wanted"`
	Active      int32  `json:"active,omitempty"`
	FailedPods  int32  `json:"failed_pods,omitempty"`
	Failure     string `json:"failure,omitempty"`
	Started     string `json:"started,omitempty"`
	Finished    string `json:"finished,omitempty"`
}

type cronJobStatus struct {
	Schedule       string      `json:"schedule"`
	TimeZone       string      `json:"time_zone,omitempty"`
	Suspended      bool        `json:"suspended"`
	LastScheduled  string      `json:"last_scheduled,omitempty"`
	LastSuccessful string      `json:"last_successful,omitempty"`
	RecentJobs     []jobStatus `json:"recent_jobs,omitempty" jsonschema:"newest first, at most 5"`
}

type workloadOutput struct {
	Notice        string             `json:"notice"`
	Kind          string             `json:"kind"`
	Namespace     string             `json:"namespace"`
	Name          string             `json:"name"`
	Age           string             `json:"age"`
	RolledOut     *bool              `json:"rolled_out,omitempty" jsonschema:"true if every wanted pod is updated and available"`
	Paused        bool               `json:"paused,omitempty"`
	Strategy      string             `json:"strategy,omitempty"`
	Selector      string             `json:"selector,omitempty"`
	Replicas      *replicaCounts     `json:"replicas,omitempty"`
	Job           *jobStatus         `json:"job,omitempty"`
	CronJob       *cronJobStatus     `json:"cron_job,omitempty"`
	Conditions    []kube.Condition   `json:"conditions,omitempty"`
	Containers    []containerSummary `json:"containers"`
	Revisions     []revision         `json:"revisions,omitempty" jsonschema:"newest first, at most 5"`
	UnhealthyPods []podSummary       `json:"unhealthy_pods,omitempty"`
	Events        []eventSummary     `json:"events,omitempty"`
	Gaps          gaps               `json:"gaps,omitempty"`
}

func (t *tools) describeWorkload(ctx context.Context, in workloadInput) (workloadOutput, error) {
	ns := t.namespace(in.Namespace)
	out := workloadOutput{Notice: untrusted, Namespace: ns, Name: in.Name, Containers: []containerSummary{}}
	if in.Name == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "name is required", "")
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
	out.Kind, out.Age, out.Conditions = kind, age(w.CreationTimestamp), w.Conditions
	if w.Selector != nil {
		out.Selector = metav1.FormatLabelSelector(w.Selector)
	}
	if w.Rolling() {
		out.RolledOut, out.Paused, out.Strategy = &w.RolledOut, w.Paused, w.Strategy
		out.Replicas = &replicaCounts{w.Desired, w.Updated, w.Ready, w.Available}
	}
	for _, c := range w.Template.Spec.InitContainers {
		s := summarizeContainer(c)
		s.Init = true
		out.Containers = append(out.Containers, s)
	}
	for _, c := range w.Template.Spec.Containers {
		out.Containers = append(out.Containers, summarizeContainer(c))
	}

	// owners holds the UIDs whose pods belong to this workload.
	owners := map[string]bool{string(w.UID): true}
	switch kind {
	case kube.Deployment:
		delete(owners, string(w.UID))
		out.Gaps.try(ctx, t.client, "revisions", kube.ReplicaSetsList(ns), func() error {
			sets, err := t.replicaSets(ctx, w)
			if err != nil {
				return err
			}
			for _, rs := range sets {
				owners[string(rs.UID)] = true
				out.Revisions = append(out.Revisions, revision{Revision: revisionOf(&rs), Name: rs.Name, Replicas: &rs.Status.Replicas, Age: age(rs.CreationTimestamp), Images: images(rs.Spec.Template)})
			}
			return nil
		})
	case kube.StatefulSet, kube.DaemonSet:
		out.Gaps.try(ctx, t.client, "revisions", kube.Permission{Verb: "list", Group: "apps", Resource: "controllerrevisions", Namespace: ns}, func() error {
			l, err := t.client.API.AppsV1().ControllerRevisions(ns).List(ctx, metav1.ListOptions{LabelSelector: out.Selector})
			if err != nil {
				return err
			}
			for _, r := range l.Items {
				if metav1.IsControlledBy(&r, w) {
					out.Revisions = append(out.Revisions, revision{Revision: r.Revision, Name: r.Name, Age: age(r.CreationTimestamp)})
				}
			}
			return nil
		})
	case kube.Job:
		s := summarizeJob(w.Job)
		s.Name = ""
		out.Job = &s
	case kube.CronJob:
		out.CronJob = t.describeCronJob(ctx, w.CronJob, &out.Gaps)
	}
	slices.SortFunc(out.Revisions, func(a, b revision) int { return cmp.Compare(b.Revision, a.Revision) })
	if len(out.Revisions) > 0 {
		out.Revisions = out.Revisions[:min(5, len(out.Revisions))]
		out.Revisions[0].Current = true
	}

	// Without an owner or a selector, the pods cannot be told apart.
	if out.Selector != "" && len(owners) > 0 {
		out.Gaps.try(ctx, t.client, "pods", kube.PodsList(ns), func() error {
			pods, _, err := t.client.ListPods(ctx, ns, metav1.ListOptions{LabelSelector: out.Selector})
			for i := range pods {
				o := metav1.GetControllerOf(&pods[i])
				if s := summarize(&pods[i]); o != nil && owners[string(o.UID)] && !s.Healthy && len(out.UnhealthyPods) < 20 {
					out.UnhealthyPods = append(out.UnhealthyPods, s)
				}
			}
			return err
		})
	}
	out.Gaps.try(ctx, t.client, "events", kube.EventsList(ns), func() error {
		events, _, err := t.client.ListEvents(ctx, kube.EventFilter{Namespace: ns, Kind: kind, Name: w.Name})
		out.Events = summarizeEvents(events, 10)
		return err
	})
	return out, nil
}

func images(p corev1.PodTemplateSpec) string {
	s := ""
	for i, c := range p.Spec.Containers {
		if i > 0 {
			s += ", "
		}
		s += c.Image
	}
	return s
}

func timestamp(t *metav1.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func summarizeJob(j *batchv1.Job) jobStatus {
	// Without completions, one success finishes a work-queue job.
	want := int32(1)
	if j.Spec.Completions != nil {
		want = *j.Spec.Completions
	}
	s := jobStatus{Name: j.Name, State: "Pending", Completions: fmt.Sprintf("%d/%d", j.Status.Succeeded, want), Active: j.Status.Active,
		FailedPods: j.Status.Failed, Started: timestamp(j.Status.StartTime), Finished: timestamp(j.Status.CompletionTime)}
	failure, failed := kube.JobFailed(j)
	switch {
	case failed:
		s.State, s.Failure = "Failed", failure
	case j.Status.CompletionTime != nil:
		s.State = "Complete"
	case j.Spec.Suspend != nil && *j.Spec.Suspend:
		s.State = "Suspended"
	case j.Status.Active > 0:
		s.State = "Running"
	}
	return s
}

func (t *tools) describeCronJob(ctx context.Context, c *batchv1.CronJob, g *gaps) *cronJobStatus {
	out := &cronJobStatus{Schedule: c.Spec.Schedule, Suspended: c.Spec.Suspend != nil && *c.Spec.Suspend,
		LastScheduled: timestamp(c.Status.LastScheduleTime), LastSuccessful: timestamp(c.Status.LastSuccessfulTime)}
	if c.Spec.TimeZone != nil {
		out.TimeZone = *c.Spec.TimeZone
	}
	g.try(ctx, t.client, "recent jobs", kube.WorkloadPermission("list", kube.Job, "", c.Namespace), func() error {
		jobs, err := t.client.API.BatchV1().Jobs(c.Namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return err
		}
		mine := slices.DeleteFunc(jobs.Items, func(j batchv1.Job) bool { return !metav1.IsControlledBy(&j, c) })
		slices.SortFunc(mine, func(a, b batchv1.Job) int { return b.CreationTimestamp.Compare(a.CreationTimestamp.Time) })
		for i := range mine[:min(5, len(mine))] {
			out.RecentJobs = append(out.RecentJobs, summarizeJob(&mine[i]))
		}
		return nil
	})
	return out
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

// replicaSets returns a Deployment's ReplicaSets, newest revision first.
func (t *tools) replicaSets(ctx context.Context, w *kube.Workload) ([]appsv1.ReplicaSet, error) {
	l, err := t.client.API.AppsV1().ReplicaSets(w.Namespace).List(ctx, metav1.ListOptions{LabelSelector: metav1.FormatLabelSelector(w.Selector)})
	if err != nil {
		return nil, err
	}
	mine := slices.DeleteFunc(l.Items, func(rs appsv1.ReplicaSet) bool { return !metav1.IsControlledBy(&rs, w) })
	slices.SortFunc(mine, func(a, b appsv1.ReplicaSet) int { return cmp.Compare(revisionOf(&b), revisionOf(&a)) })
	return mine, nil
}

func revisionOf(rs *appsv1.ReplicaSet) int64 {
	n, _ := strconv.ParseInt(rs.Annotations["deployment.kubernetes.io/revision"], 10, 64)
	return n
}
