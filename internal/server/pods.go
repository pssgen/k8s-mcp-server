package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/pssgen/k8s-mcp-server/internal/diagnose"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type podSummary struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Status    string `json:"status" jsonschema:"status as kubectl shows it, e.g. Running or CrashLoopBackOff"`
	Healthy   bool   `json:"healthy"`
	Ready     string `json:"ready" jsonschema:"ready containers / total containers"`
	Restarts  int32  `json:"restarts"`
	Age       string `json:"age"`
	Node      string `json:"node,omitempty"`
	Owner     string `json:"owner,omitempty"`
}

func summarize(p *corev1.Pod) podSummary {
	s := podSummary{Namespace: p.Namespace, Name: p.Name, Status: podStatus(p), Healthy: diagnose.Healthy(p), Age: age(p.CreationTimestamp), Node: p.Spec.NodeName}
	ready := 0
	for _, c := range p.Status.ContainerStatuses {
		s.Restarts += c.RestartCount
		if c.Ready {
			ready++
		}
	}
	for _, c := range p.Status.InitContainerStatuses {
		s.Restarts += c.RestartCount
	}
	s.Ready = fmt.Sprintf("%d/%d", ready, len(p.Spec.Containers))
	if o := metav1.GetControllerOf(p); o != nil {
		s.Owner = o.Kind + "/" + o.Name
	}
	return s
}

// podStatus condenses a pod's state to one word, close to kubectl's STATUS.
func podStatus(p *corev1.Pod) string {
	if p.DeletionTimestamp != nil {
		return "Terminating"
	}
	if p.Status.Reason != "" {
		return p.Status.Reason
	}
	reason := func(s corev1.ContainerStatus) string {
		if w := s.State.Waiting; w != nil {
			return w.Reason
		}
		if x := s.State.Terminated; x != nil && x.ExitCode != 0 {
			return cmp.Or(x.Reason, fmt.Sprintf("ExitCode:%d", x.ExitCode))
		}
		return ""
	}
	for _, s := range p.Status.InitContainerStatuses {
		if r := reason(s); r != "" && r != "PodInitializing" {
			return "Init:" + r
		}
	}
	for _, s := range p.Status.ContainerStatuses {
		if r := reason(s); r != "" {
			return r
		}
	}
	return string(p.Status.Phase)
}

func age(t metav1.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	d := time.Since(t.Time)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

type listPodsInput struct {
	ClusterArg
	Namespace     string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	AllNamespaces bool   `json:"all_namespaces,omitempty" jsonschema:"list across every namespace"`
	LabelSelector string `json:"label_selector,omitempty" jsonschema:"label selector, e.g. app=web"`
	ProblemsOnly  bool   `json:"problems_only,omitempty" jsonschema:"return only pods that are not healthy"`
	Limit         int    `json:"limit,omitempty" jsonschema:"maximum pods to return, 1-500; default 100"`
}

type listPodsOutput struct {
	Scope     string       `json:"scope"`
	Matched   int          `json:"matched" jsonschema:"pods that matched before the limit was applied"`
	Truncated bool         `json:"truncated" jsonschema:"true if more pods exist than are shown"`
	Pods      []podSummary `json:"pods"`
}

func (t *tools) listPods(ctx context.Context, in listPodsInput) (listPodsOutput, error) {
	out := listPodsOutput{Pods: []podSummary{}}
	limit, err := limitOr(in.Limit, 100, 500)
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
	if err := t.client.Require(ctx, kube.PodsList(ns)); err != nil {
		return out, err
	}
	pods, incomplete, err := t.client.ListPods(ctx, ns, metav1.ListOptions{LabelSelector: in.LabelSelector})
	if err != nil {
		return out, err
	}
	out.Scope = cmp.Or(ns, "all namespaces")
	for i := range pods {
		s := summarize(&pods[i])
		if in.ProblemsOnly && s.Healthy {
			continue
		}
		out.Matched++
		if len(out.Pods) < limit {
			out.Pods = append(out.Pods, s)
		}
	}
	out.Truncated = incomplete || out.Matched > len(out.Pods)
	return out, nil
}

type logsInput struct {
	ClusterArg
	Namespace    string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	Pod          string `json:"pod" jsonschema:"pod name"`
	Container    string `json:"container,omitempty" jsonschema:"container name; defaults to the pod's default or first container"`
	Previous     bool   `json:"previous,omitempty" jsonschema:"read the run before the last restart"`
	TailLines    int64  `json:"tail_lines,omitempty" jsonschema:"number of lines from the end, 1-1000; default 100"`
	SinceSeconds int64  `json:"since_seconds,omitempty" jsonschema:"only lines newer than this many seconds"`
}

type logsOutput struct {
	Notice          string   `json:"notice"`
	Namespace       string   `json:"namespace"`
	Pod             string   `json:"pod"`
	Container       string   `json:"container"`
	OtherContainers []string `json:"other_containers,omitempty"`
	Previous        bool     `json:"previous"`
	Truncated       bool     `json:"truncated" jsonschema:"true if older output was cut to stay within the size limit"`
	Log             string   `json:"log"`
}

func (t *tools) podLogs(ctx context.Context, in logsInput) (logsOutput, error) {
	ns := t.namespace(in.Namespace)
	out := logsOutput{Notice: untrusted, Namespace: ns, Pod: in.Pod, Previous: in.Previous}
	lines := in.TailLines
	if lines == 0 {
		lines = 100
	}
	if lines < 1 || lines > 1000 || in.SinceSeconds < 0 || in.Pod == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "pod is required, tail_lines must be 1-1000 and since_seconds must not be negative", "")
	}
	if err := t.client.Require(ctx, kube.PodsGet(ns), kube.PodLogs(ns)); err != nil {
		return out, err
	}
	pod, err := t.client.API.CoreV1().Pods(ns).Get(ctx, in.Pod, metav1.GetOptions{})
	if err != nil {
		return out, err
	}
	names := containerNames(pod)
	out.Container = cmp.Or(in.Container, pod.Annotations["kubectl.kubernetes.io/default-container"], pod.Spec.Containers[0].Name)
	if !slices.Contains(names, out.Container) {
		return out, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("pod %s has no container %q", in.Pod, out.Container), "Containers: "+strings.Join(names, ", "))
	}
	out.OtherContainers = slices.DeleteFunc(names, func(n string) bool { return n == out.Container })
	opts := corev1.PodLogOptions{Container: out.Container, Previous: in.Previous, TailLines: &lines}
	if in.SinceSeconds > 0 {
		opts.SinceSeconds = &in.SinceSeconds
	}
	logs, err := t.client.PodLogs(ctx, ns, in.Pod, opts)
	if err != nil {
		return out, err
	}
	out.Log, out.Truncated = logs.Text, logs.Truncated
	return out, nil
}

func containerNames(p *corev1.Pod) []string {
	var names []string
	for _, c := range p.Spec.Containers {
		names = append(names, c.Name)
	}
	for _, c := range p.Spec.InitContainers {
		names = append(names, c.Name)
	}
	for _, c := range p.Spec.EphemeralContainers {
		names = append(names, c.Name)
	}
	return names
}

type diagnoseInput struct {
	ClusterArg
	Namespace string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	Pod       string `json:"pod" jsonschema:"pod name"`
}

type diagnoseOutput struct {
	Notice   string             `json:"notice"`
	Pod      podSummary         `json:"pod"`
	Workload string             `json:"workload,omitempty" jsonschema:"top-level owner; fixes usually belong there, not on the pod"`
	Findings []diagnose.Finding `json:"findings" jsonschema:"probable causes, most likely first; empty if the pod is healthy"`
	Gaps     gaps               `json:"gaps,omitempty" jsonschema:"data that could not be read and may hide a cause"`
}

func (t *tools) diagnosePod(ctx context.Context, in diagnoseInput) (diagnoseOutput, error) {
	ns := t.namespace(in.Namespace)
	out := diagnoseOutput{Notice: untrusted, Findings: []diagnose.Finding{}}
	if in.Pod == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "pod is required", "")
	}
	if err := t.client.Require(ctx, kube.PodsGet(ns)); err != nil {
		return out, err
	}
	pod, err := t.client.API.CoreV1().Pods(ns).Get(ctx, in.Pod, metav1.GetOptions{})
	if err != nil {
		return out, err
	}
	out.Pod = summarize(pod)
	var data diagnose.Input
	b := t.batch()
	b.run(func(g *gaps) { data = t.collectPod(ctx, pod, g) })
	b.run(func(g *gaps) { out.Workload = t.topOwner(ctx, pod, g) })
	b.wait(&out.Gaps)
	out.Findings = append(out.Findings, redactFindings(diagnose.Diagnose(data))...)
	return out, nil
}

// collectPod gathers what the pod rules need. What cannot be read becomes a
// gap.
func (t *tools) collectPod(ctx context.Context, pod *corev1.Pod, g *gaps) diagnose.Input {
	api, ns := t.client.API, pod.Namespace
	b := t.batch()
	var mu sync.Mutex // guards the maps in data
	data := diagnose.Input{Now: time.Now(), Pod: pod, Claims: map[string]*corev1.PersistentVolumeClaim{}, Logs: map[string]string{}}

	b.try("events", kube.EventsList(ns), func() (err error) {
		data.Events, _, err = t.client.ListEvents(ctx, kube.EventFilter{Namespace: ns, Kind: "Pod", Name: pod.Name, UID: string(pod.UID)})
		return err
	})
	if pod.Spec.NodeName != "" {
		b.try("node", kube.NodesGet(), func() (err error) {
			data.Node, err = api.CoreV1().Nodes().Get(ctx, pod.Spec.NodeName, metav1.GetOptions{})
			return err
		})
	}
	for _, v := range pod.Spec.Volumes {
		if v.PersistentVolumeClaim == nil {
			continue
		}
		name := v.PersistentVolumeClaim.ClaimName
		b.try("volume claim "+name, kube.PVCsGet(ns), func() error {
			pvc, err := api.CoreV1().PersistentVolumeClaims(ns).Get(ctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				pvc, err = nil, nil
			}
			if err == nil {
				mu.Lock()
				data.Claims[name] = pvc
				mu.Unlock()
			}
			return err
		})
	}
	logged := 0
	for _, s := range append(slices.Clone(pod.Status.InitContainerStatuses), pod.Status.ContainerStatuses...) {
		current, last := s.State.Terminated, s.LastTerminationState.Terminated
		if current == nil && last == nil || current != nil && current.ExitCode == 0 || logged >= 5 {
			continue
		}
		logged++
		lines := int64(50)
		opts := corev1.PodLogOptions{Container: s.Name, TailLines: &lines, Previous: current == nil}
		b.try("logs of "+s.Name, kube.PodLogs(ns), func() error {
			logs, err := t.client.PodLogs(ctx, ns, pod.Name, opts)
			mu.Lock()
			data.Logs[s.Name] = logs.Text
			mu.Unlock()
			return err
		})
	}
	if diagnose.ExtendedShortage(pod) {
		b.try("nodes", kube.NodesList(), func() error {
			l, err := api.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
			if err == nil {
				data.Nodes = l.Items
			}
			return err
		})
	}
	b.wait(g)
	return data
}

// topOwner names the workload a pod belongs to, such as Deployment/web.
func (t *tools) topOwner(ctx context.Context, pod *corev1.Pod, g *gaps) (name string) {
	api, ns := t.client.API, pod.Namespace
	if o := metav1.GetControllerOf(pod); o != nil {
		name = o.Kind + "/" + o.Name
		if o.Kind == "ReplicaSet" {
			g.try("owning deployment", kube.ReplicaSetsGet(ns), func() error {
				rs, err := api.AppsV1().ReplicaSets(ns).Get(ctx, o.Name, metav1.GetOptions{})
				if err == nil {
					if d := metav1.GetControllerOf(rs); d != nil {
						name = d.Kind + "/" + d.Name
					}
				}
				return err
			})
		}
	}
	return name
}

func redactFindings(fs []diagnose.Finding) []diagnose.Finding {
	for i := range fs {
		fs[i].Summary = kube.Redact(fs[i].Summary)
		for j := range fs[i].Evidence {
			fs[i].Evidence[j] = kube.Redact(fs[i].Evidence[j])
		}
	}
	return fs
}
