// Package diagnose turns data already collected about a pod into ranked
// failure causes. It performs no I/O, so every rule is testable on its own.
package diagnose

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// Causes reported in Finding.Cause.
const (
	CauseOOMKilled       = "OOMKilled"
	CauseCrashLoop       = "CrashLoopBackOff"
	CauseContainerFailed = "ContainerFailed"
	CauseStartError      = "ContainerStartError"
	CauseImagePull       = "ImagePullError"
	CauseUnschedulable   = "Unschedulable"
	CauseMissingConfig   = "MissingConfigOrSecret"
	CauseLivenessProbe   = "LivenessProbeFailing"
	CauseReadinessProbe  = "ReadinessProbeFailing"
	CauseStartupProbe    = "StartupProbeFailing"
	CauseUnboundVolume   = "UnboundVolume"
	CauseVolumeMount     = "VolumeMountFailed"
	CauseEvicted         = "Evicted"
	CauseNodeNotReady    = "NodeNotReady"
	CauseSandbox         = "PodSandboxFailed"
	CauseStuckDeletion   = "StuckTerminating"
	CauseUnknown         = "Unknown"
)

// Input is everything the rules look at. Only Pod is required.
type Input struct {
	Now    time.Time // used to tell a recovered container from a restart loop
	Pod    *corev1.Pod
	Events []corev1.Event // about this pod, newest first
	Node   *corev1.Node
	// Nodes is every node, needed only for a pod that lacks an extended
	// resource such as a GPU.
	Nodes []corev1.Node
	// Claims holds the pod's PVCs that were readable, by name. A nil value
	// means the claim does not exist.
	Claims map[string]*corev1.PersistentVolumeClaim
	// Logs holds the last lines of each failing container's output.
	Logs map[string]string
}

// Finding is one probable cause.
type Finding struct {
	Cause        string   `json:"cause"`
	Confidence   string   `json:"confidence" jsonschema:"high, medium or low"`
	Object       string   `json:"object,omitempty" jsonschema:"the object to fix, if it is not the one asked about"`
	Container    string   `json:"container,omitempty"`
	Summary      string   `json:"summary"`
	Evidence     []string `json:"evidence"`
	SuggestedFix string   `json:"suggested_fix"`
	AffectedPods int      `json:"affected_pods,omitempty"`
	ExamplePod   string   `json:"example_pod,omitempty"`

	score int
}

func (f Finding) withScore(score int) Finding {
	f.score = score
	switch {
	case score >= 80:
		f.Confidence = "high"
	case score >= 50:
		f.Confidence = "medium"
	default:
		f.Confidence = "low"
	}
	return f
}

// Healthy reports whether the pod finished successfully or is running with
// every container ready.
func Healthy(pod *corev1.Pod) bool {
	switch pod.Status.Phase {
	case corev1.PodSucceeded:
		return true
	case corev1.PodRunning:
		if pod.DeletionTimestamp != nil {
			return false
		}
		for _, c := range pod.Status.Conditions {
			if c.Type == corev1.PodReady {
				return c.Status == corev1.ConditionTrue
			}
		}
	}
	return false
}

// Diagnose returns findings, most likely root cause first. A healthy pod
// with no suspicious history yields none.
func Diagnose(in Input) []Finding {
	if in.Pod.DeletionTimestamp != nil {
		// Containers that exit during deletion are not failures.
		out := append(node(in), terminating(in))
		rank(out)
		return out
	}
	var out []Finding
	for _, rule := range []func(Input) []Finding{
		evicted, scheduling, volumes, images, config, sandbox, containers, probes, node,
	} {
		out = append(out, rule(in)...)
	}
	if len(out) == 0 && !Healthy(in.Pod) {
		out = append(out, unknown(in))
	}
	rank(out)
	return out
}

func terminating(in Input) Finding {
	// The timestamp already includes the grace period.
	over := in.Now.Sub(in.Pod.DeletionTimestamp.Time)
	f := Finding{Cause: CauseStuckDeletion, Summary: "The pod is shutting down within its grace period.", Evidence: []string{"must stop by " + in.Pod.DeletionTimestamp.UTC().Format(time.RFC3339)},
		SuggestedFix: "Wait for it to stop."}
	if over < time.Minute {
		return f.withScore(20)
	}
	f.Summary = fmt.Sprintf("The pod should have stopped %s ago but still exists.", over.Round(time.Minute))
	f.SuggestedFix = "Check its node with inspect_node: the kubelet may be down, or a volume may not unmount."
	if len(in.Pod.Finalizers) > 0 {
		f.Evidence = append(f.Evidence, "finalizers: "+strings.Join(in.Pod.Finalizers, ", "))
		f.SuggestedFix = "Find the controller responsible for the finalizers and why it does not finish. Removing a finalizer by hand skips its cleanup."
	}
	return f.withScore(90)
}

func evicted(in Input) []Finding {
	if in.Pod.Status.Reason != "Evicted" {
		return nil
	}
	return []Finding{Finding{
		Cause:        CauseEvicted,
		Summary:      "The kubelet evicted this pod because its node ran short of a resource.",
		Evidence:     []string{"pod status: " + in.Pod.Status.Message},
		SuggestedFix: "Set requests that match real usage for the resource named in the evidence, and inspect the node for pressure. Its controller normally creates a replacement.",
	}.withScore(95)}
}

func scheduling(in Input) []Finding {
	var cond *corev1.PodCondition
	for i, c := range in.Pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse {
			cond = &in.Pod.Status.Conditions[i]
		}
	}
	if cond == nil || in.Pod.Spec.NodeName != "" {
		return nil
	}
	msg := cond.Message
	if cond.Reason == corev1.PodReasonSchedulingGated {
		return []Finding{Finding{
			Cause: CauseUnschedulable, Summary: "Scheduling is held back by the pod's scheduling gates.",
			Evidence:     []string{"PodScheduled=False: " + msg},
			SuggestedFix: "Find the controller that owns the scheduling gate and why it has not removed it.",
		}.withScore(90)}
	}
	// The volume rule explains this case better.
	if mentionsClaim(msg) {
		return nil
	}
	lower := strings.ToLower(msg)
	var why, fix []string
	add := func(match, w, f string) {
		if strings.Contains(lower, match) {
			why, fix = append(why, w), append(fix, f)
		}
	}
	add("insufficient cpu", "not enough free CPU", "Lower the CPU request or add node capacity.")
	add("insufficient memory", "not enough free memory", "Lower the memory request or add node capacity.")
	for _, r := range extendedShortages(msg) {
		why = append(why, "not enough free "+r)
		if in.Nodes != nil {
			w, f := explainExtended(r, in.Nodes)
			why[len(why)-1], fix = w, append(fix, f)
			continue
		}
		fix = append(fix, fmt.Sprintf("Check with inspect_node that nodes advertise %s (a device plugin normally provides it) and that it is not all in use; otherwise add nodes that have it.", r))
	}
	add("taint", "nodes have taints the pod does not tolerate", "Add a matching toleration, or remove the taint if it is not intended.")
	if strings.Contains(lower, "node affinity") || strings.Contains(lower, "node selector") {
		why = append(why, "no node matches the pod's node selector or affinity")
		fix = append(fix, "Correct nodeSelector/nodeAffinity, or label a suitable node.")
	}
	add("anti-affinity", "pod anti-affinity rules exclude the remaining nodes", "Relax the anti-affinity rule or add nodes.")
	add("topology spread", "topology spread constraints cannot be met", "Relax the constraint or add nodes in the missing zone.")
	add("free ports", "a requested hostPort is taken on every candidate node", "Drop hostPort or use another port.")
	add("too many pods", "nodes are at their pod limit", "Add nodes or raise the kubelet's pod limit.")
	summary := "The scheduler cannot place this pod on any node."
	if len(why) > 0 {
		summary = "The scheduler cannot place this pod: " + strings.Join(why, "; ") + "."
	} else {
		fix = []string{"Read the scheduler message in the evidence and compare it with the pod's requests and constraints."}
	}
	ev := []string{"PodScheduled=False: " + msg}
	for _, c := range in.Pod.Spec.Containers {
		if r := c.Resources.Requests; len(r) > 0 {
			line := fmt.Sprintf("container %s requests cpu=%s memory=%s", c.Name, r.Cpu(), r.Memory())
			for _, name := range slices.Sorted(maps.Keys(r)) {
				if q := r[name]; name != corev1.ResourceCPU && name != corev1.ResourceMemory {
					line += fmt.Sprintf(" %s=%s", name, q.String())
				}
			}
			ev = append(ev, line)
		}
	}
	return []Finding{Finding{Cause: CauseUnschedulable, Summary: summary, Evidence: ev, SuggestedFix: strings.Join(fix, " ")}.withScore(92)}
}

var insufficient = regexp.MustCompile(`Insufficient ([A-Za-z0-9](?:[\w./-]*\w)?)`)

// extendedShortages returns the resources other than CPU and memory that the
// scheduler found too little of, such as nvidia.com/gpu.
func extendedShortages(msg string) []string {
	var out []string
	for _, m := range insufficient.FindAllStringSubmatch(msg, -1) {
		if r := m[1]; r != "cpu" && r != "memory" && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// explainExtended tells a missing device from a busy one.
func explainExtended(name string, nodes []corev1.Node) (why, fix string) {
	var usable, broken []string
	for _, n := range nodes {
		capacity, alloc := n.Status.Capacity[corev1.ResourceName(name)], n.Status.Allocatable[corev1.ResourceName(name)]
		switch {
		case !alloc.IsZero():
			usable = append(usable, fmt.Sprintf("%s (%s)", n.Name, alloc.String()))
		case !capacity.IsZero():
			broken = append(broken, n.Name)
		}
	}
	switch {
	case len(usable) > 0:
		return fmt.Sprintf("not enough free %s: %s provide it, but too little is free", name, strings.Join(usable, ", ")),
			"Free some by stopping other workloads, lower the request, or add nodes that have it."
	case len(broken) > 0:
		return fmt.Sprintf("not enough free %s: %s has the devices, but none is healthy", name, strings.Join(broken, ", ")),
			"Check the device plugin's pods and the device driver on that node."
	}
	return fmt.Sprintf("not enough free %s: no node in the cluster provides it", name),
		"Add a node that has it, or install the device plugin that advertises it, such as the NVIDIA device plugin."
}

// ExtendedShortage reports whether the scheduler lacks a resource other than
// CPU and memory for this pod.
func ExtendedShortage(pod *corev1.Pod) bool {
	return slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
		return c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && len(extendedShortages(c.Message)) > 0
	})
}

func mentionsClaim(msg string) bool {
	return strings.Contains(strings.ToLower(msg), "persistentvolumeclaim")
}

func volumes(in Input) []Finding {
	var out []Finding
	schedulerMsg := ""
	for _, c := range in.Pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && mentionsClaim(c.Message) {
			schedulerMsg = c.Message
		}
	}
	for _, v := range in.Pod.Spec.Volumes {
		if v.PersistentVolumeClaim == nil {
			continue
		}
		name := v.PersistentVolumeClaim.ClaimName
		pvc, known := in.Claims[name]
		if !known {
			continue
		}
		if pvc == nil {
			out = append(out, Finding{
				Cause: CauseUnboundVolume, Summary: fmt.Sprintf("PersistentVolumeClaim %q does not exist.", name),
				Evidence:     withMsg([]string{fmt.Sprintf("volume %s references claim %s, which was not found", v.Name, name)}, "scheduler", schedulerMsg),
				SuggestedFix: "Create the claim in this namespace or correct claimName.",
			}.withScore(96))
			continue
		}
		if pvc.Status.Phase == corev1.ClaimBound {
			continue
		}
		class := "the cluster default"
		if pvc.Spec.StorageClassName != nil {
			class = fmt.Sprintf("%q", *pvc.Spec.StorageClassName)
		}
		// A pending claim can be normal (WaitForFirstConsumer) unless the
		// scheduler itself blames it.
		score := 45
		if schedulerMsg != "" {
			score = 93
		}
		out = append(out, Finding{
			Cause: CauseUnboundVolume, Summary: fmt.Sprintf("PersistentVolumeClaim %q is %s, not Bound.", name, pvc.Status.Phase),
			Evidence:     withMsg([]string{fmt.Sprintf("claim %s: phase=%s, storage class %s", name, pvc.Status.Phase, class)}, "scheduler", schedulerMsg),
			SuggestedFix: "Check that the storage class exists and has a working provisioner, or create a matching PersistentVolume. Use inspect_events with kind=PersistentVolumeClaim for the provisioner's message.",
		}.withScore(score))
	}
	if len(out) == 0 && schedulerMsg != "" {
		out = append(out, Finding{
			Cause: CauseUnboundVolume, Summary: "The scheduler is blocked by a missing or unbound PersistentVolumeClaim.",
			Evidence:     []string{"PodScheduled=False: " + schedulerMsg},
			SuggestedFix: "Check the pod's claims, their storage class and its provisioner.",
		}.withScore(90))
	}
	if !starting(in.Pod) {
		return out
	}
	for _, e := range in.Events {
		if (e.Reason == "FailedMount" || e.Reason == "FailedAttachVolume") && !missingObject.MatchString(e.Message) {
			return append(out, Finding{
				Cause: CauseVolumeMount, Summary: "A volume could not be attached or mounted.",
				Evidence:     []string{event(&e)},
				SuggestedFix: "Check the volume's driver and whether another node still holds the volume.",
			}.withScore(80))
		}
	}
	return out
}

func withMsg(ev []string, label, msg string) []string {
	if msg != "" {
		ev = append(ev, label+": "+msg)
	}
	return ev
}

// starting reports whether some container is still waiting to be created.
// Events about earlier start-up trouble are stale once that is over.
func starting(pod *corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodPending {
		return false
	}
	all := append(slices.Clone(pod.Status.InitContainerStatuses), pod.Status.ContainerStatuses...)
	for _, s := range all {
		if s.State.Waiting != nil {
			return true
		}
	}
	return len(all) == 0
}

func images(in Input) []Finding {
	var out []Finding
	for _, s := range statuses(in.Pod) {
		w := s.State.Waiting
		if w == nil || !slices.Contains([]string{"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull", "ImageInspectError", "RegistryUnavailable"}, w.Reason) {
			continue
		}
		ev := []string{fmt.Sprintf("image %s: %s: %s", s.Image, w.Reason, w.Message)}
		detail := w.Message
		for _, e := range in.Events {
			if e.Reason == "Failed" && strings.Contains(e.Message, "ull image") && aboutContainer(&e, s.Name) {
				ev = append(ev, event(&e))
				detail += " " + e.Message
				break
			}
		}
		summary, fix := explainPull(w.Reason, detail)
		out = append(out, Finding{Cause: CauseImagePull, Container: s.Name, Summary: summary, Evidence: ev, SuggestedFix: fix}.withScore(95))
	}
	return out
}

func explainPull(reason, detail string) (summary, fix string) {
	d := strings.ToLower(detail)
	has := func(subs ...string) bool {
		return slices.ContainsFunc(subs, func(s string) bool { return strings.Contains(d, s) })
	}
	switch {
	case reason == "InvalidImageName":
		return "The image reference is malformed.", "Correct the image name; it must be lowercase registry/repository:tag."
	case reason == "ErrImageNeverPull":
		return "The image is not on the node and imagePullPolicy is Never.", "Load the image onto the node or change imagePullPolicy."
	case has("toomanyrequests", "rate limit"):
		return "The registry is rate-limiting image pulls.", "Authenticate pulls with imagePullSecrets, or use a mirror."
	// Registries such as Docker Hub answer "denied" for images that do not
	// exist, so both readings are offered.
	case has("unauthorized", "authentication required", "access denied", "authorization failed", "forbidden"):
		return "The registry refused access: the image is private or does not exist.", "Check the image name first; if it is private, add a valid imagePullSecret to the pod or its service account."
	case has("not found", "manifest unknown"):
		return "The image or tag does not exist in the registry.", "Correct the image name or tag, or push the missing image."
	case has("no such host", "timeout", "connection refused", "i/o timeout", "tls", "x509"):
		return "The node could not reach the registry.", "Check DNS, network egress, proxy settings and the registry's certificate from the node."
	}
	return "The image could not be pulled.", "Check the image name, registry credentials and network access from the node."
}

// missingObject matches kubelet messages about absent ConfigMaps or Secrets,
// or absent keys inside them.
var missingObject = regexp.MustCompile(`(?i)(?:secret|configmap)s? "[^"]+" not found|couldn't find key .+ in (?:secret|configmap)|references non-existent (?:secret|config) key`)

func config(in Input) []Finding {
	const fix = "Create the missing object or key in this namespace, or correct the reference. Mark it optional if the pod can run without it."
	var out []Finding
	for _, s := range statuses(in.Pod) {
		if w := s.State.Waiting; w != nil && w.Reason == "CreateContainerConfigError" {
			f := Finding{Cause: CauseMissingConfig, Container: s.Name, Summary: "The container's configuration refers to something missing: " + w.Message,
				Evidence: []string{w.Reason + ": " + w.Message}, SuggestedFix: fix}
			score := 95
			if !missingObject.MatchString(w.Message) {
				f.Summary, score = "The container's configuration is invalid: "+w.Message, 75
				f.SuggestedFix = "Correct the setting named in the message. Common cases are missing ConfigMaps or Secrets and runAsNonRoot with a root image."
			}
			out = append(out, f.withScore(score))
		}
	}
	if len(out) == 0 && starting(in.Pod) {
		for _, e := range in.Events {
			if e.Reason == "FailedMount" && missingObject.MatchString(e.Message) {
				return []Finding{Finding{Cause: CauseMissingConfig, Summary: "A volume refers to a ConfigMap or Secret that is missing.",
					Evidence: []string{event(&e)}, SuggestedFix: fix}.withScore(94)}
			}
		}
	}
	return out
}

func sandbox(in Input) []Finding {
	if !starting(in.Pod) {
		return nil
	}
	for _, e := range in.Events {
		if e.Reason == "FailedCreatePodSandBox" {
			return []Finding{Finding{Cause: CauseSandbox, Summary: "The node could not set up the pod's network or sandbox.",
				Evidence: []string{event(&e)}, SuggestedFix: "Check the CNI plugin's pods on this node and whether the pod IP range is exhausted."}.withScore(80)}
		}
	}
	return nil
}

// containers covers everything that makes a container stop.
func containers(in Input) []Finding {
	var out []Finding
	for _, s := range statuses(in.Pod) {
		waiting := ""
		if s.State.Waiting != nil {
			waiting = s.State.Waiting.Reason
		}
		// The current termination matters most, then the previous one.
		last := s.State.Terminated
		if last == nil {
			last = s.LastTerminationState.Terminated
		}
		if waiting == "RunContainerError" || waiting == "CreateContainerError" || last != nil && (last.Reason == "StartError" || last.Reason == "ContainerCannotRun") {
			msg := ""
			if last != nil {
				msg = last.Message
			}
			if s.State.Waiting != nil && msg == "" {
				msg = s.State.Waiting.Message
			}
			out = append(out, Finding{Cause: CauseStartError, Container: s.Name, Summary: "The container runtime could not start the container's process.",
				Evidence: []string{msg}, SuggestedFix: "Check that command/args name an executable that exists in the image and that mounts and securityContext allow it to run."}.withScore(93))
			continue
		}
		if last == nil || last.ExitCode == 0 && waiting != "CrashLoopBackOff" {
			continue
		}
		ev := []string{fmt.Sprintf("last exit: code %d, reason %s, %d restarts", last.ExitCode, cmp.Or(last.Reason, "none"), s.RestartCount)}
		if last.Message != "" {
			ev = append(ev, "termination message: "+tail(last.Message, 5))
		}
		if waiting != "" {
			ev = append(ev, "currently waiting: "+waiting)
		}
		// A container that recovered is history, not the present problem.
		recovered := recovered(s, in.Now)
		if last.Reason == "OOMKilled" {
			score := 97
			if recovered {
				score = 60
			}
			out = append(out, Finding{Cause: CauseOOMKilled, Container: s.Name, Summary: "The container was killed for running out of memory. " + memoryLimit(in.Pod, s.Name),
				Evidence: ev, SuggestedFix: "Raise the memory limit if the usage is legitimate; otherwise look for a leak or cap the runtime's heap below the limit."}.withScore(score))
			continue
		}
		if log := in.Logs[s.Name]; log != "" {
			ev = append(ev, "last log lines:\n"+tail(log, 10))
		}
		f := Finding{Cause: CauseContainerFailed, Container: s.Name, Evidence: ev}
		if waiting == "CrashLoopBackOff" || s.RestartCount > 1 {
			f.Cause = CauseCrashLoop
		}
		var why string
		why, f.SuggestedFix = explainExit(last.ExitCode)
		f.Summary = "The container keeps exiting: " + why
		if f.Cause == CauseContainerFailed {
			f.Summary = "The container exited: " + why
		}
		if hint, fix := explainLog(in.Logs[s.Name]); hint != "" {
			f.Summary += " " + hint
			f.SuggestedFix = fix
		}
		score := 85
		if recovered {
			f.Summary += " It is running again now."
			score = 40
		}
		out = append(out, f.withScore(score))
	}
	return out
}

// recovered reports whether a container that failed before is fine now. One
// that restarts often must stay up for a while first, because a container in
// a restart loop also looks ready between two failures.
func recovered(s corev1.ContainerStatus, now time.Time) bool {
	if !s.Ready || s.State.Running == nil {
		return false
	}
	return s.RestartCount < 3 || now.Sub(s.State.Running.StartedAt.Time) >= 10*time.Minute
}

func explainExit(code int32) (why, fix string) {
	switch code {
	case 0:
		return "its process finishes successfully instead of staying up.", "Run a long-lived foreground process, or use a Job if the work is meant to finish."
	case 126:
		return "the command was found but is not executable (exit 126).", "Fix the file's permissions or the interpreter line in the image."
	case 127:
		return "the command was not found (exit 127).", "Correct command/args or install the missing program in the image."
	case 137:
		return "it was killed with SIGKILL (exit 137), often after a failed liveness probe or a memory limit.", "Check the probe events and memory usage around the time of the exit."
	case 139:
		return "it crashed with a segmentation fault (exit 139).", "Check native libraries and that the image matches the node's CPU architecture."
	case 143:
		return "it was stopped with SIGTERM (exit 143), often by a failed liveness probe.", "Check the probe events and what stopped the container."
	}
	return fmt.Sprintf("the application failed with exit code %d.", code), "Read the last log lines in the evidence; the application's own error is the most direct lead."
}

func memoryLimit(pod *corev1.Pod, container string) string {
	for _, c := range append(slices.Clone(pod.Spec.InitContainers), pod.Spec.Containers...) {
		if c.Name == container {
			if l, ok := c.Resources.Limits[corev1.ResourceMemory]; ok {
				return "Its memory limit is " + l.String() + "."
			}
			return "It has no memory limit of its own, so the node or a parent limit was exhausted."
		}
	}
	return ""
}

func probes(in Input) []Finding {
	var out []Finding
	for _, s := range statuses(in.Pod) {
		seen := map[string]bool{}
		for _, e := range in.Events {
			if e.Reason != "Unhealthy" || !aboutContainer(&e, s.Name) {
				continue
			}
			kind, _, _ := strings.Cut(e.Message, " probe ")
			if seen[kind] {
				continue
			}
			seen[kind] = true
			f := Finding{Container: s.Name, Evidence: []string{event(&e), fmt.Sprintf("container ready=%v, restarts=%d", s.Ready, s.RestartCount)}}
			score := 0
			switch kind {
			case "Liveness":
				if s.RestartCount == 0 && s.Ready {
					continue
				}
				f.Cause, f.Summary = CauseLivenessProbe, "The liveness probe fails, so the kubelet restarts the container."
				f.SuggestedFix = "Check the probe's path, port and timing against the application, and add a startup probe if it starts slowly."
				score = 90
				// An event from the current run means it is failing again.
				seen := kube.EventTime(&e)
				failingNow := s.State.Running != nil && seen.After(s.State.Running.StartedAt.Time) && in.Now.Sub(seen) < 5*time.Minute
				if recovered(s, in.Now) && !failingNow {
					f.Summary = "The liveness probe failed earlier and the container was restarted. It is running and ready now."
					f.SuggestedFix = "No action is needed unless it happens again. If it does, check the probe's path, port and timing."
					score = 42
				}
			case "Startup":
				if s.Started != nil && *s.Started {
					continue
				}
				f.Cause, f.Summary = CauseStartupProbe, "The startup probe fails, so the container never counts as started."
				f.SuggestedFix = "Check the probe's path and port, and allow more time with failureThreshold × periodSeconds."
				score = 90
			case "Readiness":
				// A container that is not running fails readiness as a symptom.
				if s.Ready || s.State.Running == nil {
					continue
				}
				f.Cause, f.Summary = CauseReadinessProbe, "The container runs but its readiness probe fails, so it receives no traffic."
				f.SuggestedFix = "Check the probe's path and port, and whether a dependency the application needs is down."
				score = 84
			default:
				continue
			}
			// Exits that the probe did not cause come from the application.
			if t := s.LastTerminationState.Terminated; kind != "Readiness" && t != nil && t.Reason == "OOMKilled" {
				score = 50
			}
			out = append(out, f.withScore(score))
		}
	}
	return out
}

func node(in Input) []Finding {
	if in.Node == nil || Healthy(in.Pod) {
		return nil
	}
	for _, c := range in.Node.Status.Conditions {
		if c.Type == corev1.NodeReady && c.Status != corev1.ConditionTrue {
			return []Finding{Finding{Cause: CauseNodeNotReady, Summary: fmt.Sprintf("Node %s is not ready, so its pods cannot be trusted to run.", in.Node.Name),
				Evidence:     []string{fmt.Sprintf("node condition Ready=%s, reason %s: %s", c.Status, c.Reason, c.Message)},
				SuggestedFix: "Use inspect_node on it. Check the kubelet and the machine itself."}.withScore(98)}
		}
	}
	return nil
}

func unknown(in Input) Finding {
	ev := []string{fmt.Sprintf("phase=%s reason=%s %s", in.Pod.Status.Phase, cmp.Or(in.Pod.Status.Reason, "none"), in.Pod.Status.Message)}
	for _, s := range statuses(in.Pod) {
		if s.State.Waiting != nil {
			ev = append(ev, fmt.Sprintf("container %s is waiting: %s %s", s.Name, s.State.Waiting.Reason, s.State.Waiting.Message))
		}
	}
	for i := range in.Events {
		if in.Events[i].Type == corev1.EventTypeWarning && i < 20 {
			ev = append(ev, event(&in.Events[i]))
		}
	}
	return Finding{Cause: CauseUnknown, Summary: "The pod is not healthy, but no known failure pattern matches. It may still be starting.",
		Evidence: ev, SuggestedFix: "Check again shortly. If it persists, read the pod's logs and events."}.withScore(20)
}

// statuses returns init and regular container statuses in start order.
func statuses(pod *corev1.Pod) []corev1.ContainerStatus {
	return append(slices.Clone(pod.Status.InitContainerStatuses), pod.Status.ContainerStatuses...)
}

// aboutContainer reports whether an event concerns the named container.
// Events without a field path are taken to apply.
func aboutContainer(e *corev1.Event, name string) bool {
	p := e.InvolvedObject.FieldPath
	return p == "" || strings.HasSuffix(p, "{"+name+"}")
}

func event(e *corev1.Event) string {
	return fmt.Sprintf("event %s (x%d): %s", e.Reason, max(e.Count, 1), e.Message)
}

// tail returns the last n non-empty lines of s.
func tail(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
