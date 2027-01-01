package diagnose

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func waiting(reason, msg string) corev1.ContainerState {
	return corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: msg}}
}

func exited(code int32, reason string) corev1.ContainerState {
	return corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: code, Reason: reason}}
}

var running = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}

func pod(phase corev1.PodPhase, st ...corev1.ContainerStatus) *corev1.Pod {
	p := &corev1.Pod{}
	p.Status.Phase = phase
	p.Spec.Containers = []corev1.Container{{Name: "app", Resources: corev1.ResourceRequirements{
		Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}}}}
	p.Status.ContainerStatuses = st
	return p
}

func unscheduled(msg string) *corev1.Pod {
	p := pod(corev1.PodPending)
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable", Message: msg}}
	return p
}

func withClaim(p *corev1.Pod) *corev1.Pod {
	p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{
		PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}}}
	return p
}

func ev(reason, msg string) corev1.Event {
	return corev1.Event{Reason: reason, Message: msg, Type: corev1.EventTypeWarning, Count: 3,
		InvolvedObject: corev1.ObjectReference{FieldPath: "spec.containers{app}"}}
}

func ready(p *corev1.Pod) *corev1.Pod {
	p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionTrue})
	return p
}

func TestTopCause(t *testing.T) {
	evictedPod := pod(corev1.PodFailed)
	evictedPod.Status.Reason, evictedPod.Status.Message = "Evicted", "The node was low on resource: memory."
	initPod := pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", State: waiting("PodInitializing", "")})
	initPod.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "migrate", RestartCount: 4,
		State: waiting("CrashLoopBackOff", ""), LastTerminationState: exited(1, "Error")}}
	badNode := &corev1.Node{}
	badNode.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionUnknown, Reason: "NodeStatusUnknown"}}
	pending := &corev1.PersistentVolumeClaim{}
	pending.Status.Phase = corev1.ClaimPending

	tests := []struct {
		name, cause, confidence, contains string
		in                                Input
	}{
		{"crash loop", CauseCrashLoop, "high", "panic: no config", Input{
			Pod:  pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", RestartCount: 5, State: waiting("CrashLoopBackOff", ""), LastTerminationState: exited(1, "Error")}),
			Logs: map[string]string{"app": "starting\npanic: no config\n"}}},
		{"crash loop seen between restarts", CauseCrashLoop, "high", "exit code 1", Input{
			Pod: pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", RestartCount: 5, State: running, LastTerminationState: exited(1, "Error")})}},
		{"clean exit loop", CauseCrashLoop, "high", "finishes successfully", Input{
			Pod: pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", RestartCount: 3, State: waiting("CrashLoopBackOff", ""), LastTerminationState: exited(0, "Completed")})}},
		{"failed once, never restarted", CauseContainerFailed, "high", "exit 127", Input{
			Pod: pod(corev1.PodFailed, corev1.ContainerStatus{Name: "app", State: exited(127, "Error")})}},
		{"init container", CauseCrashLoop, "high", "keeps exiting", Input{Pod: initPod}},
		{"oom outranks its crash loop", CauseOOMKilled, "high", "64Mi", Input{
			Pod: pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", RestartCount: 5, State: waiting("CrashLoopBackOff", ""), LastTerminationState: exited(137, "OOMKilled")})}},
		{"image not found", CauseImagePull, "high", "does not exist", Input{
			Pod:    pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", Image: "x:nope", State: waiting("ImagePullBackOff", "Back-off")}),
			Events: []corev1.Event{ev("Failed", `Failed to pull image "x:nope": not found`)}}},
		{"image private", CauseImagePull, "high", "refused access", Input{
			Pod: pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", State: waiting("ErrImagePull", "pull access denied, 401 unauthorized")})}},
		{"start error", CauseStartError, "high", "could not start", Input{
			Pod: pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", RestartCount: 2, State: waiting("CrashLoopBackOff", ""), LastTerminationState: exited(128, "StartError")})}},
		{"unschedulable cpu", CauseUnschedulable, "high", "not enough free CPU", Input{Pod: unscheduled("0/3 nodes are available: 3 Insufficient cpu.")}},
		{"unschedulable taint", CauseUnschedulable, "high", "taints", Input{Pod: unscheduled("0/1 nodes are available: 1 node(s) had untolerated taint(s).")}},
		{"missing secret", CauseMissingConfig, "high", "db-creds", Input{
			Pod: pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", State: waiting("CreateContainerConfigError", `secret "db-creds" not found`)})}},
		{"missing configmap volume", CauseMissingConfig, "high", "app-config", Input{
			Pod:    pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", State: waiting("ContainerCreating", "")}),
			Events: []corev1.Event{ev("FailedMount", `MountVolume.SetUp failed: configmap "app-config" not found`)}}},
		{"other mount failure", CauseVolumeMount, "high", "nfs", Input{
			Pod:    pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", State: waiting("ContainerCreating", "")}),
			Events: []corev1.Event{ev("FailedMount", "nfs server unreachable")}}},
		{"liveness outranks the restarts it causes", CauseLivenessProbe, "high", "restarts", Input{
			Pod:    pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", RestartCount: 4, State: running, LastTerminationState: exited(137, "Error")}),
			Events: []corev1.Event{ev("Unhealthy", "Liveness probe failed: HTTP 500")}}},
		{"readiness", CauseReadinessProbe, "high", "no traffic", Input{
			Pod:    pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", State: running}),
			Events: []corev1.Event{ev("Unhealthy", "Readiness probe failed: refused")}}},
		{"startup", CauseStartupProbe, "high", "never counts as started", Input{
			Pod:    pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", State: running}),
			Events: []corev1.Event{ev("Unhealthy", "Startup probe failed: refused")}}},
		{"gpu shortage", CauseUnschedulable, "high", "nvidia.com/gpu", Input{Pod: unscheduled("0/3 nodes are available: 3 Insufficient nvidia.com/gpu. preemption: none.")}},
		{"gpu shortage is named beside a taint", CauseUnschedulable, "high", "not enough free nvidia.com/gpu", Input{
			Pod: unscheduled("0/3 nodes are available: 1 node(s) had untolerated taint(s), 2 Insufficient nvidia.com/gpu.")}},
		{"claim missing", CauseUnboundVolume, "high", "does not exist", Input{
			Pod:    withClaim(unscheduled(`persistentvolumeclaim "data" not found`)),
			Claims: map[string]*corev1.PersistentVolumeClaim{"data": nil}}},
		{"claim pending", CauseUnboundVolume, "high", "Pending", Input{
			Pod:    withClaim(unscheduled("pod has unbound immediate PersistentVolumeClaims")),
			Claims: map[string]*corev1.PersistentVolumeClaim{"data": pending}}},
		{"claim unreadable", CauseUnboundVolume, "high", "blocked", Input{Pod: withClaim(unscheduled("pod has unbound immediate PersistentVolumeClaims"))}},
		{"pending claim is not blamed for cpu", CauseUnschedulable, "high", "CPU", Input{
			Pod:    withClaim(unscheduled("3 Insufficient cpu")),
			Claims: map[string]*corev1.PersistentVolumeClaim{"data": pending}}},
		{"evicted", CauseEvicted, "high", "low on resource: memory", Input{Pod: evictedPod}},
		{"node down", CauseNodeNotReady, "high", "not ready", Input{Pod: pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", State: running}), Node: badNode}},
		{"sandbox", CauseSandbox, "high", "cni", Input{
			Pod:    pod(corev1.PodPending, corev1.ContainerStatus{Name: "app", State: waiting("ContainerCreating", "")}),
			Events: []corev1.Event{ev("FailedCreatePodSandBox", "cni plugin not initialized")}}},
		{"nothing matches", CauseUnknown, "low", "phase=Pending", Input{Pod: pod(corev1.PodPending)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Diagnose(tt.in)
			if len(got) == 0 {
				t.Fatal("no findings")
			}
			f := got[0]
			if f.Cause != tt.cause || f.Confidence != tt.confidence {
				t.Fatalf("top finding = %s/%s, want %s/%s; all: %+v", f.Cause, f.Confidence, tt.cause, tt.confidence, got)
			}
			if text := f.Summary + strings.Join(f.Evidence, "\n"); !strings.Contains(text, tt.contains) {
				t.Errorf("finding lacks %q: %s", tt.contains, text)
			}
			if f.SuggestedFix == "" || len(f.Evidence) == 0 {
				t.Errorf("finding needs evidence and a fix: %+v", f)
			}
		})
	}
}

func TestHealthyPodsHaveNoCurrentCause(t *testing.T) {
	up := ready(pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", Ready: true, State: running}))
	// An old readiness failure from start-up must not be reported.
	old := []corev1.Event{ev("Unhealthy", "Readiness probe failed: refused"), ev("FailedMount", "slow volume")}
	if got := Diagnose(Input{Pod: up, Events: old}); len(got) != 0 {
		t.Errorf("healthy pod: %+v", got)
	}
	if got := Diagnose(Input{Pod: pod(corev1.PodSucceeded, corev1.ContainerStatus{Name: "app", State: exited(0, "Completed")})}); len(got) != 0 {
		t.Errorf("completed pod: %+v", got)
	}
	recovered := ready(pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", Ready: true, RestartCount: 1, State: running, LastTerminationState: exited(1, "Error")}))
	got := Diagnose(Input{Pod: recovered})
	if len(got) != 1 || got[0].Confidence != "low" {
		t.Errorf("recovered pod should give one low-confidence finding: %+v", got)
	}
}

func TestLivenessAfterRestart(t *testing.T) {
	now := time.Unix(100000, 0)
	tests := []struct {
		name              string
		restarts          int32
		upFor, lastFailed time.Duration // before now
		confidence        string
	}{
		{"one restart, healthy since", 1, 2 * time.Minute, 3 * time.Minute, "low"},
		{"many restarts long ago", 9, time.Hour, 61 * time.Minute, "low"},
		{"briefly up inside a restart loop", 5, 20 * time.Second, 25 * time.Second, "high"},
		{"failing again in the current run", 1, 2 * time.Minute, 5 * time.Second, "high"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-tt.upFor))}}
			e := ev("Unhealthy", "Liveness probe failed: HTTP 500")
			e.LastTimestamp = metav1.NewTime(now.Add(-tt.lastFailed))
			got := Diagnose(Input{Now: now, Events: []corev1.Event{e}, Pod: ready(pod(corev1.PodRunning, corev1.ContainerStatus{
				Name: "app", Ready: true, RestartCount: tt.restarts, State: up, LastTerminationState: exited(137, "Error")}))})
			if len(got) == 0 || got[0].Cause != CauseLivenessProbe || got[0].Confidence != tt.confidence {
				t.Fatalf("want liveness/%s first, got %+v", tt.confidence, got)
			}
		})
	}
}
