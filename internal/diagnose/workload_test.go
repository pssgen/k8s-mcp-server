package diagnose

import (
	"strings"
	"testing"
	"time"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

var now = time.Unix(1_000_000, 0)

func failedCreate(msg string, ago time.Duration) []corev1.Event {
	return []corev1.Event{{Reason: "FailedCreate", Type: "Warning", Message: msg, LastTimestamp: metav1.NewTime(now.Add(-ago))}}
}

func short() *kube.Workload { return &kube.Workload{Kind: kube.Deployment, Desired: 3} }

func full() *kube.Workload {
	return &kube.Workload{Kind: kube.Deployment, Desired: 3, Updated: 3, Ready: 3, Available: 3, RolledOut: true}
}

func TestWorkloadTopCause(t *testing.T) {
	yes := true
	stuck := short()
	stuck.Updated, stuck.Available = 1, 3
	stuck.Conditions = []kube.Condition{{Type: "Progressing", Status: "False", Reason: "ProgressDeadlineExceeded", Message: "timed out"}}
	deleting := short()
	deleting.DeletionTimestamp, deleting.Finalizers = &metav1.Time{Time: now.Add(-time.Hour)}, []string{"example.com/cleanup"}
	paused := short()
	paused.Paused = true
	failure := short()
	failure.Conditions = []kube.Condition{{Type: "ReplicaFailure", Status: "True", Message: `pods "x" is forbidden: exceeded quota: compute, requested: cpu=2, used: cpu=3, limited: cpu=4`}}
	failedJob := batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "j"}, Status: batchv1.JobStatus{Failed: 2, Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: "True", Reason: "DeadlineExceeded"}}}}
	hpa := func(kind autoscalingv2.HorizontalPodAutoscalerConditionType, status corev1.ConditionStatus, reason, msg string) *autoscalingv2.HorizontalPodAutoscaler {
		return &autoscalingv2.HorizontalPodAutoscaler{Status: autoscalingv2.HorizontalPodAutoscalerStatus{Conditions: []autoscalingv2.HorizontalPodAutoscalerCondition{{Type: kind, Status: status, Reason: reason, Message: msg}}}}
	}
	group := func(n int, f Finding, score int) PodGroup {
		return PodGroup{Count: n, Example: "p", Findings: []Finding{f.withScore(score)}}
	}

	tests := []struct {
		name, cause, contains string
		in                    WorkloadInput
	}{
		{"quota", CauseQuota, "cpu uses 3 of 3", WorkloadInput{Workload: failure, Quotas: []corev1.ResourceQuota{{ObjectMeta: metav1.ObjectMeta{Name: "compute"}, Status: corev1.ResourceQuotaStatus{
			Hard: corev1.ResourceList{"cpu": resource.MustParse("3")}, Used: corev1.ResourceList{"cpu": resource.MustParse("3")}}}}}},
		{"quota needs requests", CauseQuota, "every container to state", WorkloadInput{Workload: short(), Events: failedCreate("failed quota: compute: must specify limits.cpu for: app", time.Minute)}},
		{"webhook denies", CauseAdmission, "policy.example.com", WorkloadInput{Workload: short(), Events: failedCreate(`admission webhook "policy.example.com" denied the request: no root`, time.Minute)}},
		{"webhook down", CauseWebhookDown, "hook.example.com", WorkloadInput{Workload: short(), Events: failedCreate(`Internal error occurred: failed calling webhook "hook.example.com": connection refused`, time.Minute)}},
		{"pod security", CausePodSecurity, "runAsNonRoot", WorkloadInput{Workload: short(), Events: failedCreate(`pods "x" is forbidden: violates PodSecurity "restricted:latest": runAsNonRoot != true`, time.Minute)}},
		{"limit range", CauseLimitRange, "maximum cpu", WorkloadInput{Workload: short(), Events: failedCreate("forbidden: maximum cpu usage per Container is 1, but limit is 2", time.Minute)}},
		{"service account", CauseServiceAccount, "robot", WorkloadInput{Workload: short(), Events: failedCreate(`error looking up service account app/robot: serviceaccount "robot" not found`, time.Minute)}},
		{"old creation failures are history", CauseUnknown, "3 wanted", WorkloadInput{Workload: short(), Events: failedCreate("exceeded quota: x", time.Hour)}},
		{"pod cause outranks stuck rollout", CauseImagePull, "no such tag", WorkloadInput{Workload: stuck, Groups: []PodGroup{group(1, Finding{Cause: CauseImagePull, Summary: "no such tag"}, 95)}}},
		{"stuck rollout alone", CauseRolloutStuck, "3 pods still serve", WorkloadInput{Workload: stuck}},
		{"paused", CausePaused, "paused", WorkloadInput{Workload: paused}},
		{"scaled to zero", CauseScaledToZero, "zero", WorkloadInput{Workload: &kube.Workload{Kind: kube.Deployment, RolledOut: true}}},
		{"daemonset without nodes", CauseNoNodes, "No node", WorkloadInput{Workload: &kube.Workload{Kind: kube.DaemonSet, RolledOut: true}}},
		{"stuck deletion", CauseStuckDeletion, "example.com/cleanup", WorkloadInput{Workload: deleting}},
		{"job deadline", CauseJobFailed, "DeadlineExceeded", WorkloadInput{Workload: &kube.Workload{Kind: kube.Job, Job: &failedJob}}},
		{"cronjob's last run failed", CauseJobFailed, "Job j", WorkloadInput{Workload: &kube.Workload{Kind: kube.CronJob, CronJob: &batchv1.CronJob{}}, Jobs: []batchv1.Job{failedJob}}},
		{"cronjob suspended", CauseSuspended, "suspended", WorkloadInput{Workload: &kube.Workload{Kind: kube.CronJob, CronJob: &batchv1.CronJob{Spec: batchv1.CronJobSpec{Suspend: &yes}}}}},
		{"autoscaler blind", CauseHPANotWorking, "no request", WorkloadInput{Workload: full(), HPA: hpa(autoscalingv2.ScalingActive, "False", "FailedGetResourceMetric", "missing request for cpu")}},
		{"autoscaler at maximum", CauseHPAAtMax, "maximum", WorkloadInput{Workload: full(), HPA: hpa(autoscalingv2.ScalingLimited, "True", "TooManyReplicas", "above max")}},
		{"budget blocks drains", CausePDBBlocks, "drains", WorkloadInput{Workload: full(), Budgets: []policyv1.PodDisruptionBudget{{Status: policyv1.PodDisruptionBudgetStatus{ExpectedPods: 3, CurrentHealthy: 3, DesiredHealthy: 3}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.in.Now = now
			got := Workload(tt.in)
			if len(got) == 0 || got[0].Cause != tt.cause {
				t.Fatalf("want %s first, got %+v", tt.cause, got)
			}
			if text := got[0].Summary + strings.Join(got[0].Evidence, "\n"); !strings.Contains(text, tt.contains) {
				t.Errorf("finding lacks %q: %s", tt.contains, text)
			}
		})
	}
}

func TestHealthyWorkloadIsQuiet(t *testing.T) {
	in := WorkloadInput{Now: now, Workload: full(), Events: failedCreate("exceeded quota: x", time.Minute),
		Budgets: []policyv1.PodDisruptionBudget{{Status: policyv1.PodDisruptionBudgetStatus{ExpectedPods: 3, CurrentHealthy: 3, DisruptionsAllowed: 1}}}}
	if got := Workload(in); len(got) != 0 || !WorkloadHealthy(in) {
		t.Errorf("findings on a healthy workload: %+v", got)
	}
}

func TestSameCauseIsMerged(t *testing.T) {
	f := Finding{Cause: CauseCrashLoop, Container: "app"}.withScore(85)
	got := Workload(WorkloadInput{Now: now, Workload: short(), Groups: []PodGroup{{Status: "Error", Count: 2, Example: "a", Findings: []Finding{f}}, {Status: "CrashLoopBackOff", Count: 1, Example: "b", Findings: []Finding{f}}}})
	if len(got) != 1 || got[0].AffectedPods != 3 || got[0].ExamplePod != "a" {
		t.Errorf("got %+v", got)
	}
}

func TestTerminatingPods(t *testing.T) {
	p := pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", State: exited(137, "Error"), RestartCount: 3})
	p.DeletionTimestamp = &metav1.Time{Time: now.Add(20 * time.Second)}
	if got := Diagnose(Input{Now: now, Pod: p}); len(got) != 1 || got[0].Cause != CauseStuckDeletion || got[0].Confidence != "low" {
		t.Errorf("pod within its grace period: %+v", got)
	}
	p.DeletionTimestamp, p.Finalizers = &metav1.Time{Time: now.Add(-time.Hour)}, []string{"example.com/x"}
	if got := Diagnose(Input{Now: now, Pod: p}); got[0].Confidence != "high" || !strings.Contains(strings.Join(got[0].Evidence, " "), "example.com/x") {
		t.Errorf("stuck pod: %+v", got)
	}
}

func TestGPUShortageNamesTheReason(t *testing.T) {
	p := unscheduled("0/2 nodes are available: 2 Insufficient nvidia.com/gpu.")
	node := func(capacity, allocatable string) corev1.Node {
		return corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "gpu-1"}, Status: corev1.NodeStatus{
			Capacity: corev1.ResourceList{"nvidia.com/gpu": resource.MustParse(capacity)}, Allocatable: corev1.ResourceList{"nvidia.com/gpu": resource.MustParse(allocatable)}}}
	}
	for want, nodes := range map[string][]corev1.Node{
		"no node in the cluster provides it": {{}},
		"gpu-1 (4) provide it":               {node("4", "4")},
		"none is healthy":                    {node("4", "0")},
	} {
		if got := Diagnose(Input{Pod: p, Nodes: nodes})[0]; !strings.Contains(got.Summary, want) {
			t.Errorf("want %q, got %q", want, got.Summary)
		}
	}
}
