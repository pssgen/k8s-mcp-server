package diagnose

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// Causes found on workloads rather than on single pods.
const (
	CauseQuota          = "QuotaExceeded"
	CauseLimitRange     = "LimitRangeViolation"
	CauseAdmission      = "AdmissionDenied"
	CauseWebhookDown    = "AdmissionWebhookDown"
	CausePodSecurity    = "PodSecurityViolation"
	CauseServiceAccount = "MissingServiceAccount"
	CauseCreation       = "PodCreationFailed"
	CausePaused         = "RolloutPaused"
	CauseScaledToZero   = "ScaledToZero"
	CauseRolloutStuck   = "RolloutStuck"
	CauseNoNodes        = "NoMatchingNodes"
	CauseHPANotWorking  = "AutoscalerNotWorking"
	CauseHPAAtMax       = "AutoscalerAtMaximum"
	CausePDBBlocks      = "DisruptionBudgetBlocksDrain"
	CauseJobFailed      = "JobFailed"
	CauseSuspended      = "Suspended"
	CauseStillActive    = "PreviousRunStillActive"
)

// PodGroup is a set of unhealthy pods in the same state, one of which was
// diagnosed.
type PodGroup struct {
	Status   string
	Count    int
	Example  string
	Findings []Finding
}

// WorkloadInput is everything the workload rules look at. Only Workload is
// required.
type WorkloadInput struct {
	Now      time.Time
	Workload *kube.Workload
	Events   []corev1.Event // about the workload and what it creates, newest first
	Groups   []PodGroup
	Quotas   []corev1.ResourceQuota
	HPA      *autoscalingv2.HorizontalPodAutoscaler
	Budgets  []policyv1.PodDisruptionBudget
	Jobs     []batchv1.Job // of a CronJob, newest first
}

// WorkloadHealthy reports whether the workload does what its spec asks.
func WorkloadHealthy(in WorkloadInput) bool {
	w := in.Workload
	switch {
	case w.DeletionTimestamp != nil:
		return false
	case w.Job != nil:
		_, failed := kube.JobFailed(w.Job)
		return !failed && len(in.Groups) == 0
	case w.CronJob != nil:
		if len(in.Jobs) == 0 {
			return true
		}
		_, failed := kube.JobFailed(&in.Jobs[0])
		return !failed && len(in.Groups) == 0
	}
	return w.RolledOut && len(in.Groups) == 0
}

// Workload returns findings about a workload, most likely root cause first.
func Workload(in WorkloadInput) []Finding {
	var out []Finding
	for _, rule := range []func(WorkloadInput) []Finding{
		workloadDeletion, podCreation, rollout, podGroups, jobs, autoscaler, budgets,
	} {
		out = append(out, rule(in)...)
	}
	if len(out) == 0 && !WorkloadHealthy(in) {
		w := in.Workload
		out = append(out, Finding{Cause: CauseUnknown, Summary: "The workload is not fully available, but no known failure pattern matches. It may still be rolling out.",
			Evidence:     []string{fmt.Sprintf("%d wanted, %d updated, %d ready, %d available", w.Desired, w.Updated, w.Ready, w.Available)},
			SuggestedFix: "Check again shortly."}.withScore(20))
	}
	rank(out)
	return out
}

func rank(f []Finding) {
	slices.SortStableFunc(f, func(a, b Finding) int { return cmp.Compare(b.score, a.score) })
}

func workloadDeletion(in WorkloadInput) []Finding {
	w := in.Workload
	if w.DeletionTimestamp == nil {
		return nil
	}
	f := Finding{Cause: CauseStuckDeletion, Summary: "The workload is being deleted.", SuggestedFix: "Wait for its pods to stop.",
		Evidence: []string{"deletion requested at " + w.DeletionTimestamp.UTC().Format(time.RFC3339), fmt.Sprintf("finalizers: %v", w.Finalizers)}}
	if in.Now.Sub(w.DeletionTimestamp.Time) < 5*time.Minute {
		return []Finding{f.withScore(30)}
	}
	f.Summary = "The workload's deletion is stuck."
	f.SuggestedFix = "Find the controller responsible for the finalizers in the evidence and why it does not finish. Removing a finalizer by hand skips its cleanup."
	return []Finding{f.withScore(95)}
}

// podCreation explains why the API server refuses the workload's pods. Such
// pods never exist, so nothing but events and conditions shows the problem.
func podCreation(in WorkloadInput) []Finding {
	w := in.Workload
	waiting := w.Rolling() && (w.Updated < w.Desired || w.Kind == kube.DaemonSet && !w.RolledOut)
	if w.Job != nil {
		waiting = w.Job.Status.Active == 0 && w.Job.Status.CompletionTime == nil
	}
	if !waiting {
		return nil
	}
	msg, ev := "", []string(nil)
	for _, c := range w.Conditions {
		if c.Type == "ReplicaFailure" && c.Status == "True" {
			msg, ev = c.Message, []string{"condition ReplicaFailure: " + c.Message}
		}
	}
	if msg == "" {
		for i := range in.Events {
			e := &in.Events[i]
			// Retries back off to about 16 minutes.
			if e.Reason == "FailedCreate" && in.Now.Sub(kube.EventTime(e)) < 20*time.Minute {
				msg, ev = e.Message, []string{event(e)}
				break
			}
		}
	}
	if msg == "" {
		return nil
	}
	cause, summary, fix := explainCreation(msg)
	if cause == CauseQuota {
		ev = append(ev, quotaUse(in.Quotas)...)
	}
	return []Finding{Finding{Cause: cause, Summary: summary, Evidence: ev, SuggestedFix: fix}.withScore(96)}
}

var (
	quotaName   = regexp.MustCompile(`(?:exceeded|failed) quota: ([\w.-]+)`)
	webhookName = regexp.MustCompile(`webhook "([^"]+)"`)
)

func explainCreation(msg string) (cause, summary, fix string) {
	first := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(msg); m != nil {
			return m[1]
		}
		return "unknown"
	}
	switch {
	case strings.Contains(msg, "must specify") && strings.Contains(msg, "quota"):
		return CauseQuota, fmt.Sprintf("Quota %s requires every container to state its requests or limits, and some do not.", first(quotaName)),
			"Set the requests and limits that the evidence names, or add a LimitRange with defaults."
	case strings.Contains(msg, "exceeded quota"):
		return CauseQuota, fmt.Sprintf("New pods would exceed resource quota %s, so they are not created.", first(quotaName)),
			"Lower the workload's requests or replicas, free quota elsewhere in the namespace, or ask for a higher quota."
	case strings.Contains(msg, "failed calling webhook"):
		return CauseWebhookDown, fmt.Sprintf("Admission webhook %s does not answer, so pods cannot be created.", first(webhookName)),
			"Check the pods and Service behind the webhook; get_resource on its webhook configuration names them. This can block the whole cluster."
	case strings.Contains(msg, "denied the request"):
		return CauseAdmission, fmt.Sprintf("Admission webhook %s rejects the pods.", first(webhookName)),
			"Change the pod template to satisfy the policy named in the evidence."
	case strings.Contains(msg, "violates PodSecurity"):
		return CausePodSecurity, "The pods break the namespace's Pod Security level.",
			"Set the securityContext fields that the evidence lists, or run the workload in a namespace with a level that fits it."
	case strings.Contains(msg, "usage per Container") || strings.Contains(msg, "usage per Pod") || strings.Contains(msg, "limit to request ratio"):
		return CauseLimitRange, "The containers' requests or limits fall outside the namespace's LimitRange.",
			"Adjust them to the range in the evidence."
	case strings.Contains(strings.ToLower(msg), "serviceaccount") || strings.Contains(msg, "service account"):
		return CauseServiceAccount, "The pod template names a ServiceAccount that does not exist.",
			"Create the ServiceAccount in this namespace or correct serviceAccountName."
	}
	return CauseCreation, "The API server refuses to create the workload's pods.", "Read the reason in the evidence and correct the pod template."
}

func quotaUse(quotas []corev1.ResourceQuota) []string {
	var out []string
	for _, q := range quotas {
		for name, hard := range q.Status.Hard {
			used := q.Status.Used[name]
			if !hard.IsZero() && used.AsApproximateFloat64() >= 0.8*hard.AsApproximateFloat64() {
				out = append(out, fmt.Sprintf("quota %s: %s uses %s of %s", q.Name, name, used.String(), hard.String()))
			}
		}
	}
	slices.Sort(out)
	return out
}

func rollout(in WorkloadInput) []Finding {
	w := in.Workload
	if !w.Rolling() {
		return nil
	}
	var out []Finding
	if w.Paused && w.Updated < w.Desired {
		out = append(out, Finding{Cause: CausePaused, Summary: "The rollout is paused, so the latest change is not applied.",
			Evidence: []string{fmt.Sprintf("spec.paused is true; %d of %d pods are updated", w.Updated, w.Desired)}, SuggestedFix: "Resume the rollout when it is meant to continue."}.withScore(90))
	}
	if w.Desired == 0 {
		f := Finding{Cause: CauseScaledToZero, Summary: "The workload is scaled to zero, so it runs no pods.", Evidence: []string{"spec.replicas is 0"},
			SuggestedFix: "Scale it up if it should be running."}
		if w.Kind == kube.DaemonSet {
			f = Finding{Cause: CauseNoNodes, Summary: "No node matches the DaemonSet's node selector, affinity and tolerations.",
				Evidence: []string{"desiredNumberScheduled is 0", fmt.Sprintf("nodeSelector: %v", w.Template.Spec.NodeSelector)}, SuggestedFix: "Correct the selector or label the intended nodes."}
		}
		return append(out, f.withScore(60))
	}
	for _, c := range w.Conditions {
		if c.Type == "Progressing" && c.Status == "False" && c.Reason == "ProgressDeadlineExceeded" {
			f := Finding{Cause: CauseRolloutStuck, Summary: fmt.Sprintf("The rollout made no progress within its deadline: %d of %d pods are updated.", w.Updated, w.Desired),
				Evidence: []string{"condition Progressing: " + c.Message}, SuggestedFix: "Fix the cause ranked above it, or go back to the previous revision; what_changed shows the difference."}
			if w.Available > 0 {
				f.Summary += fmt.Sprintf(" %d pods still serve.", w.Available)
			}
			// It is a symptom: whatever stops the pods ranks higher.
			out = append(out, f.withScore(55))
		}
	}
	return out
}

// podGroups lifts the findings about single pods to the workload, merging
// the same cause seen on several groups.
func podGroups(in WorkloadInput) []Finding {
	var out []Finding
	for _, g := range in.Groups {
		for _, f := range g.Findings {
			same := slices.IndexFunc(out, func(o Finding) bool { return o.Cause == f.Cause && o.Container == f.Container })
			if same >= 0 {
				out[same].AffectedPods += g.Count
				continue
			}
			f.AffectedPods, f.ExamplePod = g.Count, g.Example
			out = append(out, f)
		}
	}
	return out
}

func jobs(in WorkloadInput) []Finding {
	w := in.Workload
	failed := func(j *batchv1.Job) []Finding {
		why, yes := kube.JobFailed(j)
		if !yes {
			return nil
		}
		f := Finding{Cause: CauseJobFailed, Summary: fmt.Sprintf("Job %s failed for good.", j.Name), Evidence: []string{why, fmt.Sprintf("%d pods failed", j.Status.Failed)},
			SuggestedFix: "Fix the pods' failure, then create the job again; a failed job does not restart."}
		if strings.Contains(why, "DeadlineExceeded") {
			f.SuggestedFix = "The job ran longer than activeDeadlineSeconds. Raise it, or find out why the work takes so long."
			return []Finding{f.withScore(88)}
		}
		return []Finding{f.withScore(70)}
	}
	if w.Job != nil {
		out := failed(w.Job)
		if s := w.Job.Spec.Suspend; s != nil && *s {
			out = append(out, Finding{Cause: CauseSuspended, Summary: "The job is suspended.", Evidence: []string{"spec.suspend is true"}, SuggestedFix: "Resume it, or find the queue controller that suspended it."}.withScore(60))
		}
		return out
	}
	if w.CronJob == nil {
		return nil
	}
	var out []Finding
	if s := w.CronJob.Spec.Suspend; s != nil && *s {
		out = append(out, Finding{Cause: CauseSuspended, Summary: "The CronJob is suspended, so it starts no jobs.", Evidence: []string{"spec.suspend is true"}, SuggestedFix: "Resume it if it should run."}.withScore(60))
	}
	if len(in.Jobs) > 0 {
		out = append(out, failed(&in.Jobs[0])...)
	}
	for i := range in.Events {
		if in.Events[i].Reason == "JobAlreadyActive" && len(w.CronJob.Status.Active) > 0 {
			out = append(out, Finding{Cause: CauseStillActive, Summary: "A scheduled run was skipped because the previous one is still active.", Evidence: []string{event(&in.Events[i])},
				SuggestedFix: "Find out why the active job takes so long, set activeDeadlineSeconds, or change concurrencyPolicy."}.withScore(82))
			break
		}
	}
	return out
}

func autoscaler(in WorkloadInput) []Finding {
	h := in.HPA
	if h == nil {
		return nil
	}
	for _, c := range h.Status.Conditions {
		ev := []string{fmt.Sprintf("autoscaler %s: %s=%s, %s: %s", h.Name, c.Type, c.Status, c.Reason, c.Message),
			fmt.Sprintf("replicas %d, minimum %d, maximum %d", h.Status.CurrentReplicas, minReplicas(h), h.Spec.MaxReplicas)}
		switch {
		case c.Type == autoscalingv2.ScalingActive && c.Status == corev1.ConditionFalse && c.Reason != "ScalingDisabled":
			f := Finding{Cause: CauseHPANotWorking, Summary: "The autoscaler cannot read its metrics, so it does not scale.", Evidence: ev,
				SuggestedFix: "Check that metrics-server or the custom metrics adapter works."}
			if strings.Contains(c.Message, "missing request") {
				f.Summary = "The autoscaler cannot work because containers have no request for the resource it scales on."
				f.SuggestedFix = "Set CPU or memory requests on every container, including sidecars."
			}
			return []Finding{f.withScore(65)}
		case c.Type == autoscalingv2.AbleToScale && c.Status == corev1.ConditionFalse:
			return []Finding{Finding{Cause: CauseHPANotWorking, Summary: "The autoscaler cannot change the replica count.", Evidence: ev, SuggestedFix: "Read the reason in the evidence."}.withScore(65)}
		case c.Type == autoscalingv2.ScalingLimited && c.Status == corev1.ConditionTrue && c.Reason == "TooManyReplicas":
			return []Finding{Finding{Cause: CauseHPAAtMax, Summary: "The autoscaler wants more replicas than its maximum allows, so the workload may be overloaded.", Evidence: ev,
				SuggestedFix: "Raise maxReplicas if the cluster has room, or find out why load is this high."}.withScore(55)}
		}
	}
	return nil
}

func minReplicas(h *autoscalingv2.HorizontalPodAutoscaler) int32 {
	if h.Spec.MinReplicas == nil {
		return 1
	}
	return *h.Spec.MinReplicas
}

func budgets(in WorkloadInput) []Finding {
	for _, b := range in.Budgets {
		s := b.Status
		// Only a budget that blocks even a healthy workload is a mistake.
		if s.ExpectedPods > 0 && s.DisruptionsAllowed == 0 && s.CurrentHealthy >= s.ExpectedPods {
			return []Finding{Finding{Cause: CausePDBBlocks, Summary: fmt.Sprintf("PodDisruptionBudget %s allows no pod to be evicted even though all are healthy, so node drains and upgrades will hang.", b.Name),
				Evidence:     []string{fmt.Sprintf("%d pods healthy, %d required", s.CurrentHealthy, s.DesiredHealthy)},
				SuggestedFix: "Allow at least one disruption, or run more replicas."}.withScore(35)}
		}
	}
	return nil
}
