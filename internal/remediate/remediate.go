// Package remediate performs the few changes the server can make, each behind
// a namespace allowlist, a dry-run preview and a single-use token.
package remediate

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	"github.com/pssgen/k8s-mcp-server/internal/config"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// TokenTTL is how long a preview can be confirmed.
const TokenTTL = 2 * time.Minute

const restartAnnotation = "kubectl.kubernetes.io/restartedAt"

// Target names the object to change.
type Target struct {
	Cluster, Namespace, Name string
	// ConfirmationToken is empty for a preview.
	ConfirmationToken string
}

// Result is a preview (Applied=false) or an applied change.
type Result struct {
	Applied           bool     `json:"applied"`
	Action            string   `json:"action"`
	Cluster           string   `json:"cluster"`
	Object            string   `json:"object"`
	Change            string   `json:"change"`
	Warnings          []string `json:"warnings,omitempty"`
	ConfirmationToken string   `json:"confirmation_token,omitempty"`
	ExpiresAt         string   `json:"expires_at,omitempty"`
	NextStep          string   `json:"next_step"`
}

type grant struct {
	key, fingerprint string
	expires          time.Time
}

// Manager issues and redeems confirmation tokens.
type Manager struct {
	clusters *kube.Clusters
	cfg      config.Config
	audit    *slog.Logger
	now      func() time.Time

	mu     sync.Mutex
	grants map[string]grant
}

// New returns a Manager bound by cfg's allowlist and replica limit. Audit
// records go to audit.
func New(clusters *kube.Clusters, cfg config.Config, audit *slog.Logger) *Manager {
	return &Manager{clusters: clusters, cfg: cfg, audit: audit, now: time.Now, grants: map[string]grant{}}
}

// plan is one validated change to one observed object.
type plan struct {
	change      string
	warnings    []string
	fingerprint string // what must still hold when the change is applied
	run         func(ctx context.Context, dryRun []string) error
}

// action describes one kind of change. load reads the current object and
// returns a plan for it, or an error if the change is not allowed.
type action struct {
	name, kind  string
	params      string // distinguishes otherwise equal requests
	permissions []kube.Permission
	load        func(ctx context.Context, c *kube.Client) (plan, error)
}

func (m *Manager) execute(ctx context.Context, t Target, a action) (res Result, err error) {
	object := fmt.Sprintf("%s %s/%s", a.kind, t.Namespace, t.Name)
	cluster := cmp.Or(t.Cluster, m.clusters.Default())
	phase := "preview"
	if t.ConfirmationToken != "" {
		phase = "apply"
	}
	defer func() {
		attrs := []any{"action", a.name, "cluster", cluster, "phase", phase, "object", object, "params", a.params}
		if err != nil {
			m.audit.Warn("remediation", append(attrs, "outcome", "failed", "error", kube.WrapError(err).Message)...)
			return
		}
		m.audit.Info("remediation", append(attrs, "outcome", "ok")...)
	}()

	if t.Name == "" || t.Namespace == "" {
		return res, kube.NewError(kube.CodeInvalidInput, "namespace and name are required", "")
	}
	if !m.cfg.MayChange(cluster, m.clusters.Default(), t.Namespace) {
		return res, kube.NewError(kube.CodeRefused, fmt.Sprintf("remediation is not allowed in namespace %q of cluster %q", t.Namespace, cluster),
			fmt.Sprintf("Allowed: %v. Names without a context apply to the default cluster. Only the person who starts the server can change this.", m.cfg.RemediationNamespaces))
	}
	c, err := m.clusters.Get(cluster)
	if err != nil {
		return res, err
	}
	key := strings.Join([]string{a.name, cluster, object, a.params}, "|")
	var g grant
	if phase == "apply" {
		if g, err = m.redeem(t.ConfirmationToken, key); err != nil {
			return res, err
		}
	}
	if err = c.RequireFresh(ctx, a.permissions...); err != nil {
		return res, err
	}
	res = Result{Action: a.name, Cluster: cluster, Object: object}

	if phase == "preview" {
		p, err := a.load(ctx, c)
		if err != nil {
			return Result{}, err
		}
		if err := p.run(ctx, []string{metav1.DryRunAll}); err != nil {
			return Result{}, err
		}
		token, expires := m.issue(key, p.fingerprint)
		res.Change, res.Warnings = p.change, p.warnings
		res.ConfirmationToken, res.ExpiresAt = token, expires.UTC().Format(time.RFC3339)
		res.NextStep = "Nothing has changed yet. Show this preview to the user; if they agree, call the tool again with the same arguments and this confirmation_token."
		return res, nil
	}

	// Writes carry the resourceVersion just read. Status updates also bump
	// it, so conflicts are retried, but only while the fingerprint holds.
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		p, err := a.load(ctx, c)
		if err != nil {
			return err
		}
		if p.fingerprint != g.fingerprint {
			return kube.NewError(kube.CodeConflict, object+" changed since the preview; nothing was applied", "Request a new preview and review it.")
		}
		res.Change, res.Warnings = p.change, p.warnings
		return p.run(ctx, nil)
	})
	if err != nil {
		return Result{}, err
	}
	res.Applied = true
	res.NextStep = "Check the effect with describe_workload, list_pods or diagnose_pod_failure."
	return res, nil
}

func (m *Manager) issue(key, fingerprint string) (string, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for t, g := range m.grants {
		if now.After(g.expires) {
			delete(m.grants, t)
		}
	}
	token := rand.Text()
	expires := now.Add(TokenTTL)
	m.grants[token] = grant{key: key, fingerprint: fingerprint, expires: expires}
	return token, expires
}

// redeem consumes a token. It is spent even if the change then fails.
func (m *Manager) redeem(token, key string) (grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[token]
	delete(m.grants, token)
	const hint = "Call the tool without confirmation_token to get a new preview."
	switch {
	case !ok:
		return grant{}, kube.NewError(kube.CodeTokenInvalid, "the confirmation token is unknown or was already used", hint)
	case m.now().After(g.expires):
		return grant{}, kube.NewError(kube.CodeTokenInvalid, "the confirmation token has expired", hint)
	case g.key != key:
		return grant{}, kube.NewError(kube.CodeTokenInvalid, "the confirmation token was issued for a different change", hint)
	}
	return g, nil
}

// workload reads the target and the fingerprint of its spec. Generation
// changes with the spec but not with status.
func workload(ctx context.Context, c *kube.Client, kind string, t Target) (*kube.Workload, string, error) {
	w, err := c.GetWorkload(ctx, kind, t.Namespace, t.Name)
	if err != nil {
		return nil, "", err
	}
	return w, fmt.Sprintf("%s/%d", w.UID, w.Generation), nil
}

// RestartWorkload triggers a rolling restart, as kubectl rollout restart does.
func (m *Manager) RestartWorkload(ctx context.Context, t Target, kind string) (Result, error) {
	kind, err := kube.WorkloadKind(kind)
	if err != nil {
		return Result{}, err
	}
	if kind == kube.Job || kind == kube.CronJob {
		return Result{}, kube.NewError(kube.CodeInvalidInput, kind+" cannot be restarted", "Use Deployment, StatefulSet or DaemonSet.")
	}
	return m.execute(ctx, t, action{
		name: "restart_workload", kind: kind,
		permissions: []kube.Permission{kube.WorkloadPermission("get", kind, "", t.Namespace), kube.WorkloadPermission("patch", kind, "", t.Namespace)},
		load: func(ctx context.Context, c *kube.Client) (plan, error) {
			w, fp, err := workload(ctx, c, kind, t)
			if err != nil {
				return plan{}, err
			}
			if w.Paused {
				return plan{}, kube.NewError(kube.CodeRefused, "the deployment is paused, so a restart would not roll out", "Resume it first.")
			}
			if w.Strategy == string(appsv1.OnDeleteStatefulSetStrategyType) {
				return plan{}, kube.NewError(kube.CodeRefused, "the update strategy is OnDelete, so a restart would not replace any pod", "Use delete_pod on the pods to replace.")
			}
			p := plan{fingerprint: fp, change: fmt.Sprintf("replace all %d pods using the %s strategy", w.Desired, w.Strategy)}
			if w.Strategy == string(appsv1.RecreateDeploymentStrategyType) {
				p.warnings = append(p.warnings, "The Recreate strategy stops every pod before starting new ones, so expect downtime.")
			}
			if w.Kind == kube.StatefulSet && w.Desired == 1 {
				p.warnings = append(p.warnings, "The only replica is stopped before its replacement starts, so expect downtime.")
			}
			if w.Desired == 0 {
				p.warnings = append(p.warnings, "The workload has no pods; a restart has no visible effect.")
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				patch, err := json.Marshal(map[string]any{
					"metadata": map[string]any{"uid": w.UID, "resourceVersion": w.ResourceVersion},
					"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
						"annotations": map[string]string{restartAnnotation: m.now().UTC().Format(time.RFC3339)}}}},
				})
				if err != nil {
					return err
				}
				apps, opts := c.API.AppsV1(), metav1.PatchOptions{DryRun: dryRun}
				switch kind {
				case kube.StatefulSet:
					_, err = apps.StatefulSets(t.Namespace).Patch(ctx, t.Name, types.MergePatchType, patch, opts)
				case kube.DaemonSet:
					_, err = apps.DaemonSets(t.Namespace).Patch(ctx, t.Name, types.MergePatchType, patch, opts)
				default:
					_, err = apps.Deployments(t.Namespace).Patch(ctx, t.Name, types.MergePatchType, patch, opts)
				}
				return err
			}
			return p, nil
		},
	})
}

// ScaleWorkload sets the replica count of a Deployment or StatefulSet.
func (m *Manager) ScaleWorkload(ctx context.Context, t Target, kind string, want int32) (Result, error) {
	kind, err := kube.WorkloadKind(kind)
	if err != nil {
		return Result{}, err
	}
	if kind != kube.Deployment && kind != kube.StatefulSet {
		return Result{}, kube.NewError(kube.CodeInvalidInput, kind+" has no replica count", "Use Deployment or StatefulSet.")
	}
	if want < 0 {
		return Result{}, kube.NewError(kube.CodeInvalidInput, "replicas must be zero or more", "")
	}
	return m.execute(ctx, t, action{
		name: "scale_workload", kind: kind, params: fmt.Sprintf("replicas=%d", want),
		permissions: []kube.Permission{kube.WorkloadPermission("get", kind, "", t.Namespace), kube.WorkloadPermission("update", kind, "scale", t.Namespace)},
		load: func(ctx context.Context, c *kube.Client) (plan, error) {
			w, fp, err := workload(ctx, c, kind, t)
			if err != nil {
				return plan{}, err
			}
			if w.Desired == want {
				return plan{}, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("the workload already has %d replicas", want), "")
			}
			// Scaling down stays possible even from above the limit.
			if int(want) > m.cfg.MaxReplicas && want > w.Desired {
				return plan{}, kube.NewError(kube.CodeRefused, fmt.Sprintf("%d replicas is above this server's limit of %d", want, m.cfg.MaxReplicas),
					"Only the person who starts the server can raise it, with --max-replicas.")
			}
			p := plan{fingerprint: fp, change: fmt.Sprintf("scale from %d to %d replicas", w.Desired, want),
				warnings: []string{"If a HorizontalPodAutoscaler manages this workload, it may undo the change."}}
			if want == 0 {
				p.warnings = append(p.warnings, "Scaling to zero stops the workload completely.")
			}
			if kind == kube.StatefulSet && want < w.Desired {
				p.warnings = append(p.warnings, "Removing members of a stateful application can lose quorum or data redundancy. Check that it supports scaling down.")
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				scale := &autoscalingv1.Scale{
					ObjectMeta: metav1.ObjectMeta{Name: w.Name, Namespace: w.Namespace, UID: w.UID, ResourceVersion: w.ResourceVersion},
					Spec:       autoscalingv1.ScaleSpec{Replicas: want},
				}
				opts := metav1.UpdateOptions{DryRun: dryRun}
				var err error
				if kind == kube.StatefulSet {
					_, err = c.API.AppsV1().StatefulSets(t.Namespace).UpdateScale(ctx, t.Name, scale, opts)
				} else {
					_, err = c.API.AppsV1().Deployments(t.Namespace).UpdateScale(ctx, t.Name, scale, opts)
				}
				return err
			}
			return p, nil
		},
	})
}

// DeletePod deletes a pod whose controller will replace it.
func (m *Manager) DeletePod(ctx context.Context, t Target) (Result, error) {
	return m.execute(ctx, t, action{
		name: "delete_pod", kind: "Pod",
		permissions: []kube.Permission{kube.PodsGet(t.Namespace), kube.PodsDelete(t.Namespace)},
		load: func(ctx context.Context, c *kube.Client) (plan, error) {
			pod, err := c.API.CoreV1().Pods(t.Namespace).Get(ctx, t.Name, metav1.GetOptions{})
			if err != nil {
				return plan{}, err
			}
			owner := metav1.GetControllerOf(pod)
			if owner == nil || owner.Kind == "Node" {
				return plan{}, kube.NewError(kube.CodeRefused, "no controller would recreate this pod, so it will not be deleted", "Only pods owned by a controller such as a ReplicaSet can be deleted.")
			}
			if pod.DeletionTimestamp != nil {
				return plan{}, kube.NewError(kube.CodeRefused, "the pod is already terminating", "")
			}
			ready := false
			for _, x := range pod.Status.Conditions {
				ready = ready || x.Type == corev1.PodReady && x.Status == corev1.ConditionTrue
			}
			p := plan{
				// A pod that recovered since the preview must be reviewed again.
				fingerprint: fmt.Sprintf("%s/%d/%s/ready=%v", pod.UID, pod.Generation, owner.UID, ready),
				change:      fmt.Sprintf("delete the pod; %s %s is expected to replace it", owner.Kind, owner.Name),
				warnings:    []string{"Deleting a pod directly does not honor PodDisruptionBudgets."},
			}
			if owner.Kind == kube.StatefulSet {
				p.warnings = append(p.warnings, "This is a StatefulSet member: its replacement keeps the same name and volumes, and the application loses a member until it is ready.")
			}
			if ready {
				p.warnings = append(p.warnings, "The pod is currently ready and may be serving traffic.")
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				return c.API.CoreV1().Pods(t.Namespace).Delete(ctx, t.Name, metav1.DeleteOptions{
					DryRun:        dryRun,
					Preconditions: &metav1.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion},
				})
			}
			return p, nil
		},
	})
}
