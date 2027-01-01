// Package remediate performs the few changes the server can make, each behind
// a namespace allowlist, a dry-run preview and a single-use token.
package remediate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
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
	Namespace         string `json:"namespace" jsonschema:"namespace of the object; must be on the server's remediation allowlist"`
	Name              string `json:"name" jsonschema:"name of the object"`
	ConfirmationToken string `json:"confirmation_token,omitempty" jsonschema:"omit to get a preview; pass the preview's token to apply exactly that change"`
}

// Result is a preview (Applied=false) or an applied change.
type Result struct {
	Applied           bool     `json:"applied"`
	Action            string   `json:"action"`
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
	client      *kube.Client
	namespaces  []string
	maxReplicas int32
	audit       *slog.Logger
	now         func() time.Time

	mu     sync.Mutex
	grants map[string]grant
}

// New returns a Manager limited to namespaces, which will not scale a
// deployment up beyond maxReplicas. Audit records go to audit.
func New(c *kube.Client, namespaces []string, maxReplicas int32, audit *slog.Logger) *Manager {
	return &Manager{client: c, namespaces: namespaces, maxReplicas: maxReplicas, audit: audit, now: time.Now, grants: map[string]grant{}}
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
	load        func(ctx context.Context) (plan, error)
}

func (m *Manager) execute(ctx context.Context, t Target, a action) (res Result, err error) {
	object := fmt.Sprintf("%s %s/%s", a.kind, t.Namespace, t.Name)
	phase := "preview"
	if t.ConfirmationToken != "" {
		phase = "apply"
	}
	defer func() {
		attrs := []any{"action", a.name, "phase", phase, "object", object, "params", a.params}
		if err != nil {
			m.audit.Warn("remediation", append(attrs, "outcome", "failed", "error", kube.WrapError(err).Message)...)
			return
		}
		m.audit.Info("remediation", append(attrs, "outcome", "ok")...)
	}()

	if t.Name == "" || t.Namespace == "" {
		return res, kube.NewError(kube.CodeInvalidInput, "namespace and name are required", "")
	}
	// The protected namespace is checked here too, not only in flag parsing.
	if t.Namespace == config.ProtectedNamespace || !slices.Contains(m.namespaces, t.Namespace) {
		return res, kube.NewError(kube.CodeRefused, fmt.Sprintf("remediation is not allowed in namespace %q", t.Namespace),
			fmt.Sprintf("Allowed namespaces: %v. Only the person who starts the server can change this.", m.namespaces))
	}
	key := a.name + "|" + object + "|" + a.params
	var g grant
	if phase == "apply" {
		if g, err = m.redeem(t.ConfirmationToken, key); err != nil {
			return res, err
		}
	}
	if err = m.client.Require(ctx, a.permissions...); err != nil {
		return res, err
	}
	res = Result{Action: a.name, Object: object}

	if phase == "preview" {
		p, err := a.load(ctx)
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
		p, err := a.load(ctx)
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
	res.NextStep = "Check the effect with describe_deployment, list_pods or diagnose_pod_failure."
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

func (m *Manager) deployment(ctx context.Context, t Target) (*appsv1.Deployment, string, error) {
	d, err := m.client.API.AppsV1().Deployments(t.Namespace).Get(ctx, t.Name, metav1.GetOptions{})
	if err != nil {
		return nil, "", err
	}
	// Generation changes with the spec but not with status.
	return d, fmt.Sprintf("%s/%d", d.UID, d.Generation), nil
}

func replicas(d *appsv1.Deployment) int32 {
	if d.Spec.Replicas == nil {
		return 1
	}
	return *d.Spec.Replicas
}

// RestartDeployment triggers a rolling restart, as kubectl rollout restart does.
func (m *Manager) RestartDeployment(ctx context.Context, t Target) (Result, error) {
	return m.execute(ctx, t, action{
		name: "restart_deployment", kind: "Deployment",
		permissions: []kube.Permission{kube.DeploymentsGet(t.Namespace), kube.DeploymentsPatch(t.Namespace)},
		load: func(ctx context.Context) (plan, error) {
			d, fp, err := m.deployment(ctx, t)
			if err != nil {
				return plan{}, err
			}
			if d.Spec.Paused {
				return plan{}, kube.NewError(kube.CodeRefused, "the deployment is paused, so a restart would not roll out", "Resume it first.")
			}
			p := plan{fingerprint: fp, change: fmt.Sprintf("replace all %d pods using the %s strategy", replicas(d), d.Spec.Strategy.Type)}
			if d.Spec.Strategy.Type == appsv1.RecreateDeploymentStrategyType {
				p.warnings = append(p.warnings, "The Recreate strategy stops every pod before starting new ones, so expect downtime.")
			}
			if replicas(d) == 0 {
				p.warnings = append(p.warnings, "The deployment is scaled to zero; a restart has no visible effect.")
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				patch, err := json.Marshal(map[string]any{
					"metadata": map[string]any{"uid": d.UID, "resourceVersion": d.ResourceVersion},
					"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
						"annotations": map[string]string{restartAnnotation: m.now().UTC().Format(time.RFC3339)}}}},
				})
				if err != nil {
					return err
				}
				_, err = m.client.API.AppsV1().Deployments(t.Namespace).Patch(ctx, t.Name, types.MergePatchType, patch, metav1.PatchOptions{DryRun: dryRun})
				return err
			}
			return p, nil
		},
	})
}

// ScaleDeployment sets a deployment's replica count.
func (m *Manager) ScaleDeployment(ctx context.Context, t Target, want int32) (Result, error) {
	if want < 0 {
		return Result{}, kube.NewError(kube.CodeInvalidInput, "replicas must be zero or more", "")
	}
	return m.execute(ctx, t, action{
		name: "scale_deployment", kind: "Deployment", params: fmt.Sprintf("replicas=%d", want),
		permissions: []kube.Permission{kube.DeploymentsGet(t.Namespace), kube.DeploymentsScale(t.Namespace)},
		load: func(ctx context.Context) (plan, error) {
			d, fp, err := m.deployment(ctx, t)
			if err != nil {
				return plan{}, err
			}
			if replicas(d) == want {
				return plan{}, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("the deployment already has %d replicas", want), "")
			}
			// Scaling down stays possible even from above the limit.
			if want > m.maxReplicas && want > replicas(d) {
				return plan{}, kube.NewError(kube.CodeRefused, fmt.Sprintf("%d replicas is above this server's limit of %d", want, m.maxReplicas),
					"Only the person who starts the server can raise it, with --max-replicas.")
			}
			p := plan{fingerprint: fp, change: fmt.Sprintf("scale from %d to %d replicas", replicas(d), want),
				warnings: []string{"If a HorizontalPodAutoscaler manages this deployment, it may undo the change."}}
			if want == 0 {
				p.warnings = append(p.warnings, "Scaling to zero stops the workload completely.")
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				_, err := m.client.API.AppsV1().Deployments(t.Namespace).UpdateScale(ctx, t.Name, &autoscalingv1.Scale{
					ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: d.Namespace, UID: d.UID, ResourceVersion: d.ResourceVersion},
					Spec:       autoscalingv1.ScaleSpec{Replicas: want},
				}, metav1.UpdateOptions{DryRun: dryRun})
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
		load: func(ctx context.Context) (plan, error) {
			pod, err := m.client.API.CoreV1().Pods(t.Namespace).Get(ctx, t.Name, metav1.GetOptions{})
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
			for _, c := range pod.Status.Conditions {
				ready = ready || c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
			}
			p := plan{
				// A pod that recovered since the preview must be reviewed again.
				fingerprint: fmt.Sprintf("%s/%d/%s/ready=%v", pod.UID, pod.Generation, owner.UID, ready),
				change:      fmt.Sprintf("delete the pod; %s %s is expected to replace it", owner.Kind, owner.Name),
				warnings:    []string{"Deleting a pod directly does not honor PodDisruptionBudgets."},
			}
			if ready {
				p.warnings = append(p.warnings, "The pod is currently ready and may be serving traffic.")
			}
			p.run = func(ctx context.Context, dryRun []string) error {
				return m.client.API.CoreV1().Pods(t.Namespace).Delete(ctx, t.Name, metav1.DeleteOptions{
					DryRun:        dryRun,
					Preconditions: &metav1.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion},
				})
			}
			return p, nil
		},
	})
}
