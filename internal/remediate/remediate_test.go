package remediate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/pssgen/k8s-mcp-server/internal/config"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type fixture struct {
	*Manager
	api   *fake.Clientset
	audit *bytes.Buffer
	clock time.Time
	// writes counts real changes; dryRuns counts previews.
	writes, dryRuns int
	conflicts       int  // conflicts to return before succeeding
	deny            bool // refuse every permission
}

func setup(t *testing.T) *fixture {
	t.Helper()
	yes, two := true, int32(2)
	owned := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "app", UID: "p1", OwnerReferences: []metav1.OwnerReference{
		{Kind: "ReplicaSet", Name: "web", UID: "rs1", Controller: &yes}}}}
	bare := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "app", UID: "p2"}}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "app", UID: "s1", Generation: 1}, Spec: appsv1.StatefulSetSpec{Replicas: &two}}
	manual := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "app"}, Spec: appsv1.DaemonSetSpec{UpdateStrategy: appsv1.DaemonSetUpdateStrategy{Type: "OnDelete"}}}
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app", UID: "d1", Generation: 1}, Spec: appsv1.DeploymentSpec{Replicas: &two}}
	f := &fixture{api: fake.NewClientset(owned, bare, dep, sts, manual), audit: &bytes.Buffer{}, clock: time.Unix(1000, 0)}
	f.api.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		r := a.(k8stesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		r.Status.Allowed = !f.deny
		return true, r, nil
	})
	write := func(obj runtime.Object) k8stesting.ReactionFunc {
		return func(a k8stesting.Action) (bool, runtime.Object, error) {
			var dry []string
			switch x := a.(type) {
			case k8stesting.PatchActionImpl:
				dry = x.PatchOptions.DryRun
			case k8stesting.UpdateActionImpl:
				dry = x.UpdateOptions.DryRun
			case k8stesting.DeleteActionImpl:
				dry = x.DeleteOptions.DryRun
			default:
				t.Errorf("unexpected action type %T", a)
			}
			if len(dry) > 0 {
				f.dryRuns++
				return true, obj, nil
			}
			if f.conflicts > 0 {
				f.conflicts--
				return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: a.GetResource().Resource}, "web", errors.New("stale"))
			}
			f.writes++
			return true, obj, nil
		}
	}
	f.api.PrependReactor("patch", "deployments", write(dep))
	f.api.PrependReactor("update", "deployments", write(&autoscalingv1.Scale{}))
	f.api.PrependReactor("patch", "statefulsets", write(sts))
	f.api.PrependReactor("update", "statefulsets", write(&autoscalingv1.Scale{}))
	f.api.PrependReactor("delete", "pods", write(nil))
	f.Manager = New(kube.NewClusters(&kube.Client{Name: "dev", API: f.api}, &kube.Client{Name: "prod", API: f.api}),
		config.Config{EnableRemediation: true, RemediationNamespaces: []string{"app"}, MaxReplicas: 50, RequestTimeout: 10 * time.Second, WatchTimeout: 50 * time.Millisecond}, slog.New(slog.NewJSONHandler(f.audit, nil)))
	f.Manager.now = func() time.Time { return f.clock }
	return f
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want error %s, got none", code)
	}
	if got := kube.WrapError(err).Code; got != code {
		t.Fatalf("code = %s, want %s (%v)", got, code, err)
	}
}

func (f *fixture) wantWrites(t *testing.T, n int) {
	t.Helper()
	if f.writes != n {
		t.Fatalf("writes = %d, want %d", f.writes, n)
	}
}

func TestPreviewThenApply(t *testing.T) {
	calls := map[string]func(*fixture, string) (Result, error){
		"restart": func(f *fixture, tok string) (Result, error) {
			return f.RestartWorkload(context.Background(), Target{Namespace: "app", Name: "web", ConfirmationToken: tok}, "")
		},
		"scale": func(f *fixture, tok string) (Result, error) {
			return f.ScaleWorkload(context.Background(), Target{Namespace: "app", Name: "web", ConfirmationToken: tok}, "", 5)
		},
		"restart statefulset": func(f *fixture, tok string) (Result, error) {
			return f.RestartWorkload(context.Background(), Target{Namespace: "app", Name: "db", ConfirmationToken: tok}, "statefulset")
		},
		"scale statefulset": func(f *fixture, tok string) (Result, error) {
			return f.ScaleWorkload(context.Background(), Target{Namespace: "app", Name: "db", ConfirmationToken: tok}, "sts", 1)
		},
		"delete": func(f *fixture, tok string) (Result, error) {
			return f.DeletePod(context.Background(), Target{Namespace: "app", Name: "web-1", ConfirmationToken: tok})
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			p, err := call(f, "")
			if err != nil || p.Applied || p.ConfirmationToken == "" || f.dryRuns != 1 {
				t.Fatalf("preview = %+v, %v, dry runs %d", p, err, f.dryRuns)
			}
			f.wantWrites(t, 0)
			f.conflicts = 1 // a status-only conflict is retried
			r, err := call(f, p.ConfirmationToken)
			if err != nil || !r.Applied {
				t.Fatalf("apply = %+v, %v", r, err)
			}
			f.wantWrites(t, 1)
			_, err = call(f, p.ConfirmationToken)
			wantCode(t, err, kube.CodeTokenInvalid)
			f.wantWrites(t, 1)
			if n := strings.Count(f.audit.String(), `"msg":"remediation"`); n != 3 {
				t.Errorf("audit records = %d, want 3:\n%s", n, f.audit)
			}
			if strings.Contains(f.audit.String(), p.ConfirmationToken) {
				t.Error("audit log leaks the token")
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	f.cfg.RemediationNamespaces = []string{"app", "kube-system"} // even if misconfigured
	_, err := f.RestartWorkload(ctx, Target{Namespace: "kube-system", Name: "coredns"}, "")
	wantCode(t, err, kube.CodeRefused)
	_, err = f.RestartWorkload(ctx, Target{Namespace: "other", Name: "web"}, "")
	wantCode(t, err, kube.CodeRefused)
	_, err = f.DeletePod(ctx, Target{Namespace: "app", Name: "bare"})
	wantCode(t, err, kube.CodeRefused)
	_, err = f.ScaleWorkload(ctx, Target{Namespace: "app", Name: "web"}, "", -1)
	wantCode(t, err, kube.CodeInvalidInput)
	_, err = f.ScaleWorkload(ctx, Target{Namespace: "app", Name: "web"}, "", 2)
	wantCode(t, err, kube.CodeInvalidInput)
	_, err = f.RestartWorkload(ctx, Target{Namespace: "app", Name: "gone"}, "")
	wantCode(t, err, kube.CodeNotFound)
	_, err = f.RestartWorkload(ctx, Target{Namespace: "app", Name: "agent"}, "DaemonSet") // OnDelete
	wantCode(t, err, kube.CodeRefused)
	_, err = f.RestartWorkload(ctx, Target{Namespace: "app", Name: "x"}, "CronJob")
	wantCode(t, err, kube.CodeInvalidInput)
	_, err = f.ScaleWorkload(ctx, Target{Namespace: "app", Name: "agent"}, "DaemonSet", 3)
	wantCode(t, err, kube.CodeInvalidInput)
	// The allowlist names no context, so it covers the default cluster only.
	_, err = f.RestartWorkload(ctx, Target{Cluster: "prod", Namespace: "app", Name: "web"}, "")
	wantCode(t, err, kube.CodeRefused)
	f.deny = true
	_, err = f.RestartWorkload(ctx, Target{Namespace: "app", Name: "web"}, "")
	wantCode(t, err, kube.CodeForbidden)
	if e := kube.WrapError(err); len(e.MissingPermission) != 2 {
		t.Errorf("missing permissions = %+v", e.MissingPermission)
	}
	f.wantWrites(t, 0)
}

func TestTokenExpires(t *testing.T) {
	f := setup(t)
	p, err := f.RestartWorkload(context.Background(), Target{Namespace: "app", Name: "web"}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(TokenTTL + time.Second)
	_, err = f.RestartWorkload(context.Background(), Target{Namespace: "app", Name: "web", ConfirmationToken: p.ConfirmationToken}, "")
	wantCode(t, err, kube.CodeTokenInvalid)
	f.wantWrites(t, 0)
}

func TestTokenIsBoundToTheExactChange(t *testing.T) {
	f := setup(t)
	p, err := f.ScaleWorkload(context.Background(), Target{Namespace: "app", Name: "web"}, "", 3)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ScaleWorkload(context.Background(), Target{Namespace: "app", Name: "web", ConfirmationToken: p.ConfirmationToken}, "", 300)
	wantCode(t, err, kube.CodeTokenInvalid)
	// The failed attempt spent the token.
	_, err = f.ScaleWorkload(context.Background(), Target{Namespace: "app", Name: "web", ConfirmationToken: p.ConfirmationToken}, "", 3)
	wantCode(t, err, kube.CodeTokenInvalid)
	f.wantWrites(t, 0)
}

func TestChangedObjectIsNotTouched(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	p, err := f.RestartWorkload(ctx, Target{Namespace: "app", Name: "web"}, "")
	if err != nil {
		t.Fatal(err)
	}
	gvr := appsv1.SchemeGroupVersion.WithResource("deployments")
	d, _ := f.api.AppsV1().Deployments("app").Get(ctx, "web", metav1.GetOptions{})
	d.Generation = 2
	if err := f.api.Tracker().Update(gvr, d, "app"); err != nil {
		t.Fatal(err)
	}
	_, err = f.RestartWorkload(ctx, Target{Namespace: "app", Name: "web", ConfirmationToken: p.ConfirmationToken}, "")
	wantCode(t, err, kube.CodeConflict)

	p, err = f.DeletePod(ctx, Target{Namespace: "app", Name: "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	pod, _ := f.api.CoreV1().Pods("app").Get(ctx, "web-1", metav1.GetOptions{})
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := f.api.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), pod, "app"); err != nil {
		t.Fatal(err)
	}
	_, err = f.DeletePod(ctx, Target{Namespace: "app", Name: "web-1", ConfirmationToken: p.ConfirmationToken})
	wantCode(t, err, kube.CodeConflict)
	f.wantWrites(t, 0)
}

func TestScaleLimit(t *testing.T) {
	ctx := context.Background()
	f := setup(t) // the deployment has 2 replicas
	_, err := f.ScaleWorkload(ctx, Target{Namespace: "app", Name: "web"}, "", 100000)
	wantCode(t, err, kube.CodeRefused)
	if _, err := f.ScaleWorkload(ctx, Target{Namespace: "app", Name: "web"}, "", 50); err != nil {
		t.Errorf("scaling to the limit: %v", err)
	}
	f.cfg.MaxReplicas = 0
	if _, err := f.ScaleWorkload(ctx, Target{Namespace: "app", Name: "web"}, "", 1); err != nil {
		t.Errorf("scaling down must work even above the limit: %v", err)
	}
	f.wantWrites(t, 0)
}

func TestTokenIsBoundToTheCluster(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	f.cfg.RemediationNamespaces = []string{"app", "prod/app"}
	p, err := f.RestartWorkload(ctx, Target{Namespace: "app", Name: "web"}, "")
	if err != nil || p.Cluster != "dev" {
		t.Fatalf("preview = %+v, %v", p, err)
	}
	_, err = f.RestartWorkload(ctx, Target{Cluster: "prod", Namespace: "app", Name: "web", ConfirmationToken: p.ConfirmationToken}, "")
	wantCode(t, err, kube.CodeTokenInvalid)
	f.wantWrites(t, 0)
}

func TestPermissionsAreCheckedAfresh(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	p, err := f.RestartWorkload(ctx, Target{Namespace: "app", Name: "web"}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.deny = true // revoked between preview and apply
	_, err = f.RestartWorkload(ctx, Target{Namespace: "app", Name: "web", ConfirmationToken: p.ConfirmationToken}, "")
	wantCode(t, err, kube.CodeForbidden)
	f.wantWrites(t, 0)
}
