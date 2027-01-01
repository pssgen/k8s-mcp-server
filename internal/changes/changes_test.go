package changes

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func template(image, mode, pass string) corev1.PodTemplateSpec {
	var t corev1.PodTemplateSpec
	t.Labels = map[string]string{"pod-template-hash": image}
	t.Spec.Containers = []corev1.Container{{Name: "app", Image: image, Args: []string{"--password", pass}, Env: []corev1.EnvVar{{Name: "MODE", Value: mode}, {Name: "DB_PASS", Value: pass}}}}
	return t
}

func TestTemplates(t *testing.T) {
	got, restarted, err := Templates(template("web:1", "fast", "hunter2"), template("web:2", "slow", "hunter3"))
	if err != nil || restarted || len(got) != 4 {
		t.Fatalf("got %+v, %v, %v", got, restarted, err)
	}
	all := ""
	for _, d := range got {
		all += d.Field + "|" + d.From + "|" + d.To + "\n"
	}
	for _, want := range []string{"containers[app].image|web:1|web:2", "containers[app].env[MODE].value|fast|slow", "containers[app].env[DB_PASS].value|[REDACTED]|[REDACTED] (changed)"} {
		if !strings.Contains(all, want) {
			t.Errorf("lacks %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "hunter") || strings.Contains(all, "template-hash") {
		t.Errorf("leaks a credential or shows noise:\n%s", all)
	}

	again := template("web:1", "fast", "x")
	again.Annotations = map[string]string{restartedAt: "now"}
	if got, restarted, _ := Templates(template("web:1", "fast", "x"), again); len(got) != 0 || !restarted {
		t.Errorf("restart: %+v, %v", got, restarted)
	}
}

func TestTrigger(t *testing.T) {
	base := time.Unix(1_000_000, 0)
	at := func(min int, kind, object string) Entry {
		return Entry{Time: base.Add(time.Duration(min) * time.Minute), Type: kind, Object: object}
	}
	for _, tt := range []struct {
		name, want string
		entries    []Entry
	}{
		{"rollout in the same second", "Deployment/web", []Entry{at(-10, "config", "ConfigMap/c"), at(0, "rollout", "Deployment/web"), at(0, "scaling", "Deployment/web"), at(0, "warning", "Pod/web-a-1")}},
		{"older warnings do not hide the newest failure", "Deployment/web", []Entry{at(-50, "rollout", "Deployment/db"), at(-49, "warning", "Pod/db-0"), at(-2, "rollout", "Deployment/web"), at(-1, "warning", "Pod/web-a-1")}},
		{"another workload's rollout is not blamed", "Deployment/web", []Entry{at(-5, "rollout", "Deployment/web"), at(-1, "rollout", "Deployment/db"), at(0, "warning", "Pod/web-a-1")}},
		{"a later config edit wins", "ConfigMap/c", []Entry{at(-50, "rollout", "Deployment/web"), at(-5, "config", "ConfigMap/c"), at(0, "warning", "Pod/web-a-1")}},
		{"a change after the failure is not its cause", "Deployment/web", []Entry{at(-1, "rollout", "Deployment/web"), at(0, "warning", "Pod/web-a-1"), at(3, "config", "ConfigMap/c")}},
		{"other edits only as a last resort", "Service/web", []Entry{at(-1, "other_change", "Service/web"), at(0, "warning", "Pod/web-a-1")}},
		{"too long ago", "", []Entry{at(-90, "rollout", "Deployment/web"), at(0, "warning", "Pod/web-a-1")}},
		{"no failure", "", []Entry{at(0, "rollout", "Deployment/web")}},
	} {
		got := ""
		if e := Trigger(tt.entries); e != nil {
			got = e.Object
		}
		if got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}
