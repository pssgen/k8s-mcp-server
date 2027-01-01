// Package changes compares pod templates and finds the change that most
// likely set off a failure. It performs no I/O.
package changes

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// Diff is one field that differs between two revisions.
type Diff struct {
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

// Entry is one thing that happened.
type Entry struct {
	Time    time.Time `json:"time"`
	Type    string    `json:"type" jsonschema:"rollout, config, scaling, node, other_change or warning"`
	Object  string    `json:"object"`
	Summary string    `json:"summary"`
	Diff    []Diff    `json:"diff,omitempty" jsonschema:"what the rollout changed; credentials are masked"`
}

const maxDiffs = 25

const restartedAt = "kubectl.kubernetes.io/restartedAt"

// ignored fields differ between revisions without anyone changing them.
var ignored = []string{"metadata.labels.pod-template-hash", "metadata.labels.controller-revision-hash", "metadata.creationTimestamp"}

// Templates compares two pod templates. restarted reports a rolling restart,
// which changes nothing but an annotation.
func Templates(from, to corev1.PodTemplateSpec) (diffs []Diff, restarted bool, err error) {
	a, err := flatten(from)
	if err != nil {
		return nil, false, err
	}
	b, err := flatten(to)
	if err != nil {
		return nil, false, err
	}
	var fields []string
	for f := range a {
		fields = append(fields, f)
	}
	for f := range b {
		if _, ok := a[f]; !ok {
			fields = append(fields, f)
		}
	}
	slices.Sort(fields)
	for _, f := range fields {
		old, now := a[f], b[f]
		if old == now || slices.Contains(ignored, f) {
			continue
		}
		if f == "metadata.annotations."+restartedAt {
			restarted = true
			continue
		}
		d := Diff{Field: strings.TrimPrefix(f, "spec."), From: old.shown, To: now.shown}
		if d.From == d.To { // both masked, yet different
			d.To += " (changed)"
		}
		diffs = append(diffs, d)
	}
	if n := len(diffs); n > maxDiffs {
		diffs = append(diffs[:maxDiffs], Diff{Field: fmt.Sprintf("... %d more fields", n-maxDiffs)})
	}
	return diffs, restarted, nil
}

// leaf keeps the real text for comparing and a masked one for showing.
type leaf struct{ raw, shown string }

func flatten(t corev1.PodTemplateSpec) (map[string]leaf, error) {
	b, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	out := map[string]leaf{}
	walk(out, "", "", v)
	return out, nil
}

// walk records every leaf under a readable path such as
// spec.containers[app].env[MODE].value. owner is the nearest "name".
func walk(out map[string]leaf, path, owner string, v any) {
	switch v := v.(type) {
	case map[string]any:
		if n, ok := v["name"].(string); ok {
			owner = n
		}
		for k, x := range v {
			walk(out, strings.TrimPrefix(path+"."+k, "."), owner, x)
		}
	case []any:
		if texts, ok := kube.Strings(v); ok {
			out[path] = leaf{strings.Join(texts, "\x00"), kube.Clip(strings.Join(kube.RedactArgs(texts), " "), 300)}
			return
		}
		for i, x := range v {
			key := fmt.Sprint(i)
			if m, ok := x.(map[string]any); ok {
				for _, id := range []string{"name", "mountPath", "containerPort", "key"} {
					if m[id] != nil {
						key = fmt.Sprint(m[id])
						break
					}
				}
			}
			walk(out, path+"["+key+"]", owner, x)
		}
	default:
		raw := fmt.Sprint(v)
		shown := kube.Redact(raw)
		field := path[strings.LastIndexByte(path, '.')+1:]
		if field == "value" {
			shown = kube.RedactEnv(owner, raw)
		} else if s, ok := v.(string); ok {
			shown = kube.RedactField(field, s)
		}
		out[path] = leaf{raw, kube.Clip(shown, 300)}
	}
}

// Trigger returns the change that most likely set off the newest failure, or
// nil. A failure starts with a warning; the change is the last one in the hour
// before it that could concern the same object. Entries may be in any order.
func Trigger(entries []Entry) *Entry {
	var warnings []Entry
	for _, e := range entries {
		if e.Type == "warning" {
			warnings = append(warnings, e)
		}
	}
	Sort(warnings)
	// Edits of services and the like are considered only if nothing else fits.
	for _, types := range [][]string{{"rollout", "config", "node"}, {"other_change"}} {
		for _, w := range warnings {
			var best *Entry
			for i, e := range entries {
				// Times have whole seconds, and a rollout's first warning can
				// fall into the same one.
				if !slices.Contains(types, e.Type) || e.Time.After(w.Time) || w.Time.Sub(e.Time) > time.Hour ||
					e.Type == "rollout" && !belongs(w.Object, e.Object) {
					continue
				}
				if best == nil || e.Time.After(best.Time) || e.Time.Equal(best.Time) && weight(e.Type) < weight(best.Type) {
					best = &entries[i]
				}
			}
			if best != nil {
				return best
			}
		}
	}
	return nil
}

// belongs reports whether an object such as Pod/web-5d9c-x1 is the workload
// Deployment/web or is named after it.
func belongs(object, workload string) bool {
	_, name, _ := strings.Cut(object, "/")
	_, owner, _ := strings.Cut(workload, "/")
	return name == owner || strings.HasPrefix(name, owner+"-")
}

func weight(kind string) int {
	return slices.Index([]string{"rollout", "config", "node", "scaling", "other_change"}, kind)
}

// Sort orders entries newest first.
func Sort(entries []Entry) {
	slices.SortStableFunc(entries, func(a, b Entry) int {
		return cmp.Or(b.Time.Compare(a.Time), cmp.Compare(weight(a.Type), weight(b.Type)), cmp.Compare(a.Object, b.Object))
	})
}
