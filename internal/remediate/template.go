package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/pssgen/k8s-mcp-server/internal/changes"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// patchTemplate returns a run function that merges template into the
// workload's pod template, provided the workload is still as it was read.
func patchTemplate(c *kube.Client, w *kube.Workload, template any) func(context.Context, []string) error {
	return func(ctx context.Context, dryRun []string) error {
		patch, err := json.Marshal(map[string]any{
			"metadata": map[string]any{"uid": w.UID, "resourceVersion": w.ResourceVersion},
			"spec":     map[string]any{"template": template},
		})
		if err != nil {
			return err
		}
		apps, opts, how := c.API.AppsV1(), metav1.PatchOptions{DryRun: dryRun}, types.StrategicMergePatchType
		switch w.Kind {
		case kube.StatefulSet:
			_, err = apps.StatefulSets(w.Namespace).Patch(ctx, w.Name, how, patch, opts)
		case kube.DaemonSet:
			_, err = apps.DaemonSets(w.Namespace).Patch(ctx, w.Name, how, patch, opts)
		default:
			_, err = apps.Deployments(w.Namespace).Patch(ctx, w.Name, how, patch, opts)
		}
		return err
	}
}

// changeTemplate is the common frame of the tools that edit a pod template.
// edit returns the template patch and describes it in p.
func (m *Manager) changeTemplate(ctx context.Context, t Target, name, kind, params string, edit func(w *kube.Workload, revs []kube.Revision, p *plan) (any, error)) (Result, error) {
	kind, err := kube.WorkloadKind(kind)
	if err != nil {
		return Result{}, err
	}
	if kind == kube.Job || kind == kube.CronJob {
		return Result{}, notRolling(kind)
	}
	return m.execute(ctx, t, action{
		name: name, kind: kind, params: params,
		permissions: []kube.Permission{kube.WorkloadPermission("get", kind, "", t.Namespace), kube.WorkloadPermission("patch", kind, "", t.Namespace),
			kube.RevisionsList(kind, t.Namespace)},
		load: func(ctx context.Context, c *kube.Client) (*plan, error) {
			w, fp, err := workload(ctx, c, kind, t)
			if err != nil {
				return nil, err
			}
			if err := rollable(w); err != nil {
				return nil, err
			}
			revs, err := c.Revisions(ctx, w)
			if err != nil {
				return nil, err
			}
			p := &plan{fingerprint: fp}
			patch, err := edit(w, revs, p)
			if err != nil {
				return nil, err
			}
			if by := managedBy(w); by != "" {
				p.warnings = append(p.warnings, by)
			}
			if len(revs) > 0 {
				p.undo = &Undo{Tool: "rollback_workload", Arguments: arguments(t, kind, "to_revision", revs[0].Number),
					Effect: fmt.Sprintf("return to revision %d, the one before this change", revs[0].Number)}
			}
			p.run = patchTemplate(c, w, patch)
			return p, nil
		},
	})
}

// RollbackWorkload returns to an earlier pod template. Without a revision it
// takes the newest earlier one that differs by more than a restart.
func (m *Manager) RollbackWorkload(ctx context.Context, t Target, kind string, to int64) (Result, error) {
	if to < 0 {
		return Result{}, kube.NewError(kube.CodeInvalidInput, "to_revision must be positive", "")
	}
	return m.changeTemplate(ctx, t, "rollback_workload", kind, fmt.Sprintf("to_revision=%d", to), func(w *kube.Workload, revs []kube.Revision, p *plan) (any, error) {
		var stored []string
		for _, r := range revs {
			stored = append(stored, fmt.Sprint(r.Number))
		}
		for i, r := range revs {
			if to != 0 && r.Number != to || to == 0 && i == 0 {
				continue
			}
			diff, _, err := changes.Templates(w.Template, r.Template)
			if err != nil {
				return nil, err
			}
			if len(diff) == 0 {
				if to == 0 {
					continue
				}
				return nil, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("revision %d is the same as what runs now", to), "")
			}
			var template map[string]any
			if err := json.Unmarshal(r.Raw, &template); err != nil {
				return nil, err
			}
			template["$patch"] = "replace"
			p.change = fmt.Sprintf("roll back to revision %d", r.Number)
			p.diff = diff
			// The user approves this revision, even if "the previous one" has
			// come to mean another by then.
			p.fingerprint += fmt.Sprintf("/to=%d", r.Number)
			p.warnings = append(p.warnings, "Only the pod template goes back. Replica counts, ConfigMaps, Secrets and database changes stay as they are.")
			return template, nil
		}
		if to != 0 {
			return nil, kube.NewError(kube.CodeNotFound, fmt.Sprintf("revision %d is not stored", to), "Stored revisions: "+strings.Join(stored, ", "))
		}
		return nil, kube.NewError(kube.CodeInvalidInput, "there is no earlier revision that differs from what runs now", "Stored revisions: "+strings.Join(stored, ", "))
	})
}

// container finds the container to change. The name may be omitted if there
// is only one.
func container(w *kube.Workload, name string) (c *corev1.Container, list string, err error) {
	s := &w.Template.Spec
	if name == "" && len(s.Containers) == 1 {
		return &s.Containers[0], "containers", nil
	}
	var names []string
	for i := range s.Containers {
		if s.Containers[i].Name == name {
			return &s.Containers[i], "containers", nil
		}
		names = append(names, s.Containers[i].Name)
	}
	for i := range s.InitContainers {
		if s.InitContainers[i].Name == name {
			return &s.InitContainers[i], "initContainers", nil
		}
		names = append(names, s.InitContainers[i].Name)
	}
	what := fmt.Sprintf("there is no container %q", name)
	if name == "" {
		what = "the workload has several containers, so container is required"
	}
	return nil, "", kube.NewError(kube.CodeInvalidInput, what, "Containers: "+strings.Join(names, ", "))
}

func containerPatch(list string, c map[string]any) any {
	return map[string]any{"spec": map[string]any{list: []any{c}}}
}

var imageForm = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*(?:@[a-z0-9]+:[a-f0-9]{32,})?$`)

// splitImage returns an image's full repository name and its tag or digest.
func splitImage(image string) (repository, version string) {
	repository = image
	if i := strings.IndexByte(repository, '@'); i >= 0 {
		repository, version = repository[:i], repository[i+1:]
	}
	if i := strings.LastIndexByte(repository, ':'); i > strings.LastIndexByte(repository, '/') {
		if version == "" {
			version = repository[i+1:]
		}
		repository = repository[:i]
	}
	return fullName(repository), version
}

// fullName spells out the registry, as in docker.io/library/nginx for nginx.
func fullName(repository string) string {
	first, _, nested := strings.Cut(repository, "/")
	switch {
	case nested && (strings.ContainsAny(first, ".:") || first == "localhost"):
		return repository
	case nested:
		return "docker.io/" + repository
	}
	return "docker.io/library/" + repository
}

// imageAllowed limits set_image to the repository in use and to the prefixes
// the operator named. Otherwise an agent could run any code it likes.
func (m *Manager) imageAllowed(from, to string) bool {
	old, _ := splitImage(from)
	repository, _ := splitImage(to)
	if old == repository {
		return true
	}
	for _, prefix := range m.cfg.ImagePrefixes {
		prefix = strings.TrimSuffix(prefix, "/")
		if !strings.ContainsAny(prefix, "./:") { // a Docker Hub image, not a registry
			prefix = fullName(prefix)
		}
		if repository == prefix || strings.HasPrefix(repository, prefix+"/") {
			return true
		}
	}
	return false
}

// SetImage changes the image of one container.
func (m *Manager) SetImage(ctx context.Context, t Target, kind, name, image string) (Result, error) {
	if !imageForm.MatchString(image) || len(image) > 500 {
		return Result{}, kube.NewError(kube.CodeInvalidInput, "image is not a valid image reference", "Write it like registry/repository:tag.")
	}
	return m.changeTemplate(ctx, t, "set_image", kind, fmt.Sprintf("container=%s image=%s", name, image), func(w *kube.Workload, _ []kube.Revision, p *plan) (any, error) {
		c, list, err := container(w, name)
		if err != nil {
			return nil, err
		}
		if c.Image == image {
			return nil, kube.NewError(kube.CodeInvalidInput, "the container already uses this image", "To pull a moved tag again, use restart_workload.")
		}
		if !m.imageAllowed(c.Image, image) {
			return nil, kube.NewError(kube.CodeRefused, fmt.Sprintf("the container may only change to another tag or digest of %s", strings.TrimSpace(c.Image)),
				"Only the person who starts the server can allow other repositories, with --image-prefixes.")
		}
		p.change = fmt.Sprintf("container %s: image from %s to %s", c.Name, c.Image, image)
		if _, version := splitImage(image); version == "" || version == "latest" {
			p.warnings = append(p.warnings, "This tag can point to a different image later. A version tag or digest is safer.")
		}
		return containerPatch(list, map[string]any{"name": c.Name, "image": image}), nil
	})
}

// Resources are the values to change. Empty ones stay as they are.
type Resources struct {
	CPURequest, MemoryRequest, CPULimit, MemoryLimit string
}

// SetResources changes requests and limits of one container.
func (m *Manager) SetResources(ctx context.Context, t Target, kind, name string, want Resources) (Result, error) {
	type field struct {
		list, label string
		resource    corev1.ResourceName
		value       string
	}
	var set []field
	for _, f := range []field{
		{"requests", "CPU request", corev1.ResourceCPU, want.CPURequest}, {"requests", "memory request", corev1.ResourceMemory, want.MemoryRequest},
		{"limits", "CPU limit", corev1.ResourceCPU, want.CPULimit}, {"limits", "memory limit", corev1.ResourceMemory, want.MemoryLimit},
	} {
		if f.value == "" {
			continue
		}
		q, err := resource.ParseQuantity(f.value)
		if err != nil || q.Sign() <= 0 {
			return Result{}, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("%s %q is not a positive quantity", f.label, f.value), "Write CPU like 250m or 2, and memory like 256Mi or 1Gi.")
		}
		// 128m of memory means 0.128 bytes, and is always a slip.
		if f.resource == corev1.ResourceMemory && q.Cmp(resource.MustParse("1Mi")) < 0 {
			return Result{}, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("%s %q is less than 1Mi", f.label, f.value), "Write memory like 256Mi or 1Gi.")
		}
		set = append(set, f)
	}
	if len(set) == 0 {
		return Result{}, kube.NewError(kube.CodeInvalidInput, "set at least one request or limit", "")
	}
	return m.changeTemplate(ctx, t, "set_resources", kind, fmt.Sprintf("container=%s %+v", name, want), func(w *kube.Workload, _ []kube.Revision, p *plan) (any, error) {
		c, list, err := container(w, name)
		if err != nil {
			return nil, err
		}
		patch := map[string]map[string]string{}
		var parts []string
		for _, f := range set {
			now := c.Resources.Requests
			if f.list == "limits" {
				now = c.Resources.Limits
			}
			old, had := now[f.resource]
			q := resource.MustParse(f.value)
			if had && old.Cmp(q) == 0 {
				continue
			}
			from := "none"
			if had {
				from = old.String()
			}
			parts = append(parts, fmt.Sprintf("%s from %s to %s", f.label, from, f.value))
			if patch[f.list] == nil {
				patch[f.list] = map[string]string{}
			}
			patch[f.list][string(f.resource)] = f.value
			if f.list == "limits" && f.resource == corev1.ResourceMemory && (!had || q.Cmp(old) < 0) {
				p.warnings = append(p.warnings, "Containers that use more memory than the new limit are killed.")
			}
		}
		if len(parts) == 0 {
			return nil, kube.NewError(kube.CodeInvalidInput, "the container already has these values", "")
		}
		p.change = fmt.Sprintf("container %s: %s", c.Name, strings.Join(parts, ", "))
		return containerPatch(list, map[string]any{"name": c.Name, "resources": patch}), nil
	})
}
