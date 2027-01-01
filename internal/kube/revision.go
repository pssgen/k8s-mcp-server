package kube

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Revision is one stored pod template of a workload.
type Revision struct {
	Number   int64
	Template corev1.PodTemplateSpec
	// Raw is the template as JSON. It keeps fields this client does not know.
	Raw json.RawMessage
}

// Revisions returns a workload's stored revisions, newest first.
func (c *Client) Revisions(ctx context.Context, w *Workload) ([]Revision, error) {
	opts := metav1.ListOptions{LabelSelector: metav1.FormatLabelSelector(w.Selector)}
	var out []Revision
	if w.Kind == Deployment {
		l, err := c.API.AppsV1().ReplicaSets(w.Namespace).List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, rs := range l.Items {
			if !metav1.IsControlledBy(&rs, w) {
				continue
			}
			n, _ := strconv.ParseInt(rs.Annotations["deployment.kubernetes.io/revision"], 10, 64)
			tpl := *rs.Spec.Template.DeepCopy()
			delete(tpl.Labels, appsv1.DefaultDeploymentUniqueLabelKey)
			raw, err := json.Marshal(tpl)
			if err != nil {
				return nil, err
			}
			out = append(out, Revision{n, tpl, raw})
		}
	} else {
		l, err := c.API.AppsV1().ControllerRevisions(w.Namespace).List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, r := range l.Items {
			if !metav1.IsControlledBy(&r, w) {
				continue
			}
			var patch struct {
				Spec struct {
					Template json.RawMessage `json:"template"`
				} `json:"spec"`
			}
			rev := Revision{Number: r.Revision}
			if err := json.Unmarshal(r.Data.Raw, &patch); err != nil {
				return nil, err
			}
			rev.Raw = patch.Spec.Template
			if err := json.Unmarshal(rev.Raw, &rev.Template); err != nil {
				return nil, err
			}
			out = append(out, rev)
		}
	}
	slices.SortFunc(out, func(a, b Revision) int { return cmp.Compare(b.Number, a.Number) })
	return out, nil
}
