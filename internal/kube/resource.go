package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Resource is a resolved resource type.
type Resource struct {
	schema.GroupVersionResource
	Kind       string
	Namespaced bool
}

// Permission returns the RBAC permission for a verb on this type.
func (r Resource) Permission(verb, ns string) Permission {
	return Permission{Verb: verb, Group: r.Group, Resource: r.GroupVersionResource.Resource, Namespace: ns}
}

func (r Resource) path(ns string) string {
	path := "/api/" + r.Version
	if r.Group != "" {
		path = "/apis/" + r.Group + "/" + r.Version
	}
	if r.Namespaced && ns != "" {
		path += "/namespaces/" + ns
	}
	return path + "/" + r.GroupVersionResource.Resource
}

// Resolve finds a resource type from what people write: Deployment,
// deployments, deploy, or certificates.cert-manager.io. Secrets are refused.
func (c *Client) Resolve(name string) (Resource, error) {
	want := schema.ParseGroupResource(strings.ToLower(strings.TrimSpace(name)))
	if want.Resource == "" {
		return Resource{}, NewError(CodeInvalidInput, "kind is required", "For example Deployment, nodes, or certificates.cert-manager.io.")
	}
	gvk, err := c.Mapper.KindFor(want.WithVersion(""))
	if meta.IsNoMatchError(err) && c.refreshMapper() {
		gvk, err = c.Mapper.KindFor(want.WithVersion(""))
	}
	var ambiguous *meta.AmbiguousResourceError
	switch {
	case meta.IsNoMatchError(err):
		return Resource{}, NewError(CodeInvalidInput, fmt.Sprintf("the cluster has no resource type %q", name), "Custom resources need their group, such as certificates.cert-manager.io. list_resources with kind=crds shows them.")
	case errors.As(err, &ambiguous):
		return Resource{}, NewError(CodeInvalidInput, err.Error(), "Add the API group, for example deployments.apps.")
	case err != nil:
		return Resource{}, fmt.Errorf("look up resource type: %w", err)
	}
	m, err := c.Mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return Resource{}, fmt.Errorf("look up resource type: %w", err)
	}
	r := Resource{m.Resource, gvk.Kind, m.Scope.Name() == meta.RESTScopeNameNamespace}
	if r.Group == "" && r.GroupVersionResource.Resource == "secrets" {
		return Resource{}, NewError(CodeRefused, "this server never reads Secrets", "describe_workload shows which Secrets a workload refers to.")
	}
	return r, nil
}

// refreshMapper rereads the cluster's resource types, for example after a new
// CRD, at most every 30 seconds.
func (c *Client) refreshMapper() bool {
	c.resetMu.Lock()
	defer c.resetMu.Unlock()
	if c.resetMapper == nil || time.Since(c.lastReset) < 30*time.Second {
		return false
	}
	c.lastReset = time.Now()
	c.resetMapper()
	return true
}

// Table is a compact listing with the same columns as kubectl get.
type Table struct {
	Columns   []string
	Rows      [][]string
	Remaining int64 // objects beyond the limit, if the server knows
	More      bool
}

// ListTable lists objects the way kubectl get prints them. The API server
// chooses the columns, so custom resources work as well.
func (c *Client) ListTable(ctx context.Context, r Resource, ns, selector string, limit int) (Table, error) {
	req := c.REST.Get().AbsPath(r.path(ns)).Param("limit", strconv.Itoa(limit)).
		SetHeader("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io,application/json")
	if selector != "" {
		req = req.Param("labelSelector", selector)
	}
	raw, err := req.Do(ctx).Raw()
	if err != nil {
		return Table{}, err
	}
	return parseTable(raw, r.Namespaced && ns == "")
}

func parseTable(raw []byte, showNamespace bool) (Table, error) {
	var in struct {
		metav1.TypeMeta
		metav1.ListMeta   `json:"metadata"`
		ColumnDefinitions []metav1.TableColumnDefinition
		Rows              []struct {
			Cells  []any
			Object metav1.PartialObjectMetadata
		}
		Items []metav1.PartialObjectMetadata
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return Table{}, fmt.Errorf("parse listing: %w", err)
	}
	t := Table{Rows: [][]string{}, More: in.Continue != ""}
	if in.RemainingItemCount != nil {
		t.Remaining = *in.RemainingItemCount
	}
	if showNamespace {
		t.Columns = append(t.Columns, "Namespace")
	}
	lead := func(o metav1.PartialObjectMetadata) []string {
		if showNamespace {
			return []string{o.Namespace}
		}
		return nil
	}
	if in.Kind != "Table" { // some aggregated APIs cannot print tables
		t.Columns = append(t.Columns, "Name", "Created")
		for _, o := range in.Items {
			t.Rows = append(t.Rows, append(lead(o), o.Name, o.CreationTimestamp.UTC().Format(time.RFC3339)))
		}
		return t, nil
	}
	var keep []int
	for i, col := range in.ColumnDefinitions {
		if col.Priority == 0 {
			keep = append(keep, i)
			t.Columns = append(t.Columns, col.Name)
		}
	}
	for _, row := range in.Rows {
		out := lead(row.Object)
		for _, i := range keep {
			cell := ""
			if i < len(row.Cells) && row.Cells[i] != nil {
				cell = Clip(Redact(fmt.Sprint(row.Cells[i])), 200)
			}
			out = append(out, cell)
		}
		t.Rows = append(t.Rows, out)
	}
	return t, nil
}

// maxObjectBytes bounds the JSON of one returned object.
const maxObjectBytes = 48 << 10

// GetObject reads one object, without noise and with likely credentials
// masked. truncated reports that long parts were shortened.
func (c *Client) GetObject(ctx context.Context, r Resource, ns, name string) (obj map[string]any, truncated bool, err error) {
	var u *unstructured.Unstructured
	if r.Namespaced {
		u, err = c.Dynamic.Resource(r.GroupVersionResource).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	} else {
		u, err = c.Dynamic.Resource(r.GroupVersionResource).Get(ctx, name, metav1.GetOptions{})
	}
	if err != nil {
		return nil, false, err
	}
	return tidy(u.Object)
}

var noisyAnnotations = []string{"kubectl.kubernetes.io/last-applied-configuration", "deployment.kubernetes.io/desired-replicas", "deployment.kubernetes.io/max-replicas"}

func tidy(obj map[string]any) (map[string]any, bool, error) {
	if m, ok := obj["metadata"].(map[string]any); ok {
		for _, k := range []string{"managedFields", "uid", "resourceVersion", "selfLink"} {
			delete(m, k)
		}
		if a, ok := m["annotations"].(map[string]any); ok {
			for _, k := range noisyAnnotations {
				delete(a, k)
			}
			if len(a) == 0 {
				delete(m, "annotations")
			}
		}
	}
	truncated := false
	// Shorten harder until the object fits.
	for _, lim := range []struct{ text, items int }{{4096, 200}, {1024, 50}, {256, 10}, {64, 3}} {
		t := trimmer{maxText: lim.text, maxItems: lim.items}
		out := t.value("", obj).(map[string]any)
		truncated = t.cut
		b, err := json.Marshal(out)
		if err != nil {
			return nil, false, err
		}
		if len(b) <= maxObjectBytes {
			return out, truncated, nil
		}
	}
	return nil, false, NewError(CodeRefused, "the object is too large to return", "Use list_resources or describe_workload for a summary.")
}

// credentialField matches field names whose text is itself a credential.
// Names such as secretName only point at one and are kept.
var credentialField = regexp.MustCompile(`(?i)(?:` + credentialWord + `|pass|dsn|connection_?string)$`)

// RedactField masks the value of a named field.
func RedactField(name, value string) string {
	if value != "" && credentialField.MatchString(name) {
		return redacted
	}
	return Redact(value)
}

type trimmer struct {
	maxText, maxItems int
	cut               bool
}

// value copies v with credentials masked and long parts shortened.
func (t *trimmer) value(key string, v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		// {name: DB_PASS, value: x}, as in container env.
		if name, ok := v["name"].(string); ok {
			if val, ok := v["value"].(string); ok {
				v = maps.Clone(v)
				v["value"] = RedactEnv(name, val)
			}
		}
		kept := 0
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if kept++; kept > t.maxItems {
				t.cut = true
				out["..."] = fmt.Sprintf("%d more fields omitted", len(v)-t.maxItems)
				break
			}
			out[k] = t.value(k, v[k])
		}
		return out
	case []any:
		if texts, ok := Strings(v); ok {
			v = make([]any, len(texts))
			for i, s := range RedactArgs(texts) {
				v[i] = s
			}
		}
		n := min(len(v), t.maxItems)
		out := make([]any, 0, n)
		for _, x := range v[:n] {
			out = append(out, t.value("", x))
		}
		if n < len(v) {
			t.cut = true
			out = append(out, fmt.Sprintf("... %d more items omitted", len(v)-n))
		}
		return out
	case string:
		s := RedactField(key, v)
		if len(s) > t.maxText {
			t.cut = true
		}
		return Clip(s, t.maxText)
	}
	return v
}

// Strings converts a list to text, if it holds nothing else.
func Strings(v []any) ([]string, bool) {
	out := make([]string, len(v))
	for i, x := range v {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, len(v) > 0
}

// Clip shortens s to about n bytes and says how much was cut.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return fmt.Sprintf("%s... [%d bytes cut]", strings.ToValidUTF8(s[:n], ""), len(s)-n)
}

// ListMetadata lists objects without their content, so that reading what
// changed never transfers ConfigMap data and the like.
func (c *Client) ListMetadata(ctx context.Context, r Resource, ns string) ([]metav1.PartialObjectMetadata, error) {
	if c.REST == nil {
		return nil, NewError(CodeUnavailable, "no REST client", "")
	}
	raw, err := c.REST.Get().AbsPath(r.path(ns)).Param("limit", strconv.Itoa(pageSize)).
		SetHeader("Accept", "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io").Do(ctx).Raw()
	if err != nil {
		return nil, err
	}
	var list metav1.PartialObjectMetadataList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse listing: %w", err)
	}
	return list.Items, nil
}
