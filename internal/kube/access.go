package kube

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Permission is one RBAC verb on one resource. An empty Namespace means
// cluster-wide.
type Permission struct {
	Verb        string `json:"verb"`
	Group       string `json:"api_group,omitempty" jsonschema:"API group; empty means the core group"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty" jsonschema:"empty means cluster-wide"`
}

func (p Permission) String() string {
	r := p.Resource
	if p.Subresource != "" {
		r += "/" + p.Subresource
	}
	if p.Group != "" {
		r += "." + p.Group
	}
	if p.Namespace == "" {
		return fmt.Sprintf("%s %s (cluster-wide)", p.Verb, r)
	}
	return fmt.Sprintf("%s %s in namespace %s", p.Verb, r, p.Namespace)
}

// Allowed asks the API server whether the current identity holds p.
func (c *Client) Allowed(ctx context.Context, p Permission) (bool, error) {
	review, err := c.API.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx,
		&authv1.SelfSubjectAccessReview{Spec: authv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authv1.ResourceAttributes{
				Verb: p.Verb, Group: p.Group, Resource: p.Resource,
				Subresource: p.Subresource, Namespace: p.Namespace,
			},
		}}, metav1.CreateOptions{})
	if err != nil {
		return false, fmt.Errorf("check permission to %s: %w", p, err)
	}
	return review.Status.Allowed, nil
}

// Missing returns the subset of perms the current identity does not hold.
func (c *Client) Missing(ctx context.Context, perms ...Permission) ([]Permission, error) {
	allowed := make([]bool, len(perms))
	errs := make([]error, len(perms))
	var wg sync.WaitGroup
	for i, p := range perms {
		wg.Go(func() { allowed[i], errs[i] = c.Allowed(ctx, p) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	var missing []Permission
	for i, p := range perms {
		if !allowed[i] {
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// grantTTL is how long a granted permission is remembered. Nothing depends on
// it for safety: the API server checks every request anyway. Refusals are not
// remembered, so a new grant works at once.
const grantTTL = time.Minute

// Require checks permissions for a read, remembering grants for a short time.
// It fails with a structured error naming every missing permission.
func (c *Client) Require(ctx context.Context, perms ...Permission) error {
	now := time.Now()
	var unknown []Permission
	c.grantMu.Lock()
	for _, p := range perms {
		if now.After(c.grants[p]) {
			unknown = append(unknown, p)
		}
	}
	c.grantMu.Unlock()
	if len(unknown) == 0 {
		return nil
	}
	if err := c.RequireFresh(ctx, unknown...); err != nil {
		return err
	}
	c.grantMu.Lock()
	defer c.grantMu.Unlock()
	if c.grants == nil || len(c.grants) > 10_000 {
		c.grants = map[Permission]time.Time{}
	}
	for _, p := range unknown {
		c.grants[p] = now.Add(grantTTL)
	}
	return nil
}

// RequireFresh is Require without memory. Remediation uses it.
func (c *Client) RequireFresh(ctx context.Context, perms ...Permission) error {
	missing, err := c.Missing(ctx, perms...)
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	return Denied(missing...)
}

// Denied is the error for missing permissions.
func Denied(missing ...Permission) *Error {
	names := make([]string, len(missing))
	for i, p := range missing {
		names[i] = p.String()
	}
	return &Error{
		Code:              CodeForbidden,
		Message:           "missing permission to " + strings.Join(names, "; "),
		MissingPermission: missing,
		Hint:              "Ask a cluster administrator to grant this, or narrow the request to a namespace you can read.",
	}
}

// Permissions used by the tools.
func PodsGet(ns string) Permission  { return Permission{Verb: "get", Resource: "pods", Namespace: ns} }
func PodsList(ns string) Permission { return Permission{Verb: "list", Resource: "pods", Namespace: ns} }
func PodLogs(ns string) Permission {
	return Permission{Verb: "get", Resource: "pods", Subresource: "log", Namespace: ns}
}
func PodsDelete(ns string) Permission {
	return Permission{Verb: "delete", Resource: "pods", Namespace: ns}
}
func EventsList(ns string) Permission {
	return Permission{Verb: "list", Resource: "events", Namespace: ns}
}
func NodesGet() Permission { return Permission{Verb: "get", Resource: "nodes"} }
func PVCsGet(ns string) Permission {
	return Permission{Verb: "get", Resource: "persistentvolumeclaims", Namespace: ns}
}
func ReplicaSetsGet(ns string) Permission {
	return Permission{Verb: "get", Group: "apps", Resource: "replicasets", Namespace: ns}
}
func ReplicaSetsList(ns string) Permission {
	return Permission{Verb: "list", Group: "apps", Resource: "replicasets", Namespace: ns}
}
func NodesPatch() Permission { return Permission{Verb: "patch", Resource: "nodes"} }
func PodsEvict(ns string) Permission {
	return Permission{Verb: "create", Resource: "pods", Subresource: "eviction", Namespace: ns}
}
func RevisionsList(kind, ns string) Permission {
	if kind == Deployment {
		return ReplicaSetsList(ns)
	}
	return Permission{Verb: "list", Group: "apps", Resource: "controllerrevisions", Namespace: ns}
}
func NodesList() Permission { return Permission{Verb: "list", Resource: "nodes"} }
func PVCsList(ns string) Permission {
	return Permission{Verb: "list", Resource: "persistentvolumeclaims", Namespace: ns}
}
