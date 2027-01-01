package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/pssgen/k8s-mcp-server/internal/diagnose"
	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

type diagnoseServiceInput struct {
	ClusterArg
	Kind      string `json:"kind,omitempty" jsonschema:"Service (default) or Ingress"`
	Namespace string `json:"namespace,omitempty" jsonschema:"namespace; defaults to the kubeconfig's namespace"`
	Name      string `json:"name" jsonschema:"name of the service or ingress"`
}

type diagnoseServiceOutput struct {
	Notice    string             `json:"notice"`
	Kind      string             `json:"kind"`
	Namespace string             `json:"namespace"`
	Name      string             `json:"name"`
	Verdict   string             `json:"verdict"`
	Path      []diagnose.Hop     `json:"path" jsonschema:"every step from the entry point to the pods"`
	Findings  []diagnose.Finding `json:"findings" jsonschema:"probable causes, root cause first"`
	Gaps      gaps               `json:"gaps,omitempty" jsonschema:"data that could not be read and may hide a cause"`
}

// maxBackends bounds how many services of one ingress are traced.
const maxBackends = 5

func netPermission(verb, resource, ns string) kube.Permission {
	return kube.Permission{Verb: verb, Group: "networking.k8s.io", Resource: resource, Namespace: ns}
}

func servicesPermission(verb, ns string) kube.Permission {
	return kube.Permission{Verb: verb, Resource: "services", Namespace: ns}
}

func (t *tools) diagnoseService(ctx context.Context, in diagnoseServiceInput) (diagnoseServiceOutput, error) {
	ns := t.namespace(in.Namespace)
	out := diagnoseServiceOutput{Notice: untrusted, Namespace: ns, Name: in.Name, Path: []diagnose.Hop{}, Findings: []diagnose.Finding{}}
	if in.Name == "" {
		return out, kube.NewError(kube.CodeInvalidInput, "name is required", "list_resources with kind=services shows the names.")
	}
	api := t.client.API
	switch strings.ToLower(in.Kind) {
	case "", "service", "services", "svc":
		out.Kind = "Service"
		if err := t.client.Require(ctx, servicesPermission("get", ns)); err != nil {
			return out, err
		}
		svc, err := api.CoreV1().Services(ns).Get(ctx, in.Name, metav1.GetOptions{})
		if err != nil {
			return out, err
		}
		var data, entry diagnose.ServiceInput
		var routes []diagnose.Route
		b := t.batch()
		b.run(func(g *gaps) { data = t.collectService(ctx, svc, g) })
		b.run(func(g *gaps) {
			g.try("ingresses", netPermission("list", "ingresses", ns), func() error {
				l, err := api.NetworkingV1().Ingresses(ns).List(ctx, metav1.ListOptions{})
				if err != nil {
					return err
				}
				for i := range l.Items {
					if slices.ContainsFunc(diagnose.Backends(&l.Items[i]), func(b netv1.IngressServiceBackend) bool { return b.Name == svc.Name }) {
						entry.Ingresses = append(entry.Ingresses, l.Items[i])
					}
				}
				return nil
			})
			t.collectIngressContext(ctx, ns, &entry, g)
		})
		b.run(func(g *gaps) { routes = t.routes(ctx, ns, svc.Name, g) })
		b.wait(&out.Gaps)
		data.Routes = routes
		data.Ingresses, data.IngressClasses, data.ClassesKnown, data.Certificates = entry.Ingresses, entry.IngressClasses, entry.ClassesKnown, entry.Certificates
		out.Path, out.Findings = diagnose.Service(data)
	case "ingress", "ingresses", "ing":
		out.Kind = "Ingress"
		if err := t.client.Require(ctx, netPermission("get", "ingresses", ns), servicesPermission("list", ns)); err != nil {
			return out, err
		}
		ing, err := api.NetworkingV1().Ingresses(ns).Get(ctx, in.Name, metav1.GetOptions{})
		if err != nil {
			return out, err
		}
		services, err := api.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return out, err
		}
		byName := map[string]*corev1.Service{}
		names := map[string]bool{}
		for i := range services.Items {
			byName[services.Items[i].Name], names[services.Items[i].Name] = &services.Items[i], true
		}
		shared := diagnose.ServiceInput{Ingresses: []netv1.Ingress{*ing}}
		t.collectIngressContext(ctx, ns, &shared, &out.Gaps)
		var seen []string
		for _, b := range diagnose.Backends(ing) {
			if slices.Contains(seen, b.Name) {
				continue
			}
			if seen = append(seen, b.Name); len(seen) > maxBackends {
				out.Gaps = append(out.Gaps, fmt.Sprintf("only the first %d backend services were traced", maxBackends))
				break
			}
			var hops []diagnose.Hop
			var findings []diagnose.Finding
			if svc := byName[b.Name]; svc == nil {
				hop, f := diagnose.MissingBackend(ing.Name, b.Name, names)
				hops, findings = []diagnose.Hop{hop}, []diagnose.Finding{f}
			} else {
				data := t.collectService(ctx, svc, &out.Gaps)
				data.Ingresses, data.IngressClasses, data.ClassesKnown, data.Certificates = shared.Ingresses, shared.IngressClasses, shared.ClassesKnown, shared.Certificates
				hops, findings = diagnose.Service(data)
			}
			for _, h := range hops {
				if !slices.Contains(out.Path, h) {
					out.Path = append(out.Path, h)
				}
			}
			out.Findings = append(out.Findings, findings...)
		}
		if len(seen) == 0 {
			out.Gaps = append(out.Gaps, "the ingress has no service backends to trace")
		}
	default:
		return out, kube.NewError(kube.CodeInvalidInput, fmt.Sprintf("cannot trace a %q", in.Kind), "Use Service or Ingress. For a pod use diagnose_pod_failure, for a workload diagnose_workload.")
	}
	out.Findings = redactFindings(diagnose.Merge(out.Findings))
	slices.Sort(out.Gaps)
	out.Gaps = slices.Compact(out.Gaps)
	for i := range out.Path {
		out.Path[i].Detail = kube.Redact(out.Path[i].Detail)
	}
	out.Verdict = "The path from entry point to pods looks intact. This checks configuration and readiness, not live connections."
	if len(out.Gaps) > 0 {
		out.Verdict = "No fault found, but parts of the path could not be checked; see gaps."
	}
	if len(out.Findings) > 0 {
		f := out.Findings[0]
		out.Verdict = fmt.Sprintf("%s (%s confidence): %s", f.Cause, f.Confidence, f.Summary)
	}
	return out, nil
}

// collectService gathers everything from the service down to the pods.
func (t *tools) collectService(ctx context.Context, svc *corev1.Service, g *gaps) diagnose.ServiceInput {
	api, ns := t.client.API, svc.Namespace
	in := diagnose.ServiceInput{Now: time.Now(), Service: svc}
	b := t.batch()
	b.try("cluster DNS", kube.PodsList(metav1.NamespaceSystem), func() error {
		pods, _, err := t.client.ListPods(ctx, metav1.NamespaceSystem, metav1.ListOptions{LabelSelector: "k8s-app=kube-dns"})
		if err != nil || len(pods) == 0 { // some clusters run DNS elsewhere
			return err
		}
		ready := 0
		for i := range pods {
			if diagnose.Healthy(&pods[i]) {
				ready++
			}
		}
		in.DNSReady = &ready
		return nil
	})
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		b.wait(g)
		return in
	}
	b.try("endpoints", kube.Permission{Verb: "list", Group: "discovery.k8s.io", Resource: "endpointslices", Namespace: ns}, func() error {
		l, err := api.DiscoveryV1().EndpointSlices(ns).List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + svc.Name})
		if err == nil {
			in.Slices, in.SlicesKnown = l.Items, true
		}
		return err
	})
	if len(svc.Spec.Selector) == 0 {
		b.wait(g)
		return in
	}
	b.run(func(g *gaps) {
		g.try("pods", kube.PodsList(ns), func() error {
			pods, _, err := t.client.ListPods(ctx, ns, metav1.ListOptions{LabelSelector: labels.SelectorFromSet(svc.Spec.Selector).String()})
			if err != nil {
				return err
			}
			// Finished and terminating pods never receive traffic.
			in.Pods = slices.DeleteFunc(pods, func(p corev1.Pod) bool {
				return p.DeletionTimestamp != nil || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
			})
			in.PodsKnown = true
			for _, group := range t.diagnoseGroups(ctx, in.Pods, g) {
				for _, f := range group.Findings {
					f.Object, f.AffectedPods, f.ExamplePod = "Pod/"+group.Example, group.Count, group.Example
					in.PodFindings = append(in.PodFindings, f)
				}
			}
			return nil
		})
		if in.PodsKnown && len(in.Pods) == 0 {
			for _, kind := range []string{kube.Deployment, kube.StatefulSet, kube.DaemonSet} {
				g.try(strings.ToLower(kind)+"s", kube.WorkloadPermission("list", kind, "", ns), func() error {
					ws, err := t.client.ListWorkloads(ctx, kind, ns)
					in.Workloads = append(in.Workloads, ws...)
					return err
				})
			}
		}
	})
	b.try("network policies", netPermission("list", "networkpolicies", ns), func() error {
		l, err := api.NetworkingV1().NetworkPolicies(ns).List(ctx, metav1.ListOptions{})
		if err == nil {
			in.Policies, in.PoliciesKnown = l.Items, true
		}
		return err
	})
	b.wait(g)
	return in
}

// collectIngressContext adds what is needed to judge in.Ingresses.
func (t *tools) collectIngressContext(ctx context.Context, ns string, in *diagnose.ServiceInput, g *gaps) {
	if len(in.Ingresses) == 0 {
		return
	}
	g.try("ingress classes", netPermission("list", "ingressclasses", ""), func() error {
		l, err := t.client.API.NetworkingV1().IngressClasses().List(ctx, metav1.ListOptions{})
		if err == nil {
			in.IngressClasses, in.ClassesKnown = l.Items, true
		}
		return err
	})
	if !slices.ContainsFunc(in.Ingresses, func(i netv1.Ingress) bool { return len(i.Spec.TLS) > 0 }) {
		return
	}
	for _, u := range t.customObjects(ctx, "certificates.cert-manager.io", ns, g) {
		c := diagnose.Certificate{Name: u.GetName()}
		c.SecretName, _, _ = unstructured.NestedString(u.Object, "spec", "secretName")
		if s, _, _ := unstructured.NestedString(u.Object, "status", "notAfter"); s != "" {
			c.NotAfter, _ = time.Parse(time.RFC3339, s)
		}
		for _, x := range conditions(u.Object, "status", "conditions") {
			if x.Type == "Ready" {
				c.Ready, c.Message = x.Status == "True", x.Message
			}
		}
		in.Certificates = append(in.Certificates, c)
	}
}

// routes returns the Gateway API routes that send traffic to a service.
func (t *tools) routes(ctx context.Context, ns, service string, g *gaps) []diagnose.Route {
	var out []diagnose.Route
	for _, u := range t.customObjects(ctx, "httproutes.gateway.networking.k8s.io", ns, g) {
		uses := false
		rules, _, _ := unstructured.NestedSlice(u.Object, "spec", "rules")
		for _, r := range rules {
			r, _ := r.(map[string]any)
			refs, _, _ := unstructured.NestedSlice(r, "backendRefs")
			for _, b := range refs {
				b, _ := b.(map[string]any)
				kind, _ := b["kind"].(string)
				uses = uses || b["name"] == service && (kind == "" || kind == "Service")
			}
		}
		if !uses {
			continue
		}
		route := diagnose.Route{Name: u.GetName()}
		parents, _, _ := unstructured.NestedSlice(u.Object, "status", "parents")
		if len(parents) == 0 {
			route.Problems = append(route.Problems, "no gateway has picked up this route")
		}
		for _, p := range parents {
			p, _ := p.(map[string]any)
			for _, c := range conditions(p, "conditions") {
				if (c.Type == "Accepted" || c.Type == "ResolvedRefs") && c.Status == "False" {
					route.Problems = append(route.Problems, fmt.Sprintf("%s=False, %s: %s", c.Type, c.Reason, c.Message))
				}
			}
		}
		out = append(out, route)
	}
	return out
}

// customObjects lists objects of a type that the cluster may not have.
func (t *tools) customObjects(ctx context.Context, kind, ns string, g *gaps) []unstructured.Unstructured {
	if t.client.Mapper == nil {
		return nil
	}
	r, err := t.client.Resolve(kind)
	if err != nil {
		if kube.WrapError(err).Code != kube.CodeInvalidInput { // not merely absent
			*g = append(*g, kind+" unavailable: "+kube.WrapError(err).Message)
		}
		return nil
	}
	var out []unstructured.Unstructured
	g.try(kind, r.Permission("list", ns), func() error {
		l, err := t.client.Dynamic.Resource(r.GroupVersionResource).Namespace(ns).List(ctx, metav1.ListOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err == nil {
			out = l.Items
		}
		return err
	})
	return out
}

func conditions(obj map[string]any, path ...string) []kube.Condition {
	list, _, _ := unstructured.NestedSlice(obj, path...)
	var out []kube.Condition
	for _, x := range list {
		x, _ := x.(map[string]any)
		text := func(k string) string { s, _ := x[k].(string); return s }
		out = append(out, kube.Condition{Type: text("type"), Status: text("status"), Reason: text("reason"), Message: text("message")})
	}
	return out
}
