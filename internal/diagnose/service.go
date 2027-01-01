package diagnose

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// Causes found on the way from an entry point to the pods.
const (
	CauseSelector        = "SelectorMatchesNoPods"
	CauseTargetPort      = "TargetPortMissing"
	CausePortMismatch    = "TargetPortMismatch"
	CauseNoReadyPods     = "NoReadyPods"
	CauseNoEndpoints     = "NoEndpoints"
	CauseLoadBalancer    = "LoadBalancerPending"
	CausePolicyBlocks    = "BlockedByNetworkPolicy"
	CausePolicyRestricts = "RestrictedByNetworkPolicy"
	CauseDNSDown         = "ClusterDNSDown"
	CauseBackendMissing  = "BackendServiceMissing"
	CauseBackendPort     = "BackendPortMissing"
	CauseIngressClass    = "IngressClassMissing"
	CauseIngressPending  = "IngressNotServed"
	CauseRoute           = "RouteNotAccepted"
	CauseCertificate     = "CertificateNotReady"
	CauseCertExpired     = "CertificateExpired"
)

// Hop is one step on the way to the pods.
type Hop struct {
	Step   string `json:"step"`
	Object string `json:"object"`
	Status string `json:"status" jsonschema:"ok, warning, broken or unknown"`
	Detail string `json:"detail"`
}

// Certificate is a cert-manager certificate, reduced to what matters here.
type Certificate struct {
	Name, SecretName, Message string
	Ready                     bool
	NotAfter                  time.Time
}

// Route is a Gateway API route that sends traffic to the service.
type Route struct {
	Name     string
	Problems []string
}

// ServiceInput is everything the service rules look at. The Known fields
// tell an empty list from one that could not be read.
type ServiceInput struct {
	Now       time.Time
	Service   *corev1.Service
	Pods      []corev1.Pod // matching the selector
	PodsKnown bool
	// PodFindings explains one pod that is not ready.
	PodFindings []Finding
	Workloads   []*kube.Workload // in the namespace, to explain empty selectors

	Slices        []discoveryv1.EndpointSlice
	SlicesKnown   bool
	Policies      []netv1.NetworkPolicy
	PoliciesKnown bool

	Ingresses      []netv1.Ingress // that use the service
	IngressClasses []netv1.IngressClass
	ClassesKnown   bool
	Routes         []Route
	Certificates   []Certificate

	// DNSReady counts ready cluster DNS pods; nil if unknown.
	DNSReady *int
}

type trace struct {
	hops     []Hop
	findings []Finding
}

func (t *trace) hop(step, object, status, detail string) {
	t.hops = append(t.hops, Hop{step, object, status, detail})
}

func (t *trace) find(score int, f Finding) { t.findings = append(t.findings, f.withScore(score)) }

// Service follows traffic to a service's pods. It returns every step, and
// findings with the most likely root cause first.
func Service(in ServiceInput) ([]Hop, []Finding) {
	t := &trace{}
	for i := range in.Ingresses {
		t.ingress(in, &in.Ingresses[i])
	}
	for _, r := range in.Routes {
		if len(r.Problems) == 0 {
			t.hop("route", "HTTPRoute/"+r.Name, "ok", "accepted by its gateway")
			continue
		}
		t.hop("route", "HTTPRoute/"+r.Name, "broken", strings.Join(r.Problems, "; "))
		t.find(92, Finding{Cause: CauseRoute, Object: "HTTPRoute/" + r.Name, Summary: "The gateway does not accept or cannot resolve this route.", Evidence: r.Problems,
			SuggestedFix: "Correct the route as the reason says: usually the gateway name, the listener's allowed routes, or the backend reference."})
	}
	if in.DNSReady != nil {
		if *in.DNSReady == 0 {
			t.hop("dns", "cluster DNS", "broken", "no DNS pod is ready, so service names do not resolve")
			t.find(97, Finding{Cause: CauseDNSDown, Object: "cluster DNS", Summary: "No cluster DNS pod is ready, so names of services do not resolve anywhere in the cluster.",
				Evidence: []string{"0 ready pods with label k8s-app=kube-dns in kube-system"}, SuggestedFix: "Run diagnose_workload on the DNS deployment in kube-system, usually coredns."})
		} else {
			t.hop("dns", "cluster DNS", "ok", fmt.Sprintf("%d ready pods", *in.DNSReady))
		}
	}
	t.service(in)
	rank(t.findings)
	return t.hops, t.findings
}

func (t *trace) ingress(in ServiceInput, ing *netv1.Ingress) {
	object := "Ingress/" + ing.Name
	broken := len(t.findings)
	for _, b := range Backends(ing) {
		if b.Name != in.Service.Name {
			continue
		}
		ok := slices.ContainsFunc(in.Service.Spec.Ports, func(p corev1.ServicePort) bool {
			return b.Port.Name != "" && p.Name == b.Port.Name || b.Port.Number != 0 && p.Port == b.Port.Number
		})
		if !ok {
			want := b.Port.Name
			if want == "" {
				want = fmt.Sprint(b.Port.Number)
			}
			t.find(94, Finding{Cause: CauseBackendPort, Object: object, Summary: fmt.Sprintf("The ingress sends traffic to port %s, which service %s does not have.", want, in.Service.Name),
				Evidence: []string{"service ports: " + servicePorts(in.Service)}, SuggestedFix: "Use one of the service's ports in the ingress backend."})
			break
		}
	}
	class := ""
	if ing.Spec.IngressClassName != nil {
		class = *ing.Spec.IngressClassName
	}
	old := ing.Annotations["kubernetes.io/ingress.class"]
	if in.ClassesKnown && old == "" {
		var names []string
		hasDefault := false
		for _, c := range in.IngressClasses {
			names = append(names, c.Name)
			hasDefault = hasDefault || c.Annotations[netv1.AnnotationIsDefaultIngressClass] == "true"
		}
		f := Finding{Cause: CauseIngressClass, Object: object, Evidence: []string{"ingress classes in the cluster: " + orNone(names)},
			SuggestedFix: "Set ingressClassName to an existing class, or install the ingress controller that provides it."}
		if class != "" && !slices.Contains(names, class) {
			f.Summary = fmt.Sprintf("The ingress uses class %q, which does not exist, so no controller serves it.", class)
			t.find(95, f)
		} else if class == "" && !hasDefault {
			f.Summary = "The ingress names no class and the cluster has no default one, so it is probably not served."
			t.find(82, f)
		}
	}
	if len(t.findings) == broken && len(ing.Status.LoadBalancer.Ingress) == 0 && in.Now.Sub(ing.CreationTimestamp.Time) > 2*time.Minute {
		t.find(60, Finding{Cause: CauseIngressPending, Object: object, Summary: "No ingress controller has given this ingress an address.", Evidence: []string{"status.loadBalancer is empty"},
			SuggestedFix: "Check that the controller for its class is running. Some controllers never report an address; then this is harmless."})
	}
	for _, tls := range ing.Spec.TLS {
		for _, c := range in.Certificates {
			if c.SecretName != tls.SecretName || tls.SecretName == "" {
				continue
			}
			t.certificate(in.Now, c)
		}
	}
	if n := len(t.findings) - broken; n > 0 {
		t.hop("ingress", object, "broken", t.findings[broken].Summary)
		return
	}
	t.hop("ingress", object, "ok", fmt.Sprintf("class %s, hosts %s", orText(class+old, "default"), orNone(hosts(ing))))
}

func (t *trace) certificate(now time.Time, c Certificate) {
	object := "Certificate/" + c.Name
	switch {
	case !c.NotAfter.IsZero() && now.After(c.NotAfter):
		t.find(95, Finding{Cause: CauseCertExpired, Object: object, Summary: "The TLS certificate has expired.", Evidence: []string{"valid until " + c.NotAfter.UTC().Format(time.RFC3339), c.Message},
			SuggestedFix: "Find out why cert-manager did not renew it: inspect_events on the Certificate and its CertificateRequest."})
	case !c.Ready:
		t.find(88, Finding{Cause: CauseCertificate, Object: object, Summary: "The TLS certificate has not been issued.", Evidence: []string{orText(c.Message, "condition Ready is not True")},
			SuggestedFix: "Check the issuer, and for ACME that the domain points here and the challenge is reachable."})
	}
}

// Backends returns every service an ingress refers to.
func Backends(ing *netv1.Ingress) []netv1.IngressServiceBackend {
	var out []netv1.IngressServiceBackend
	add := func(b *netv1.IngressBackend) {
		if b != nil && b.Service != nil && !slices.Contains(out, *b.Service) {
			out = append(out, *b.Service)
		}
	}
	add(ing.Spec.DefaultBackend)
	for _, r := range ing.Spec.Rules {
		if r.HTTP != nil {
			for i := range r.HTTP.Paths {
				add(&r.HTTP.Paths[i].Backend)
			}
		}
	}
	return out
}

func hosts(ing *netv1.Ingress) []string {
	var out []string
	for _, r := range ing.Spec.Rules {
		if r.Host != "" {
			out = append(out, r.Host)
		}
	}
	return out
}

func (t *trace) service(in ServiceInput) {
	s := in.Service
	object := "Service/" + s.Name
	if s.Spec.Type == corev1.ServiceTypeExternalName {
		t.hop("service", object, "ok", "points to external name "+s.Spec.ExternalName+", which this server cannot check")
		return
	}
	detail := fmt.Sprintf("%s, ports %s", s.Spec.Type, servicePorts(s))
	if s.Spec.Type == corev1.ServiceTypeLoadBalancer && len(s.Status.LoadBalancer.Ingress) == 0 && in.Now.Sub(s.CreationTimestamp.Time) > 2*time.Minute {
		t.hop("service", object, "broken", "no external address assigned")
		t.find(86, Finding{Cause: CauseLoadBalancer, Object: object, Summary: "The load balancer has no external address yet, so nothing outside the cluster can reach it.", Evidence: []string{detail},
			SuggestedFix: "Use inspect_events on the service. Clusters without a cloud provider need a load balancer implementation such as MetalLB."})
	} else {
		t.hop("service", object, "ok", detail)
	}
	if len(s.Spec.Selector) == 0 {
		t.endpoints(in, "the service has no selector, so its endpoints are managed by hand")
		return
	}
	if !in.PodsKnown {
		t.hop("pods", "", "unknown", "pods could not be read")
		t.endpoints(in, "")
		return
	}
	selector := labels.SelectorFromSet(s.Spec.Selector)
	if len(in.Pods) == 0 {
		t.noPods(in, selector)
		return
	}
	t.ports(in)
	ready := 0
	for i := range in.Pods {
		if Healthy(&in.Pods[i]) {
			ready++
		}
	}
	detail = fmt.Sprintf("%d of %d pods matching %s are ready", ready, len(in.Pods), selector)
	switch {
	case ready == 0:
		t.hop("pods", selector.String(), "broken", detail)
		t.find(80, Finding{Cause: CauseNoReadyPods, Object: object, Summary: "None of the service's pods is ready, so it has nowhere to send traffic.", Evidence: []string{detail},
			SuggestedFix: "Fix the pods; the findings about them say why they are not ready."})
	case ready < len(in.Pods):
		t.hop("pods", selector.String(), "warning", detail)
	default:
		t.hop("pods", selector.String(), "ok", detail)
	}
	t.findings = append(t.findings, in.PodFindings...)
	if ready > 0 {
		t.endpoints(in, "pods are ready, but the endpoints do not list them")
	}
	t.policies(in)
}

func (t *trace) noPods(in ServiceInput, selector labels.Selector) {
	object := "Service/" + in.Service.Name
	f := Finding{Cause: CauseSelector, Object: object, Summary: "The service's selector matches no pod.", Evidence: []string{"selector: " + selector.String()},
		SuggestedFix: "Make the selector match the labels of the pods it should reach."}
	for _, w := range in.Workloads {
		if selector.Matches(labels.Set(w.Template.Labels)) {
			name := w.Kind + "/" + w.Name
			t.hop("pods", selector.String(), "broken", "the matching workload "+name+" has no pods")
			if w.Desired == 0 {
				t.find(96, Finding{Cause: CauseScaledToZero, Object: name, Summary: "The workload behind the service is scaled to zero.", Evidence: []string{name + " wants 0 replicas"}, SuggestedFix: "Scale it up if it should be running."})
			} else {
				t.find(92, Finding{Cause: CauseNoReadyPods, Object: name, Summary: "The workload behind the service has no pods although it should.", Evidence: []string{fmt.Sprintf("%s wants %d pods", name, w.Desired)},
					SuggestedFix: "Use diagnose_workload on it; usually quota or admission prevents pod creation."})
			}
			return
		}
	}
	// Name the workloads that look like the intended ones.
	for _, w := range in.Workloads {
		close := w.Name == in.Service.Name
		for k := range in.Service.Spec.Selector {
			_, has := w.Template.Labels[k]
			close = close || has && (strings.Contains(w.Name, in.Service.Name) || strings.Contains(in.Service.Name, w.Name))
		}
		if close && len(f.Evidence) < 4 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("similar workload %s/%s has pod labels %s", w.Kind, w.Name, labels.Set(w.Template.Labels)))
		}
	}
	t.hop("pods", selector.String(), "broken", "no pod matches the selector")
	t.find(96, f)
}

// ports checks that the service's target ports exist on the pods.
func (t *trace) ports(in ServiceInput) {
	for _, p := range in.Service.Spec.Ports {
		var declared []string
		found := false
		for i := range in.Pods {
			for _, cp := range containerPorts(&in.Pods[i]) {
				text := fmt.Sprint(cp.ContainerPort)
				if cp.Name != "" {
					text += " (" + cp.Name + ")"
				}
				if !slices.Contains(declared, text) {
					declared = append(declared, text)
				}
				found = found || portMatches(targetPort(p), cp)
			}
		}
		target := targetPort(p)
		ev := []string{fmt.Sprintf("service port %d goes to target port %s", p.Port, target.String()), "ports the containers declare: " + orNone(declared)}
		object := "Service/" + in.Service.Name
		switch {
		case found:
			t.hop("port", fmt.Sprint(p.Port), "ok", "goes to container port "+target.String())
		case target.Type == intstr.String:
			t.hop("port", fmt.Sprint(p.Port), "broken", fmt.Sprintf("no container has a port named %q", target.StrVal))
			t.find(96, Finding{Cause: CauseTargetPort, Object: object, Summary: fmt.Sprintf("The service targets a port named %q, which no container declares.", target.StrVal), Evidence: ev,
				SuggestedFix: "Name the container's port to match, or use its number as targetPort."})
		case len(declared) > 0:
			t.hop("port", fmt.Sprint(p.Port), "warning", fmt.Sprintf("containers declare other ports than %s", target.String()))
			t.find(70, Finding{Cause: CausePortMismatch, Object: object, Summary: fmt.Sprintf("The service targets port %s, but the containers declare others. Connections are refused unless something listens there undeclared.", target.String()), Evidence: ev,
				SuggestedFix: "Set targetPort to the port the application listens on."})
		default:
			t.hop("port", fmt.Sprint(p.Port), "unknown", fmt.Sprintf("goes to port %s; the containers declare no ports to compare with", target.String()))
		}
	}
}

func containerPorts(p *corev1.Pod) []corev1.ContainerPort {
	var out []corev1.ContainerPort
	for _, c := range append(slices.Clone(p.Spec.Containers), p.Spec.InitContainers...) {
		out = append(out, c.Ports...)
	}
	return out
}

func targetPort(p corev1.ServicePort) intstr.IntOrString {
	if p.TargetPort.Type == intstr.Int && p.TargetPort.IntVal == 0 {
		return intstr.FromInt32(p.Port)
	}
	return p.TargetPort
}

func portMatches(want intstr.IntOrString, p corev1.ContainerPort) bool {
	if want.Type == intstr.String {
		return p.Name == want.StrVal
	}
	return p.ContainerPort == want.IntVal
}

func (t *trace) endpoints(in ServiceInput, whyEmpty string) {
	if !in.SlicesKnown {
		t.hop("endpoints", in.Service.Name, "unknown", "endpoints could not be read")
		return
	}
	ready, total := 0, 0
	for _, s := range in.Slices {
		for _, e := range s.Endpoints {
			total++
			if e.Conditions.Ready == nil || *e.Conditions.Ready {
				ready++
			}
		}
	}
	detail := fmt.Sprintf("%d of %d endpoints are ready", ready, total)
	if ready > 0 {
		t.hop("endpoints", in.Service.Name, "ok", detail)
		return
	}
	t.hop("endpoints", in.Service.Name, "broken", detail)
	t.find(84, Finding{Cause: CauseNoEndpoints, Object: "Service/" + in.Service.Name, Summary: "The service has no ready endpoints, so connections to it fail.", Evidence: withMsg([]string{detail}, "note", whyEmpty),
		SuggestedFix: "Check the EndpointSlices with list_resources. If pods only just became ready, check again shortly."})
}

// policies works out whether NetworkPolicies let traffic reach the pods.
func (t *trace) policies(in ServiceInput) {
	if !in.PoliciesKnown {
		t.hop("network policy", "", "unknown", "network policies could not be read")
		return
	}
	pod := &in.Pods[0]
	var names []string
	var rules []netv1.NetworkPolicyIngressRule
	for _, p := range in.Policies {
		sel, err := metav1.LabelSelectorAsSelector(&p.Spec.PodSelector)
		if err != nil || !sel.Matches(labels.Set(pod.Labels)) || len(p.Spec.PolicyTypes) > 0 && !slices.Contains(p.Spec.PolicyTypes, netv1.PolicyTypeIngress) {
			continue
		}
		names = append(names, p.Name)
		rules = append(rules, p.Spec.Ingress...)
	}
	if len(names) == 0 {
		t.hop("network policy", "", "ok", "no policy restricts traffic to these pods")
		return
	}
	object := "NetworkPolicy/" + strings.Join(names, ",")
	for _, sp := range in.Service.Spec.Ports {
		var from []string
		allowed, open := false, false
		for _, r := range rules {
			if !ruleCoversPort(r, sp, pod) {
				continue
			}
			allowed = true
			open = open || len(r.From) == 0
			for _, peer := range r.From {
				if text := describePeer(peer); !slices.Contains(from, text) {
					from = append(from, text)
				}
			}
		}
		target := targetPort(sp)
		switch {
		case !allowed:
			t.hop("network policy", object, "broken", fmt.Sprintf("no rule allows traffic to port %s", target.String()))
			t.find(91, Finding{Cause: CausePolicyBlocks, Object: object, Summary: fmt.Sprintf("Network policies select these pods, and none allows traffic to port %s.", target.String()),
				Evidence: []string{"policies: " + strings.Join(names, ", ")}, SuggestedFix: "Add an ingress rule for this port and its clients. Policies only take effect if the cluster's network plugin enforces them."})
		case !open:
			t.hop("network policy", object, "warning", "allows traffic only from "+strings.Join(from, "; "))
			t.find(40, Finding{Cause: CausePolicyRestricts, Object: object, Summary: fmt.Sprintf("Only some clients may reach port %s.", target.String()), Evidence: []string{"allowed: " + strings.Join(from, "; ")},
				SuggestedFix: "If the failing client, including the ingress controller, is not among them, add it to the policy."})
		default:
			t.hop("network policy", object, "ok", fmt.Sprintf("allows traffic to port %s from anywhere", target.String()))
		}
	}
}

func ruleCoversPort(r netv1.NetworkPolicyIngressRule, sp corev1.ServicePort, pod *corev1.Pod) bool {
	if len(r.Ports) == 0 {
		return true
	}
	// Policies apply to the container's port, so names must be resolved.
	target := targetPort(sp)
	number, name := target.IntVal, target.StrVal
	for _, cp := range containerPorts(pod) {
		if portMatches(target, cp) {
			number, name = cp.ContainerPort, cp.Name
		}
	}
	protocol := sp.Protocol
	if protocol == "" {
		protocol = corev1.ProtocolTCP
	}
	return slices.ContainsFunc(r.Ports, func(p netv1.NetworkPolicyPort) bool {
		want := corev1.ProtocolTCP
		if p.Protocol != nil {
			want = *p.Protocol
		}
		if want != protocol {
			return false
		}
		switch {
		case p.Port == nil:
			return true
		case p.Port.Type == intstr.String:
			return name != "" && p.Port.StrVal == name
		case p.EndPort != nil:
			return number >= p.Port.IntVal && number <= *p.EndPort
		}
		return number == p.Port.IntVal
	})
}

func describePeer(p netv1.NetworkPolicyPeer) string {
	if p.IPBlock != nil {
		return "addresses in " + p.IPBlock.CIDR
	}
	pods, where := "all pods", "this namespace"
	if p.PodSelector != nil && len(p.PodSelector.MatchLabels)+len(p.PodSelector.MatchExpressions) > 0 {
		pods = "pods with " + metav1.FormatLabelSelector(p.PodSelector)
	}
	if p.NamespaceSelector != nil {
		where = "any namespace"
		if len(p.NamespaceSelector.MatchLabels)+len(p.NamespaceSelector.MatchExpressions) > 0 {
			where = "namespaces with " + metav1.FormatLabelSelector(p.NamespaceSelector)
		}
	}
	return pods + " in " + where
}

func servicePorts(s *corev1.Service) string {
	var out []string
	for _, p := range s.Spec.Ports {
		text := fmt.Sprint(p.Port)
		if p.Name != "" {
			text += " (" + p.Name + ")"
		}
		out = append(out, text)
	}
	return orNone(out)
}

func orNone(s []string) string { return orText(strings.Join(s, ", "), "none") }

func orText(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// MissingBackend is the finding for an ingress whose service is absent.
func MissingBackend(ingress, service string, existing map[string]bool) (Hop, Finding) {
	return Hop{"service", "Service/" + service, "broken", "does not exist"},
		Finding{Cause: CauseBackendMissing, Object: "Ingress/" + ingress, Summary: fmt.Sprintf("The ingress sends traffic to service %q, which does not exist in this namespace.", service),
			Evidence: []string{"services here: " + orNone(slices.Sorted(maps.Keys(existing)))}, SuggestedFix: "Correct the backend's service name, or create the service."}.withScore(97)
}

// Merge ranks findings from several traces together, without duplicates.
func Merge(all ...[]Finding) []Finding {
	out := []Finding{}
	for _, fs := range all {
		for _, f := range fs {
			if !slices.ContainsFunc(out, func(o Finding) bool {
				return o.Cause == f.Cause && o.Object == f.Object && o.Container == f.Container && o.Summary == f.Summary
			}) {
				out = append(out, f)
			}
		}
	}
	rank(out)
	return out
}
