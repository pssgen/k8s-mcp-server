package diagnose

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/pssgen/k8s-mcp-server/internal/kube"
)

// working is a service whose whole path is intact.
func working() ServiceInput {
	yes, two := true, 2
	p := *ready(pod(corev1.PodRunning, corev1.ContainerStatus{Name: "app", Ready: true, State: running}))
	p.Labels = map[string]string{"app": "web"}
	p.Spec.Containers[0].Ports = []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}}
	class := "nginx"
	return ServiceInput{Now: now, PodsKnown: true, SlicesKnown: true, PoliciesKnown: true, ClassesKnown: true, DNSReady: &two, Pods: []corev1.Pod{p},
		Service: &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": "web"},
			Ports: []corev1.ServicePort{{Name: "web", Port: 80, TargetPort: intstr.FromString("http")}}}},
		Slices:         []discoveryv1.EndpointSlice{{Endpoints: []discoveryv1.Endpoint{{Conditions: discoveryv1.EndpointConditions{Ready: &yes}}}}},
		IngressClasses: []netv1.IngressClass{{ObjectMeta: metav1.ObjectMeta{Name: "nginx"}}},
		Ingresses: []netv1.Ingress{{ObjectMeta: metav1.ObjectMeta{Name: "front"}, Spec: netv1.IngressSpec{IngressClassName: &class, TLS: []netv1.IngressTLS{{SecretName: "tls"}},
			DefaultBackend: &netv1.IngressBackend{Service: &netv1.IngressServiceBackend{Name: "web", Port: netv1.ServiceBackendPort{Number: 80}}}},
			Status: netv1.IngressStatus{LoadBalancer: netv1.IngressLoadBalancerStatus{Ingress: []netv1.IngressLoadBalancerIngress{{IP: "1.2.3.4"}}}}}},
		Certificates: []Certificate{{Name: "front", SecretName: "tls", Ready: true, NotAfter: now.Add(time.Hour)}},
		Routes:       []Route{{Name: "r"}},
	}
}

func policy(rules ...netv1.NetworkPolicyIngressRule) []netv1.NetworkPolicy {
	return []netv1.NetworkPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "lock"}, Spec: netv1.NetworkPolicySpec{PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress}, Ingress: rules}}}
}

func TestServiceTopCause(t *testing.T) {
	zero := 0
	http, other := intstr.FromString("http"), intstr.FromInt32(9999)
	low, high := intstr.FromInt32(8000), int32(9000)
	tests := []struct {
		name, cause, contains string // an empty cause means no finding
		breakIt               func(*ServiceInput)
	}{
		{"intact", "", "", func(*ServiceInput) {}},
		{"selector typo", CauseSelector, "app=web", func(in *ServiceInput) {
			in.Service.Spec.Selector = map[string]string{"app": "wbe"}
			in.Pods = nil
			w := &kube.Workload{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Kind: kube.Deployment, Desired: 1}
			w.Template.Labels = map[string]string{"app": "web"}
			in.Workloads = []*kube.Workload{w}
		}},
		{"scaled to zero", CauseScaledToZero, "Deployment/web", func(in *ServiceInput) {
			in.Pods = nil
			w := &kube.Workload{ObjectMeta: metav1.ObjectMeta{Name: "web"}, Kind: kube.Deployment}
			w.Template.Labels = map[string]string{"app": "web"}
			in.Workloads = []*kube.Workload{w}
		}},
		{"named port missing", CauseTargetPort, `"grpc"`, func(in *ServiceInput) { in.Service.Spec.Ports[0].TargetPort = intstr.FromString("grpc") }},
		{"port number differs", CausePortMismatch, "8080 (http)", func(in *ServiceInput) { in.Service.Spec.Ports[0].TargetPort = intstr.FromInt32(3000) }},
		{"port defaults to the service port", CausePortMismatch, "port 80", func(in *ServiceInput) { in.Service.Spec.Ports[0].TargetPort = intstr.IntOrString{} }},
		{"pods not ready", CauseCrashLoop, "boom", func(in *ServiceInput) {
			in.Pods[0].Status.Conditions = nil
			in.PodFindings = []Finding{Finding{Cause: CauseCrashLoop, Summary: "boom"}.withScore(85)}
		}},
		{"endpoints missing", CauseNoEndpoints, "0 of 0", func(in *ServiceInput) { in.Slices = nil }},
		{"load balancer pending", CauseLoadBalancer, "no external address", func(in *ServiceInput) { in.Service.Spec.Type = corev1.ServiceTypeLoadBalancer }},
		{"policy denies all", CausePolicyBlocks, "lock", func(in *ServiceInput) { in.Policies = policy() }},
		{"policy allows another port", CausePolicyBlocks, "lock", func(in *ServiceInput) {
			in.Policies = policy(netv1.NetworkPolicyIngressRule{Ports: []netv1.NetworkPolicyPort{{Port: &other}}})
		}},
		{"policy allows the named port", "", "", func(in *ServiceInput) {
			in.Policies = policy(netv1.NetworkPolicyIngressRule{Ports: []netv1.NetworkPolicyPort{{Port: &http}}})
		}},
		{"policy allows a port range", "", "", func(in *ServiceInput) {
			in.Policies = policy(netv1.NetworkPolicyIngressRule{Ports: []netv1.NetworkPolicyPort{{Port: &low, EndPort: &high}}})
		}},
		{"policy limits clients", CausePolicyRestricts, "role=frontend", func(in *ServiceInput) {
			in.Policies = policy(netv1.NetworkPolicyIngressRule{From: []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "frontend"}}}}})
		}},
		{"policy for other pods", "", "", func(in *ServiceInput) {
			in.Policies = policy()
			in.Policies[0].Spec.PodSelector.MatchLabels = map[string]string{"app": "db"}
		}},
		{"egress-only policy", "", "", func(in *ServiceInput) {
			in.Policies = policy()
			in.Policies[0].Spec.PolicyTypes = []netv1.PolicyType{netv1.PolicyTypeEgress}
		}},
		{"dns down", CauseDNSDown, "kube-dns", func(in *ServiceInput) { in.DNSReady = &zero }},
		{"ingress port", CauseBackendPort, "80 (web)", func(in *ServiceInput) { in.Ingresses[0].Spec.DefaultBackend.Service.Port.Number = 81 }},
		{"ingress class", CauseIngressClass, "nginx", func(in *ServiceInput) { *in.Ingresses[0].Spec.IngressClassName = "traefik" }},
		{"ingress without class", CauseIngressClass, "no class", func(in *ServiceInput) { in.Ingresses[0].Spec.IngressClassName = nil }},
		{"ingress not served", CauseIngressPending, "empty", func(in *ServiceInput) { in.Ingresses[0].Status = netv1.IngressStatus{} }},
		{"certificate pending", CauseCertificate, "DNS problem", func(in *ServiceInput) {
			in.Certificates[0].Ready, in.Certificates[0].Message = false, "DNS problem"
		}},
		{"certificate expired", CauseCertExpired, "valid until", func(in *ServiceInput) { in.Certificates[0].NotAfter = now.Add(-time.Hour) }},
		{"route rejected", CauseRoute, "NoMatchingParent", func(in *ServiceInput) { in.Routes[0].Problems = []string{"Accepted=False, NoMatchingParent: x"} }},
		{"external name", "", "", func(in *ServiceInput) {
			in.Service.Spec = corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "x.example.com"}
			in.Ingresses, in.Pods = nil, nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := working()
			tt.breakIt(&in)
			hops, got := Service(in)
			if len(hops) == 0 {
				t.Error("no path")
			}
			if tt.cause == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) == 0 || got[0].Cause != tt.cause {
				t.Fatalf("want %s first, got %+v", tt.cause, got)
			}
			if text := got[0].Object + got[0].Summary + strings.Join(got[0].Evidence, "\n"); !strings.Contains(text, tt.contains) {
				t.Errorf("finding lacks %q: %s", tt.contains, text)
			}
		})
	}
}
