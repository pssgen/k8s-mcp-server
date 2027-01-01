# k8s-mcp-server

An [MCP](https://modelcontextprotocol.io) server that lets AI agents inspect and diagnose a Kubernetes cluster. It is one Go binary built on client-go, and it is read-only unless you unlock specific namespaces.

- **Diagnosis, not just data.** `diagnose_pod_failure` combines status, events, logs, volumes, node and owner into ranked causes with evidence and a suggested fix.
- **RBAC-aware.** Every call checks access first. A denial names the exact missing verb and resource, and optional data that cannot be read is listed under `gaps`.
- **Controlled remediation.** Changes are off by default, limited to named namespaces, and need a preview followed by a confirmation.

## Tools

| Tool | What it does |
| --- | --- |
| `list_pods` | Pods with status, readiness, restarts and owner; `problems_only` filters to unhealthy ones |
| `inspect_node` | Conditions, taints, capacity against requests, unhealthy pods, events |
| `get_pod_logs` | The last lines of a container's log, including the previous run |
| `describe_deployment` | Rollout state, containers, revisions, unhealthy pods, events |
| `inspect_events` | Recent events, newest first |
| `diagnose_pod_failure` | Ranked causes for a failing pod |
| `check_permissions` | Which tools the current identity can use, and what is missing |
| `restart_deployment`, `scale_deployment`, `delete_pod` | Only with `--enable-remediation` |

The diagnosis recognizes crash loops, OOM kills, image pull errors, unschedulable pods (including GPU shortages), missing ConfigMaps or Secrets, failing probes, unbound volumes, mount failures, start errors, sandbox failures, evictions and unready nodes.

## Quick start

Requires Go 1.27 or later.

```sh
go build -o bin/ .
claude mcp add kubernetes -- /absolute/path/to/bin/k8s-mcp-server --context my-context
```

On Windows the file is `k8s-mcp-server.exe`. For other MCP clients:

```json
{
  "mcpServers": {
    "kubernetes": {
      "command": "/absolute/path/to/bin/k8s-mcp-server",
      "args": ["--context", "my-context"]
    }
  }
}
```

Then ask, for example: "Which pods in `shop` are unhealthy, and why?"

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--kubeconfig` | `$KUBECONFIG`, `~/.kube/config`, then in-cluster | Kubeconfig path |
| `--context` | current context | Context to use; one cluster per process |
| `--request-timeout` | `30s` | Time limit for one tool call |
| `--enable-remediation` | off | Register the tools that change the cluster |
| `--remediation-namespaces` | none | Comma-separated allowlist, required with the flag above |
| `--max-replicas` | `50` | Highest count `scale_deployment` may scale up to |
| `--version` | | Print the version |

## Use a dedicated identity

The server can do whatever its kubeconfig allows, so avoid your admin credentials. This creates a service account that can read what the tools need, and no Secrets:

```sh
kubectl apply -f deploy/rbac-readonly.yaml
kubectl create token k8s-mcp-server -n k8s-mcp --duration=8h
```

Put the token in a separate kubeconfig and pass it with `--kubeconfig`. To allow remediation in one namespace, also run:

```sh
kubectl apply -n shop -f deploy/rbac-remediation.yaml
```

## Remediation

```sh
k8s-mcp-server --enable-remediation --remediation-namespaces=shop,staging
```

1. The first call does a server-side dry run and returns a preview with a `confirmation_token`. Nothing changes.
2. The second call, with the same arguments and the token, applies the change.

A token works once, for two minutes, for that exact change. The change is refused if the deployment's spec changed after the preview, or if the pod was replaced or became ready. Scaling up beyond `--max-replicas` is refused. `kube-system` is always refused, as are pods that no controller would recreate. Every attempt is logged to stderr as JSON.

**The token is not human approval.** An agent can make both calls itself. What a person controls is the MCP client's permission prompt for these tools, the namespace allowlist and the cluster's RBAC.

## Security notes

- The server never requests Secret objects. It shows only the names of Secrets that workloads refer to.
- Likely credentials in logs, events, environment variables and arguments are redacted. This is pattern matching and will miss secrets that carry no marker, so restrict `pods/log` if your logs are sensitive.
- Workloads write their own logs and events, which may try to instruct the agent. Outputs carry a notice that this text is untrusted, but that does not remove the risk.
- `delete_pod` does not honor PodDisruptionBudgets; the preview says so.

## Container image

```sh
docker build -t k8s-mcp-server .
docker run -i --rm -v "$HOME/.kube/config:/kubeconfig:ro" k8s-mcp-server --kubeconfig /kubeconfig
```

The image runs as a non-root user, so the mounted kubeconfig must be readable by it. Kubeconfigs that call a login helper such as `aws` will not work in the container.

## Development

```sh
go vet ./... && go test ./...
```

The end-to-end tests run the real binary against a [kind](https://kind.sigs.k8s.io) cluster with deliberately broken pods, which also makes a good demo. They refuse any context that is not a kind cluster.

```sh
kind create cluster --name k8s-mcp-e2e --kubeconfig ./e2e.kubeconfig
K8S_MCP_E2E_KUBECONFIG="$PWD/e2e.kubeconfig" go test -tags e2e -count=1 ./test/e2e
kind delete cluster --name k8s-mcp-e2e --kubeconfig ./e2e.kubeconfig
```

Code layout: `internal/kube` (client, RBAC, redaction), `internal/diagnose` (pure rules), `internal/remediate` (previews and tokens), `internal/server` (MCP tools).

Not included: HTTP transport, Helm, custom resources, `exec`, applying YAML, metrics and multiple clusters.

## License

[Apache 2.0](LICENSE)
