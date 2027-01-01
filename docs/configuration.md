# Configuration

The defaults suit most uses: your kubeconfig, read-only, no flags. Everything here is optional.

## Clusters

Agents can read every context in your kubeconfig. Calls go to the current context unless the agent names another one, and a cluster is contacted only when it is used. To limit the server to one context, pass it in your MCP client's configuration:

```json
{
  "mcpServers": {
    "kubernetes": {
      "command": "k8s-mcp-server",
      "args": ["--context", "my-context"]
    }
  }
}
```

## Use a dedicated identity

The server can do whatever its kubeconfig allows, so avoid your admin credentials. This creates a service account that can read everything the tools need except Secrets. Run it from a clone of this repository:

```sh
kubectl apply -f deploy/rbac-readonly.yaml
kubectl create token k8s-mcp-server -n k8s-mcp --duration=8h
```

Put the token in a separate kubeconfig and pass it with `--kubeconfig`. To allow remediation in one namespace, also run:

```sh
kubectl apply -n shop -f deploy/rbac-remediation.yaml
```

Custom resources are readable if their operator adds them to the built-in `view` role, as most do. Otherwise, grant `get` and `list` on them yourself.

## Remediation

```sh
k8s-mcp-server --enable-remediation --remediation-namespaces=shop,staging
```

Names on the allowlist apply to the default cluster only. For another one, write the context as well, for example `--remediation-namespaces=shop,prod-eu/shop`.

1. The first call does a server-side dry run and returns a preview with a `confirmation_token`. Nothing changes.
2. The second call, with the same arguments and the token, applies the change.

A token works once, for two minutes, for that exact change. The change is refused if the workload's spec changed after the preview, or if the pod was replaced or became ready. Scaling up beyond `--max-replicas` is refused. `kube-system` is always refused, as are pods that no controller would recreate. Every attempt is logged to stderr as JSON.

**The token is not human approval.** An agent can make both calls itself. What a person controls is the MCP client's permission prompt for these tools, the namespace allowlist and the cluster's RBAC.

## Container image

```sh
docker build -t k8s-mcp-server .
docker run -i --rm -v "$HOME/.kube/config:/kubeconfig:ro" k8s-mcp-server --kubeconfig /kubeconfig
```

The image runs as a non-root user, so the mounted kubeconfig must be readable by it. Kubeconfigs that call a login helper such as `aws` will not work in the container.

## All flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--kubeconfig` | `$KUBECONFIG`, `~/.kube/config`, then in-cluster | Kubeconfig path |
| `--context` | all contexts, starting from the current one | Limit the server to this context |
| `--request-timeout` | `30s` | Time limit for one tool call |
| `--enable-remediation` | off | Register the tools that change the cluster |
| `--remediation-namespaces` | none | Comma-separated allowlist of `namespace` or `context/namespace`, required with the flag above |
| `--max-replicas` | `50` | Highest count `scale_workload` may scale up to |
| `--version` | | Print the version |
