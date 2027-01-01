# Configuration

The defaults suit most uses: current kubeconfig context, read-only, no flags. Everything here is optional.

## Choose a cluster

One server process talks to one cluster. To pick a context other than the current one, pass it in your MCP client's configuration:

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

For several clusters, add one entry per context under different names.

## Use a dedicated identity

The server can do whatever its kubeconfig allows, so avoid your admin credentials. This creates a service account that can read what the tools need, and no Secrets. Run it from a clone of this repository:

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
| `--context` | current context | Context to use; one cluster per process |
| `--request-timeout` | `30s` | Time limit for one tool call |
| `--enable-remediation` | off | Register the tools that change the cluster |
| `--remediation-namespaces` | none | Comma-separated allowlist, required with the flag above |
| `--max-replicas` | `50` | Highest count `scale_deployment` may scale up to |
| `--version` | | Print the version |
