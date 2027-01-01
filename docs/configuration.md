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

Every change goes through the same steps:

1. **Preview.** The server checks permissions and does a server-side dry run. Nothing changes.
2. **Approval.** You approve it in your client, or the agent confirms it with a token. The next section says which applies to you.
3. **Change.** It is refused if the workload's spec changed after the preview, or if the pod was replaced or became ready.
4. **Watching.** For up to `--watch-timeout`, the server checks whether the new pods start and stay up for 10 seconds. It reports `worked`, `failing` with the causes, or `in_progress`.
5. **Way back.** The result names the call that would reverse the change, where there is one. It needs its own approval. Nothing rolls back by itself.

`kube-system` is always refused, as are pods that no controller would recreate. Every attempt, approval and refusal is logged to stderr as JSON.

### Who approves a change

**In clients that support MCP elicitation, you do.** The client shows a prompt with the exact change, and only an explicit yes applies it, within 10 minutes. The agent never sees the approval and cannot give it.

**In all other clients, the agent can approve its own change.** The first call returns a preview and a `confirmation_token`, and a second call with the token applies it. The token is valid once, for two minutes, for that exact change. This guards against mistakes, but it is not human approval. There, rely on your client's own permission prompt for these tools, and never set them to run automatically.

What the vendors said in January 2027:

| Client | Who approves |
| --- | --- |
| VS Code with Copilot | You. In Autopilot mode prompts are cancelled, so nothing changes ([docs](https://code.visualstudio.com/api/extension-guides/ai/mcp)) |
| Cursor editor | You ([staff reply](https://forum.cursor.com/t/cursor-agent-declares-mcp-form-elicitation-but-declines-every-elicitation-create-without-showing-it/177509)) |
| Cursor CLI | Nobody: it declines every prompt without showing it, so changes do not work there (same source) |
| Codex CLI | You, if your approval policy lets `mcp_elicitations` through; otherwise prompts are rejected and nothing changes ([docs](https://developers.openai.com/codex/config-reference)) |
| goose, desktop and CLI | You, within 5 minutes; after that nothing changes ([docs](https://goose-docs.ai/docs/guides/mcp-elicitation/)) |
| Zed | The agent, by token: elicitation is not supported ([docs](https://zed.dev/docs/ai/mcp)) |
| Any other client | Assume the agent, until you have checked as described below |

This table comes from documentation, not from testing each client. For your own client, ask the agent to run `check_permissions`: its `approval` field says which way applies. Then make one harmless change and confirm that you see the prompt.

The server trusts the client to show the prompt to a person. Some clients can be set up to answer prompts automatically, by a hook or an auto-approve mode, and the server cannot tell the difference.

### Limits on each change

- **Scaling up** stops at `--max-replicas`.
- **Images** may only change to another tag or digest of the same repository. To allow others, name them: `--image-prefixes=ghcr.io/acme`.
- **Rollbacks** restore the pod template only. Replica counts, ConfigMaps, Secrets and data stay as they are.
- **Helm, Argo CD and Flux** may undo a change. The preview warns about this if their labels are present, so make the same change at its source too.

### Node actions

Nodes are shared by every namespace, so cordon, uncordon and drain need a second switch, and work in the default cluster only:

```sh
kubectl apply -f deploy/rbac-nodes.yaml
k8s-mcp-server --enable-remediation --remediation-namespaces=shop --enable-node-actions
```

`drain_node` uses the eviction API, so disruption budgets are honored. It evicts only the pods named in the preview, and only from namespaces on the allowlist. Pods in other namespaces (always including `kube-system`) and pods without a controller stay and are listed. **Take a node down only if the result says `"empty": true`.** Otherwise, move the remaining pods yourself.

If a budget still blocks a pod when the time is up, the node stays cordoned. Call `drain_node` again to go on.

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
| `--image-prefixes` | none | Other registries or repositories `set_image` may switch to |
| `--enable-node-actions` | off | Also register `cordon_node`, `uncordon_node` and `drain_node`, for the default cluster |
| `--watch-timeout` | `45s` | How long to watch whether a change worked. Keep it below your client's own limit for tool calls. `0` turns watching off |
| `--version` | | Print the version |
