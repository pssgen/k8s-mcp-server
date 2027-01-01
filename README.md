# k8s-mcp-server

An [MCP](https://modelcontextprotocol.io) server that lets AI agents inspect and diagnose a Kubernetes cluster. It is one Go binary built on client-go, and it is read-only unless you unlock specific namespaces.

- **Diagnosis, not just data.** `diagnose_pod_failure` combines status, events, logs, volumes, node and owner into ranked causes with evidence and a suggested fix.
- **RBAC-aware.** Every call checks access first. A denial names the exact missing verb and resource, and optional data that cannot be read is listed under `gaps`.
- **Controlled remediation.** Changes are off by default, limited to named namespaces, and need a preview followed by a confirmation.

## Quick start

You need Go 1.27 or later and a working kubeconfig.

1. Install the server:

   ```sh
   go install github.com/pssgen/k8s-mcp-server@latest
   ```

2. Add it to your MCP client. Most clients accept this form:

   ```json
   {
     "mcpServers": {
       "kubernetes": {
         "command": "k8s-mcp-server"
       }
     }
   }
   ```

   If the client cannot find the command, use its full path. Go installs it in the `bin` folder under `go env GOPATH`.

3. Ask your agent: "Which pods are unhealthy, and why?"

No flags are needed. The server uses your current kubeconfig context and cannot change the cluster.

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

## Security notes

- The server can read whatever your kubeconfig allows. For real clusters, use a [dedicated read-only identity](docs/configuration.md#use-a-dedicated-identity) instead of admin credentials.
- The server never requests Secret objects. It shows only the names of Secrets that workloads refer to.
- Likely credentials in logs, events, environment variables and arguments are redacted. This is pattern matching and will miss secrets that carry no marker, so restrict `pods/log` if your logs are sensitive.
- Workloads write their own logs and events, which may try to instruct the agent. Outputs carry a notice that this text is untrusted, but that does not remove the risk.
- `delete_pod` does not honor PodDisruptionBudgets; the preview says so.

## Going further

- [Configuration](docs/configuration.md): choose a cluster, use a restricted identity, run in a container, and the full flag list
- [Remediation](docs/configuration.md#remediation): let agents restart, scale or delete pods in the namespaces you choose
- [Development](docs/development.md): tests and code layout

## License

[Apache 2.0](LICENSE)
