# k8s-mcp-server

An [MCP](https://modelcontextprotocol.io) server that lets AI agents see, diagnose and safely fix Kubernetes clusters. It is one Go binary built on client-go, and it is read-only unless you unlock specific namespaces.

- **Root causes, not just data.** `cluster_overview` ranks what is wrong right now. The diagnosis tools follow a workload or a service to the cause, and answer with evidence and a suggested fix. `what_changed` shows what happened just before.
- **The whole cluster.** Every resource type works, including custom resources, across all the clusters in your kubeconfig. Secrets are always refused.
- **RBAC-aware.** Every call checks access first. A denial names the exact missing verb and resource, and optional data that cannot be read is listed under `gaps`.
- **Fixes you approve.** Changes are off by default and limited to the namespaces you name. Where your client supports it, you approve each one in a prompt that the agent cannot answer. The server then watches whether the fix worked and offers the way back.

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

3. Ask your agent: "What is wrong in my cluster, and why?"

No flags are needed. The server starts from your current kubeconfig context, can read the others when asked, and cannot change anything.

## Tools

| Tool | What it does |
| --- | --- |
| `cluster_overview` | What is wrong right now, worst first: nodes, workloads, jobs, storage, warnings |
| `diagnose_workload` | Why a Deployment, StatefulSet, DaemonSet, Job or CronJob misbehaves, root cause first |
| `diagnose_service` | Where traffic to a Service or Ingress breaks, step by step |
| `what_changed` | Rollouts and their differences, edits, scaling and warnings, with the likely trigger of a failure |
| `diagnose_pod_failure` | Ranked causes for a single failing pod |
| `list_pods` | Pods with status, readiness, restarts and owner |
| `get_pod_logs` | The last lines of a container's log, including the previous run |
| `describe_workload` | A Deployment, StatefulSet, DaemonSet, Job or CronJob: rollout, revisions, unhealthy pods, events |
| `inspect_node` | Conditions, taints, capacity against requests and use, unhealthy pods, events |
| `inspect_events` | Recent events, newest first |
| `resource_usage` | Current CPU and memory of pods or nodes against their limits; needs metrics-server |
| `list_resources`, `get_resource` | Any resource type, including custom resources |
| `check_permissions` | Which tools the current identity can use, and what is missing |
| `list_clusters` | The clusters in your kubeconfig, when there are several |

With `--enable-remediation`, agents can also propose fixes:

| Tool | What it does |
| --- | --- |
| `rollback_workload` | Return to an earlier revision, showing exactly which fields change |
| `set_image` | Change a container's tag or digest; other repositories only if you allow them |
| `set_resources` | Change CPU and memory requests and limits |
| `restart_workload`, `scale_workload`, `delete_pod` | Rolling restart, replica count, replace one pod |
| `cordon_node`, `uncordon_node`, `drain_node` | Only with `--enable-node-actions` as well; draining honors disruption budgets |

The diagnosis recognizes:

- **Pods:** crash loops (with common errors read from the log, such as failed DNS lookups, refused connections and expired certificates), OOM kills, image pulls, scheduling and GPU shortages, missing ConfigMaps or Secrets, probes, volumes, evictions, unready nodes and stuck deletions
- **Workloads:** quota, LimitRange, admission webhooks, Pod Security, missing service accounts, stuck or paused rollouts, autoscalers, disruption budgets, failed or skipped jobs
- **Traffic:** ingress class, backends and certificates, Gateway API routes, load balancers, ports, selectors, endpoints, network policies and cluster DNS

It reads configuration and status. It does not send test traffic, so a fault inside an application can remain invisible.

## Security notes

- The server can read whatever your kubeconfig allows, in every context it lists. For real clusters, use a [dedicated read-only identity](docs/configuration.md#use-a-dedicated-identity) instead of admin credentials, or pass `--context` to limit it to one cluster.
- The server never requests Secret objects. It shows only the names of Secrets that workloads refer to.
- ConfigMaps and custom resources can be read, and may hold credentials under unremarkable names that redaction misses.
- Likely credentials in logs, events, environment variables and arguments are redacted. This is pattern matching and will miss secrets that carry no marker, so restrict `pods/log` if your logs are sensitive.
- Workloads write their own logs and events, which may try to instruct the agent. Outputs carry a notice that this text is untrusted, but that does not remove the risk.
- Not every MCP client can ask you to approve a change. In the others, an agent can confirm its own preview. See [which clients ask](docs/configuration.md#who-approves-a-change) before you enable remediation.
- `delete_pod` does not honor PodDisruptionBudgets; the preview says so.

## Going further

- [Configuration](docs/configuration.md): choose a cluster, use a restricted identity, run in a container, and the full flag list
- [Remediation](docs/configuration.md#remediation): let agents propose fixes in the namespaces you choose, and see who approves them
- [Development](docs/development.md): tests and code layout

## License

[Apache 2.0](LICENSE)
