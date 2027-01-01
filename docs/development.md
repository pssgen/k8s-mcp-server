# Development

```sh
go vet ./... && go test ./...
```

The end-to-end tests run the real binary against a [kind](https://kind.sigs.k8s.io) cluster with deliberately broken pods, which also makes a good demo. They refuse any context that is not a kind cluster.

```sh
kind create cluster --name k8s-mcp-e2e --config test/e2e/kind.yaml --kubeconfig ./e2e.kubeconfig
K8S_MCP_E2E_KUBECONFIG="$PWD/e2e.kubeconfig" go test -tags e2e -count=1 ./test/e2e
kind delete cluster --name k8s-mcp-e2e --kubeconfig ./e2e.kubeconfig
```

To measure speed, use the cluster that the end-to-end tests prepared. This shows startup time and, for each tool, its response time, API calls and sizes. `-delay` imitates a remote cluster.

```sh
go build -o bin/ .
go run ./test/bench -kubeconfig e2e.kubeconfig -server bin/k8s-mcp-server -delay 40ms
```

Code layout: `internal/kube` (client, RBAC, redaction), `internal/diagnose` and `internal/changes` (pure rules), `internal/remediate` (previews, approval and changes), `internal/server` (MCP tools).

Left out on purpose: shells in containers, Secret values and applying arbitrary YAML. HTTP transport and Helm are not available yet.
