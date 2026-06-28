# Go SDK

Purpose: Go instrumentation for backend and infrastructure-heavy agent services.

Status: supported source SDK for local evaluation. APIs are available for founder/customer testing and conformance checks from this checkout.

Tooling:

- Go 1.22+
- gofmt
- go vet
- go test

Implemented features:

- Context propagation
- Explicit wrapper functions
- Struct tags for field classification
- Guard Mode redaction before wrapped calls
- Local encrypted trace-store metadata and payload sidecars
- Shared schema and Python bridge conformance tests

## First Wrapper

This example is shaped for `start-local-review.sh`: it creates a wrapped tool span, sets a `Destination`, and sends structured fields so the local review validator sees non-empty observed data classes.

For production integration placement, one-shot service runners, framework adapter guidance, and policy patch workflow, see [../docs/real-agent-integration.md](../docs/real-agent-integration.md).

```go
package main

import (
    "context"

    agentcapsule "github.com/agentcapsule/sdk-go"
)

func main() {
    policy := agentcapsule.Policy{
        Version: 1,
        Agent: map[string]string{"name": "invoice-agent", "owner": "platform-team"},
        Destinations: map[string]agentcapsule.DestinationRule{},
        Defaults: agentcapsule.Defaults{
            UndeclaredHighRiskEgress: "warn",
            UndeclaredDestination:    "warn",
            Secrets:                  "block",
        },
    }
    domain := "billing.example.com"
    billingDestination := agentcapsule.Destination{
        ID: "billing_system", Type: "external_tool", Domain: &domain, Provider: "Billing", Risk: "high",
    }
    capsule := agentcapsule.NewCapsule("observe", policy, "invoice-agent")
    tool := capsule.WrapTool("billing.update_invoice", billingDestination, func(ctx context.Context, payload any) (any, error) {
    return map[string]bool{"ok": true}, nil
    })

    _ = capsule.Run(context.Background(), "invoice-review", func(ctx context.Context) error {
        _, err := tool(ctx, map[string]any{
            "account_id": "acct_123",
            "email":      "reviewer@example.invalid",
        })
        return err
    })
    _, _ = capsule.Trace()
}
```

`Capsule` reads `AGENT_CAPSULE_TRACE_DIR`, so commands launched by `capsule run` or `scripts/start-local-review.sh` write the local trace store automatically. You can set `TraceDir` explicitly for manual runs:

```go
capsule := agentcapsule.NewCapsule("observe", policy, "invoice-agent").WithTraceDir(".agent-capsule/traces")
```

## Use From This Checkout

For this OSS evaluation release, point the evaluator app at this source checkout in `go.mod`:

```go
require github.com/agentcapsule/sdk-go v0.0.0

replace github.com/agentcapsule/sdk-go => ../Agent-Capsule/sdk-go
```

Then run the real Go agent through the review wrapper:

```bash
go mod tidy
bash ../Agent-Capsule/scripts/start-local-review.sh -- go run ./cmd/agent
```

Run that command from the Go module directory. The launcher preserves the caller working directory for `go run ./cmd/agent` while it uses the Agent Capsule checkout for the local console and bridge.

The trace store uses the same layout as the Python SDK:

- `metadata/<trace_id>.json` for safe trace metadata.
- `payload-index/<trace_id>.json` for payload hashes and sidecar paths.
- `payloads/<trace_id>/*.enc` for Fernet-encrypted local payload sidecars.
- `keys/local.key` for the local Fernet key when `AGENT_CAPSULE_TRACE_KEY` is not supplied.

That makes a Go agent usable with the local console/evidence path:

```bash
cd "$APP_ROOT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- go run ./cmd/agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ./agent
```

Boundary: Go is a supported source SDK for local evaluation. It supports the local trace store, safe evidence export, and explicit local reveal through the Python bridge. Python remains the most complete SDK for replay and package-release workflows.

## Run Tests

```bash
go test ./...
```

The Go SDK carries active run state through `context.Context`, exposes explicit model/tool wrappers, writes safe trace metadata without raw payload values, and reads shared JSON fixtures with the standard library.
