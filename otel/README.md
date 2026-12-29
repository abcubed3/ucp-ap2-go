# OpenTelemetry Adapter Modules

This directory contains two independent, protocol-scoped OpenTelemetry API adapter modules:

| Directory | Go Module | Package | Tag Prefix | Dependencies |
| --- | --- | --- | --- | --- |
| [`./ap2`](./ap2/README.md) | `ap2.abcubed3.dev/otel` | `ap2otel` | `otel/ap2/v0.x.y` | `ap2.abcubed3.dev` and OpenTelemetry APIs only (zero `ucp`, zero `mcp/go-sdk`, zero `otel/sdk`) |
| [`./ucp`](./ucp/README.md) | `ucp.abcubed3.dev/otel` | `ucpotel` | `otel/ucp/v0.x.y` | `ap2.abcubed3.dev`, `ucp.abcubed3.dev`, and OpenTelemetry APIs only (zero `otel/sdk`) |

Splitting the adapters preserves standalone AP2's minimal dependency graph while keeping both OpenTelemetry API adapters isolated from core protocol modules.

For full OpenTelemetry SDK integration tests, see [examples/otel_sdk_test.go](../examples/otel_sdk_test.go).
