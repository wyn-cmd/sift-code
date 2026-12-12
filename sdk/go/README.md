# Reasonix Extension SDK for Go

Write [Reasonix](https://github.com/esengine/DeepSeek-Reasonix) extensions in
Go. An extension is a small sidecar process speaking **Extension Protocol
v2** (`reasonix.extension.v2`) over stdio: Reasonix launches it, hands it the
initialize handshake, & then drives intercepts, event observation,
extension-hosted provider streams, & structured UI surfaces.

The module is **standard library only**, zero dependencies.

## Install

```sh
go get github.com/esengine/DeepSeek-Reasonix/sdk/go@v1.0.0
```

Requires Go 1.23+. SDK releases use immutable `sdk/go/vX.Y.Z` repository
tags; `sdk/go/v1.0.0` is published with the first product release containing
Extension Protocol v2. Before that tag exists, develop against a source
checkout instead of depending on an unversioned API.

## Minimal example

```go
package main

import (
	"context"
	"encoding/json"
	"os"

	extension "github.com/esengine/DeepSeek-Reasonix/sdk/go"
)

type ext struct{}

func (ext) Initialize(_ context.Context, p extension.InitializeParams) (*extension.InitializeResult, error) {
	return &extension.InitializeResult{
		Name:          "my-ext",
		Version:       "0.1.0",
		Subscriptions: []string{"tool.before"},
	}, nil
}

func main() {
	err := extension.Serve(context.Background(), ext{}, extension.Options{
		Interceptors: map[string]extension.InterceptorFunc{
			"tool.before": func(_ context.Context, event string, payload json.RawMessage) (*extension.InterceptResult, error) {
				return extension.Continue(), nil // or Block / Replace / Allow / Deny
			},
		},
	})
	if err != nil {
		os.Exit(1)
	}
	// Serve returned nil: the host asked for shutdown. Exit 0.
}
```

Everything else is optional & declared through `Options`:

- `Observer` for fire-and-forget events;
- `Tools` for model-callable tools the manifest declares under
  `runtime.tools`; the handshake names them for you;
- `Provider` for extension-hosted model providers;
- `UI` callbacks plus the `HostUI` client for structured surfaces (status,
  cards, forms, notifications, & blocking prompts, never HTML/JS);
- `ReadContentRef`/`ResolveExternalized` for large externalized payloads;
- `Shutdown`, run when the host asks the process to stop.

## Concurrency contract

`Initialize` runs once & completes before any other callback. After that,
the SDK may run up to 32 inbound callbacks concurrently: interceptors,
observers, resource notifications, provider `Catalog`/`Stream`, & UI
callbacks can overlap, & multiple provider streams may be active at once.
Treat callback inputs as call-local & protect mutable state shared by
callbacks with a mutex, atomics, channels, or another explicit ownership
scheme. Cancellation & shutdown may overlap work already in flight, so
callbacks & stream producers must honor their contexts.

The SDK serializes protocol writes itself; extensions must not write directly
to stdout. stderr remains available for diagnostics.

## Local tests & custom hosts

This SDK is a separate Go module. Run its tests from `sdk/go`, rather than
relying on `go test ./...` at the repository root:

```sh
go test ./...
go test -race ./...
go vet ./...
```

The [fake host](fakehost_test.go) shows the handshake & host callbacks for
in-process tests. A custom subprocess host follows the native host's
[lifecycle](../../docs/EXTENSION_PROTOCOL.md):

1. Await the `extension/initialize` response, then send
   `extension/initialized`.
2. Answer any extension-to-host requests while exercising the sidecar.
3. Read the accepted `extension/shutdown` response, close the sidecar's
   stdin, then wait for exit code 0.

An acknowledgement alone does not prove the process exited. Keeping stdin
open can leave the default `os.Stdin` read blocked even after shutdown.
Keep stderr separate from the NDJSON stream, & reap the child after any
test failure too.

## Runnable example

[`examples/starterextension`](examples/starterextension/README.md) is the
copyable first extension: it includes a Manifest v2 file, a minimal sidecar,
cross-platform build commands, linked installation, `/reload`, & a visible
input-rewrite check.

[`examples/toolextension`](examples/toolextension/README.md) is the smallest
tool-serving package: manifest declarations, `Options.Tools`, catalog
discovery, & an observable word-count result through the real host.

[`examples/providerextension`](examples/providerextension/README.md) is a
text-only offline provider: manifest identity, `Options.Provider`, catalog,
cancellable streaming, & a first controller turn with no API key or tool
calls. It echoes the last provider-visible user message.

[`examples/fullsidecar`](examples/fullsidecar/README.md) is the reference
extension: protocol-level input rewriting, tool interception
(block + argument rewrite), system-prompt strategy replacement, a fake
streaming provider (text chunks, a tool call, usage), structured UI (status +
card on session start, a form prompt behind the `demo` action), & a clean
bounded shutdown, all in one small stdlib-only program.

```sh
mkdir -p /tmp/full-sidecar/bin
cp ./examples/fullsidecar/reasonix-plugin.json /tmp/full-sidecar/
go build -o /tmp/full-sidecar/bin/full-sidecar ./examples/fullsidecar
```

The resulting directory is a complete Manifest v2 plugin package. Follow the
example's [installation & host checks](examples/fullsidecar/README.md) to
install it & exercise its declared demo action. The binary speaks the
protocol on stdin/stdout, so do not run it interactively. The repository's
conformance suite checks its wire behavior; the boot effect test checks its
installed strategy, provider catalog, & UI round trip at the host boundary.

## Generated wire types

`types_generated.go` is produced from the host's frozen protocol registry by
`go run ./cmd/extension-protocol-gen -root .` (repository root). Edit nothing
in that file; the handwritten half of the type layer (validators, error
constructors, enum helpers) lives in `types_ext.go`.

## Protocol reference

- Method/DTO contract: [`docs/EXTENSION_PROTOCOL.generated.md`](../../docs/EXTENSION_PROTOCOL.generated.md)
- Canonical JSON schema: [`internal/ext/extension/protocol/schema.generated.json`](../../internal/ext/extension/protocol/schema.generated.json)
- Transport: strict JSON-RPC 2.0 over NDJSON (one object per line), integer
  request ids, object params, 8 MiB frames.

## Stability

Extension Protocol v2's compatibility promise applies: within major version
2, only optional fields, new enum values, & new methods are added; existing
required fields, method names, directions, limits, error reasons, &
semantics never change. This SDK tracks that contract: compatible SDK updates
that target protocol v2 do not break a compiled extension.
