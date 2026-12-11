# Dependencies

Every direct dependency requires a single-line justification per `AGENTS.md`.

## Active Go Dependencies (`go.mod`)

- `github.com/spf13/cobra`: CLI subcommand routing, argument validation, and help rendering for `revertly`.
- `github.com/spf13/pflag`: POSIX-style flag parsing required transitively by Cobra.
- `github.com/inconshreveable/mousetrap`: Windows console launch detection required transitively by Cobra.
- `github.com/santhosh-tekuri/jsonschema/v6`: Draft 2020-12 JSON Schema compilation and strict offline validation for `internal/schemas`.
- `golang.org/x/text`: Unicode and text-width dependency required transitively by `santhosh-tekuri/jsonschema/v6`.
- `github.com/modelcontextprotocol/go-sdk`: Official Go MCP SDK (`v1.8.0`) for MCP server/client stdio transport in Spike 02 and the Revertly MCP gateway.
- `github.com/google/jsonschema-go`: Tool input/output JSON Schema inference required transitively by `modelcontextprotocol/go-sdk`.
- `github.com/segmentio/encoding`: Fast JSON encoding/decoding required transitively by `modelcontextprotocol/go-sdk`.
- `github.com/segmentio/asm`: Assembly primitives required transitively by `segmentio/encoding`.
- `github.com/yosida95/uritemplate/v3`: RFC 6570 URI template handling required transitively by `modelcontextprotocol/go-sdk`.
- `golang.org/x/oauth2`: OAuth 2.0 client primitives required transitively by `modelcontextprotocol/go-sdk`.
- `golang.org/x/sync`: Synchronization helpers required transitively by `modelcontextprotocol/go-sdk`.
- `golang.org/x/sys`: OS syscall helpers required transitively by `modelcontextprotocol/go-sdk` and `mvdan.cc/sh/v3`.
- `golang.org/x/time`: Rate-limiting utilities required transitively by `modelcontextprotocol/go-sdk`.
- `mvdan.cc/sh/v3`: Full POSIX/Bash AST parsing (`v3.14.1`) in Spike 03 and `internal/cmdparse` so dynamic or unparseable commands fail closed as `Unknown`.
- `github.com/google/cel-go`: Deterministic, sandboxed CEL policy evaluation (`v0.30.0`) in Spike 03 and `internal/policy`.
- `cel.dev/expr`: CEL expression AST/type definitions required transitively by `google/cel-go`.
- `github.com/antlr4-go/antlr/v4`: Lexer/parser runtime required transitively by `google/cel-go`.
- `go.yaml.in/yaml/v3`: YAML handling required transitively by `google/cel-go`.
- `golang.org/x/exp`: Extension utilities required transitively by `google/cel-go`.
- `google.golang.org/genproto/googleapis/api`: Well-known Google API proto descriptors required transitively by `google/cel-go`.
- `google.golang.org/genproto/googleapis/rpc`: RPC status proto descriptors required transitively by `google/cel-go`.
- `google.golang.org/protobuf`: Protocol Buffers runtime required transitively by `google/cel-go`.
- `modernc.org/sqlite`: Pure-Go SQLite driver (`v1.63.0`) enabling WAL ledger persistence in `internal/ledger` with `CGO_ENABLED=0` cross-builds.
- `modernc.org/libc`: C-runtime translation layer required transitively by `modernc.org/sqlite`.
- `modernc.org/mathutil`: Math helpers required transitively by `modernc.org/sqlite`.
- `modernc.org/memory`: Memory allocator helpers required transitively by `modernc.org/sqlite`.
- `github.com/dustin/go-humanize`: Formatting utilities required transitively by `modernc.org/sqlite`.
- `github.com/google/uuid`: UUID generation required transitively by `modernc.org/sqlite`.
- `github.com/mattn/go-isatty`: TTY detection required transitively by `modernc.org/sqlite`.
- `github.com/ncruces/go-strftime`: Time formatting required transitively by `modernc.org/sqlite`.
- `github.com/remyoudompheng/bigfft`: Large-integer arithmetic required transitively by `modernc.org/sqlite`.
- `github.com/pb33f/libopenapi`: OpenAPI 3.1 document parsing and reference resolution (`v0.45.2`) used to verify `schemas/openapi.yaml` and run HTTP contract tests.
- `github.com/pb33f/libopenapi-validator`: Native OpenAPI 3.1 request, response, parameter, and specification validation (`v0.16.5`) in `internal/api` contract tests.
- `github.com/bahlo/generic-list-go`: Generic list data structure required transitively by `pb33f/libopenapi`.
- `github.com/basgys/goxml2json`: XML-to-JSON conversion utility required transitively by `pb33f/libopenapi-validator`.
- `github.com/buger/jsonparser`: High-throughput JSON parser required transitively by `pb33f/libopenapi-validator`.
- `github.com/go-openapi/jsonpointer`: RFC 6901 JSON Pointer resolver required transitively by `pb33f/libopenapi`.
- `github.com/pb33f/go-yaml`: Location-preserving YAML parser required transitively by `pb33f/libopenapi`.
- `github.com/pb33f/jsonpath`: JSONPath expression evaluation required transitively by `pb33f/libopenapi-validator`.
- `github.com/pb33f/jsonschema/v6`: Draft 2020-12 JSON Schema validation required transitively by `pb33f/libopenapi-validator`.
- `github.com/pb33f/ordered-map/v2`: Insertion-ordered map container required transitively by `pb33f/libopenapi`.
- `golang.org/x/net`: Extended HTTP utilities required transitively by `pb33f/libopenapi-validator`.

## CLI & Container Tooling (Subprocess / Runtime)

- `docker` CLI via Go `os/exec` argument arrays (`internal/executor/docker`): avoids pulling the large Docker Go SDK dependency tree into `go.mod`, works uniformly across Docker Desktop, Colima, and OrbStack, and keeps container invocation auditable via explicit argument slices without shell string concatenation.
- `git` CLI via Go `os/exec` argument arrays (`internal/executor/docker`): creates isolated `revertly/run-<id>` worktrees and executes verified `reset --hard` / `clean -fdx` rollbacks against the host object database.
- `docker/runner.Dockerfile` (`debian:bookworm-slim` + `git`, `bash`, `ripgrep`, `python3`, `python3-pytest`, `nodejs`): minimal non-root sandbox image for offline agent execution.

## Planned Stack Dependencies (Deferred to Subsequent Phases)

- `httpx` (Python): Timeout-enforced HTTP client for `revertly_sdk` kernel communication.
- `pydantic` (Python): Runtime schema validation for generated models in `revertly_sdk`, `revertly_crew`, and `revertly_bench`.
- `langgraph` (Python): Stateful multi-agent workflow orchestration behind Revertly's `CrewRuntime` interface.
- `tree-sitter` / `ripgrep`: Syntax-aware AST indexing and fast repository search without an external vector database.
- `react` / `vite` / `tailwindcss` / `shadcn/ui` / `@tanstack/react-query` / `reactflow`: Mission Control browser UI embedded into the Go binary via `go:embed`.
- `playwright`: Automated end-to-end browser verification for Mission Control approval and rollback flows.
- `goreleaser` / `cosign`: Reproducible multi-platform release packaging, SBOM generation, and signature verification.
