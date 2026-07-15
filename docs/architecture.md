# Architecture

MCP TrustLint separates protocol communication, security analysis, and output
rendering so each layer can evolve independently.

## Data flow

1. The CLI accepts either a URL or a local command.
2. The client selects stdio, Streamable HTTP, or legacy SSE.
3. A standard MCP `initialize` handshake establishes the session.
4. The client requests `tools/list` and converts each tool into an inventory item.
5. Registered checks inspect the inventory and emit normalized findings.
6. The reporting layer renders the same findings as terminal, JSON, or SARIF.
7. Snapshot mode canonicalizes the inventory and stores a SHA-256 fingerprint.
8. Diff mode turns semantic contract changes into the same finding model.

The scanner does not call any advertised tool. Connecting to a local stdio target
does execute the server command, which is why users should only scan local
commands they trust to start. Future active testing will use a separate command
and a constrained container boundary.

## Components

### CLI

`mcp_trustlint.cli` owns argument validation, process exit behavior, check
registration, and report selection. It contains no transport-specific logic.

### MCP client

`mcp_trustlint.client` owns target parsing and MCP sessions. URLs use Streamable
HTTP with an SSE compatibility fallback. Other targets are parsed as stdio
commands. stdin remains open for the session because closing it sends EOF and
normally terminates the server.

### Checks

Checks implement a small interface and return `Finding` values. Rules do not
print output or control process exit codes. Deterministic rules operate locally;
the optional LLM rule owns its external API boundary and defensive parsing.

### Findings and reports

`Finding` is the contract between detection and presentation. Provenance is a
first-class field, allowing reports to distinguish deterministic evidence from
semantic classification without parsing human-readable text.

### Contract snapshots

Snapshots sort tools by name, normalize JSON schemas, and fingerprint only the
security-relevant tool contract. Timestamps and redacted target labels are not
part of the fingerprint. Loading a snapshot verifies its schema version and
fingerprint before comparison, so corrupted or manually edited baselines fail
closed.

Contract drift is represented as findings: added tools and schema changes are
high severity, model-facing description changes are medium, and removed tools
are low. Terminal, JSON, and SARIF consumers therefore handle scan findings and
drift consistently.

## Trust boundaries

- Target commands and URLs are user-supplied.
- MCP server metadata is attacker-controlled.
- Model responses are untrusted even when Structured Outputs are requested.
- Report paths are local user-controlled destinations.
- Environment variables may contain secrets and must never enter findings.

## Planned evolution

The next internal model will inventory prompts, resources, server capabilities,
output schemas, and annotations. Existing snapshots are explicitly versioned so
that expansion can be migrated without silently changing comparison semantics.
