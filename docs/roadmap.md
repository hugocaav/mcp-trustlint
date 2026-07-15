# Roadmap

MCP TrustLint is being built in public as a developer-first security contract
tester for MCP servers. The roadmap is ordered by user value, not feature count.

## Alpha: trustworthy passive scanner

- [x] stdio, Streamable HTTP, and legacy SSE connections.
- [x] MCP initialization and complete tool enumeration.
- [x] Deterministic tool-poisoning detection.
- [x] Risky capability classification.
- [x] Optional OpenAI semantic classifier.
- [x] Terminal, JSON, and SARIF reports.
- [x] Canonical tool contract snapshots and semantic drift detection.
- [ ] Comprehensive automated test matrix and packaged release.

## Contract testing

- Inventory prompts, resources, output schemas, annotations, and capabilities.
- Extend snapshots to prompts, resources, output schemas, and annotations.
- Detect annotation and server capability drift.
- Add policy files, expiring suppressions, and severity-based CI gates.
- [x] Add a reusable GitHub Action for contract drift.

## Capability analysis

- Classify private-data sources, untrusted-content sources, external sinks, and
  destructive capabilities.
- Detect dangerous combinations across an entire server.
- Explain risk paths in terminal and self-contained HTML reports.

## Controlled red-team testing

- Run local servers in a locked-down Docker environment.
- Use synthetic filesystem, environment, and HTTP canaries.
- Test path traversal, command injection, SSRF, secret leakage, and instruction
  propagation without real user data.
- Require explicit authorization and strict limits for remote active testing.

## Release criteria

Version 1.0 requires stable report schemas, documented compatibility guarantees,
at least 90% core test coverage, a public benchmark, and use in three external
MCP repositories.
