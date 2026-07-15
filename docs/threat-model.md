# Threat Model

## Goal

MCP TrustLint helps server authors detect risky declarations before an MCP server
is connected to an AI agent. It is a preflight signal, not a runtime security
boundary.

## Protected assets

- User secrets and local files accessible to an MCP host.
- Integrity of the model's instructions and user intent.
- Trust in a server's advertised name, schema, and capabilities.
- CI evidence used to approve an MCP server release.

## Adversaries

- A malicious MCP server author who embeds model-directed instructions.
- A compromised dependency or release that changes advertised tools.
- A benign author who accidentally exposes excessive agency.
- Tool metadata designed to evade exact keyword matching.

## Current controls

- The passive scanner never invokes advertised tools.
- Metadata checks use bounded local processing.
- The LLM classifier receives descriptions inside explicit untrusted-data
  delimiters and is instructed not to obey them.
- LLM output uses a strict JSON schema and defensive validation.
- API credentials are read from the environment and are never serialized.
- SARIF and JSON are generated from typed findings rather than raw server output.

## Known limitations

- Starting a stdio target executes the supplied command with the user's current
  permissions. Only start code you trust or isolate it separately.
- A server can lie in its metadata; passive inspection cannot prove behavior.
- Keyword rules can produce false positives and false negatives.
- LLM classifications are probabilistic and depend on an external provider.
- Authentication quality, authorization scope, package provenance, runtime tool
  calls, and implementation vulnerabilities are not yet evaluated.
- HTTP fallback errors may reveal operational details to the local user, but are
  not included in successful reports.

## Out of scope for the alpha

- Guaranteeing that a server is safe.
- Automatically invoking, exploiting, or modifying a server.
- Acting as a production proxy or policy enforcement gateway.
- Uploading inventories to a hosted service.

## Future active testing boundary

Active tests will be a separate explicit command. Local targets will run as a
non-root container with an ephemeral filesystem, resource limits, fake canary
secrets, and no external network. Remote active testing will require an explicit
ownership attestation and will exclude destructive payloads.
