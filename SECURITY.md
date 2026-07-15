# Security Policy

## Supported versions

MCP TrustLint is currently alpha software. Security fixes are applied to the
latest published release and the default branch.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting flow:

<https://github.com/hugocaav/mcp-trustlint/security/advisories/new>

Include the affected version, reproduction steps, expected impact, and any
suggested mitigation. Do not include real secrets or attack infrastructure.

You can expect an acknowledgement within five business days. Confirmed issues
will be coordinated privately until a fix and advisory are ready. Good-faith
research that avoids privacy violations, data destruction, service disruption,
and unauthorized targets is welcomed.

## Scope

Examples of in-scope issues include:

- A passive scan unexpectedly invoking a tool.
- Secret values appearing in logs or reports.
- Prompt injection escaping the classifier's data boundary.
- Unsafe command parsing or target handling.
- SARIF or JSON injection that changes report meaning.

False positives and new detection ideas are normal public issues, not private
security reports.
