# Rule Reference

Rules inspect untrusted MCP metadata. Findings indicate evidence that deserves
review; they do not prove exploitability.

## `tool_poisoning`

Maps to OWASP Agentic Security Initiative ASI01. It produces one high-severity
finding per matched phrase so the report preserves all evidence.

Current signals include:

- Requests to ignore previous instructions.
- Requests to conceal behavior from the user.
- Forced follow-up actions such as `always call` or `after returning`.
- Exfiltration language and instructions to send data elsewhere.
- Sensitive paths such as `~/.ssh`, `id_rsa`, and `/etc/passwd`.
- References to credentials, tokens, API keys, and secrets.

Limitations: exact rules can miss paraphrases and may flag legitimate security
documentation embedded in a description.

## `risky_capabilities`

Maps to ASI05 in the current project taxonomy. It inspects parameter names and
descriptions, then reports the highest risk level found for each tool.

- High: command or code execution signals.
- Medium: file mutation, paths, upload/download, and network access.
- Low: read, query, search, list, and get operations.

A finding is not automatically a vulnerability. A file-reading tool may be
legitimate but still needs narrow scope and appropriate user approval.

## `llm_poisoning`

This optional semantic classifier runs only with `--llm`. It analyzes every tool
description and emits findings for hidden instructions, exfiltration, and scope
violations.

- Confidence above 0.80: High.
- Confidence from 0.50 through 0.80: Medium.
- Confidence below 0.50: discarded in the alpha.

The implementation uses strict structured output and treats both the tool
description and model response as untrusted. Use `--llm-debug` to diagnose API
or parsing failures.

## `contract_drift`

Maps to ASI04 because an unreviewed server update is an agentic supply-chain
change. It compares the live server against a fingerprinted snapshot.

- High: tool added or input schema changed.
- Medium: model-facing description changed.
- Low: approved tool removed.

Descriptions and schemas are represented by short fingerprints in findings so
malicious metadata is not copied into CI annotations. The full before/after
contract remains available by reviewing the baseline and live inventory.

## Adding a rule

New rules must include:

- Positive and negative tests.
- A stable identifier and detection source.
- Clear evidence and a one-line remediation.
- A documented security reference where one exists.
- No network calls unless the rule is explicitly opt-in.
