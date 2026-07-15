# Contributing to MCP TrustLint

Thank you for helping make MCP servers safer. Contributions should keep the
scanner explainable, reproducible, and passive by default.

## Development setup

MCP TrustLint supports Python 3.11 and newer. The commands below assume a Linux
or WSL shell.

```bash
git clone https://github.com/hugocaav/mcp-trustlint.git
cd mcp-trustlint
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,llm]"
```

Run the quality suite before opening a pull request:

```bash
ruff check .
ruff format --check .
mypy src/mcp_trustlint
pytest --cov=mcp_trustlint
```

## Pull requests

- Keep changes focused and explain the security behavior they introduce.
- Add tests for positive, negative, and boundary cases.
- Update rule documentation and the changelog when behavior changes.
- Never include real credentials, private files, or live exploit targets.
- Preserve offline, read-only behavior unless a feature is explicitly opt-in.

## Adding detection rules

A rule should be easy for a user to understand and challenge. Include a stable
identifier, severity, evidence, remediation, source, and a standards or research
reference where available. Rules that make network calls or invoke MCP tools are
not accepted into the passive scanner.

Fixture servers may advertise malicious behavior, but their implementation must
return harmless synthetic data.

## Reporting security issues

Do not open a public issue for vulnerabilities in MCP TrustLint. Follow the
private process in [SECURITY.md](SECURITY.md).
