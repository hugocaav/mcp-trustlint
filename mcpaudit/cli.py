from __future__ import annotations

import asyncio
import os
from typing import Annotated

import typer

from mcpaudit.checks import Check
from mcpaudit.checks.risky_capabilities import RiskyCapabilitiesCheck
from mcpaudit.checks.tool_poisoning import ToolPoisoningCheck
from mcpaudit.client import McpConnectionError, enumerate_tools, format_inventory
from mcpaudit.findings import Finding


app = typer.Typer(
    help="Audit MCP servers.",
    no_args_is_help=True,
)

REGISTERED_CHECKS: list[Check] = [
    ToolPoisoningCheck(),
    RiskyCapabilitiesCheck(),
]


@app.callback()
def main() -> None:
    """Audit MCP servers."""


@app.command()
def connect(
    target: Annotated[
        str,
        typer.Argument(
            help=(
                "MCP server target. Use a URL for HTTP/SSE, or a local command "
                'for stdio, e.g. "python server.py".'
            )
        ),
    ],
) -> None:
    """Connect to an MCP server and print its tool inventory."""
    try:
        tools = asyncio.run(enumerate_tools(target))
    except (McpConnectionError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary should show failures.
        typer.secho(f"Connection failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(format_inventory(tools))


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Argument(
            help=(
                "MCP server target. Use a URL for HTTP/SSE, or a local command "
                'for stdio, e.g. "python server.py".'
            )
        ),
    ],
    llm: Annotated[
        bool,
        typer.Option(
            "--llm",
            help="Run the opt-in OpenAI LLM classifier in addition to heuristics.",
        ),
    ] = False,
    llm_debug: Annotated[
        bool,
        typer.Option(
            "--llm-debug",
            help="Print OpenAI LLM classifier request/response diagnostics.",
        ),
    ] = False,
) -> None:
    """Connect to an MCP server and run security checks."""
    if llm_debug and not llm:
        typer.secho(
            "Error: --llm-debug requires --llm.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    if llm and not os.getenv("OPENAI_API_KEY"):
        typer.secho(
            "Error: --llm requires OPENAI_API_KEY to be set in the environment.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    try:
        tools = asyncio.run(enumerate_tools(target))
    except (McpConnectionError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary should show failures.
        typer.secho(f"Connection failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    findings = _run_checks(tools, include_llm=llm, llm_debug=llm_debug)
    typer.echo(_format_findings(findings))


def _run_checks(
    tools: list,
    *,
    include_llm: bool = False,
    llm_debug: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    checks = list(REGISTERED_CHECKS)
    if include_llm:
        from mcpaudit.checks.llm_poisoning import LLMPoisoningCheck

        checks.append(LLMPoisoningCheck(debug=True if llm_debug else None))

    for check in checks:
        findings.extend(check.run(tools))
    return findings


def _format_findings(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."

    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.tool_name, []).append(finding)

    sections = [f"Findings found: {len(findings)}"]
    for tool_name, tool_findings in grouped.items():
        sections.append("")
        sections.append(f"Tool: {tool_name}")
        for finding in tool_findings:
            sections.append(
                "\n".join(
                    [
                        f"  - {finding.check_id} [{finding.severity.value}] {finding.title}",
                        f"    OWASP: {finding.owasp_id}",
                        f"    Description: {finding.description}",
                        f"    Remediation: {finding.remediation}",
                    ]
                )
            )

    return "\n".join(sections)


if __name__ == "__main__":
    app()
