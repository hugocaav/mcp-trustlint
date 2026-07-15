from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Annotated

import typer

from mcp_trustlint.checks import Check
from mcp_trustlint.checks.risky_capabilities import RiskyCapabilitiesCheck
from mcp_trustlint.checks.tool_poisoning import ToolPoisoningCheck
from mcp_trustlint.client import McpConnectionError, enumerate_tools, format_inventory
from mcp_trustlint.contracts import (
    DEFAULT_SNAPSHOT_PATH,
    SnapshotError,
    build_snapshot,
    diff_snapshot,
    load_snapshot,
    snapshot_fingerprint,
    write_snapshot,
)
from mcp_trustlint.findings import Finding
from mcp_trustlint.reporting import ReportFormat, render_report, write_report

app = typer.Typer(
    help="Audit MCP server contracts before they reach an AI agent.",
    no_args_is_help=True,
)

REGISTERED_CHECKS: list[Check] = [
    ToolPoisoningCheck(),
    RiskyCapabilitiesCheck(),
]


@app.callback()
def main() -> None:
    """Audit MCP server contracts before they reach an AI agent."""


@app.command()
def inspect(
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
    _print_inventory(target)


@app.command(hidden=True)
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
    """Deprecated alias for inspect."""
    _print_inventory(target)


def _print_inventory(target: str) -> None:
    try:
        tools = asyncio.run(enumerate_tools(target))
    except (McpConnectionError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary should show failures.
        typer.secho(f"Connection failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(format_inventory(tools))


@app.command("snapshot")
def snapshot_command(
    target: Annotated[
        str,
        typer.Argument(
            help=(
                "MCP server target. Use a URL for HTTP/SSE, or a local command "
                'for stdio, e.g. "python server.py".'
            )
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Write the approved contract snapshot to this path.",
        ),
    ] = DEFAULT_SNAPSHOT_PATH,
) -> None:
    """Save a canonical, reviewable snapshot of the server tool contract."""
    try:
        tools = asyncio.run(enumerate_tools(target))
        snapshot = build_snapshot(tools, target=target)
        write_snapshot(snapshot, output)
    except (McpConnectionError, SnapshotError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary should show failures.
        typer.secho(f"Snapshot failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    typer.echo(f"Snapshot written to {output}")
    typer.echo(f"Fingerprint: {snapshot_fingerprint(snapshot)}")


@app.command("diff")
def diff_command(
    target: Annotated[
        str,
        typer.Argument(
            help=(
                "MCP server target. Use a URL for HTTP/SSE, or a local command "
                'for stdio, e.g. "python server.py".'
            )
        ),
    ],
    baseline_path: Annotated[
        Path,
        typer.Option(
            "--baseline",
            help="Approved contract snapshot to compare against.",
        ),
    ] = DEFAULT_SNAPSHOT_PATH,
    report_format: Annotated[
        ReportFormat,
        typer.Option("--format", help="Report format."),
    ] = "terminal",
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help="Write the drift report to a file instead of stdout.",
        ),
    ] = None,
) -> None:
    """Compare a live server against an approved contract snapshot."""
    try:
        baseline = load_snapshot(baseline_path)
        tools = asyncio.run(enumerate_tools(target))
        findings = diff_snapshot(baseline, tools)
    except (McpConnectionError, SnapshotError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary should show failures.
        typer.secho(f"Contract diff failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    report = render_report(
        findings,
        target=target,
        report_format=report_format,
        operation="diff",
    )
    write_report(report, output)
    if findings:
        raise typer.Exit(code=1)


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
    report_format: Annotated[
        ReportFormat,
        typer.Option(
            "--format",
            help="Report format.",
        ),
    ] = "terminal",
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help="Write the report to a file instead of stdout.",
        ),
    ] = None,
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
    report = render_report(findings, target=target, report_format=report_format)
    write_report(report, output)


def _run_checks(
    tools: list,
    *,
    include_llm: bool = False,
    llm_debug: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    checks = list(REGISTERED_CHECKS)
    if include_llm:
        from mcp_trustlint.checks.llm_poisoning import LLMPoisoningCheck

        checks.append(LLMPoisoningCheck(debug=True if llm_debug else None))

    for check in checks:
        findings.extend(check.run(tools))
    return findings


if __name__ == "__main__":
    app()
