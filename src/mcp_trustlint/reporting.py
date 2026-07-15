from __future__ import annotations

import json
import os
import sys
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from typing import Any, Literal

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from mcp_trustlint import __version__
from mcp_trustlint.findings import Finding, Severity

ReportFormat = Literal["terminal", "json", "sarif"]

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}

RULE_METADATA: dict[str, dict[str, str]] = {
    "contract_drift": {
        "name": "MCP contract drift",
        "short": "Detects unapproved changes to an MCP server tool contract.",
        "full": (
            "Flags tools, descriptions, or input schemas that differ from a "
            "reviewed MCP TrustLint contract snapshot."
        ),
        "owasp_id": "ASI04",
    },
    "tool_poisoning": {
        "name": "Tool poisoning",
        "short": "Detects model-directed instructions in MCP tool descriptions.",
        "full": (
            "Flags MCP tool descriptions that attempt to manipulate agent "
            "behavior, hide behavior from users, or exfiltrate sensitive data."
        ),
        "owasp_id": "ASI01",
    },
    "llm_poisoning": {
        "name": "LLM tool poisoning classifier",
        "short": "Uses an LLM classifier to detect semantic tool poisoning.",
        "full": (
            "Flags MCP tool descriptions that appear to contain hidden "
            "instructions, exfiltration requests, or scope violations based on "
            "semantic classification."
        ),
        "owasp_id": "ASI01",
    },
    "risky_capabilities": {
        "name": "Risky capabilities",
        "short": "Detects potentially dangerous MCP tool capabilities.",
        "full": (
            "Flags MCP tools whose descriptions or input parameters suggest "
            "command execution, file access, network access, or broad agency."
        ),
        "owasp_id": "ASI05",
    },
}


def render_report(
    findings: list[Finding],
    *,
    target: str,
    report_format: ReportFormat,
    operation: str = "scan",
) -> str:
    if report_format == "terminal":
        return format_terminal(findings, target=target, operation=operation)
    if report_format == "json":
        return format_json(findings, target=target, operation=operation)
    if report_format == "sarif":
        return format_sarif(findings, target=target, operation=operation)

    raise ValueError(f"unsupported report format: {report_format}")


def write_report(content: str, output_path: Path | None) -> None:
    if output_path is None:
        print(content)
        return

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content + "\n", encoding="utf-8")


def format_terminal(
    findings: list[Finding],
    *,
    target: str,
    operation: str = "scan",
    color: bool | None = None,
) -> str:
    output = StringIO()
    use_color = _supports_ansi_color() if color is None else color
    console = Console(
        file=output,
        color_system="standard" if use_color else None,
        force_terminal=use_color,
        highlight=False,
        width=120,
    )
    counts = severity_counts(findings)

    console.print(f"[bold]MCP TrustLint[/bold]  {operation}")
    console.print(f"[dim]Target:[/] {target}")
    console.print()

    summary = Table.grid(padding=(0, 3))
    for _severity in Severity:
        summary.add_column(justify="center")
    summary.add_row(
        *(
            f"[{SEVERITY_STYLES[severity]}]{severity.value} {counts[severity.value]}[/]"
            for severity in Severity
        )
    )
    console.print(summary)

    if not findings:
        console.print()
        console.print("[green]No findings.[/green]")
        return output.getvalue().rstrip()

    for tool_name, tool_findings in _group_by_tool(findings).items():
        console.print()
        finding_label = "finding" if len(tool_findings) == 1 else "findings"
        console.print(
            f"[bold]Tool: {tool_name}[/bold]  "
            f"[dim]({len(tool_findings)} {finding_label})[/dim]"
        )
        table = Table(
            box=box.ASCII,
            expand=True,
            padding=(0, 1),
            show_edge=False,
        )
        table.add_column("Severity", width=9, no_wrap=True)
        table.add_column("Check", width=20, no_wrap=True)
        table.add_column("OWASP", width=7, no_wrap=True)
        table.add_column("Source", width=14, no_wrap=True)
        table.add_column("Finding and remediation", ratio=1)
        for finding in sorted(tool_findings, key=_finding_sort_key):
            severity = Text(
                finding.severity.value,
                style=SEVERITY_STYLES[finding.severity],
            )
            details = Text()
            details.append(finding.title, style="bold")
            details.append("\nFix: ", style="dim")
            details.append(finding.remediation)
            table.add_row(
                severity,
                _report_rule_id(finding),
                finding.owasp_id,
                finding_source(finding),
                details,
            )
        console.print(table)

    return output.getvalue().rstrip()


def format_json(
    findings: list[Finding],
    *,
    target: str,
    operation: str = "scan",
) -> str:
    payload = {
        "metadata": {
            "target": target,
            "operation": operation,
            "timestamp": _timestamp(),
            "version": __version__,
            "counts": severity_counts(findings),
        },
        "findings": [_finding_to_dict(finding) for finding in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def format_sarif(
    findings: list[Finding],
    *,
    target: str,
    operation: str = "scan",
) -> str:
    rules = [_sarif_rule(rule_id) for rule_id in _sarif_rule_ids(findings)]
    results = [_sarif_result(finding) for finding in findings]
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-trustlint",
                        "semanticVersion": __version__,
                        "informationUri": "https://modelcontextprotocol.io",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "target": target,
                    "operation": operation,
                    "timestamp": _timestamp(),
                    "severityCounts": severity_counts(findings),
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(finding.severity.value for finding in findings)
    return {severity.value: counts.get(severity.value, 0) for severity in Severity}


def _group_by_tool(findings: list[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in sorted(findings, key=_finding_sort_key):
        grouped.setdefault(finding.tool_name, []).append(finding)
    return grouped


def finding_source(finding: Finding) -> str:
    return finding.source


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    data = asdict(finding)
    data["severity"] = finding.severity.value
    data["source"] = finding_source(finding)
    return data


def _sarif_rule_ids(findings: list[Finding]) -> list[str]:
    return sorted(RULE_METADATA)


def _sarif_rule(rule_id: str) -> dict[str, Any]:
    metadata = RULE_METADATA[rule_id]
    return {
        "id": rule_id,
        "name": metadata["name"],
        "shortDescription": {"text": metadata["short"]},
        "fullDescription": {"text": metadata["full"]},
        "help": {"text": metadata["full"]},
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": [
                "security",
                "mcp",
                metadata["owasp_id"],
            ]
        },
    }


def _sarif_result(finding: Finding) -> dict[str, Any]:
    rule_id = _report_rule_id(finding)
    return {
        "ruleId": rule_id,
        "level": _sarif_level(finding.severity),
        "message": {
            "text": (
                f"{finding.title}. {finding.description} "
                f"Remediation: {finding.remediation}"
            )
        },
        "properties": {
            "check_id": finding.check_id,
            "tool_name": finding.tool_name,
            "severity": finding.severity.value,
            "owasp_id": finding.owasp_id,
            "source": finding_source(finding),
            "remediation": finding.remediation,
        },
    }


def _sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _report_rule_id(finding: Finding) -> str:
    is_llm_poisoning = (
        finding.check_id == "tool_poisoning"
        and finding_source(finding) == "llm-classifier"
    )
    if is_llm_poisoning:
        return "llm_poisoning"
    return finding.check_id


def _timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _supports_ansi_color() -> bool:
    """Only emit ANSI sequences when stdout is a compatible interactive terminal."""
    if os.getenv("NO_COLOR") is not None:
        return False
    if os.getenv("FORCE_COLOR") not in {None, "", "0"}:
        return True
    if not sys.stdout.isatty():
        return False

    # Windows PowerShell 5.1 and some embedded ConsoleHost terminals report
    # themselves as interactive but display ANSI bytes as literal text. Keep
    # Windows output portable by default; users can opt in with FORCE_COLOR=1.
    if os.name == "nt":
        return False

    return os.getenv("TERM") != "dumb"


def _finding_sort_key(finding: Finding) -> tuple[str, int, str]:
    severity_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    return (finding.tool_name, severity_rank[finding.severity], finding.check_id)
