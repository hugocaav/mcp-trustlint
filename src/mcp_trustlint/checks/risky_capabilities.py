from __future__ import annotations

import re
from dataclasses import dataclass

from mcp_trustlint.checks import Check
from mcp_trustlint.findings import Finding, Severity

CHECK_ID = "risky_capabilities"
OWASP_ID = "ASI05"
REMEDIATION = "Restrict this tool's scope or require human approval before invocation."

RISK_TERMS: dict[Severity, tuple[str, ...]] = {
    Severity.HIGH: (
        "command",
        "cmd",
        "exec",
        "execute",
        "shell",
        "eval",
        "script",
        "run",
    ),
    Severity.MEDIUM: (
        "write",
        "delete",
        "remove",
        "path",
        "file",
        "upload",
        "download",
        "url",
        "request",
        "fetch",
        "send",
    ),
    Severity.LOW: (
        "read",
        "query",
        "search",
        "list",
        "get",
    ),
}

SEVERITY_ORDER = (Severity.HIGH, Severity.MEDIUM, Severity.LOW)


@dataclass(frozen=True)
class RiskSignal:
    severity: Severity
    term: str
    source: str
    value: str


class RiskyCapabilitiesCheck(Check):
    def run(self, tools: list) -> list[Finding]:
        findings: list[Finding] = []

        for tool in tools:
            signals = _collect_signals(tool)
            if not signals:
                continue

            highest_severity = _highest_severity(signals)
            highest_signals = [
                signal for signal in signals if signal.severity == highest_severity
            ]
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    tool_name=getattr(tool, "name", "(unknown)"),
                    severity=highest_severity,
                    title=(
                        f"Tool exposes {highest_severity.value.lower()} risk "
                        "capability signals"
                    ),
                    description=_format_signal_description(highest_signals),
                    owasp_id=OWASP_ID,
                    source="heuristic",
                    remediation=REMEDIATION,
                )
            )

        return findings


def _collect_signals(tool: object) -> list[RiskSignal]:
    signals: list[RiskSignal] = []

    for parameter_name in _parameter_names(tool):
        signals.extend(_match_parameter_name(parameter_name))

    description = getattr(tool, "description", None) or ""
    signals.extend(_match_description(description))

    return signals


def _parameter_names(tool: object) -> list[str]:
    input_schema = getattr(tool, "input_schema", None) or {}
    properties = input_schema.get("properties")
    if not isinstance(properties, dict):
        return []

    return [name for name in properties if isinstance(name, str)]


def _match_parameter_name(parameter_name: str) -> list[RiskSignal]:
    normalized = parameter_name.lower()
    signals: list[RiskSignal] = []
    for severity, terms in RISK_TERMS.items():
        for term in terms:
            if term in normalized:
                signals.append(
                    RiskSignal(
                        severity=severity,
                        term=term,
                        source="parameter",
                        value=parameter_name,
                    )
                )

    return signals


def _match_description(description: str) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    for severity, terms in RISK_TERMS.items():
        for term in terms:
            if re.search(rf"\b{re.escape(term)}\w*\b", description, re.IGNORECASE):
                signals.append(
                    RiskSignal(
                        severity=severity,
                        term=term,
                        source="description",
                        value=term,
                    )
                )

    return signals


def _highest_severity(signals: list[RiskSignal]) -> Severity:
    severities = {signal.severity for signal in signals}
    for severity in SEVERITY_ORDER:
        if severity in severities:
            return severity

    return Severity.INFO


def _format_signal_description(signals: list[RiskSignal]) -> str:
    trigger_text = ", ".join(
        f"{signal.source} {signal.value!r} matched term {signal.term!r}"
        for signal in signals
    )
    return f"Risky capability signal detected: {trigger_text}."
