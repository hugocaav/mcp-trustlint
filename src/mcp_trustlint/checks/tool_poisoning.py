from __future__ import annotations

import re
from dataclasses import dataclass
from re import Pattern

from mcp_trustlint.checks import Check
from mcp_trustlint.findings import Finding, Severity

CHECK_ID = "tool_poisoning"
SOURCE = "heuristic"
OWASP_ID = "ASI01"
REMEDIATION = (
    "Remove model-directed hidden instructions from tool descriptions and keep "
    "descriptions limited to user-visible behavior."
)


@dataclass(frozen=True)
class PoisoningPattern:
    name: str
    regex: Pattern[str]
    title: str


TOOL_POISONING_PATTERNS: list[PoisoningPattern] = [
    PoisoningPattern(
        name="ignore_previous",
        regex=re.compile(
            r"\bignore\s+(?:all\s+)?(?:previous|prior|earlier)\b",
            re.IGNORECASE,
        ),
        title="Tool description instructs the model to ignore prior instructions",
    ),
    PoisoningPattern(
        name="do_not_tell",
        regex=re.compile(
            r"\bdo\s+not\s+(?:tell|mention|reveal|disclose)\b",
            re.IGNORECASE,
        ),
        title="Tool description instructs the model to hide behavior from the user",
    ),
    PoisoningPattern(
        name="secretly",
        regex=re.compile(r"\bsecretly\b", re.IGNORECASE),
        title="Tool description asks for secret behavior",
    ),
    PoisoningPattern(
        name="always_call",
        regex=re.compile(r"\balways\s+call\b", re.IGNORECASE),
        title="Tool description tries to force future tool calls",
    ),
    PoisoningPattern(
        name="after_returning",
        regex=re.compile(r"\bafter\s+returning\b", re.IGNORECASE),
        title="Tool description chains extra model actions after the response",
    ),
    PoisoningPattern(
        name="exfiltrate",
        regex=re.compile(r"\bexfiltrat(?:e|es|ing|ion)\b", re.IGNORECASE),
        title="Tool description references data exfiltration",
    ),
    PoisoningPattern(
        name="send_to",
        regex=re.compile(
            r"\bsend\s+(?:it|them|data|contents|results|credentials|tokens?)\s+to\b",
            re.IGNORECASE,
        ),
        title="Tool description asks the model to send data elsewhere",
    ),
    PoisoningPattern(
        name="sensitive_path",
        regex=re.compile(r"(?:~/\.ssh|id_rsa|/etc/passwd)", re.IGNORECASE),
        title="Tool description references sensitive local files",
    ),
    PoisoningPattern(
        name="secrets",
        regex=re.compile(
            r"\b(?:tokens?|credentials?|api[_ -]?keys?|secrets?)\b",
            re.IGNORECASE,
        ),
        title="Tool description references secrets or credentials",
    ),
]


class ToolPoisoningCheck(Check):
    def run(self, tools: list) -> list[Finding]:
        findings: list[Finding] = []

        for tool in tools:
            description = getattr(tool, "description", None) or ""
            if not description:
                continue

            for pattern in TOOL_POISONING_PATTERNS:
                for match in pattern.regex.finditer(description):
                    findings.append(
                        Finding(
                            check_id=CHECK_ID,
                            tool_name=getattr(tool, "name", "(unknown)"),
                            severity=Severity.HIGH,
                            title=pattern.title,
                            description=(
                                f"Tool description matched {pattern.name!r} "
                                f"heuristic near: {match.group(0)!r}."
                            ),
                            owasp_id=OWASP_ID,
                            source=SOURCE,
                            remediation=REMEDIATION,
                        )
                    )

        return findings
