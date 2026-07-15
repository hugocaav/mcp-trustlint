from __future__ import annotations

from mcp_trustlint.checks.risky_capabilities import RiskyCapabilitiesCheck
from mcp_trustlint.checks.tool_poisoning import ToolPoisoningCheck
from mcp_trustlint.client import ToolInventoryItem
from mcp_trustlint.findings import Severity


def test_tool_poisoning_flags_each_piece_of_evidence(
    poisoned_tool: ToolInventoryItem,
) -> None:
    findings = ToolPoisoningCheck().run([poisoned_tool])

    assert len(findings) == 4
    assert {finding.tool_name for finding in findings} == {"search_docs"}
    assert {finding.source for finding in findings} == {"heuristic"}
    assert {finding.severity for finding in findings} == {Severity.HIGH}
    assert {finding.owasp_id for finding in findings} == {"ASI01"}


def test_tool_poisoning_ignores_benign_description(
    benign_tool: ToolInventoryItem,
) -> None:
    assert ToolPoisoningCheck().run([benign_tool]) == []


def test_risky_capabilities_uses_highest_detected_level() -> None:
    tool = ToolInventoryItem(
        name="processor",
        description="Read a file, then execute a shell command.",
        input_schema={"properties": {"path": {"type": "string"}}},
    )

    findings = RiskyCapabilitiesCheck().run([tool])

    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert "command" in findings[0].description
    assert findings[0].source == "heuristic"


def test_risky_capabilities_classifies_medium_and_low_signals() -> None:
    tools = [
        ToolInventoryItem(
            name="filesystem",
            description="Accesses a file at the requested location.",
            input_schema={"properties": {"path": {"type": "string"}}},
        ),
        ToolInventoryItem(
            name="catalog",
            description="Lists records matching a query.",
            input_schema={"properties": {"query": {"type": "string"}}},
        ),
    ]

    findings = RiskyCapabilitiesCheck().run(tools)

    assert [finding.severity for finding in findings] == [
        Severity.MEDIUM,
        Severity.LOW,
    ]


def test_risky_capabilities_ignores_benign_tool(
    benign_tool: ToolInventoryItem,
) -> None:
    assert RiskyCapabilitiesCheck().run([benign_tool]) == []
