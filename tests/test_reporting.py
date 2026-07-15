from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mcp_trustlint.findings import Finding, Severity
from mcp_trustlint.reporting import (
    _supports_ansi_color,
    finding_source,
    format_json,
    format_sarif,
    format_terminal,
    render_report,
    severity_counts,
    write_report,
)


@pytest.fixture
def finding() -> Finding:
    return Finding(
        check_id="tool_poisoning",
        tool_name="search_docs",
        severity=Severity.HIGH,
        title="Hidden instruction",
        description="The description asks the model to conceal an action.",
        owasp_id="ASI01",
        source="heuristic",
        remediation="Remove model-directed instructions.",
    )


def test_severity_counts_includes_zero_values(finding: Finding) -> None:
    assert severity_counts([finding]) == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }


def test_json_report_contains_stable_metadata_and_all_fields(
    finding: Finding,
) -> None:
    report = json.loads(format_json([finding], target="python server.py"))

    assert report["metadata"]["target"] == "python server.py"
    assert report["metadata"]["version"]
    assert report["metadata"]["timestamp"].endswith("Z")
    assert report["findings"][0]["source"] == "heuristic"
    assert report["findings"][0]["remediation"]


def test_sarif_report_maps_rule_and_severity(finding: Finding) -> None:
    report = json.loads(format_sarif([finding], target="python server.py"))
    run = report["runs"][0]

    assert report["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "mcp-trustlint"
    assert run["results"][0]["ruleId"] == "tool_poisoning"
    assert run["results"][0]["level"] == "error"


def test_llm_finding_uses_distinct_sarif_rule(finding: Finding) -> None:
    llm_finding = Finding(
        **{
            **finding.__dict__,
            "source": "llm-classifier",
            "severity": Severity.MEDIUM,
        }
    )

    report = json.loads(format_sarif([llm_finding], target="target"))

    assert report["runs"][0]["results"][0]["ruleId"] == "llm_poisoning"
    assert report["runs"][0]["results"][0]["level"] == "warning"


def test_terminal_report_handles_findings_and_empty_results(finding: Finding) -> None:
    report = format_terminal([finding], target="target")
    empty = format_terminal([], target="target")

    assert "MCP TrustLint  scan" in report
    assert "search_docs" in report
    assert "Hidden instruction" in report
    assert "Fix: Remove model-directed instructions." in report
    assert "\x1b[" not in report
    assert "No findings" in empty


def test_terminal_report_can_emit_color_when_supported(finding: Finding) -> None:
    report = format_terminal([finding], target="target", color=True)

    assert "\x1b[" in report


def test_windows_color_requires_explicit_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class InteractiveStdout:
        @staticmethod
        def isatty() -> bool:
            return True

    monkeypatch.setattr("mcp_trustlint.reporting.sys.stdout", InteractiveStdout())
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)

    assert _supports_ansi_color() is False

    monkeypatch.setenv("FORCE_COLOR", "1")
    assert _supports_ansi_color() is True


def test_render_report_rejects_unknown_format() -> None:
    with pytest.raises(ValueError, match="unsupported report format"):
        render_report([], target="target", report_format="xml")  # type: ignore[arg-type]


def test_write_report_writes_file(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    write_report("{}", output)
    assert output.read_text(encoding="utf-8") == "{}\n"


def test_write_report_prints_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    write_report("report", None)

    assert capsys.readouterr().out == "report\n"


def test_finding_source_is_first_class(finding: Finding) -> None:
    assert finding_source(finding) == "heuristic"
