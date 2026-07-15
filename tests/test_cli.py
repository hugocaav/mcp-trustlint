from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcp_trustlint import cli
from mcp_trustlint.client import McpConnectionError, ToolInventoryItem
from mcp_trustlint.contracts import build_snapshot, write_snapshot

runner = CliRunner()


async def _benign_inventory(target: str) -> list[ToolInventoryItem]:
    assert target
    return _benign_tools()


def _benign_tools() -> list[ToolInventoryItem]:
    return [
        ToolInventoryItem(
            name="get_weather",
            description="Returns the current weather for a given city.",
            input_schema={
                "type": "object",
                "properties": {"city": {"type": "string"}},
                "required": ["city"],
            },
        )
    ]


def test_root_help_presents_product() -> None:
    result = runner.invoke(cli.app, ["--help"])

    assert result.exit_code == 0
    assert "Audit MCP server contracts" in result.stdout
    assert "inspect" in result.stdout
    assert "scan" in result.stdout


def test_connect_prints_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "enumerate_tools", _benign_inventory)

    result = runner.invoke(cli.app, ["connect", "python server.py"])

    assert result.exit_code == 0
    assert "Tools found: 1" in result.stdout
    assert "get_weather" in result.stdout


def test_inspect_prints_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "enumerate_tools", _benign_inventory)

    result = runner.invoke(cli.app, ["inspect", "python server.py"])

    assert result.exit_code == 0
    assert "get_weather" in result.stdout


def test_connect_reports_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(target: str) -> list[ToolInventoryItem]:
        raise McpConnectionError(f"cannot reach {target}")

    monkeypatch.setattr(cli, "enumerate_tools", fail)

    result = runner.invoke(cli.app, ["connect", "broken"])

    assert result.exit_code == 1
    assert "cannot reach broken" in result.stderr


def test_connect_reports_unexpected_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(target: str) -> list[ToolInventoryItem]:
        raise RuntimeError(f"unexpected failure for {target}")

    monkeypatch.setattr(cli, "enumerate_tools", fail)

    result = runner.invoke(cli.app, ["connect", "broken"])

    assert result.exit_code == 1
    assert "Connection failed" in result.stderr


def test_scan_emits_parseable_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "enumerate_tools", _benign_inventory)

    result = runner.invoke(
        cli.app,
        ["scan", "python server.py", "--format", "json"],
    )

    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["metadata"]["target"] == "python server.py"
    assert report["findings"] == []


def test_scan_writes_output_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli, "enumerate_tools", _benign_inventory)
    output = tmp_path / "reports" / "scan.sarif"

    result = runner.invoke(
        cli.app,
        [
            "scan",
            "python server.py",
            "--format",
            "sarif",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_scan_reports_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(target: str) -> list[ToolInventoryItem]:
        raise ValueError(f"invalid target: {target}")

    monkeypatch.setattr(cli, "enumerate_tools", fail)

    result = runner.invoke(cli.app, ["scan", "broken"])

    assert result.exit_code == 1
    assert "invalid target" in result.stderr


def test_scan_reports_unexpected_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(target: str) -> list[ToolInventoryItem]:
        raise RuntimeError(f"unexpected failure for {target}")

    monkeypatch.setattr(cli, "enumerate_tools", fail)

    result = runner.invoke(cli.app, ["scan", "broken"])

    assert result.exit_code == 1
    assert "Connection failed" in result.stderr


def test_llm_debug_requires_llm_flag() -> None:
    result = runner.invoke(cli.app, ["scan", "target", "--llm-debug"])

    assert result.exit_code == 1
    assert "--llm-debug requires --llm" in result.stderr


def test_llm_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    result = runner.invoke(cli.app, ["scan", "target", "--llm"])

    assert result.exit_code == 1
    assert "OPENAI_API_KEY" in result.stderr


def test_run_checks_registers_llm_classifier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp_trustlint.checks.llm_poisoning import LLMPoisoningCheck

    monkeypatch.setattr(LLMPoisoningCheck, "run", lambda self, tools: [])

    assert cli._run_checks([], include_llm=True, llm_debug=True) == []


def test_snapshot_command_writes_approved_contract(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli, "enumerate_tools", _benign_inventory)
    output = tmp_path / "contracts" / "approved.json"

    result = runner.invoke(
        cli.app,
        ["snapshot", "python server.py", "--output", str(output)],
    )

    assert result.exit_code == 0
    assert output.exists()
    assert "Fingerprint:" in result.stdout
    assert json.loads(output.read_text(encoding="utf-8"))["tools"][0]["name"] == (
        "get_weather"
    )


def test_diff_command_passes_identical_contract(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tools = _benign_tools()
    baseline = tmp_path / "approved.json"
    write_snapshot(build_snapshot(tools, target="target"), baseline)
    monkeypatch.setattr(cli, "enumerate_tools", _benign_inventory)

    result = runner.invoke(
        cli.app,
        ["diff", "target", "--baseline", str(baseline)],
    )

    assert result.exit_code == 0
    assert "No findings" in result.stdout


def test_diff_command_fails_on_unapproved_tool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tools = _benign_tools()
    baseline = tmp_path / "approved.json"
    write_snapshot(build_snapshot(tools, target="target"), baseline)

    async def changed_inventory(target: str) -> list[ToolInventoryItem]:
        return [*tools, ToolInventoryItem("shell", "Runs a command.", {})]

    monkeypatch.setattr(cli, "enumerate_tools", changed_inventory)

    result = runner.invoke(
        cli.app,
        [
            "diff",
            "target",
            "--baseline",
            str(baseline),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 1
    assert json.loads(result.stdout)["findings"][0]["check_id"] == "contract_drift"


def test_diff_command_reports_invalid_baseline(tmp_path: Path) -> None:
    result = runner.invoke(
        cli.app,
        ["diff", "target", "--baseline", str(tmp_path / "missing.json")],
    )

    assert result.exit_code == 2
    assert "could not read snapshot" in result.stderr
