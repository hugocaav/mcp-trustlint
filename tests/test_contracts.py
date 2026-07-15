from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_trustlint.client import ToolInventoryItem
from mcp_trustlint.contracts import (
    SnapshotError,
    build_snapshot,
    diff_snapshot,
    load_snapshot,
    snapshot_fingerprint,
    write_snapshot,
)
from mcp_trustlint.findings import Severity


def test_snapshot_is_canonical_and_order_independent() -> None:
    tools = [
        ToolInventoryItem("zeta", "Last", {"properties": {"b": {}, "a": {}}}),
        ToolInventoryItem("alpha", "First", {"type": "object"}),
    ]

    first = build_snapshot(tools, target="python server.py --demo")
    second = build_snapshot(list(reversed(tools)), target="python server.py --demo")

    assert [tool["name"] for tool in first["tools"]] == ["alpha", "zeta"]
    assert first["tools"] == second["tools"]
    assert snapshot_fingerprint(first) == snapshot_fingerprint(second)
    assert first["target"] == "stdio: python (2 arguments)"


def test_snapshot_redacts_url_credentials_and_query() -> None:
    snapshot = build_snapshot(
        [],
        target="https://user:password@example.com:8443/mcp?token=secret#fragment",
    )

    assert snapshot["target"] == "https://example.com:8443/mcp"
    assert "password" not in json.dumps(snapshot)
    assert "secret" not in json.dumps(snapshot)


def test_snapshot_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "mcp-trustlint.lock.json"
    snapshot = build_snapshot([], target="python server.py")

    write_snapshot(snapshot, path)

    assert load_snapshot(path) == snapshot
    assert path.read_text(encoding="utf-8").endswith("\n")


def test_snapshot_rejects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    snapshot = build_snapshot([], target="python server.py")
    snapshot["tools"].append(
        {"name": "injected", "description": None, "input_schema": {}}
    )
    path.write_text(json.dumps(snapshot), encoding="utf-8")

    with pytest.raises(SnapshotError, match="fingerprint"):
        load_snapshot(path)


def test_snapshot_rejects_invalid_json_and_missing_file(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_text("not json", encoding="utf-8")

    with pytest.raises(SnapshotError, match="not valid JSON"):
        load_snapshot(invalid)
    with pytest.raises(SnapshotError, match="could not read"):
        load_snapshot(tmp_path / "missing.json")


def test_snapshot_rejects_non_json_schema() -> None:
    tool = ToolInventoryItem("invalid", None, {"value": object()})

    with pytest.raises(SnapshotError, match="not JSON serializable"):
        build_snapshot([tool], target="python server.py")


def test_snapshot_rejects_duplicate_tool_names() -> None:
    tools = [
        ToolInventoryItem("duplicate", "First", {}),
        ToolInventoryItem("duplicate", "Second", {}),
    ]

    with pytest.raises(SnapshotError, match="must be unique"):
        build_snapshot(tools, target="python server.py")


def test_diff_reports_added_removed_description_and_schema_changes() -> None:
    baseline = build_snapshot(
        [
            ToolInventoryItem("removed", "Old", {}),
            ToolInventoryItem("changed", "Before", {"type": "object"}),
        ],
        target="python server.py",
    )
    current = [
        ToolInventoryItem(
            "changed",
            "After",
            {"type": "object", "properties": {"command": {"type": "string"}}},
        ),
        ToolInventoryItem("added", "New", {}),
    ]

    findings = diff_snapshot(baseline, current)

    assert len(findings) == 4
    assert [(finding.tool_name, finding.severity) for finding in findings] == [
        ("added", Severity.HIGH),
        ("removed", Severity.LOW),
        ("changed", Severity.MEDIUM),
        ("changed", Severity.HIGH),
    ]
    assert {finding.source for finding in findings} == {"contract-diff"}
    assert {finding.check_id for finding in findings} == {"contract_drift"}


def test_diff_returns_no_findings_for_identical_contract() -> None:
    tools = [ToolInventoryItem("ping", "Pings.", {"type": "object"})]
    baseline = build_snapshot(tools, target="python server.py")

    assert diff_snapshot(baseline, tools) == []


@pytest.mark.parametrize(
    "target",
    ["", 'python "unterminated'],
)
def test_snapshot_handles_unusable_stdio_labels(target: str) -> None:
    snapshot = build_snapshot([], target=target)

    assert snapshot["target"].startswith("stdio:")
