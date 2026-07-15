from __future__ import annotations

import hashlib
import json
import shlex
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit, urlunsplit

from mcp_trustlint.client import ToolInventoryItem, is_http_target
from mcp_trustlint.findings import Finding, Severity

SNAPSHOT_SCHEMA_VERSION = 1
DEFAULT_SNAPSHOT_PATH = Path("mcp-trustlint.lock.json")
CHECK_ID = "contract_drift"
SOURCE = "contract-diff"
OWASP_ID = "ASI04"


class SnapshotError(ValueError):
    """Raised when a contract snapshot is malformed or has been corrupted."""


def build_snapshot(
    tools: list[ToolInventoryItem],
    *,
    target: str,
) -> dict[str, Any]:
    contracts = _tool_contracts(tools)
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "generated_at": _timestamp(),
        "target": _safe_target_label(target),
        "fingerprint": _fingerprint(contracts),
        "tools": contracts,
    }


def write_snapshot(snapshot: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def load_snapshot(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SnapshotError(f"could not read snapshot {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"snapshot {path} is not valid JSON: {exc}") from exc

    _validate_snapshot(data)
    return cast(dict[str, Any], data)


def diff_snapshot(
    baseline: dict[str, Any],
    current_tools: list[ToolInventoryItem],
) -> list[Finding]:
    _validate_snapshot(baseline)
    baseline_tools = {tool["name"]: tool for tool in baseline["tools"]}
    current_tools_by_name = {
        tool["name"]: tool for tool in _tool_contracts(current_tools)
    }
    findings: list[Finding] = []

    for tool_name in sorted(current_tools_by_name.keys() - baseline_tools.keys()):
        findings.append(
            _drift_finding(
                tool_name=tool_name,
                severity=Severity.HIGH,
                title="Tool added after contract approval",
                description=(
                    "The live server exposes a tool that is absent from the approved "
                    "contract snapshot."
                ),
                remediation="Review the new tool and refresh the snapshot if approved.",
            )
        )

    for tool_name in sorted(baseline_tools.keys() - current_tools_by_name.keys()):
        findings.append(
            _drift_finding(
                tool_name=tool_name,
                severity=Severity.LOW,
                title="Tool removed after contract approval",
                description=(
                    "The approved contract contains a tool that the live server no "
                    "longer exposes."
                ),
                remediation="Confirm the removal and refresh the approved snapshot.",
            )
        )

    for tool_name in sorted(baseline_tools.keys() & current_tools_by_name.keys()):
        before = baseline_tools[tool_name]
        after = current_tools_by_name[tool_name]

        if before["description"] != after["description"]:
            findings.append(
                _drift_finding(
                    tool_name=tool_name,
                    severity=Severity.MEDIUM,
                    title="Tool description changed after contract approval",
                    description=_changed_value_description(
                        "description",
                        before["description"],
                        after["description"],
                    ),
                    remediation=(
                        "Review the new model-facing description and refresh the "
                        "snapshot if approved."
                    ),
                )
            )

        if before["input_schema"] != after["input_schema"]:
            findings.append(
                _drift_finding(
                    tool_name=tool_name,
                    severity=Severity.HIGH,
                    title="Tool input schema changed after contract approval",
                    description=_changed_value_description(
                        "input schema",
                        before["input_schema"],
                        after["input_schema"],
                    ),
                    remediation=(
                        "Review the changed parameters and refresh the snapshot if "
                        "the expanded contract is intentional."
                    ),
                )
            )

    return findings


def snapshot_fingerprint(snapshot: dict[str, Any]) -> str:
    _validate_snapshot(snapshot)
    return str(snapshot["fingerprint"])


def _tool_contracts(tools: list[ToolInventoryItem]) -> list[dict[str, Any]]:
    contracts = sorted(
        [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": _normalize_json(tool.input_schema),
            }
            for tool in tools
        ],
        key=lambda tool: tool["name"],
    )
    names = [str(tool["name"]) for tool in contracts]
    if len(names) != len(set(names)):
        raise SnapshotError("tool names must be unique within a contract snapshot")
    return contracts


def _normalize_json(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, sort_keys=True))
    except (TypeError, ValueError) as exc:
        raise SnapshotError(f"tool contract is not JSON serializable: {exc}") from exc


def _validate_snapshot(data: Any) -> None:
    if not isinstance(data, dict):
        raise SnapshotError("snapshot root must be a JSON object")
    if data.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise SnapshotError(
            f"unsupported snapshot schema version: {data.get('schema_version')!r}"
        )

    tools = data.get("tools")
    if not isinstance(tools, list):
        raise SnapshotError("snapshot tools must be a list")
    for tool in tools:
        if not isinstance(tool, dict):
            raise SnapshotError("every snapshot tool must be an object")
        if not isinstance(tool.get("name"), str):
            raise SnapshotError("every snapshot tool must have a string name")
        if tool.get("description") is not None and not isinstance(
            tool.get("description"), str
        ):
            raise SnapshotError("tool descriptions must be strings or null")
        if not isinstance(tool.get("input_schema"), dict):
            raise SnapshotError("every snapshot tool must have an input_schema object")

    expected_fingerprint = _fingerprint(tools)
    if data.get("fingerprint") != expected_fingerprint:
        raise SnapshotError("snapshot fingerprint does not match its tool contracts")


def _fingerprint(value: Any) -> str:
    canonical = json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _changed_value_description(label: str, before: Any, after: Any) -> str:
    return (
        f"The {label} changed from fingerprint {_fingerprint(before)[:12]} "
        f"to {_fingerprint(after)[:12]}."
    )


def _drift_finding(
    *,
    tool_name: str,
    severity: Severity,
    title: str,
    description: str,
    remediation: str,
) -> Finding:
    return Finding(
        check_id=CHECK_ID,
        tool_name=tool_name,
        severity=severity,
        title=title,
        description=description,
        owasp_id=OWASP_ID,
        source=SOURCE,
        remediation=remediation,
    )


def _safe_target_label(target: str) -> str:
    if is_http_target(target):
        parsed = urlsplit(target)
        hostname = parsed.hostname or "unknown-host"
        netloc = f"{hostname}:{parsed.port}" if parsed.port else hostname
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))

    try:
        parts = shlex.split(target)
    except ValueError:
        return "stdio: <unparseable command>"
    if not parts:
        return "stdio: <empty command>"
    command = Path(parts[0]).name
    argument_word = "argument" if len(parts) == 2 else "arguments"
    return f"stdio: {command} ({len(parts) - 1} {argument_word})"


def _timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")
