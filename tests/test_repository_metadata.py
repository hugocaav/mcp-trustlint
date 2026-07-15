from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]


def test_composite_action_metadata_is_valid_yaml() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))

    assert action["name"] == "MCP TrustLint Contract Gate"
    assert action["runs"]["using"] == "composite"
    assert action["inputs"]["target"]["required"] is True


def test_github_workflows_are_valid_yaml() -> None:
    workflow_paths = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

    assert workflow_paths
    for path in workflow_paths:
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert workflow["name"]
        assert workflow["jobs"]
