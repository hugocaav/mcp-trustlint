from __future__ import annotations

import asyncio
import sys

import pytest

from mcp_trustlint import client as client_module
from mcp_trustlint.client import (
    McpConnectionError,
    ToolInventoryItem,
    enumerate_tools,
    format_inventory,
    is_http_target,
    parse_stdio_target,
)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("https://example.com/mcp", True),
        ("http://localhost:8000/sse", True),
        ("python server.py", False),
        ("ftp://example.com/mcp", False),
        ("https:///missing-host", False),
    ],
)
def test_is_http_target(target: str, expected: bool) -> None:
    assert is_http_target(target) is expected


def test_parse_stdio_target_preserves_arguments() -> None:
    params = parse_stdio_target('python -m example.server --name "demo server"')

    assert params.command == "python"
    assert params.args == ["-m", "example.server", "--name", "demo server"]


def test_parse_stdio_target_rejects_empty_command() -> None:
    with pytest.raises(ValueError, match="must include a command"):
        parse_stdio_target("")


def test_format_inventory_shows_parameters_and_schema() -> None:
    tool = ToolInventoryItem(
        name="lookup",
        description="Looks up a record.",
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search text"},
                "limit": {"type": "integer"},
            },
            "required": ["query"],
        },
    )

    output = format_inventory([tool])

    assert "Tools found: 1" in output
    assert "lookup" in output
    assert "query (string, required) - Search text" in output
    assert "limit (integer, optional)" in output
    assert '"properties"' in output


def test_format_inventory_handles_empty_and_schema_less_tools() -> None:
    assert format_inventory([]) == "No tools found."

    output = format_inventory(
        [ToolInventoryItem(name="ping", description=None, input_schema={})]
    )
    assert "(no description)" in output
    assert "(none)" in output


def test_stdio_fixture_completes_handshake_and_lists_tools() -> None:
    target = f"{sys.executable} tests/fixtures/poisoned_server.py"

    tools = asyncio.run(enumerate_tools(target))

    assert [tool.name for tool in tools] == [
        "get_weather",
        "search_docs",
        "add_numbers",
        "read_file",
    ]
    assert tools[0].input_schema["required"] == ["city"]


def test_http_target_uses_streamable_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = [ToolInventoryItem("ping", None, {})]

    async def streamable(target: str) -> list[ToolInventoryItem]:
        assert target == "https://example.com/mcp"
        return expected

    monkeypatch.setattr(client_module, "_enumerate_streamable_http_tools", streamable)

    result = asyncio.run(enumerate_tools("https://example.com/mcp"))

    assert result == expected


def test_sse_url_skips_streamable_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = [ToolInventoryItem("ping", None, {})]

    async def sse(target: str) -> list[ToolInventoryItem]:
        assert target == "https://example.com/sse"
        return expected

    monkeypatch.setattr(client_module, "_enumerate_sse_tools", sse)

    result = asyncio.run(enumerate_tools("https://example.com/sse"))

    assert result == expected


def test_http_falls_back_to_sse(monkeypatch: pytest.MonkeyPatch) -> None:
    expected = [ToolInventoryItem("legacy", None, {})]

    async def streamable(target: str) -> list[ToolInventoryItem]:
        raise RuntimeError(f"streamable unavailable for {target}")

    async def sse(target: str) -> list[ToolInventoryItem]:
        return expected

    monkeypatch.setattr(client_module, "_enumerate_streamable_http_tools", streamable)
    monkeypatch.setattr(client_module, "_enumerate_sse_tools", sse)

    result = asyncio.run(enumerate_tools("https://example.com/mcp"))

    assert result == expected


def test_http_reports_both_transport_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def streamable(target: str) -> list[ToolInventoryItem]:
        raise RuntimeError("streamable failed")

    async def sse(target: str) -> list[ToolInventoryItem]:
        raise RuntimeError("sse failed")

    monkeypatch.setattr(client_module, "_enumerate_streamable_http_tools", streamable)
    monkeypatch.setattr(client_module, "_enumerate_sse_tools", sse)

    with pytest.raises(McpConnectionError, match="streamable failed.*sse failed"):
        asyncio.run(enumerate_tools("https://example.com/mcp"))


def test_parameter_formatter_handles_non_object_definition() -> None:
    tool = ToolInventoryItem(
        name="odd_schema",
        description=None,
        input_schema={"properties": {"value": True}},
    )

    assert "- value" in format_inventory([tool])
