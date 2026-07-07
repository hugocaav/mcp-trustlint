from __future__ import annotations

import json
import os
import shlex
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client


@dataclass(frozen=True)
class ToolInventoryItem:
    name: str
    description: str | None
    input_schema: dict[str, Any]


class McpConnectionError(RuntimeError):
    """Raised when a target cannot be reached over any supported transport."""


def is_http_target(target: str) -> bool:
    parsed = urlparse(target)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def parse_stdio_target(target: str) -> StdioServerParameters:
    parts = shlex.split(target, posix=os.name != "nt")
    if os.name == "nt":
        parts = [_strip_wrapping_quotes(part) for part in parts]
    if not parts:
        raise ValueError("stdio target must include a command")

    command, *args = parts
    return StdioServerParameters(command=command, args=args)


def _looks_like_sse_url(target: str) -> bool:
    parsed = urlparse(target)
    return parsed.path.rstrip("/").endswith("/sse")


async def enumerate_tools(target: str) -> list[ToolInventoryItem]:
    if is_http_target(target):
        return await _enumerate_http_tools(target)

    return await _enumerate_stdio_tools(target)


async def _enumerate_stdio_tools(target: str) -> list[ToolInventoryItem]:
    server_params = parse_stdio_target(target)

    # En stdio, el cliente lanza el servidor como subproceso y el protocolo MCP
    # viaja por stdout/stdin. stdin debe permanecer abierto durante toda la
    # sesion: si se cierra, muchos servidores interpretan EOF como senal de que
    # el cliente termino y apagan el proceso antes de responder a mas requests.
    async with stdio_client(server_params) as (read, write):
        return await _list_tools(read, write)


async def _enumerate_http_tools(target: str) -> list[ToolInventoryItem]:
    if _looks_like_sse_url(target):
        return await _enumerate_sse_tools(target)

    streamable_error: Exception | None = None
    try:
        return await _enumerate_streamable_http_tools(target)
    except Exception as exc:  # noqa: BLE001 - fallback keeps legacy SSE usable.
        streamable_error = exc

    try:
        return await _enumerate_sse_tools(target)
    except Exception as sse_error:  # noqa: BLE001
        raise McpConnectionError(
            "could not connect with streamable HTTP or SSE. "
            f"streamable HTTP error: {streamable_error}; SSE error: {sse_error}"
        ) from sse_error


async def _enumerate_streamable_http_tools(target: str) -> list[ToolInventoryItem]:
    async with streamablehttp_client(target) as (read, write, _session_id):
        return await _list_tools(read, write)


async def _enumerate_sse_tools(target: str) -> list[ToolInventoryItem]:
    async with sse_client(target) as (read, write):
        return await _list_tools(read, write)


async def _list_tools(read: Any, write: Any) -> list[ToolInventoryItem]:
    async with ClientSession(read, write) as session:
        # initialize es el handshake MCP. Negocia la version del protocolo,
        # anuncia las capacidades del cliente y recibe la informacion/capacidades
        # del servidor. Despues de este intercambio, la sesion queda lista para
        # requests normales como tools/list.
        await session.initialize()

        result = await session.list_tools()
        return [
            ToolInventoryItem(
                name=tool.name,
                description=tool.description,
                input_schema=tool.inputSchema,
            )
            for tool in result.tools
        ]


def format_inventory(tools: list[ToolInventoryItem]) -> str:
    if not tools:
        return "No tools found."

    sections: list[str] = [f"Tools found: {len(tools)}"]
    for index, tool in enumerate(tools, start=1):
        description = tool.description or "(no description)"
        schema = json.dumps(tool.input_schema, indent=2, sort_keys=True)
        sections.append(
            "\n".join(
                [
                    "",
                    f"{index}. {tool.name}",
                    f"   Description: {description}",
                    "   Parameters:",
                    _indent(_format_parameters(tool.input_schema), "     "),
                    "   inputSchema:",
                    _indent(schema, "     "),
                ]
            )
        )

    return "\n".join(sections)


def _indent(text: str, prefix: str) -> str:
    return "\n".join(f"{prefix}{line}" for line in text.splitlines())


def _format_parameters(input_schema: dict[str, Any]) -> str:
    properties = input_schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        return "(none)"

    required = input_schema.get("required")
    required_names = set(required) if isinstance(required, list) else set()
    lines: list[str] = []
    for name, definition in properties.items():
        if not isinstance(definition, dict):
            lines.append(f"- {name}")
            continue

        type_name = definition.get("type", "unknown")
        required_marker = "required" if name in required_names else "optional"
        description = definition.get("description")
        suffix = f" - {description}" if description else ""
        lines.append(f"- {name} ({type_name}, {required_marker}){suffix}")

    return "\n".join(lines)


def _strip_wrapping_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value
