from __future__ import annotations

import asyncio
from typing import Annotated

import typer

from mcpaudit.client import McpConnectionError, enumerate_tools, format_inventory


app = typer.Typer(
    help="Audit MCP servers. First milestone: connect and enumerate tools.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Audit MCP servers."""


@app.command()
def connect(
    target: Annotated[
        str,
        typer.Argument(
            help=(
                "MCP server target. Use a URL for HTTP/SSE, or a local command "
                'for stdio, e.g. "python server.py".'
            )
        ),
    ],
) -> None:
    """Connect to an MCP server and print its tool inventory."""
    try:
        tools = asyncio.run(enumerate_tools(target))
    except (McpConnectionError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary should show failures.
        typer.secho(f"Connection failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(format_inventory(tools))


if __name__ == "__main__":
    app()
