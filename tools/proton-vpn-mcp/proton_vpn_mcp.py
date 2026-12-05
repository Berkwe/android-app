"""Optional stdio tools proxy for the Proton VPN Android MCP HTTP endpoint."""

import asyncio
import os
import re
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

HOST = "127.0.0.1"
PORT = 38647
PORT_ENV = "PROTON_VPN_MCP_PORT"
TOKEN_FILE_ENV = "PROTON_VPN_MCP_TOKEN_FILE"
TIMEOUT_SECONDS = 30

server = Server("proton-vpn-android-stdio")


def _configured_port() -> int:
    raw = os.environ.get(PORT_ENV)
    if raw is None:
        return PORT
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1024 <= int(raw) <= 65535:
        raise ValueError(f"Set {PORT_ENV} to a port between 1024 and 65535.")
    return int(raw)


def _read_token() -> str:
    path = os.environ.get(TOKEN_FILE_ENV)
    if not path:
        raise ValueError(f"Set {TOKEN_FILE_ENV} to the private Android MCP token file.")
    try:
        token = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError, ValueError):
        raise ValueError("Could not read the Android MCP token file.") from None
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise ValueError("The Android MCP token file must contain one valid Bearer token.")
    return token


@asynccontextmanager
async def _upstream() -> AsyncIterator[ClientSession]:
    url = f"http://{HOST}:{_configured_port()}/mcp"
    token = _read_token()
    # A new session for each operation picks up token rotation and app restarts.
    # Ignore environment proxies so loopback requests and credentials stay local.
    try:
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {token}"},
            timeout=TIMEOUT_SECONDS,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            async with streamable_http_client(url, http_client=client) as (read, write, _):
                async with ClientSession(read, write, timedelta(seconds=TIMEOUT_SECONDS)) as session:
                    await session.initialize()
                    yield session
    except Exception:
        # Do not expose upstream exception details, headers, or response bodies.
        # Also do not retry: a failed response may follow a successful VPN change.
        raise RuntimeError("Android MCP request failed; check the local endpoint and token.") from None


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    async with _upstream() as upstream:
        tools: list[types.Tool] = []
        cursor = None
        seen = set()
        while True:
            page = await upstream.list_tools(params=types.PaginatedRequestParams(cursor=cursor) if cursor else None)
            tools.extend(page.tools)
            cursor = page.nextCursor
            if not cursor:
                return tools
            if cursor in seen:
                raise RuntimeError("Android MCP returned a repeated tools cursor.")
            seen.add(cursor)


@server.call_tool(validate_input=False)
async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
    # The native server owns tool names, schema, validation and result structure.
    async with _upstream() as upstream:
        return await upstream.call_tool(name, arguments)


async def main() -> None:
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
