"""MCP stdio bridge for the Proton VPN Android debug socket."""

import asyncio
import hmac
import json
import os
import re
from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

HOST = "127.0.0.1"
PORT = 38647
PORT_ENV = "PROTON_VPN_MCP_PORT"
TOKEN_FILE_ENV = "PROTON_VPN_MCP_TOKEN_FILE"
TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 1024 * 1024

Country = Annotated[str, Field(pattern=r"^[A-Za-z]{2}$", description="Two-letter country code")]
Limit = Annotated[int, Field(strict=True, ge=1, le=100)]
Offset = Annotated[int, Field(strict=True, ge=0, le=2147483647)]
ServerID = Annotated[str, Field(min_length=1, max_length=128)]
Protocol = Literal["smart", "wireguard-udp", "wireguard-tcp", "stealth"]

mcp = FastMCP("proton-vpn-android")
READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)


def _read_token() -> str:
    path = os.environ.get(TOKEN_FILE_ENV)
    if not path:
        raise ToolError(f"Set {TOKEN_FILE_ENV} to the private debug token file.")
    try:
        token = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError, ValueError):
        raise ToolError("Could not read the debug token file.") from None
    if not token or "\n" in token or "\r" in token:
        raise ToolError("The debug token file must contain one nonempty token.")
    return token


def _parse_json(value: bytes | str) -> Any:
    try:
        text = value.decode("utf-8") if isinstance(value, bytes) else value
        return json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ToolError("The Android debug socket returned invalid UTF-8 JSON.") from None


async def _read_frame(reader: asyncio.StreamReader) -> Any:
    try:
        line = await reader.readline()
    except ValueError:
        raise ToolError("The Android debug socket frame exceeded the size limit.") from None
    if not line.endswith(b"\n") or len(line) > MAX_RESPONSE_BYTES:
        raise ToolError("The Android debug socket returned a missing, incomplete, or oversized frame.")
    return _parse_json(line)


def _mac(key: bytes, direction: str, challenge: str, payload: str) -> str:
    message = f"{direction}:{challenge}:{payload}".encode("utf-8")
    return hmac.digest(key, message, "sha256").hex()


def _verify_response(frame: Any, key: bytes, challenge: str) -> Any:
    payload = frame.get("payload") if isinstance(frame, dict) else None
    mac = frame.get("mac") if isinstance(frame, dict) else None
    if not isinstance(payload, str) or not isinstance(mac, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", mac):
        raise ToolError("The Android debug socket returned an invalid signed response frame.")
    try:
        expected = _mac(key, "response", challenge, payload)
    except UnicodeEncodeError:
        raise ToolError("The Android debug socket returned a response payload that is not valid UTF-8.") from None
    if not hmac.compare_digest(expected, mac.lower()):
        raise ToolError("The Android debug socket response failed authentication.")
    return _parse_json(payload)


def _configured_port() -> int:
    raw = os.environ.get(PORT_ENV)
    if raw is None:
        return PORT
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1024 <= int(raw) <= 65535:
        raise ToolError(f"Set {PORT_ENV} to a port between 1024 and 65535.")
    return int(raw)


async def _exchange(payload: str, key: bytes) -> Any:
    reader, writer = await asyncio.open_connection(HOST, _configured_port(), limit=MAX_RESPONSE_BYTES)
    try:
        frame = await _read_frame(reader)
        challenge = frame.get("challenge") if isinstance(frame, dict) else None
        if not isinstance(challenge, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", challenge):
            raise ToolError("The Android debug socket returned an invalid authentication challenge.")
        request = {"payload": payload, "mac": _mac(key, "request", challenge, payload)}
        writer.write(json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n")
        await writer.drain()
        return _verify_response(await _read_frame(reader), key, challenge)
    finally:
        writer.close()
        # A reset during cleanup must not mask an authentication or framing error.
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def _call(action: str, args: dict[str, Any]) -> dict[str, Any]:
    token = _read_token()
    payload = json.dumps({"action": action, "args": args}, separators=(",", ":"), allow_nan=False)
    try:
        reply = await asyncio.wait_for(_exchange(payload, token.encode("utf-8")), TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        raise ToolError("The Android debug socket timed out.") from None
    except OSError:
        raise ToolError("Could not communicate with the Android debug socket. Check that the server is running and the port matches.") from None

    if isinstance(reply, dict):
        if reply.get("ok") is True and isinstance(reply.get("data"), dict):
            return reply["data"]
        if reply.get("ok") is False and isinstance(reply.get("error"), str):
            # Don't expose credentials even if the endpoint echoes them in errors.
            message = reply["error"].replace(token, "[redacted]")[:500]
            raise ToolError(f"Android debug API rejected {action}: {message}")
    raise ToolError("The Android debug socket returned an invalid response envelope.")


def _reject_constant(value: str) -> None:
    raise ValueError("Non-JSON number")


@mcp.tool(annotations=READ_ONLY)
async def vpn_status() -> dict[str, Any]:
    """Read the current VPN connection status."""
    return await _call("status", {})


@mcp.tool(annotations=READ_ONLY)
async def vpn_list_servers(country: Country, limit: Limit = 30, offset: Offset = 0) -> dict[str, Any]:
    """List VPN servers for a country, with pagination."""
    return await _call("list_servers", {"country": country.upper(), "limit": limit, "offset": offset})


@mcp.tool()
async def vpn_connect(
    country: Country | None = None,
    server_id: ServerID | None = None,
    protocol: Protocol | None = None,
) -> dict[str, Any]:
    """Connect to the VPN, optionally selecting a country or a server ID (not both)."""
    if country is not None and server_id is not None:
        raise ToolError("Specify either country or server_id, not both.")
    if server_id is not None and not server_id.strip():
        raise ToolError("server_id must not be blank.")
    args = {
        "country": country.upper() if country is not None else None,
        "server_id": server_id,
        "protocol": protocol,
    }
    return await _call("connect", {key: value for key, value in args.items() if value is not None})


@mcp.tool()
async def vpn_disconnect() -> dict[str, Any]:
    """Disconnect the VPN."""
    return await _call("disconnect", {})


@mcp.tool(annotations=READ_ONLY)
async def vpn_settings() -> dict[str, Any]:
    """Read VPN settings without modifying them."""
    return await _call("settings", {})


if __name__ == "__main__":
    mcp.run(transport="stdio")
