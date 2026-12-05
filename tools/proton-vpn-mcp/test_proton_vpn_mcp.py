import asyncio
import json
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

import proton_vpn_mcp as bridge

TOKEN = "mock-secret-token"
LEGACY_PROTOCOL = "2025-03-26"
STATUS = {"name": "vpn_status", "inputSchema": {"type": "object"}}
CONNECT = {
    "name": "vpn_connect",
    "inputSchema": {"type": "object", "properties": {"country": {"type": "string"}}},
}


@pytest.fixture
def token_file(tmp_path, monkeypatch):
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv(bridge.TOKEN_FILE_ENV, str(path))
    return path


def test_mcp_tools_forward_over_authenticated_http(token_file, monkeypatch):
    monkeypatch.setenv(bridge.PORT_ENV, "41234")
    monkeypatch.setenv("HTTP_PROXY", "http://example.invalid:3128")
    calls = []
    discovered = []
    initializations = []

    def respond(request):
        assert request.url == httpx.URL("http://127.0.0.1:41234/mcp")
        token = token_file.read_text(encoding="utf-8").strip()
        assert request.headers["authorization"] == f"Bearer {token}"
        # The mock is a stateless server that does not offer an SSE GET stream.
        if request.method == "GET":
            return httpx.Response(405)
        assert request.method == "POST"
        assert {"application/json", "text/event-stream"} <= {
            value.strip() for value in request.headers["accept"].split(",")
        }
        assert token.encode("utf-8") not in request.content
        body = json.loads(request.content)
        method = body["method"]
        params = body.get("params") or {}
        if method != "initialize":
            assert request.headers["mcp-protocol-version"] == LEGACY_PROTOCOL
        if method == "initialize":
            initializations.append(token)
            result = {
                "protocolVersion": LEGACY_PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-android", "version": "1"},
            }
        elif method == "notifications/initialized":
            return httpx.Response(202)
        elif method == "tools/list":
            cursor = params.get("cursor")
            discovered.append(cursor)
            if cursor is None:
                result = {"tools": [STATUS], "nextCursor": "page-two"}
            else:
                assert cursor == "page-two"
                result = {"tools": [CONNECT]}
        else:
            assert method == "tools/call"
            calls.append((params["name"], params.get("arguments")))
            if params["name"] == "vpn_status":
                result = {
                    "content": [{"type": "text", "text": "Disconnected"}],
                    "structuredContent": {"state": "disconnected"},
                }
            else:
                result = {"isError": True, "content": [{"type": "text", "text": "country_unavailable"}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    def client_factory(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return httpx.AsyncClient(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(bridge, "httpx", SimpleNamespace(AsyncClient=client_factory))

    async def run():
        # Run the same server instance used by stdio, with in-memory SDK streams.
        async with create_connected_server_and_client_session(
            bridge.server, read_timeout_seconds=timedelta(seconds=5)
        ) as downstream:
            listed = await downstream.list_tools()
            assert [tool.name for tool in listed.tools] == ["vpn_status", "vpn_connect"]
            assert listed.tools[1].inputSchema == CONNECT["inputSchema"]
            assert discovered == [None, "page-two"]
            status = await downstream.call_tool("vpn_status", {})
            assert not status.isError
            assert status.content[0].text == "Disconnected"
            assert status.structuredContent == {"state": "disconnected"}
            token_file.write_text("rotated-token\n", encoding="utf-8")
            error = await downstream.call_tool("vpn_connect", {"country": "CH"})
            assert error.isError
            assert error.content[0].text == "country_unavailable"
        assert calls == [("vpn_status", {}), ("vpn_connect", {"country": "CH"})]
        assert initializations == [TOKEN, TOKEN, "rotated-token"]

    asyncio.run(asyncio.wait_for(run(), timeout=10))


def test_default_port(monkeypatch):
    monkeypatch.delenv(bridge.PORT_ENV, raising=False)
    assert bridge._configured_port() == 38647


@pytest.mark.parametrize("port", ["", "1023", "65536", "1e4", " 38647"])
def test_invalid_port(monkeypatch, port):
    monkeypatch.setenv(bridge.PORT_ENV, port)
    with pytest.raises(ValueError, match=bridge.PORT_ENV):
        bridge._configured_port()


@pytest.mark.parametrize("contents", ["", "one\ntwo\n", "embedded space", "non-ascii-ş"])
def test_invalid_token(token_file: Path, contents):
    token_file.write_text(contents, encoding="utf-8")
    with pytest.raises(ValueError, match="valid Bearer token"):
        bridge._read_token()


def test_missing_token_file(token_file):
    token_file.unlink()
    with pytest.raises(ValueError, match="Could not read"):
        bridge._read_token()


def test_unset_token_file(monkeypatch):
    monkeypatch.delenv(bridge.TOKEN_FILE_ENV, raising=False)
    with pytest.raises(ValueError, match=bridge.TOKEN_FILE_ENV):
        bridge._read_token()


def test_upstream_failure_is_sanitized_and_not_retried(token_file, monkeypatch):
    calls = []

    def respond(request):
        if request.method == "GET":
            return httpx.Response(405)
        body = json.loads(request.content)
        method = body["method"]
        if method == "notifications/initialized":
            return httpx.Response(202)
        reply = {"jsonrpc": "2.0", "id": body["id"]}
        if method == "initialize":
            reply["result"] = {
                "protocolVersion": LEGACY_PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-android", "version": "1"},
            }
        else:
            assert method == "tools/call"
            calls.append(body["params"]["name"])
            reply["error"] = {"code": -32603, "message": f"Internal error: {TOKEN}"}
        return httpx.Response(200, json=reply)

    def client_factory(**kwargs):
        return httpx.AsyncClient(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(bridge, "httpx", SimpleNamespace(AsyncClient=client_factory))
    with pytest.raises(RuntimeError, match="Android MCP request failed") as exc:
        asyncio.run(asyncio.wait_for(bridge.call_tool("vpn_connect", {}), timeout=5))
    assert TOKEN not in str(exc.value)
    assert calls == ["vpn_connect"]
