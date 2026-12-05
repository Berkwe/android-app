import asyncio
import hmac
import json
import secrets
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp.exceptions import ToolError

import proton_vpn_mcp as bridge

TOKEN = "mock-secret-token-ş"
CHALLENGE = "a" * 32
ACTION = "status"


@pytest.fixture
def token_file(tmp_path, monkeypatch):
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv(bridge.TOKEN_FILE_ENV, str(path))
    return path


def sign(token, direction, challenge, payload):
    return hmac.new(token.encode("utf-8"), f"{direction}:{challenge}:{payload}".encode("utf-8"), "sha256").hexdigest()


@asynccontextmanager
async def mock_api(token_file):
    requests = []

    async def handle(reader, writer):
        try:
            challenge = secrets.token_urlsafe(24)
            writer.write((json.dumps({"challenge": challenge}) + "\n").encode("utf-8"))
            await writer.drain()
            line = await reader.readline()
            assert line.endswith(b"\n")
            frame = json.loads(line.decode("utf-8"))
            assert set(frame) == {"payload", "mac"}
            assert TOKEN.encode("utf-8") not in line
            token = token_file.read_text(encoding="utf-8").strip()
            payload = frame["payload"]
            assert frame["mac"] == sign(token, "request", challenge, payload)
            request = json.loads(payload)
            assert payload == json.dumps(request, separators=(",", ":"))
            assert set(request) == {"action", "args"}
            requests.append(request)
            server_id = request["args"].get("server_id")
            response = {"ok": True, "data": {"test": "réponse", "action": request["action"]}}
            if server_id == "reject":
                response = {"ok": False, "error": f"No such server ({token})"}
            response_payload = json.dumps(response, ensure_ascii=False)
            response_mac = sign(token, "response", challenge, response_payload)
            if server_id == "forged":
                # Tamper after signing. Invalid inner JSON must not be parsed.
                response_payload = "not JSON"
            response_frame = {"payload": response_payload, "mac": response_mac}
            writer.write((json.dumps(response_frame, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
            assert await reader.read() == b""  # Exactly one request on this connection.
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(handle, bridge.HOST, 0) as server:
        yield server.sockets[0].getsockname()[1], requests


def test_stdio_tools_and_socket_protocol(token_file, tmp_path):
    assert (bridge.HOST, bridge.PORT) == ("127.0.0.1", 38647)

    async def run():
        async with mock_api(token_file) as (port, requests):
            # Only the subprocess in this test uses a dynamically allocated port.
            params = StdioServerParameters(
                command=sys.executable,
                args=["-c", "import sys, proton_vpn_mcp as b; b.PORT = int(sys.argv[1]); b.mcp.run(transport='stdio')", str(port)],
                cwd=Path(bridge.__file__).parent,
                env={bridge.TOKEN_FILE_ENV: str(token_file), "PYTHONDONTWRITEBYTECODE": "1"},
            )
            log_path = tmp_path / "stderr"
            with log_path.open("w", encoding="utf-8") as log:
                async with stdio_client(params, errlog=log) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                        assert set(tools) == {"vpn_status", "vpn_list_servers", "vpn_connect", "vpn_disconnect", "vpn_settings"}
                        for name in ("vpn_status", "vpn_settings", "vpn_list_servers"):
                            assert tools[name].annotations.readOnlyHint is True

                        cases = [
                            ("status", {}, {}),
                            ("settings", {}, {}),
                            ("list_servers", {"country": "ch"}, {"country": "CH", "limit": 30, "offset": 0}),
                            ("list_servers", {"country": "US", "limit": 100, "offset": 10}, {"country": "US", "limit": 100, "offset": 10}),
                            ("connect", {"country": "tr", "protocol": "stealth"}, {"country": "TR", "protocol": "stealth"}),
                            ("connect", {"country": None, "server_id": "CH#1", "protocol": None}, {"server_id": "CH#1"}),
                            ("connect", {}, {}),
                            ("connect", {"server_id": "x" * 128}, {"server_id": "x" * 128}),
                            ("list_servers", {"country": "US", "offset": 2147483647}, {"country": "US", "limit": 30, "offset": 2147483647}),
                            ("disconnect", {}, {}),
                        ]
                        for action, arguments, expected in cases:
                            result = await session.call_tool(f"vpn_{action}", arguments)
                            assert not result.isError, result.content
                            assert result.structuredContent == {"test": "réponse", "action": action}
                        assert requests == [{"action": action, "args": expected}
                                            for action, _, expected in cases]

                        invalid = [
                            ("list_servers", {}),
                            ("list_servers", {"country": "USA"}),
                            ("list_servers", {"country": "US", "limit": 0}),
                            ("list_servers", {"country": "US", "limit": 101}),
                            ("list_servers", {"country": "US", "offset": -1}),
                            ("connect", {"country": "US", "server_id": "US#1"}),
                            ("connect", {"server_id": ""}),
                            ("connect", {"server_id": "  "}),
                            ("connect", {"protocol": "unknown"}),
                            ("connect", {"server_id": "x" * 129}),
                            ("list_servers", {"country": "US", "offset": 2147483648}),
                        ]
                        for action, arguments in invalid:
                            assert (await session.call_tool(f"vpn_{action}", arguments)).isError
                        assert len(requests) == len(cases)

                        result = await session.call_tool("vpn_connect", {"server_id": "reject"})
                        assert result.isError
                        assert "No such server ([redacted])" in result.content[0].text
                        assert TOKEN not in result.content[0].text
                        forged = await session.call_tool("vpn_connect", {"server_id": "forged"})
                        assert forged.isError
                        assert "failed authentication" in forged.content[0].text
                        token_file.write_text("rotated\n", encoding="utf-8")
                        assert not (await session.call_tool("vpn_status")).isError
                        assert requests[-1] == {"action": "status", "args": {}}
            assert TOKEN not in log_path.read_text(encoding="utf-8")

    asyncio.run(asyncio.wait_for(run(), timeout=15))


@pytest.mark.parametrize(("response", "error"), [
    (b"", "incomplete"),
    (b'{"ok":true,"data":{}}', "incomplete"),
    (b"x" * bridge.MAX_RESPONSE_BYTES + b"\n", "oversized"),
    (b"\xff\n", "invalid UTF-8 JSON"),
    (b"oops\n", "invalid UTF-8 JSON"),
    (b'{"number":NaN}\n', "invalid UTF-8 JSON"),
])
def test_invalid_socket_frame(response, error):
    async def run():
        reader = asyncio.StreamReader(limit=bridge.MAX_RESPONSE_BYTES)
        reader.feed_data(response)
        reader.feed_eof()
        await bridge._read_frame(reader)

    with pytest.raises(ToolError, match=error):
        asyncio.run(run())


@pytest.mark.parametrize(("payload", "error"), [
    ('{"ok":true,"data":{"number":NaN}}', "invalid UTF-8 JSON"),
    ('{"ok":1,"data":{}}', "invalid response envelope"),
    ('{"ok":true,"data":[]}', "invalid response envelope"),
    ('{"ok":false,"error":null}', "invalid response envelope"),
])
def test_invalid_signed_payload(token_file, monkeypatch, payload, error):
    async def exchange(_payload, key):
        frame = {"payload": payload, "mac": sign(TOKEN, "response", CHALLENGE, payload)}
        return bridge._verify_response(frame, key, CHALLENGE)

    monkeypatch.setattr(bridge, "_exchange", exchange)
    with pytest.raises(ToolError, match=error):
        asyncio.run(bridge._call(ACTION, {}))


@pytest.mark.parametrize("direction,challenge", [("request", CHALLENGE), ("response", "b" * 32)])
def test_mac_is_bound_to_challenge_and_direction(direction, challenge):
    payload = '{"ok":true,"data":{}}'
    frame = {"payload": payload, "mac": sign(TOKEN, direction, challenge, payload)}
    with pytest.raises(ToolError, match="failed authentication"):
        bridge._verify_response(frame, TOKEN.encode("utf-8"), CHALLENGE)


def test_bad_challenge_sends_no_request(token_file, monkeypatch):
    async def run():
        received = asyncio.get_running_loop().create_future()

        async def handle(reader, writer):
            try:
                writer.write(b'{"challenge":"too-short"}\n')
                await writer.drain()
                received.set_result(await reader.read())
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(handle, bridge.HOST, 0) as server:
            monkeypatch.setattr(bridge, "PORT", server.sockets[0].getsockname()[1])
            with pytest.raises(ToolError, match="invalid authentication challenge"):
                await bridge.vpn_status()
            assert await received == b""

    asyncio.run(asyncio.wait_for(run(), timeout=5))


def test_socket_unavailable(token_file, monkeypatch):
    async def exchange(_payload, _key):
        raise ConnectionRefusedError(TOKEN)

    monkeypatch.setattr(bridge, "_exchange", exchange)
    with pytest.raises(ToolError, match="Could not communicate") as exc:
        asyncio.run(bridge.vpn_status())
    assert TOKEN not in str(exc.value)


def test_socket_timeout(token_file, monkeypatch):
    async def exchange(_payload, _key):
        await asyncio.Future()

    monkeypatch.setattr(bridge, "_exchange", exchange)
    monkeypatch.setattr(bridge, "TIMEOUT_SECONDS", 0.01)
    with pytest.raises(ToolError, match="timed out"):
        asyncio.run(bridge.vpn_status())


@pytest.mark.parametrize(("state", "error"), [
    ("unset", bridge.TOKEN_FILE_ENV),
    ("missing", "Could not read"),
    ("blank", "one nonempty token"),
    ("multiline", "one nonempty token"),
])
def test_unusable_token(token_file, monkeypatch, state, error):
    if state == "unset":
        monkeypatch.delenv(bridge.TOKEN_FILE_ENV)
    elif state == "missing":
        token_file.unlink()
    else:
        token_file.write_text("\n" if state == "blank" else "first\nsecond\n", encoding="utf-8")

    async def exchange(_payload, _key):
        pytest.fail("No socket should open without a token")

    monkeypatch.setattr(bridge, "_exchange", exchange)
    with pytest.raises(ToolError, match=error):
        asyncio.run(bridge.vpn_status())


def test_custom_port(monkeypatch):
    monkeypatch.setenv(bridge.PORT_ENV, "45678")
    assert bridge._configured_port() == 45678


@pytest.mark.parametrize("port", ["", "1023", "65536", "1e4", " 38647"])
def test_invalid_custom_port(monkeypatch, port):
    monkeypatch.setenv(bridge.PORT_ENV, port)
    with pytest.raises(bridge.ToolError, match="between 1024 and 65535"):
        bridge._configured_port()
