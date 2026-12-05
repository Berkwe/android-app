# Optional Proton VPN Android MCP stdio proxy

For Agora or any Streamable HTTP client, use the [native Android MCP endpoint](../../docs/MCP_ANDROID.md)
directly. This Python 3.10+ proxy is only for clients that launch MCP over stdio.
It forwards tools (`tools/list` and `tools/call`), not resource subscriptions.

```sh
python -m pip install -r requirements.txt
PROTON_VPN_MCP_TOKEN_FILE=/absolute/path/to/private-token-file python proton_vpn_mcp.py
```

In the client, set the command to `python` (or the venv Python's full path),
argument to the absolute path of `proton_vpn_mcp.py`, and environment variable
`PROTON_VPN_MCP_TOKEN_FILE` to the private file's absolute path. Put the token
copied from Proton VPN MCP settings on one line; use mode `0600` on Unix.
The default upstream endpoint is `http://127.0.0.1:38647/mcp`. If you choose
another port in the app, set `PROTON_VPN_MCP_PORT` in the client environment.
The proxy bypasses HTTP proxies and doesn't follow redirects. It sends Bearer
authentication only to local loopback and rereads the token file on each call.

An MCP call can fail after Android has already accepted a VPN operation.
The proxy does not retry; check `vpn_status` before retrying a mutation.

`python -m pytest -q` runs protocol tests against a mock server, not a VPN.
