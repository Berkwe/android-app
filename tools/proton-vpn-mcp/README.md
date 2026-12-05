# Proton VPN Android MCP bridge

This Python 3.10+ bridge exposes `vpn_status`, `vpn_list_servers`, `vpn_connect`,
`vpn_disconnect`, and read-only `vpn_settings` via MCP stdio. The Android debug
APK must already be running its TCP API at `127.0.0.1:38647`, reachable in the
bridge's network namespace. The bridge does not listen on any TCP port.

```sh
python -m pip install -r requirements.txt
PROTON_VPN_MCP_TOKEN_FILE=/absolute/path/to/private-token-file python proton_vpn_mcp.py
```

For an MCP client, launch `python` with the absolute path to `proton_vpn_mcp.py`
as its only argument, and set `PROTON_VPN_MCP_TOKEN_FILE` in the child process's
environment. The file must contain the debug APK's token on one line. Keep it
private (for example, mode `0600` on Unix); don't put the token itself in the MCP
client configuration. The bridge reads the file on each request, so a token
rotation does not require restarting it.

`vpn_list_servers` requires a two-letter country code. `limit` defaults to 30
(allowed: 1–100), and `offset` defaults to 0. `vpn_connect` accepts a country,
a server ID, or neither, but not both. Its optional `protocol` is `smart`,
`wireguard-udp`, `wireguard-tcp`, or `stealth`.

Calls wait up to 30 seconds for a socket response. A timeout does not mean the
APK canceled the operation; check status before retrying a state-changing call.
The bridge does not subscribe to connection-change notifications; use
`vpn_status` to check state.

Run tests with `python -m pytest -q`. The tests use a mock API on an ephemeral
loopback port and do not interact with the real APK or VPN.

## Build and pair the Android app

The fork's **Proton VPN MCP Android debug** Actions workflow packages a debug APK
with application ID `ch.protonvpn.android.mcp` so it does not overwrite the
official app. Android allows only one VPN per profile to be active at a time.
The debug APK is unofficial; use a trusted build and approve Android's normal
VPN permission from the app before using the bridge. Signing in and performing
one successful connection from the normal Android UI is the simplest setup.

1. With the debug APK installed, open and sign in to the app normally, then open
   the MCP debug screen using authorized ADB:
   ```sh
   adb shell am start -n ch.protonvpn.android.mcp/com.protonvpn.android.mcp.McpBridgeActivity
   ```
2. Tap **Enable local MCP control** on the phone. Put the displayed token in a
   private file where the stdio bridge runs. Challenge-response HMAC keeps the
   token off the socket. Use **Stop MCP control** to revoke access; re-enabling
   generates a new token. Backgrounding the activity does not revoke access.
   Stopping the bridge does not reverse an already accepted VPN action.
3. Configure the client to launch the stdio adapter with the absolute script
   path and token file environment variable above. A bridge in NetHunter must
   be able to reach Android's IPv4 loopback. For a separate authorized ADB host,
   `adb forward tcp:38647 tcp:38647` can make the local port reachable.

Use `vpn_list_servers` to obtain the opaque `server_id` and pass it to
`vpn_connect`. Connect and disconnect return **accepted**, not completed. Read
`vpn_status` for the actual server and protocol. Proton's normal reconnection
and fallback rules still apply; an exact selection is not a pin. A requested
protocol applies only to that connection; feature flags and plan restrictions
are unchanged. `vpn_settings` shows effective protocol and split-tunnel mode,
not a live routing-table check. Split-tunnel mutation is not implemented.

The APK can observe its existing `VpnStatusProviderUI.uiStatus` stream without
polling. A future bridge can forward status transitions to a subscribed MCP
resource; the client must be connected and support resource notifications. An
Android notification or new agent turn while the MCP client is offline needs
separate client-side support. No push subscription is included in this build.
