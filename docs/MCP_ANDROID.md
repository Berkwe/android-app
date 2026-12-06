# Proton VPN Android: local MCP

This fork adds a local MCP server to the unofficial Android app. The fork package
is `ch.protonvpn.android.mcp`; it does not overwrite the official app. Android
allows one active VPN per profile. Use an artifact from a trusted build only.

## Connect Agora (or another Streamable HTTP client)

1. In the fork, sign in. Use the normal Proton VPN UI to grant Android's VPN
   permission before issuing commands through MCP.
2. Open **Settings → General → MCP settings**, choose a port, and tap **Start
   server**. The URL defaults to `http://127.0.0.1:38647/mcp`.
3. Add a **Streamable HTTP** MCP server in Agora, using the copied URL. Set the
   header named `Authorization` to `Bearer <copied access token>` (one space
   after `Bearer`). If the client has a dedicated Bearer token field, paste the
   token alone in that field. Do not put the token in the URL or chat.
4. Confirm that `vpn_status` and `vpn_list_countries` work before allowing
   connection changes. Rotate the token if it was shared; update it in Agora.

The server binds IPv4 loopback only. A remote MCP client cannot connect to it
through its own `127.0.0.1`. This is plaintext HTTP scoped to the local device,
not a LAN service or an OAuth provider. Keep the token private; it grants full
access to the tools below. Do not port-forward to an untrusted network.

| Tool | Behaviour |
| --- | --- |
| `vpn_status` | Current app-reported state, actual server and actual protocol. |
| `vpn_list_countries` | Countries with online servers allowed for the signed-in account. |
| `vpn_list_servers` | Online, plan-accessible servers for a country code; use `limit` and `offset`. |
| `vpn_connect` | Fastest by default, or choose `country` **or** `server_id`; optionally override `protocol` for this connection. Also changes server from an active tunnel. |
| `vpn_disconnect` | Request disconnection, without disabling the MCP server. |
| `vpn_get_operation` | Look up an operation ID returned by connect/disconnect, including requested vs observed outcome. |
| `vpn_protocols` | Available presets and the current configured protocol. |
| `vpn_settings` | Effective protocol and split tunneling settings, availability and rule counts. |
| `vpn_set_protocol` | Persist a protocol preset for the next connection; does not deliberately restart an active tunnel. |
| `vpn_set_split_tunneling` | Change enabled/mode (`include_only`, `exclude_only`) using the current rules, when the plan allows it; does not deliberately restart the tunnel. |

| `vpn_list_split_rules` | List saved `app` or `ip` rules for an explicit mode (`include_only` or `exclude_only`). |
| `vpn_add_split_rules` | Add package IDs, literal IP addresses, or CIDR ranges to one rule list. |
| `vpn_remove_split_rules` | Remove exact saved rules without changing the other lists. |

For example, `vpn_add_split_rules` with `{"mode":"exclude_only","kind":"app","rules":["com.example.browser"]}` updates only the exclude-app list. Use `kind: "ip"` for literal addresses and CIDRs. Rule editing does not select a mode, enable split tunneling, or reconnect. Never assume real per-app routing until the next connection and a device test.

Connection-changing calls acknowledge that the request was handed off, not that
it completed, and return an `operation_id`. Query `vpn_get_operation` or watch `recent_operation` in the status resource. Operations can finish as `succeeded`, `mismatch`, `failed`, `timed_out`, or `superseded`; before that they are `pending`. A timeout does not cancel the underlying VPN operation. The latest 32 are held in memory. Use the actual state before retrying.
Exact-server selection is not a pin; Proton's normal fallback rules can still
pick another server. No account, subscription, or Android VPN permissions are
bypassed. The native split-tunnel backend routes by Android app and IP/CIDR; it does not support TCP/UDP port rules. An IP CIDR such as `2001:db8::/32` is not a port rule. Available protocol presets come from Proton feature flags. There is no custom SNI setting: the shipped backend uses the Proton endpoint's server name. Merely substituting a third-party hostname is not equivalent to authenticating the VPN endpoint or fronting the TLS connection.

## Background and push

The bridge is launched explicitly from the app and runs as an Android foreground
service, with an ongoing notification and a stop action. Stopping MCP does not
stop the VPN. Leaving the settings screen does not stop the server. Android can
still stop the process (force-stop, reboot, OEM battery policies, severe memory
pressure). Enable app notifications to see the ongoing notification and use
Android's battery optimization settings only if needed on your device. The
server does not auto-start after a reboot or request blanket Doze exemption.

The status resource is `protonvpn://status`. Its `recent_operation` and stable `state` fields change with connection progress, including manual VPN changes. Subscribe on the same `/mcp` Streamable HTTP session; the session's authenticated GET stream receives `notifications/resources/updated` regardless of whether it was opened before or after subscribing. Read the resource after each invalidation to obtain the snapshot. Notifications are coalesced and not replayed; reconnect the GET stream when the server renews it. MCP resource notifications are useful only while the client maintains a live,
authenticated SSE connection and supports subscription. A VPN state notification
is not a command to start a model turn; Agora must explicitly support such a
trigger. On reconnection, read the current state instead of assuming that no
updates were missed. State comes from Proton VPN, not an external IP or socket
reachability check.

## APK artifacts

The fork workflow builds separate debug and optimized release artifacts. Both
are signed with the runner's test key, **not** with Proton's release key or a
persistent distribution identity. An Android install from a prior CI run may
need a migration because of signature mismatch. Do not uninstall a prior build
unless you accept losing its local settings and sign-in session.

## Follow-up ideas

- Client-side opt-in event rules: notify on sustained disconnection, suppress
  reconnect flapping, and require confirmation before an event changes routes.
- Idempotent connect/reconnect operations with cancellation, deadlines and an
  operation ID; report target versus actual server/protocol.
- Multiple revocable scopes or tokens: read-only connection status, connect,
  and settings administration, with optional expiry and a local audit log.
- Split-tunnel rule previews and a user-approved reconnect to apply changes.
- Device smoke testing: stale tokens, app background/relaunch, battery saver,
  manual VPN changes, other VPN active, permission revoked, and network handoff.
