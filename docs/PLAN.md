# Native client roadmap

Goal: everything tfk-manager does (minus the MSD webfilter) with zero-friction setup for new users, plus extras already proven by `tfk-manager/mcp-server/tfk_mcp.py`.

Rules for every step
- `cargo test --release --locked` and `cargo clippy --release --locked --all-targets -- -D warnings` must pass before each commit.
- Never run `--ignored` tests or anything that talks to the live appliance: it is the school's production DHCP.
- One commit per step, imperative subject line.

## Phase 1 – first-run setup fixes (sequential)

1. **Trust on first use for self-signed appliances.** On a TLS verification failure during login, probe the origin with a capture-only verifier, show the leaf SHA-256 fingerprint in Settings, and on "Trust" write the DER to `profile::pin_file(origin)` and retry. Reuse `pin.rs`. Also fix: a `.crt` in DER form must be detected by content, not extension.
2. **Re-login on expired GUI session.** When a direct read returns a login page / non-JSON, or the firewall stream returns HTML, re-authenticate once with the remembered credentials and retry; surface "Session expired, sign in again" only if that fails.
3. **Nameless reservations don't break snapshots.** `collect_static` and the delegated snapshot keep leases without hostname (used for conflict checks) instead of failing the whole read; managed VLANs show a per-row warning.
4. **Default port 81.** An appliance address without an explicit port gets `:81` (original behaviour).

## Phase 2 – structure and small cleanups (sequential)

5. **Split `appliance.rs`** into `settings.rs` (connection screen), `analytics.rs` (network activity/history) and the remaining appliance core. No behaviour change.
6. **Cleanups:** API fallback only tries key+secret; CSRF fallback no longer grabs an arbitrary hidden input; CSV import falls back to Windows-1252 when the file is not UTF-8.

## Phase 3 – parity and extras (parallel, separate worktrees)

7. **VLAN table + Peripherie + proxy audience.** Replace `NETWORKS: [_; 2]` / `[Vec<Lease>; 2]` / hard-coded alias pairs with one table `(label, iface, aliases)`; add Peripherie = `opt10`. Add a configurable delegated proxy audience (default `tfk-manager-server`).
8. **Services and system log pages.** `GET /api/core/service/search`; `POST /api/core/service/{start|restart|stop}/{id}` with stop refused for locked services and dhcpd, dnsmasq, unbound, openvpn, openssh, dpinger; confirm before any action. System log via `POST /api/diagnostics/log/core/{log}` with `{current, rowCount, searchPhrase, severity}`, log name validated as `[A-Za-z0-9_]+`. Direct mode only.

## Phase 4 – integrate

9. Merge both Phase 3 branches, resolve conflicts, full test + clippy, update README.

## Phase 5 – GUI rework and full log reader

10. **Rework the GUI look.** Audit the current egui screens (layout, spacing, typography, colours, empty/loading/error states, table density, dialogs) and define a small shared style module (palette, spacing, card/table/button helpers) used by every page. Consistent page headers, status bar for connection/session state, clearer destructive-action styling, keyboard focus and accessible contrast. No behaviour change; screenshots before/after.
11. **Log reader for every accessible log.** Extend the System log page into a general log reader: discover which `POST /api/diagnostics/log/core/{name}` logs the account can read instead of a fixed list (known readable: audit, system, configd, gateways, resolver, dhcpd, dnsmasq, openvpn, pkg, filter, firewall, lighttpd, portalauth, ntpd); hide or mark unreadable ones. Paging (`current`/`rowCount`), client-side search for filter/firewall (server-side search there scans the whole file and times out), severity filter, auto-refresh/tail toggle, export to CSV. Firewall rule logs stay on the live stream (`/api/diagnostics/firewall/log` is not readable by the GUI account).

## Out of scope
MSD webfilter (provider access down). macOS build verification (needs a Mac).
