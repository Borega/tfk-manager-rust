# TFK Manager Native

A standalone Rust desktop prototype for Windows and macOS, built with egui and eframe. Run locally with `cargo run --release --locked`. The built executable runs independently of Cargo or Python.

## First milestone

The lease workspace starts with 10,000 sample leases in Gruen. Open or paste a semicolon-separated inventory and an existing export to review changes locally. The first successful import replaces the sample pair. Gruen and WLANBYOD each retain separate inputs during the session. Search by name, IP or MAC, filter statuses, select a device to inspect conflicts, and export the filtered review. Sort by clicking the IP header. In Firewall, start or pause synthetic event replay. Activity shows the action distribution over the most recent 2,000 events. Replay and CSV review work offline.

Compare release builds on the same Windows and Mac hardware with the current Tauri app. Measure cold launch to interactive, tab switching and scrolling under replay, installer and installed sizes, and memory use. For comparable scrolling measurements use identical row counts and event rates in both clients.

## OPNsense migration

Open **OPNsense**, enter the appliance HTTPS origin and GUI account, then select **Sign in**. The client submits the existing login form, follows same-origin redirects, retains session cookies in memory and checks the dashboard. Use the certificate selector for an appliance CA outside system trust. The address must match the certificate. Credentials are entered per session in this build.

**Refresh static leases** loads both snapshots into Lease management. Grünes Netz uses the appliance interface `lan` (Gruen), and BYOD uses `opt4` (WLANBYOD). A successful refresh preserves imported incoming CSVs, replaces existing exports, and clears synthetic data. A failed refresh preserves both workspaces. **Refresh dynamic leases** lists all reported interfaces, with filters for both managed VLANs.

| Original operation | Native migration status |
| --- | --- |
| Direct GUI login, session cookies, static and dynamic reads | Implemented and exercised against an HTTP fixture. Appliance validation pending. |
| Static lease CSV import, filtering, comparison and review export | Available for both VLANs. Appliance-format static and dynamic CSV exports are available. Open **Review batch** to select changes or run an offline preview. |
| Bulk add, update, skip, delete and forced delete selections | Available in direct mode on both VLANs. Select or skip individual rows or groups. Secondary conflict deletions appear alongside the update that requires them. Live runs check the current VLAN snapshot, apply deletions before updates and additions, and refresh leases. The batch results record rejections, dependency skips, cancellations and uncertain outcomes. |
| Dynamic to static reservation and updating a conflicting reservation | Implemented for direct OPNsense sessions on both VLANs. Select Move on a dynamic row, edit the hostname and IPv4 address, use conflict suggestions, or update the matching static reservation with IP, MAC, or both. Updating preserves the static hostname. Both lists refresh after submission or cancellation. Delegated server mode remains pending. |
| API credential discovery, stored settings and OS keyring reuse, existing-cookie login | Pending. Preserve the deployed account and permission model. |
| Firewall live stream, stop, filters and source health | Pending. Synthetic replay is available separately. |
| Run log, history, cancellation, address-range usage, delegated server operations and analysis | Pending. Preserve direct and delegated modes and their existing data contracts. |

MSD webfilter remains deferred until the provider restores access. Compare Windows and macOS release performance against the existing application and verify signed installers and upgrades before distribution.
