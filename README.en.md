# TFK Manager Native

[Deutsch](README.md) · **English**

A native Rust desktop client for OPNsense lease management on Windows and macOS. Run `cargo run --release --locked` from a checkout. Users can run the release executable without installing Python, Node or Rust.

## First start

A setup wizard opens until it has been finished and both Grünes Netz and BYOD have an address range. It asks for the language, signs in (same form as Settings), then asks for the DHCP range of each network; **Detect from appliance** tries to read the ranges from the OPNsense DHCP page on a direct connection, and the values should be checked before continuing. Peripherie is optional. **Settings → Run setup wizard again** reopens it.

## Connect

On startup the app loads its remembered direct connection, or the original TFK Manager profile and OPNsense OS keyring entry. A successful sign-in reads both static VLANs and the current dynamic leases. Open **Settings → Connection** in the sidebar to enter or change connection details. Direct mode supports a username and password or an existing session cookie. **Remember this connection** saves the direct password in the OS credential store. Settings files contain the origin, account name and optional certificate path. Session cookies stay in memory.

The appliance address defaults to port 81 when none is given. System trust is the default. If the appliance uses a self-signed certificate, Settings shows its SHA-256 fingerprint; **Trust this appliance** pins that exact certificate for the origin. A later certificate change is refused until you confirm the new fingerprint with **Replace trusted certificate**; **Forget trusted certificate** removes the pin. For a private CA, select its PEM certificate. Expired GUI sessions sign in again automatically for reads; writes are never resent. **Discover API account** retrieves API credentials using the authenticated GUI session and stores them in the OS credential store.

**Delegated server** uses the original server login and signed proxy API. Analysts can read leases and firewall snapshots. Admins can apply changes. Enter the server URL, username, password, proxy shared secret and, if the server uses a non-default one, the proxy request audience. Select **Remember this connection** to restore the delegated session on startup. The refresh token and shared secret are kept in the OS credential store. The server must already be running. Use HTTPS for a remote server or HTTP on loopback.

## Inventory sync and Live leases

**Inventory sync** compares your inventory CSV with the reservations on the appliance and applies the differences as one batch. **Live leases** shows what the appliance holds right now (static reservations and dynamic leases), moves a dynamic lease to a reservation and exports either list. Both pages can refresh the static reservations; sign-in, disconnect and the API account live in Settings.

Grünes Netz maps to `lan`, BYOD to `opt4` and Peripherie to `opt10` (an appliance without `opt10` shows Peripherie empty). The delegated server cannot write Peripherie reservations. Reservations without a hostname are kept for conflict checks and shown as "(no hostname)". CSV files may be UTF-8 or Windows-1252. Open or paste a semicolon-separated incoming inventory to compare it with a live snapshot or a previous export. Each VLAN has independent inputs. Review ignored row numbers and reasons, then acknowledge them to run the batch with valid rows. Search by hostname, IP or MAC, sort by IP, inspect conflicts and export the review. The Live leases page also exports appliance-format static and dynamic CSVs.

**Review batch** supports add, update, skip, delete and secondary-conflict deletion. Dry run is the default. Live application rechecks the selected VLAN, processes deletions before updates and additions, records per-row outcomes and refreshes the leases. Cancellation stops remaining requests.

In **Live leases → Dynamic leases**, select **Move…** for a supported VLAN. Review the source interface and MAC, edit the hostname and IPv4 address, use a suggested free value or update the matching static reservation with its dynamic IP, MAC, or both. Updating preserves the static hostname. Both lists refresh after submission or cancellation.

## Monitoring

- **Services** lists OPNsense services and starts, restarts or stops them after confirmation. Stop is blocked for locked services and DHCP, DNS, VPN, SSH and gateway monitoring. Direct connection only.
- **System log** checks which OPNsense log files the account can read (system, dhcpd, filter, resolver, audit and more), greys out the rest, and reads them page by page with severity and search filters, auto-refresh and semicolon CSV export. The filter and firewall logs are searched within the loaded page, because a search on the appliance scans the whole file and times out. Direct connection only.

- **Firewall log** starts or stops the authenticated live stream. Delegated mode uses the server's firewall snapshot operation. Filter by action or search the most recent 500 events.
- **Address pool usage** (top of Live leases and on Network activity, plus a status-bar chip) shows for each VLAN how many addresses of the configured range are in use, split into static reservations, active dynamic leases and free addresses. It flags reserved addresses that the DHCP server hands out dynamically to another device, and keeps the all-time peak with its date. Every change is appended to `usage.csv` in the app data folder; "Export usage history…" saves it as evidence that a range is full. Peaks only cover times the app refreshed leases. Set the ranges under "Address ranges"; an older Grünes Netz range is picked up automatically.
- **Network activity** shows the distribution of firewall actions. With a delegated session it can load a historical dashboard and source freshness for the last day, week or month.
- **Run history** loads the original application's run records and native operation results. New records are written to the native application's data directory.
- Network activity refreshes leases automatically. The OPNsense screen also offers background refresh. Failed reads and stalled firewall streams retry with backoff.

## Language

The interface is German by default; switch to English under Settings → Language. Translations live in `src/de.txt` (`English<TAB>German`). A test fails if any `tr("…")`/`trf("…")` text has no German entry. VLAN names, CSV headers and text returned by OPNsense stay unchanged.

## Verification and release

`TFK_DEMO=1` starts the app with made-up school data, no sign-in and no profile writes (`TFK_DEMO=setup` opens the wizard); the README screenshots come from it.

Run `cargo test --release --locked` and `cargo clippy --release --locked --all-targets -- -D warnings`. Two opt-in tests make read-only live checks. The direct test uses the installed profile. The delegated test expects an analyst test login through the TFK_TEST_SERVER, TFK_TEST_USER, TFK_TEST_PASSWORD and TFK_TEST_SECRET environment variables. The separate ignored write test requires an explicitly supplied unused TFK_TEST_RESERVATION_IP inside the configured Grünes Netz range. It creates a disposable reservation, reads it back, deletes it and checks for removal.

Windows direct reads, delegated reads and a disposable direct create/read/delete round trip have been exercised with live data. The Mac build awaits verification on macOS. MSD webfilter is deferred until the provider restores access.

The Windows installer is built with NSIS. The macOS packaging script combines Intel and Apple Silicon binaries into one application and produces a package installer. The app checks for updates at startup and in Settings. It verifies the release manifest against the original publisher's public key and verifies the installer digest before opening it.

Build a new version locally with `./scripts/release-local.ps1 patch|minor|major` (tests, clippy, version bump, exe, installer, commit; never pushes). Pushing a tag `vX.Y.Z` that matches Cargo.toml makes the release workflow stage a draft release in this repository (`Borega/tfk-manager-rust`), which the app's updater reads once published. CI signs the update manifest with the minisign key in the secret `MINISIGN_SECRET_KEY`; the matching public key is built into `src/update.rs`. Platform signing and notarization require the publisher's platform credentials.

The original Tauri/Python TFK Manager stays at `Borega/tfk-manager` and keeps its own releases; its users are not moved to this client. The delegated server mode connects to that project's server.
