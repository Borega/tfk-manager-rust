# TFK Manager Native

[Deutsch](README.md) · **English**

A native Rust desktop client for OPNsense lease management on Windows and macOS. Run `cargo run --release --locked` from a checkout. Users can run the release executable without installing Python, Node or Rust.

The app talks either directly to an OPNsense appliance or remotely through an IServ instance running the TFK Manager package (remote API 1.1, product `iserv-tfk-manager`). No web UI is displayed.

## First start

A setup wizard opens until it has been finished and both Grünes Netz and BYOD have an address range. It asks for the language, shows the connection form (same as Settings), then asks for the DHCP range of each network; **Detect from appliance** reads the ranges from OPNsense directly or through IServ (`pools/detect`), and the values should be checked before continuing. Peripherie is optional. In IServ remote mode the ranges are stored on the IServ (`pools/save`). **Settings → Run setup wizard again** reopens it.

## Connect

Open **Settings → Connection** and choose **Direct appliance** or **IServ (remote)**.

**Direct appliance** supports a username and password or an existing session cookie. **Remember this connection** saves the direct password in the OS credential store. Settings files contain the origin, account name and optional certificate path. Session cookies stay in memory.

The appliance address defaults to port 81 when none is given. System trust is the default. If the appliance uses a self-signed certificate, Settings shows its SHA-256 fingerprint; **Trust this appliance** pins that exact certificate for the origin. A later certificate change is refused until you confirm the new fingerprint with **Replace trusted certificate**; **Forget trusted certificate** removes the pin. For a private CA, select its PEM certificate. Expired GUI sessions sign in again automatically for reads; writes are never resent. **Discover API account** retrieves API credentials using the authenticated GUI session and stores them in the OS credential store. Certificate trust and the API account are direct-only options.

### IServ (remote) pairing and loopback flow

1. Enter the **IServ address** (`https://iserv.example` or `https://iserv.example/tfk-manager`; `/tfk-manager` is appended when no package path is given) and optionally a **device name**.
2. **Check IServ connection** calls `GET <api_base>/meta` and verifies `product: "iserv-tfk-manager"`, HTTPS and the same origin. If the IServ reports `remote_enabled: false`, the app shows the administrator hint to enable `TfkmanagerRemoteEnabled` under Administration → Settings → Module: TFK Manager and run `iservchk`, and starts no pairing.
3. **Pair** opens the IServ pairing page in the system browser. The app generates PKCE (S256) and a random `state`, binds a loopback listener on `127.0.0.1:0` and uses `http://127.0.0.1:<port>/pair` as `redirect_uri`. After confirmation in the browser (or `error=access_denied` on cancel), the app verifies the path and `state`, exchanges the one-time code via `POST <api_base>/device/token` with the `code_verifier`, and shows a small German completion page in the browser. Cancel and a 180-second timeout are handled cleanly.
4. **Token storage:** access and refresh tokens are kept only in the OS credential store (`keyring`, service `tfk-manager-native-iserv`, account keyed by IServ instance). Only non-secret profile data (IServ URL, instance, API base, pair URL, device name/id, IServ user, package version) is stored in `remote.json`. Tokens, pairing codes, PKCE verifiers and `Authorization` headers are never logged.
5. **OPNsense credentials:** after `POST session` the app calls `opnsense/connect` when needed. If login is required, the OPNsense sign-in window is shown with the remembered username prefilled; the password is kept only in memory, sent only to IServ and never stored on this device. The server stores the credentials encrypted per IServ account. When saved credentials exist, **Connect with saved credentials** calls `opnsense/connect {"force":true}`. **Disconnect** ends only this device's OPNsense session and keeps saved credentials; **Delete saved credentials** calls `opnsense/forget` after confirmation (affects the web interface and other paired devices).
6. **Device management:** the app shows this device's name and ID. **Revoke device** and **Unpair device** call `device/revoke` for the own device and delete local tokens and cached state; other paired devices are managed in the IServ web interface under Devices.

Remote token handling follows the contract: no cookies; JSON UTF-8 with `Authorization: Bearer`; a single refresh under a mutex on HTTP 401 `token_expired`, atomically persisting rotated tokens and retrying the original request once; `token_invalid`/`refresh_invalid` or refresh transport errors clear tokens and require re-pairing; `403 forbidden` and `403 remote_disabled` do not loop; `503 access_check_failed` keeps tokens and backs off; `400/404/405/413` are not retried; `500` and transport errors never auto-retry writes. HTTP 200 `{ok:false,...}` flags (`needs_login`, `stale`, `uncertain`, `services`) drive the UI.

### Remote backend operations

In remote mode the IServ executes all TFK Router operations and the app maps them to its existing screens:

- **Leases:** `leases/refresh` returns the snapshot (ordered by the session's `config.vlans` plus other interfaces), dynamic leases and pools; unsupported VLAN layouts fail clearly. Pools/ranges/usage/history are server state via `pools/save`, `pools/detect` and `pools/usage_csv` (exported as UTF-8 BOM `usage-history.csv`).
- **Inventory sync:** `inventory/compare` with raw CSV bytes in `text_b64` (UTF-8/Windows-1252 handled by the server), pasted `text`, or `source:"iserv"`; status is localized from tokens. Ignored rows must be acknowledged before review.
- **Batch:** `batch/prepare` choices (`add`/`update`/`delete`, no `iserv_add`) with old/blockers/selected/blocked; dry run (`batch/apply` `dry_run:true` first, recorded server-side) then live apply (`dry_run:false`); sequential `batch/run` chunks (defaults `max_steps` 10, `time_budget_ms` 12000, clamped 1–50/2000–30000) until `done:true`; `lines` are shown verbatim as evidence; `halted:true` with `uncertain`/`needs_login`/`transport`/`device_revoked`/`remote_disabled` is never treated as success (canonical headline, refresh/verify, stop). `batch/cancel` stops between chunks. A persisted live-batch marker offers continue/cancel after relaunch; `Kein Stapel aktiv.` is mapped to the canonical “No active batch.” message. `apply` on stale (`stale:true`) discards the prepared batch and asks to refresh and re-prepare.
- **Move dynamic → static:** `leases/move/review` and `leases/move/apply` (`action` `add`/`update`), refreshing leases after success and failure; `stale`/`uncertain` are shown without automatic retry.
- **TFK Router log:** `firewall/poll` sequentially every ~0.5 s after each response with a 20 s request timeout, polling backoff 2 → 10 s on errors, latest 500 events newest first, stopped when leaving the page; events feed both the TFK Router log and Network activity (`activity/analyze`).
- **Services:** `services/list`/`services/action` are available in remote mode; confirm dialog, server and UI stop guards (`locked`/`can_stop`), never retried on transport errors, list updated from the response. The Start button uses the canonical German “Starten” while the lease column `Start` stays “Beginn”.
- **System log:** `syslog/probe` checks all 28 known logs sequentially (readable/empty/unreadable states, sorted readable first, unreadable disabled); `syslog/read` provides paging, severity and search (loaded-row-only search for `filter`/`firewall`).
- **Updates:** `updates/load` maps product labels, package changes, config changes and partial errors into the Updates tables.
- **Network activity:** `activity/analyze` uses the loaded snapshot/dynamic leases and polled TFK Router events, with the local analysis as fallback.
- **History:** remote mode displays the shared server history from `history/list` (newest first, with user and text); direct mode keeps the local history. Server-recorded runs are not duplicated locally.

## Inventory sync and Live leases

**Inventory sync** compares your inventory CSV with the reservations on the appliance and applies the differences as one batch. **Live leases** shows what the appliance holds right now (static reservations and dynamic leases), moves a dynamic lease to a reservation and exports either list. Both pages can refresh the static reservations; sign-in, disconnect and the API account live in Settings.

Grünes Netz, BYOD and Peripherie are found by name after sign-in, because the interface behind a name differs between schools (`src/networks.rs`). Names come from the lease API, then the interface list, then the dynamic leases. Networks an appliance does not have are hidden. If the match is unclear, **Live leases → Assign networks…** asks, and nothing is written until the assignment is confirmed. In remote mode IServ does the matching; the app translates its network numbers to the server's order and also sends the interface. Reservations without a hostname are kept for conflict checks and shown as "(no hostname)". CSV files may be UTF-8 or Windows-1252. Open or paste a semicolon-separated incoming inventory to compare it with a live snapshot or a previous export. Each VLAN has independent inputs. Review ignored row numbers and reasons, then acknowledge them to run the batch with valid rows. Search by hostname, IP or MAC, sort by IP, inspect conflicts and export the review. The Live leases page also exports appliance-format static and dynamic CSVs.

**Review batch** supports add, update, skip, delete and secondary-conflict deletion. Dry run is the default. Live application rechecks the selected VLAN, processes deletions before updates and additions, records per-row outcomes and refreshes the leases. Cancellation stops remaining requests.

In **Live leases → Dynamic leases**, select **Move…** for a supported VLAN. Review the source interface and MAC, edit the hostname and IPv4 address, use a suggested free value or update the matching static reservation with its dynamic IP, MAC, or both. Updating preserves the static hostname. Both lists refresh after submission or cancellation.

## Monitoring

- **Services** lists OPNsense services and starts, restarts or stops them after confirmation. Stop is blocked for locked services and DHCP, DNS, VPN, SSH and gateway monitoring. Available in both direct and IServ remote mode.
- **System log** checks which OPNsense log files the account can read (system, dhcpd, filter, resolver, audit and more), greys out the rest, and reads them page by page with severity and search filters, auto-refresh and semicolon CSV export. The filter and TFK Router logs are searched within the loaded page, because a search on the appliance scans the whole file and times out. Works directly and through IServ remote (`syslog/probe`/`syslog/read`).
- **TFK Router log** starts or stops the authenticated live stream in direct mode. In IServ remote mode it starts/stops polling (`firewall/poll`): sequential requests about every 3 seconds, 0.5 s delay after each response, backoff 2 → 10 s on errors, latest 500 events newest first, stopped when leaving the page. Filter by action or search the most recent 500 events.
- **Address pool usage** (top of Live leases and on Network activity, plus a status-bar chip) shows for each VLAN how many addresses of the configured range are in use, split into static reservations, active dynamic leases and free addresses. It flags reserved addresses that the DHCP server hands out dynamically to another device, and keeps the all-time peak with its date. In direct mode every change is appended to `usage.csv` in the app data folder and "Export usage history…" saves it as evidence; in remote mode ranges, peaks and usage history are shared server state.
- **Network activity** shows segment health, devices by risk and unknown private addresses from leases and TFK Router events; in IServ remote mode it calls `activity/analyze` with the loaded snapshot/dynamic leases and polled events, falling back to local analysis.
- **Updates** shows the installed version, package changes and config changes, directly or via `updates/load`.
- **Run history** loads local run records in direct mode and the shared server history (`history/list`) in remote mode.
- Network activity and Live leases refresh leases automatically (with backoff). Failed reads and TFK Router polling/streams retry with backoff.

## Language

The interface is German by default; switch to English under Settings → Language. Translations live in `src/de.txt` (`English<TAB>German`). A test fails if any `tr("…")`/`trf("…")` text has no German entry. VLAN names, CSV headers and text returned by OPNsense stay unchanged.

## Verification and release

`TFK_DEMO=1` starts the app with made-up school data, no sign-in and no profile writes (`TFK_DEMO=setup` opens the wizard); the README screenshots come from it.

Run `cargo test --release --locked` and `cargo clippy --release --locked --all-targets -- -D warnings`. Two opt-in tests make read-only live checks. The direct test uses the installed profile. The separate ignored write test requires an explicitly supplied unused TFK_TEST_RESERVATION_IP inside the configured Grünes Netz range. It creates a disposable reservation, reads it back, deletes it and checks for removal. Remote transport, PKCE, loopback callback parsing, token rotation, 401 rules, error decoding, batch chunk/loop halt handling, history/move parsing and polling backoff are covered by unit tests without live network.

The Windows installer is built with NSIS. The macOS packaging script combines Intel and Apple Silicon binaries into one application and produces a package installer. The app checks for updates at startup and in Settings. It verifies the release manifest against the original publisher's public key and verifies the installer digest before opening it.

Build a new version locally with `./scripts/release-local.ps1 patch|minor|major` (tests, clippy, version bump, exe, installer, commit; never pushes). Pushing a tag `vX.Y.Z` that matches Cargo.toml makes the release workflow build, sign and publish a release in this repository (`Borega/tfk-manager-rust`), which the app's updater reads once published. CI signs the update manifest with the minisign key in the secret `MINISIGN_SECRET_KEY`; the matching public key is built into `src/update.rs`. Tag releases run in the protected `release` environment and fail unless the macOS signing credentials are configured:
- Windows: the NSIS installer is built unsigned; updates rely on the signed update manifest and installer SHA-256 digest.
- macOS (required): repository variables `APPLE_APPLICATION_IDENTITY`, `APPLE_INSTALLER_IDENTITY` and `TFK_MACOS_TEAM_ID`, plus secrets `APPLE_CERT_P12_BASE64` (base64 PKCS#12 containing both Developer ID Application and Developer ID Installer identities), `APPLE_CERT_PASSWORD`, `APPLE_NOTARY_KEY_BASE64` (base64 App Store Connect `.p8` API key), `APPLE_NOTARY_KEY_ID` and `APPLE_NOTARY_ISSUER_ID`. The `.pkg` is signed, notarized, stapled and verified before launch; updates refuse unsigned or unnotarized installers.

The original Tauri/Python TFK Manager at `Borega/tfk-manager` is no longer maintained; its users are not moved to this client.
