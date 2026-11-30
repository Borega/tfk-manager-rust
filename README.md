# TFK Manager Native

A native Rust desktop client for OPNsense lease management on Windows and macOS. Run `cargo run --release --locked` from a checkout. Users can run the release executable without installing Python, Node or Rust.

## Connect

On startup the app loads its remembered direct connection, or the original TFK Manager profile and OPNsense OS keyring entry. A successful sign-in reads both static VLANs and the current dynamic leases. Open **Settings → Connection** in the sidebar to enter or change connection details. New installations without a saved profile open Settings automatically. Direct mode supports a username and password or an existing session cookie. **Remember this connection** saves the direct password in the OS credential store. Settings files contain the origin, account name and optional certificate path. Session cookies stay in memory.

System trust is the default. For a private CA, select its PEM certificate. For a known legacy appliance, select a trusted DER copy of its exact leaf certificate. This mode checks the leaf bytes and the TLS handshake signature. A changed certificate fails authentication. The installed build can also use an origin-specific certificate in its local application data directory. **Discover API account** retrieves API credentials using the authenticated GUI session and stores them in the OS credential store.

**Delegated server** uses the original server login and signed proxy API. Analysts can read leases and firewall snapshots. Admins can apply changes. Enter the server URL, username, password and proxy shared secret. The server must already be running. Use HTTPS for a remote server or HTTP on loopback.

## Lease management

Grünes Netz maps to `lan` and BYOD to `opt4`. Open or paste a semicolon-separated incoming inventory to compare it with a live snapshot or a previous export. Each VLAN has independent inputs. Search by hostname, IP or MAC, sort by IP, inspect conflicts and export the review. The OPNsense page also exports appliance-format static and dynamic CSVs.

**Review batch** supports add, update, skip, delete and secondary-conflict deletion. Dry run is the default. Live application rechecks the selected VLAN, processes deletions before updates and additions, records per-row outcomes and refreshes the leases. Cancellation stops remaining requests.

In **OPNsense → Dynamic leases**, select **Move…** for a supported VLAN. Review the source interface and MAC, edit the hostname and IPv4 address, use a suggested free value or update the matching static reservation with its dynamic IP, MAC, or both. Updating preserves the static hostname. Both lists refresh after submission or cancellation.

## Monitoring

- **Firewall log** starts or stops the authenticated live stream. Delegated mode uses the server's firewall snapshot operation. Filter by action or search the most recent 2,000 events.
- **Network activity** shows the Grünes Netz address range, current and peak usage, and the distribution of firewall actions. With a delegated session it can load a historical dashboard and source freshness for the last day, week or month.
- **Run history** loads the original application's run records and native operation results. New records are written to the native application's data directory.
- Enable the one-minute lease refresh on the OPNsense screen for periodic reads.

## Verification and release

Run `cargo test --release --locked` and `cargo clippy --release --locked --all-targets -- -D warnings`. Two ignored tests make explicit read-only live checks. The direct test uses the installed profile. The delegated test expects an analyst test login through the TFK_TEST_SERVER, TFK_TEST_USER, TFK_TEST_PASSWORD and TFK_TEST_SECRET environment variables. Production writes require separate verification.

Windows direct and delegated read paths have been exercised with live data. The Mac build has a CI job and awaits execution on macOS. Signed installers, upgrade distribution and full legacy UI/analysis parity remain release work. MSD webfilter is deferred until the provider restores access.
