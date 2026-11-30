# TFK Manager Native

A standalone Rust desktop prototype for Windows and macOS, built with egui and eframe. Run locally with `cargo run --release --locked`. The built executable runs independently of Cargo or Python.

## First milestone

The lease workspace starts with 10,000 sample leases in Gruen. Open or paste a semicolon-separated inventory and an existing export to review changes locally. The first successful import replaces the sample pair. Gruen and WLANBYOD each retain separate inputs during the session. Search by name, IP or MAC, filter statuses, select a device to inspect conflicts, and export the filtered review. Sort by clicking the IP header. In Firewall, start or pause synthetic event replay. Activity shows the action distribution over the most recent 2,000 events. The prototype operates offline.

Compare release builds on the same Windows and Mac hardware with the current Tauri app. Measure cold launch to interactive, tab switching and scrolling under replay, installer and installed sizes, and memory use. For comparable scrolling measurements use identical row counts and event rates in both clients.

## Next milestones

1. Measure the prototype and the existing desktop release on representative hardware. Exercise keyboard navigation, rendering and scrolling on both platforms.
2. Port the established OPNsense login and session flow directly to Rust. Use sanitized fixtures and validate a read-only lease export before implementing writes. Preserve settings, keyring identities, delegated mode and CSV behavior.
3. Rebuild remaining desktop workflows and compare results against the original. Defer MSD until the provider restores access. Retain the old implementation as the protocol reference.
4. Verify clean installation and upgrade from the existing release on both platforms. Package and sign Windows and macOS artifacts and notarize the Mac app before distribution.
