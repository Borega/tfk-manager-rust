---
name: release
description: Bump the TFK Manager Native version and build a new Windows exe and installer after changes. Use when the user says "release", "new version", "bump the version", "build a new exe" or "build the installer".
---

# Release a new version

1. Work out the bump unless the user named one. Read `git log --oneline v<current>..HEAD` (or since the last "Bump version" commit if there is no tag):
   - `patch`: fixes, wording, style only
   - `minor`: new pages, features or settings
   - `major`: only when the user asks
   Say which bump you picked and why in one line.
2. Commit or stash any open work first; the script refuses a dirty tree. Never commit unrelated files to make it pass.
3. Run from the repo root (PowerShell):
   `./scripts/release-local.ps1 <patch|minor|major|X.Y.Z>`
   Add `-Tag` only if the user wants to publish. The script runs tests and clippy, bumps `Cargo.toml` and `Cargo.lock`, builds `target/release/tfk-manager-native.exe` and `target/release/TFK-Manager-Setup.exe`, and commits "Bump version to X.Y.Z".
4. If a step fails, fix the cause and rerun. The version is only written after tests and clippy pass. If the build fails after the bump, `git checkout Cargo.toml Cargo.lock` before rerunning.
5. Report the new version, both file paths with their times, and that nothing was pushed.

## Rules
- Never run `--ignored` tests or anything that talks to the live appliance (school production DHCP).
- Never push commits or tags without the user's explicit OK for that push. Publishing = `git push origin HEAD vX.Y.Z`. The `Native desktop` GitHub workflow then builds Windows and macOS and, if both pass, publishes the release as latest. That immediately offers the update to every installed copy.
- Local builds are unsigned. Signed builds come only from CI.
