<#
.SYNOPSIS
  Bump the version, verify, build the Windows exe and installer, and commit.
.EXAMPLE
  ./scripts/release-local.ps1 patch      # 0.2.0 -> 0.2.1
  ./scripts/release-local.ps1 minor      # 0.2.0 -> 0.3.0
  ./scripts/release-local.ps1 1.0.0      # explicit
  ./scripts/release-local.ps1 patch -Tag # also create the local tag vX.Y.Z (never pushes)
#>
param(
    [Parameter(Mandatory)][string]$Bump,
    [switch]$Tag
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)

function Invoke-Step($what, [scriptblock]$cmd) {
    Write-Host "==> $what" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE) { throw "$what failed (exit $LASTEXITCODE)" }
}

if (git status --porcelain) { throw 'Working tree is not clean. Commit or stash first.' }

$toml = Get-Content Cargo.toml -Raw
if ($toml -notmatch '(?m)^version = "(\d+)\.(\d+)\.(\d+)"') { throw 'No version in Cargo.toml' }
$old = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
[int]$ma, [int]$mi, [int]$pa = $Matches[1..3]
$new = switch ($Bump) {
    'major' { "$($ma + 1).0.0" }
    'minor' { "$ma.$($mi + 1).0" }
    'patch' { "$ma.$mi.$($pa + 1)" }
    default {
        if ($Bump -notmatch '^\d+\.\d+\.\d+$') { throw "Use major, minor, patch or X.Y.Z, not '$Bump'" }
        $Bump
    }
}
if ([version]$new -le [version]$old) { throw "New version $new must be greater than $old" }
if (git tag --list "v$new") { throw "Tag v$new already exists" }

# Verify before touching anything so a failing build leaves no half-bumped version.
Invoke-Step 'Tests' { cargo test --release --locked }
Invoke-Step 'Clippy' { cargo clippy --release --locked --all-targets -- -D warnings }

Write-Host "==> Version $old -> $new" -ForegroundColor Cyan
$toml = [regex]::new('(?m)^version = "[^"]*"').Replace($toml, "version = `"$new`"", 1)
[IO.File]::WriteAllText("$PWD/Cargo.toml", $toml)
Invoke-Step 'Lockfile' { cargo update -p tfk-manager-native --offline }

Invoke-Step 'Build exe' { cargo build --release --locked }

$nsis = @(
    (Get-Command makensis -ErrorAction SilentlyContinue).Source
    "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    "$env:ProgramFiles\NSIS\makensis.exe"
    "$env:LOCALAPPDATA\tauri\NSIS\makensis.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (!$nsis) { throw 'makensis.exe not found. Install NSIS (winget install NSIS.NSIS).' }
Push-Location packaging
try { Invoke-Step 'Build installer' { & $nsis /V2 windows.nsi } } finally { Pop-Location }

Invoke-Step 'Commit' { git add Cargo.toml Cargo.lock; git commit -q -m "Bump version to $new" }
if ($Tag) { Invoke-Step 'Tag' { git tag -a "v$new" -m "TFK Manager Native v$new" } }

Get-Item target/release/tfk-manager-native.exe, target/release/TFK-Manager-Setup.exe |
    Format-Table Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }, LastWriteTime -AutoSize
Write-Host "Done: v$new built and committed. Nothing was pushed." -ForegroundColor Green
if ($Tag) { Write-Host "Publish with: git push origin HEAD v$new  (CI publishes the release once both builds pass)" }
