# Extract the release source archive on the Windows build host.
# Invoked by scripts/release-local.sh.
#
# Uses zip + Expand-Archive instead of the system tar so extraction behaviour does
# not depend on the bundled bsdtar/GNU tar version. The archive SHA256, the presence
# of CMakeLists.txt, and the extracted file count are all verified before the build
# starts, so an incomplete extraction fails loudly instead of breaking CMake midway.
#
# Keep this file ASCII-only: Windows PowerShell 5.1 reads BOM-less UTF-8 as ANSI and
# would misparse non-ASCII comments.
param(
    [Parameter(Mandatory = $true)][string]$Archive,
    [Parameter(Mandatory = $true)][string]$Destination,
    [Parameter(Mandatory = $true)][string]$ExpectedSha256,
    [Parameter(Mandatory = $true)][int]$ExpectedFiles
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Archive)) {
    throw "source archive not found: $Archive"
}

$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
    throw "source archive sha256 mismatch: got $actual, expected $ExpectedSha256"
}

if (Test-Path -LiteralPath $Destination) {
    Remove-Item -LiteralPath $Destination -Recurse -Force
}

Expand-Archive -LiteralPath $Archive -DestinationPath $Destination -Force

$cmake = Join-Path $Destination "CMakeLists.txt"
if (-not (Test-Path -LiteralPath $cmake)) {
    throw "CMakeLists.txt missing after extraction: $Destination"
}

$count = (Get-ChildItem -LiteralPath $Destination -Recurse -File | Measure-Object).Count
if ($count -ne $ExpectedFiles) {
    throw "extracted file count $count does not match expected $ExpectedFiles"
}

Write-Output "source extracted: $count files -> $Destination"
