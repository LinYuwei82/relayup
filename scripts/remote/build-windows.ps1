# Run on the Windows build host; invoked by scripts/release-local.sh.
# Contract: execute from the extracted repo root; artifacts go to $Out.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Commit = "unknown",
    [string]$Out = "out"
)

$ErrorActionPreference = "Stop"

cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
cmake --build build-release --config Release --parallel 8
if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }
ctest --test-dir build-release -C Release --output-on-failure
if ($LASTEXITCODE -ne 0) { throw "ctest failed" }

$name = "relayup-$Version-windows-x64"
$work = Join-Path $env:TEMP ("relayup-stage-" + [guid]::NewGuid().ToString("N"))
$stage = Join-Path $work $name
New-Item -ItemType Directory -Force $stage,
    (Join-Path $stage "installer-ui"),
    (Join-Path $stage "windows"),
    $Out | Out-Null

Copy-Item README.md, README.zh-CN.md, LICENSE, THIRD_PARTY_NOTICES.md -Destination $stage
$bins = "relayup_app", "relayup_boot", "relayup_demo", "relayup_sign",
        "relayup_delta", "relayup_integration", "relayup_helper"
foreach ($bin in $bins) {
    Copy-Item "build-release\Release\$bin.exe" -Destination $stage
}
Copy-Item assets\installer\* -Destination (Join-Path $stage "installer-ui") -Force
Copy-Item platform\windows\install-helper.ps1, platform\windows\uninstall-helper.ps1, `
    platform\windows\relayup-helper-profile.ps1 `
    -Destination (Join-Path $stage "windows") -Force

@"
relayup $Version
Commit: $Commit
License: MIT
Complete corresponding source: relayup-$Version-source.tar.gz
The source archive is published with this release and records the same commit.
"@ | Set-Content -Encoding ascii (Join-Path $stage "SOURCE.txt")

$zip = Join-Path $Out "$name.zip"
Compress-Archive -Path $stage -DestinationPath $zip -Force
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
"$hash  $name.zip" | Set-Content -Encoding ascii (Join-Path $Out "SHA256SUMS-windows.txt")

Remove-Item -Recurse -Force $work
Write-Output "windows artifacts: $zip"
