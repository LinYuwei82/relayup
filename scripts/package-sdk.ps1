# 生成 Windows SDK 包：include/ + 静态库 + relayup_app/relayup_helper + CMake package
# + VENDORED.json + 授权文件。SDK 以 ffi.h 的 C ABI 为主要接入面。
[CmdletBinding()]
param(
  [string]$BuildDir = "build-release",
  [string]$Output = "dist",
  [string]$Version = "",
  [string]$Arch = "x64",
  [switch]$NoBuild,
  [switch]$KeepStage
)

$ErrorActionPreference = "Stop"
$root = (git rev-parse --show-toplevel).Trim()
if (-not $root) { throw "请在 git 仓库内运行" }
Set-Location $root

if (-not $Version) {
  $content = Get-Content CMakeLists.txt -Raw
  if ($content -notmatch 'project\(relayup\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)') {
    throw "无法从 CMakeLists.txt 读取 project() VERSION"
  }
  $Version = "v$($Matches[1])"
}
$outDir = if ([IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path $root $Output }
$stageName = "relayup-$Version-sdk-windows-$Arch"
$work = Join-Path ([IO.Path]::GetTempPath()) ("relayup-sdk-" + [guid]::NewGuid().ToString("N"))
$stage = Join-Path $work $stageName

try {
  if (-not $NoBuild) {
    cmake -S . -B $BuildDir -DCMAKE_BUILD_TYPE=Release
    if ($LASTEXITCODE -ne 0) { throw "configure failed" }
    cmake --build $BuildDir --config Release --parallel 4
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
  }

  New-Item -ItemType Directory -Force $stage, $outDir | Out-Null
  cmake --install $BuildDir --config Release --prefix $stage
  if ($LASTEXITCODE -ne 0) { throw "install failed" }

  $required = @(
    "include\relayup\ffi.h",
    "lib\relayup_core.lib",
    "bin\relayup_app.exe",
    "bin\relayup_helper.exe",
    "share\relayup\VENDORED.json",
    "share\relayup\LICENSE",
    "share\relayup\THIRD_PARTY_NOTICES.md",
    "lib\cmake\relayup\relayupConfig.cmake"
  )
  foreach ($item in $required) {
    if (-not (Test-Path (Join-Path $stage $item))) { throw "SDK 缺少 $item" }
  }

  $commit = (git rev-parse HEAD 2>$null)
  if (-not $commit) { $commit = $env:GITHUB_SHA }
  @"
relayup $Version SDK
Commit: $commit
License: AGPL-3.0-only
Primary C ABI: include/relayup/ffi.h
Complete corresponding source: relayup-$Version-source.tar.gz
The source archive is published in the same release batch as this SDK.
"@ | Set-Content -Encoding utf8 (Join-Path $stage "SOURCE.txt")

  $archive = Join-Path $outDir "$stageName.zip"
  Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $archive -Force
  $hash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
  # Set-Content 在 Windows 写 CRLF，Linux/macOS 的 sha256sum -c 会把 \r 当作
  # 文件名的一部分而失败；显式用 LF 写入。
  [IO.File]::WriteAllText((Join-Path $outDir "SHA256SUMS-sdk-windows.txt"), "$hash  $stageName.zip`n")
  Write-Host "SDK: $archive"
} finally {
  if ($KeepStage) { Write-Host "临时目录保留: $work" } else { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}
