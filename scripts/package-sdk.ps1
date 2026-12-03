# 生成 Windows SDK 包：include/ + 静态库 + relayup_app/relayup_helper + CMake package
# + VENDORED.json + 授权文件。SDK 以 ffi.h 的 C ABI 为主要接入面。
[CmdletBinding()]
param(
  [string]$BuildDir = "build-release",
  [string]$Output = "dist",
  [string]$Version = "",
  [string]$Arch = "x64",
  [string]$Commit = "",
  [switch]$NoBuild,
  [switch]$KeepStage
)

$ErrorActionPreference = "Stop"
# 发布流程用 git archive 解包源码到构建机（没有 .git）。此时回退到脚本所在
# 仓库根，并用 -Commit 记录源码提交，避免打包步骤只能在 git 工作区运行。
$root = $null
try { $root = (git rev-parse --show-toplevel 2>$null) } catch { $root = $null }
if (-not $root) { $root = Split-Path -Parent $PSScriptRoot }
$root = $root.Trim()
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

  if (-not $Commit) {
    $Commit = (git rev-parse HEAD 2>$null)
    if (-not $Commit) { $Commit = $env:GITHUB_SHA }
    if (-not $Commit) { $Commit = "unknown" }
  }
  @"
relayup $Version SDK
Commit: $Commit
License: AGPL-3.0-only
Primary C ABI: include/relayup/ffi.h
Complete corresponding source: relayup-$Version-source.tar.gz
The source archive is published in the same release batch as this SDK.
"@ | Set-Content -Encoding utf8 (Join-Path $stage "SOURCE.txt")

  $archive = Join-Path $outDir "$stageName.zip"
  # 与 tar SDK 及其它 Windows 产物一致：zip 内保留顶层目录，避免解包时散落到当前目录。
  Compress-Archive -Path $stage -DestinationPath $archive -Force
  $hash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
  # Set-Content 在 Windows 写 CRLF，Linux/macOS 的 sha256sum -c 会把 \r 当作
  # 文件名的一部分而失败；显式用 LF 写入。
  [IO.File]::WriteAllText((Join-Path $outDir "SHA256SUMS-sdk-windows.txt"), "$hash  $stageName.zip`n")
  Write-Host "SDK: $archive"
} finally {
  if ($KeepStage) { Write-Host "临时目录保留: $work" } else { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}
