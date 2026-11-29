#Requires -RunAsAdministrator
<#
  安装 Windows 一次性提权安装器：
  - 复制 relayup_helper.exe（带 requireAdministrator manifest）到 Program Files；
  - 写入受信任的 relayup-helper.json（安装根、公钥、允许的父进程）；
  - 运行 --check 自检。
  更新器用 --helper-service "<Destination>\relayup_helper.exe" 通过 UAC 调起它。
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Helper,
  [Parameter(Mandatory = $true)][string]$InstallRoot,
  [Parameter(Mandatory = $true)][string[]]$PublicKey,
  [Parameter(Mandatory = $true)][string]$ClientExe,
  [string]$Destination = (Join-Path $env:ProgramFiles "relayup"),
  [switch]$AllowUnsigned
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Helper -PathType Leaf)) {
  throw "助手不存在: $Helper"
}
if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
  throw "安装目录不存在: $InstallRoot"
}
if (-not (Test-Path -LiteralPath $ClientExe -PathType Leaf)) {
  throw "受信任的更新器不存在: $ClientExe"
}
if ($PublicKey.Count -eq 0) {
  throw "至少需要一个 -PublicKey"
}
if (-not $AllowUnsigned) {
  $signature = Get-AuthenticodeSignature -LiteralPath $Helper
  if ($signature.Status -ne "Valid") {
    throw "助手签名无效（$($signature.Status)）；生产环境必须 Authenticode 签名，开发可用 -AllowUnsigned"
  }
}

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$helperTarget = Join-Path $Destination "relayup_helper.exe"
$configTarget = Join-Path $Destination "relayup-helper.json"

Copy-Item -LiteralPath $Helper -Destination $helperTarget -Force
$config = [ordered]@{
  install_root              = (Resolve-Path -LiteralPath $InstallRoot).Path
  service_name              = "relayup.helper"
  public_keys               = @($PublicKey)
  client_exe                = (Resolve-Path -LiteralPath $ClientExe).Path
  require_signed_client     = $true
  require_platform_signature = $true
}
$config | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $configTarget -Encoding UTF8

& $helperTarget --check --config $configTarget
if ($LASTEXITCODE -ne 0) {
  throw "助手配置自检失败（退出码 $LASTEXITCODE）"
}

Write-Host "已安装 Windows 提权安装器"
Write-Host "  助手:   $helperTarget"
Write-Host "  配置:   $configTarget"
Write-Host "  更新器: relayup_app --apply <journal> --helper-service `"$helperTarget`""
Write-Host "  日志:   更新器 stderr / 事件日志（UAC 提权进程）"
