#Requires -RunAsAdministrator
<#
  卸载 Windows 提权安装器：删除 Program Files 下的 helper 与配置。
#>
[CmdletBinding()]
param(
  [string]$Destination = (Join-Path $env:ProgramFiles "relayup"),
  [string]$TaskName = "relayup-recover-pending",
  [switch]$KeepConfig
)

$ErrorActionPreference = "Stop"

$helperTarget = Join-Path $Destination "relayup_helper.exe"
$bootTarget = Join-Path $Destination "relayup_boot.exe"
$configTarget = Join-Path $Destination "relayup-helper.json"

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $bootTarget) {
  Remove-Item -LiteralPath $bootTarget -Force
}
if (Test-Path -LiteralPath $helperTarget) {
  Remove-Item -LiteralPath $helperTarget -Force
}
if (-not $KeepConfig -and (Test-Path -LiteralPath $configTarget)) {
  Remove-Item -LiteralPath $configTarget -Force
}
Write-Host "已卸载 Windows 提权安装器: $Destination"
