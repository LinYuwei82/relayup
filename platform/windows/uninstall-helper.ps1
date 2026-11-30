#Requires -RunAsAdministrator
<#
  Uninstall the Windows relayup helper: stop/delete the service (or task),
  remove the boot recovery task and installed binaries/config.
  The dedicated service account is kept by default; use -RemoveAccount to delete it.
#>
[CmdletBinding()]
param(
  [string]$Destination = (Join-Path $env:ProgramFiles "relayup"),
  [string]$ServiceName = "relayup-helper",
  [string]$ServiceAccount = "relayup-helper",
  [switch]$KeepConfig,
  [switch]$RemoveAccount
)

$ErrorActionPreference = "Stop"

$helperTarget = Join-Path $Destination "relayup_helper.exe"
$bootTarget = Join-Path $Destination "relayup_boot.exe"
$configTarget = Join-Path $Destination "relayup-helper.json"
$taskName = "$ServiceName-task"

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $service) {
  if ($service.Status -ne "Stopped") {
    & sc.exe stop $ServiceName | Out-Null
    $stopped = $false
    for ($i = 0; $i -lt 30; $i++) {
      Start-Sleep -Milliseconds 500
      if ((Get-Service -Name $ServiceName).Status -eq "Stopped") { $stopped = $true; break }
    }
    if (-not $stopped) { throw "service $ServiceName did not stop" }
  }
}

Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "relayup-recover-pending" -Confirm:$false -ErrorAction SilentlyContinue

# Wait for the helper image to really exit before deleting anything: a process
# that is still shutting down keeps relayup_helper.exe locked, which makes the
# binary delete fail and leaves a half-removed installation behind.
for ($i = 0; $i -lt 20; $i++) {
  if ($null -eq (Get-Process relayup_helper -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 500
}
if ($null -ne (Get-Process relayup_helper -ErrorAction SilentlyContinue)) {
  throw "a relayup_helper process is still running; stop it before uninstalling"
}

if ($null -ne $service) {
  & sc.exe delete $ServiceName | Out-Null
}

if (Test-Path -LiteralPath $bootTarget) { Remove-Item -LiteralPath $bootTarget -Force }
if (Test-Path -LiteralPath $helperTarget) { Remove-Item -LiteralPath $helperTarget -Force }
if (-not $KeepConfig -and (Test-Path -LiteralPath $configTarget)) {
  Remove-Item -LiteralPath $configTarget -Force
}

if ($RemoveAccount) {
  $user = Get-LocalUser -Name $ServiceAccount -ErrorAction SilentlyContinue
  if ($null -ne $user) { Remove-LocalUser -Name $ServiceAccount }
  $credentialFile = Join-Path $env:ProgramData "relayup\service.credential"
  if (Test-Path -LiteralPath $credentialFile) { Remove-Item -LiteralPath $credentialFile -Force }
}

Write-Host "relayup helper removed: $Destination"
