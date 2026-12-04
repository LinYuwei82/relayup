#Requires -RunAsAdministrator
<#
  Uninstall the Windows relayup helper: stop/delete the service (or task),
  remove the boot recovery task and installed binaries/config.
  The dedicated service account is kept by default; use -RemoveAccount to delete
  it. -RemoveAccount also removes the account's ProfileList registration and its
  helper profile directories (best-effort; loaded/locked directories are skipped
  and logged to %ProgramData%\relayup\install.log).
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
. (Join-Path $PSScriptRoot "relayup-helper-profile.ps1")

$installLog = Join-Path $env:ProgramData "relayup\install.log"
$helperProfileRoot = Join-Path $env:ProgramData "relayup-profile"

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
  $serviceAccountSid = ""
  if ($null -ne $user) {
    $serviceAccountSid = $user.SID.Value
    Remove-LocalUser -Name $ServiceAccount
  }
  $credentialFile = Join-Path $env:ProgramData "relayup\service.credential"
  if (Test-Path -LiteralPath $credentialFile) { Remove-Item -LiteralPath $credentialFile -Force }

  # The account is gone, so every relayup-helper profile is now an orphan.
  # Remove its profile registration and directories best-effort; a locked or
  # loaded profile is skipped and logged instead of failing the uninstall.
  if (-not [string]::IsNullOrWhiteSpace($serviceAccountSid)) {
    Remove-RelayupHelperProfileRegistration -ServiceSid $serviceAccountSid -LogPath $installLog
  }
  try {
    [void](Remove-RelayupHelperProfiles -Account $ServiceAccount -ComputerName $env:COMPUTERNAME `
        -Keep 0 -ActiveProfilePath "" -LogPath $installLog)
  } catch {
    Write-RelayupHelperProfileLog -LogPath $installLog `
      -Message "legacy profile cleanup skipped: $($_.Exception.Message)"
  }
  if (Test-Path -LiteralPath $helperProfileRoot) {
    $profileItem = Get-Item -LiteralPath $helperProfileRoot -Force -ErrorAction SilentlyContinue
    if ($null -ne $profileItem -and
        ($profileItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
      try {
        Remove-Item -LiteralPath $helperProfileRoot -Recurse -Force -ErrorAction Stop
        Write-RelayupHelperProfileLog -LogPath $installLog `
          -Message "removed helper profile root: $helperProfileRoot"
      } catch {
        Write-RelayupHelperProfileLog -LogPath $installLog `
          -Message "could not remove helper profile root ${helperProfileRoot}: $($_.Exception.Message)"
      }
    }
  }
}

Write-Host "relayup helper removed: $Destination"
