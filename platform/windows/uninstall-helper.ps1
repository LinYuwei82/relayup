#Requires -RunAsAdministrator
<#
  Uninstall the Windows relayup helper: stop/delete the service (or task),
  remove the boot recovery task and installed binaries/config.
  The dedicated service account is kept by default; use -RemoveAccount to delete
  it. -RemoveAccount also removes the account's ProfileList registration and its
  helper profile directories (best-effort; loaded/locked directories are skipped
  and logged to %ProgramData%\relayup\install.log).
  The service credential file is removed unless another relayup helper service is
  still registered on the machine: clearing it must not be opt-in, but the file is a
  machine-wide secret shared by every helper account install-helper.ps1 created.
  %ProgramData%\relayup is kept by default because it is the default work root
  (a pending transaction may live there); the kept contents are always reported.
  Use -PurgeData to remove it, which first copies install.log to %TEMP% so the
  uninstall round stays traceable.
#>
[CmdletBinding()]
param(
  [string]$Destination = (Join-Path $env:ProgramFiles "relayup"),
  [string]$ServiceName = "relayup-helper",
  [string]$ServiceAccount = "relayup-helper",
  [switch]$KeepConfig,
  [switch]$RemoveAccount,
  [switch]$PurgeData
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

$credentialFile = Join-Path $env:ProgramData "relayup\service.credential"
if (Test-Path -LiteralPath $credentialFile) {
  # install-helper.ps1 reuses this single machine-wide file for every helper account it
  # creates, so dropping it while another helper service is still registered would strand
  # that account with an unrecoverable password. Otherwise removal is unconditional.
  $otherHelpers = @(
    Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -notlike "*\$ServiceName" -and
                     (($_.GetValue("ImagePath") -join "") -match "relayup_helper") }
  )
  if ($otherHelpers.Count -eq 0) {
    Remove-Item -LiteralPath $credentialFile -Force
    Write-RelayupHelperProfileLog -LogPath $installLog -Message "removed service credential"
  } else {
    Write-RelayupHelperProfileLog -LogPath $installLog `
      -Message "service credential kept: $($otherHelpers.Count) other relayup helper service(s) registered"
  }
}

if ($RemoveAccount) {
  $user = Get-LocalUser -Name $ServiceAccount -ErrorAction SilentlyContinue
  $serviceAccountSid = ""
  if ($null -ne $user) {
    $serviceAccountSid = $user.SID.Value
    Remove-LocalUser -Name $ServiceAccount
  }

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

$dataRoot = Join-Path $env:ProgramData "relayup"

if (Test-Path -LiteralPath $Destination) {
  $leftover = @(Get-ChildItem -LiteralPath $Destination -Force -ErrorAction SilentlyContinue)
  if ($leftover.Count -eq 0) {
    Remove-Item -LiteralPath $Destination -Force
  } else {
    $names = ($leftover | ForEach-Object { $_.Name }) -join ", "
    Write-RelayupHelperProfileLog -LogPath $installLog `
      -Message "install root kept with $($leftover.Count) entries: $names"
  }
}

$retainedLog = ""
$purgeError = ""
if ($PurgeData -and (Test-Path -LiteralPath $dataRoot)) {
  # The log lives inside the tree being removed, so copy it out first; otherwise
  # a purged round leaves no trace of what the uninstall actually did.
  if (Test-Path -LiteralPath $installLog) {
    $stamp = (Get-Date).ToString("yyyyMMddHHmmss")
    $retainedLog = Join-Path $env:TEMP "relayup-uninstall-$stamp.log"
    Copy-Item -LiteralPath $installLog -Destination $retainedLog -Force
  }
  try {
    Remove-Item -LiteralPath $dataRoot -Recurse -Force -ErrorAction Stop
  } catch {
    $purgeError = $_.Exception.Message
  }
}

Write-Host "relayup helper removed: $Destination"

$svcLeft = @(Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Count
$acctLeft = @(Get-LocalUser -Name $ServiceAccount -ErrorAction SilentlyContinue).Count
$taskLeft = 0
foreach ($name in @($taskName, "relayup-recover-pending")) {
  if ($null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { $taskLeft++ }
}
$credLeft = [int](Test-Path -LiteralPath $credentialFile)
$installRootLeft = [int](Test-Path -LiteralPath $Destination)
$dataRootLeft = [int](Test-Path -LiteralPath $dataRoot)
$profileLeft = 0
try {
  $profileLeft = @(Get-RelayupHelperProfileCandidates -Account $ServiceAccount `
      -ComputerName $env:COMPUTERNAME -ActiveProfilePath '').Count
} catch {
  $profileLeft = [int](Test-Path -LiteralPath (Join-Path $env:SystemDrive "Users\$ServiceAccount"))
}

Write-Host "uninstall post-check: service=$svcLeft account=$acctLeft tasks=$taskLeft install-root=$installRootLeft data-root=$dataRootLeft credential=$credLeft profile-dir=$profileLeft"
if ($profileLeft -gt 0) {
  Write-Host "  kept: $profileLeft profile director(y/ies) for $ServiceAccount - the OS still holds the hive; remove after a reboot"
}
if ($purgeError -ne "") {
  Write-Host "  data purge failed: $purgeError"
}
if ($credLeft -eq 1) {
  Write-Host "  kept: $credentialFile (another relayup helper service is still registered)"
}
if ($PurgeData -and $retainedLog -ne "") {
  Write-Host "  install log preserved: $retainedLog"
}
if (-not $PurgeData -and $dataRootLeft -eq 1) {
  Write-Host "  kept: $dataRoot (default work root; pending transactions may live there - use -PurgeData to remove)"
  foreach ($item in Get-ChildItem -LiteralPath $dataRoot -Force -ErrorAction SilentlyContinue) {
    Write-Host "    - $($item.Name)"
  }
}
