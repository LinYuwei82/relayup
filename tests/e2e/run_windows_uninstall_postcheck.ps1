# Windows 卸载后置验证（issue #7，需要管理员权限）。
#
# 验证内容：
#   1. 不带 -RemoveAccount 的默认卸载也必须让 service.credential 消失（只读探针断言文件不存在）
#   2. 默认卸载不得静默保留 %ProgramData%\relayup：必须打印 post-check 行与保留项清单
#   3. -RemoveAccount -PurgeData 那一轮的后置核对表五项全 0（服务／账户／任务／安装根／数据根）
#   4. 安装根目录在二进制与配置清走后被删除（不留空壳）
#   5. -PurgeData 先轮转 install.log，卸载记录在 %TEMP% 里仍可回查
#
# 两轮都先跑 install-helper.ps1（带 -Preserve 条目），现场取证在任何删除动作之前落盘。
#
# 用法（管理员 PowerShell）：
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_uninstall_postcheck.ps1 -Bin C:\relayup-verify\build\Release -EvidenceDir C:\relayup-verify\unins-evidence
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$EvidenceDir = '',
  [int]$HealthTimeoutMs = 15000
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if ([string]::IsNullOrWhiteSpace($Bin)) {
  $Bin = Join-Path $Repo 'build\Release'
}
$journalTool = Join-Path $PSScriptRoot 'write_windows_journal.py'
$installScript = Join-Path $Repo 'platform\windows\install-helper.ps1'
$uninstallScript = Join-Path $Repo 'platform\windows\uninstall-helper.ps1'
$profileLib = Join-Path $Repo 'platform\windows\relayup-helper-profile.ps1'
foreach ($path in @($journalTool, $installScript, $uninstallScript, $profileLib)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "missing script: $path" }
}
foreach ($exe in @('relayup_helper.exe', 'relayup_boot.exe', 'relayup_app.exe', 'relayup_sign.exe')) {
  if (-not (Test-Path -LiteralPath (Join-Path $Bin $exe) -PathType Leaf)) {
    throw "missing build artifact: $(Join-Path $Bin $exe)"
  }
}

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$root = "C:\relayup-unins-$suffix"
$serviceName = 'relayup-unins'
$serviceAccount = 'relayup-unins'
$taskName = "$serviceName-task"
$recoverTask = 'relayup-recover-pending'
$destination = Join-Path $env:ProgramFiles 'relayup'
$dataRoot = Join-Path $env:ProgramData 'relayup'
$credentialFile = Join-Path $dataRoot 'service.credential'
$installLog = Join-Path $dataRoot 'install.log'
$work = Join-Path $dataRoot "unins-e2e-$suffix"
$profileRoot = 'C:\Users\relayup-unins'
$product = 'windows-unins-e2e'
$preserveEntry = 'data/keep.txt'

if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
  # Sibling of $root: the finally block deletes $root, evidence must outlive the round.
  $EvidenceDir = "C:\relayup-unins-$suffix-evidence"
}
New-Item -ItemType Directory -Force -Path $root, $EvidenceDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $root 'install\data') | Out-Null
Set-Content -LiteralPath (Join-Path $root 'install\app.exe') -Value 'old' -NoNewline
Set-Content -LiteralPath (Join-Path $root 'install\data\keep.txt') -Value 'keep-old' -NoNewline

if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
  throw "service $serviceName already exists; pick a clean machine or remove it first"
}
if ($null -ne (Get-LocalUser -Name $serviceAccount -ErrorAction SilentlyContinue)) {
  throw "local account $serviceAccount already exists; pick a clean machine or remove it first"
}

$keygen = & (Join-Path $Bin 'relayup_sign.exe') keygen --id unins --out "$root\signing-key" 2>&1
$key = ($keygen | Where-Object { $_ -like 'public_key_spec=*' }) -replace '^public_key_spec=', ''
if (-not $key) { throw 'keygen did not print a public key' }

function Save-Evidence([string]$Tag) {
  foreach ($src in @($installLog, $credentialFile)) {
    if (Test-Path -LiteralPath $src) {
      Copy-Item -LiteralPath $src -Destination (Join-Path $EvidenceDir "$Tag-$(Split-Path -Leaf $src)") -Force
    }
  }
}

function Install-Helper() {
  & $installScript -Helper (Join-Path $Bin 'relayup_helper.exe') -Boot (Join-Path $Bin 'relayup_boot.exe') `
    -Product $product -InstallRoot (Join-Path $root 'install') -RelaunchExe 'app.exe' `
    -PublicKey $key -ClientExe (Join-Path $Bin 'relayup_app.exe') -WorkRoot $work `
    -ServiceName $serviceName -ServiceAccount $serviceAccount -Destination $destination `
    -AllowUnsigned -RequirePlatformSignature:$false -HealthTimeoutMs $HealthTimeoutMs `
    -KeepBackups 1 -Preserve $preserveEntry
}

function Uninstall-Helper([string]$Tag, [bool]$WithAccount, [bool]$Purge) {
  $up = @{ ServiceName = $serviceName; ServiceAccount = $serviceAccount; Destination = $destination }
  if ($WithAccount) { $up['RemoveAccount'] = $true }
  if ($Purge) { $up['PurgeData'] = $true }
  $output = ''
  try {
    $output = (& $uninstallScript @up 6>&1 | Out-String)
  } catch {
    $output = ($_.Exception.Message + "`n" + $_.InvocationInfo.PositionMessage)
  }
  Set-Content -LiteralPath (Join-Path $EvidenceDir "$Tag-uninstall-output.txt") -Value $output
  $post = ($output -split "`r?`n") | Where-Object { $_ -like 'uninstall post-check:*' } | Select-Object -First 1
  if ([string]::IsNullOrWhiteSpace($post)) {
    throw "$Tag : no uninstall post-check line (uninstall failed or stayed silent)"
  }
  Write-Host "$Tag post-check: $post"
  return $output
}

function Get-PostValue([string]$Output, [string]$Key) {
  $line = ($Output -split "`r?`n") | Where-Object { $_ -like 'uninstall post-check:*' } | Select-Object -First 1
  if ($line -match "(^| )$Key=(\d+)") { return [int]$Matches[2] }
  throw "post-check line has no $Key"
}

$problems = @()
try {
  # ---- 第一轮：默认参数（不带 -RemoveAccount，不带 -PurgeData）----
  Install-Helper
  Save-Evidence 'pre-default'
  $configPath = Join-Path $destination 'relayup-helper.json'
  $cfgText = if (Test-Path -LiteralPath $configPath) { Get-Content -LiteralPath $configPath -Raw } else { '' }
  if (-not (Test-Path -LiteralPath $configPath)) {
    $problems += 'default-round: helper config missing after install'
  } elseif ($cfgText -notlike "*$preserveEntry*") {
    $problems += 'default-round: helper config does not carry the preserved entry'
  }

  $round1 = Uninstall-Helper 'default' $false $false
  if ([bool](Test-Path -LiteralPath $credentialFile)) {
    $problems += 'default-round: service.credential survived a no-flag uninstall'
  }
  if ((Get-PostValue $round1 'credential') -ne 0) {
    $problems += 'default-round: post-check reports credential still present'
  }
  if ((Get-PostValue $round1 'account') -ne 1) {
    $problems += 'default-round: service account should be kept without -RemoveAccount'
  }
  if ([bool](Test-Path -LiteralPath $installLog)) {
    if ($round1 -notlike '*kept: *') {
      $problems += 'default-round: data root kept but nothing reported (silent residual)'
    }
    if ($round1 -notlike "*$dataRoot*") {
      $problems += 'default-round: residual report does not name the data root'
    }
  }
  if ((Get-PostValue $round1 'install-root') -ne 0) {
    $problems += 'default-round: install root directory not removed after binaries and config went away'
  }
  if ((Get-PostValue $round1 'service') -ne 0) { throw 'default-round: service still registered' }
  if ((Get-PostValue $round1 'tasks') -ne 0) { throw 'default-round: scheduled tasks still registered' }

  # ---- 第二轮：-RemoveAccount -PurgeData，后置核对表必须全 0 ----
  Install-Helper
  Save-Evidence 'pre-purge'
  if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
    throw 'purge-round: reinstall did not register the service'
  }
  $round2 = Uninstall-Helper 'purge' $true $true
  foreach ($k in @('service', 'account', 'tasks', 'install-root', 'data-root', 'credential')) {
    $v = Get-PostValue $round2 $k
    if ($v -ne 0) { $problems += "purge-round: $k=$v expected 0" }
  }
  if ([bool](Test-Path -LiteralPath $dataRoot)) {
    $problems += 'purge-round: data root still on disk'
  }
  # A profile directory can outlive the account: the OS keeps the registry hive
  # (NTUSER.DAT / UsrClass.dat) locked until reboot. That is acceptable only when the
  # uninstall says so out loud, never silently.
  $profileKept = Get-PostValue $round2 'profile-dir'
  if ($profileKept -gt 0 -and $round2 -notlike '*could not remove legacy helper profile*') {
    $problems += 'purge-round: profile directory kept without a logged reason'
  } elseif ($profileKept -gt 0) {
    Write-Host "NOTE: profile dir held by the OS until reboot: $profileRoot"
  }
  $preservedLine = ($round2 -split "`r?`n") | Where-Object { $_ -like '*install log preserved:*' } | Select-Object -First 1
  if ([string]::IsNullOrWhiteSpace($preservedLine)) {
    $problems += 'purge-round: install log was not preserved outside the purged tree'
  } else {
    $kept = ($preservedLine -split 'install log preserved:')[1].Trim()
    if (-not (Test-Path -LiteralPath $kept)) {
      $problems += "purge-round: preserved install log path does not exist: $kept"
    } else {
      Copy-Item -LiteralPath $kept -Destination (Join-Path $EvidenceDir 'purge-install-log-copy.txt') -Force
    }
  }
  if ($round2 -notlike '*data purge failed*') {
    Write-Host 'purge-round: data purge reported no failure'
  }

  if ($problems.Count -gt 0) {
    foreach ($p in $problems) { Write-Host "PROBLEM: $p" }
    throw 'WINDOWS_UNINSTALL_POSTCHECK_FAILED'
  }
  Write-Host 'WINDOWS_UNINSTALL_POSTCHECK_OK'
} catch {
  Write-Host "uninstall postcheck round failed: $($_.Exception.Message)"
  foreach ($p in $problems) { Write-Host "PROBLEM: $p" }
  throw
} finally {
  try {
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
      & $uninstallScript -ServiceName $serviceName -ServiceAccount $serviceAccount `
        -Destination $destination -RemoveAccount -PurgeData 6>&1 | Out-Null
    }
  } catch { }
  foreach ($name in @($taskName, $recoverTask)) {
    try {
      Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    } catch { }
  }
  Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
  Write-Host "EVIDENCE_DIR=$EvidenceDir"
}
