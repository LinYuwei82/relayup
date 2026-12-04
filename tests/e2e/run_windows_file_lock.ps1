# Windows file-lock E2E for the install transaction.
#
# Cases:
#   locked           a PowerShell process holds install\MyApp.exe open with
#                    FileShare.None; the updater must fail the same-volume
#                    rename, roll back, and leave the old version untouched.
#   retry            after the lock is released, the same update must commit.
#   health-rollback  a health failure (early exit) must restore the old version.
#
# Evidence (journal transitions, relayup.log, hashes, sizes, mtimes) is written
# under <Root>\evidence.
#
# Requires an elevated PowerShell (the fake install tree is created under C:).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_file_lock.ps1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$Root = 'C:\relayup-verify-2026-12-03\filelock',
  [int]$TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if ([string]::IsNullOrWhiteSpace($Bin)) {
  $Bin = Join-Path $Repo 'build\Debug'
}
$demo = Join-Path $Bin 'relayup_demo.exe'
$updater = Join-Path $Bin 'relayup_app.exe'
$signer = Join-Path $Bin 'relayup_sign.exe'
$fakeWorker = Join-Path $Bin 'relayup_fake_worker.exe'
foreach ($path in @($demo, $updater, $signer, $fakeWorker)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "missing build artifact: $path"
  }
}

$evidence = Join-Path $Root 'evidence'
New-Item -ItemType Directory -Force $Root, $evidence | Out-Null
$logPath = Join-Path $evidence 'run.log'

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Message
  Write-Host $line
  Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

# PS5.1 ConvertTo-Json expands certain strings (backslashes + curly quotes) exponentially
# and stalls the run; normalize external free text before it enters any evidence JSON.
function Convert-SafeText([string]$Text) {
  if ([string]::IsNullOrEmpty($Text)) { return '' }
  return ($Text -replace '[^\x20-\x7E\r\n]', '?')
}

function Get-Sha256([string]$Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-FileRecord([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    return [pscustomobject]@{ Path = $Path; Exists = $false }
  }
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer) {
    return [pscustomobject]@{ Path = $Path; Exists = $true; IsDirectory = $true }
  }
  return [pscustomobject]@{
    Path         = $Path
    Exists       = $true
    IsDirectory  = $false
    Length       = $item.Length
    LastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
    Sha256       = Get-Sha256 $Path
  }
}

function Get-MetaRecord([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    return [pscustomobject]@{ Path = $Path; Exists = $false }
  }
  $item = Get-Item -LiteralPath $Path -Force
  return [pscustomobject]@{
    Path         = $Path
    Exists       = $true
    Length       = $item.Length
    LastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
  }
}

function Get-TreeRecords([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return @() }
  return @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force |
    Sort-Object FullName |
    ForEach-Object {
      [pscustomobject]@{
        RelativePath = $_.FullName.Substring($Path.Length).TrimStart('\')
        Length       = $_.Length
        LastWriteUtc = $_.LastWriteTimeUtc.ToString('o')
        Sha256       = Get-Sha256 $_.FullName
      }
    })
}

function Get-TreeSha256([string]$Path) {
  $names = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force |
    ForEach-Object { $_.FullName.Substring($Path.Length).TrimStart('\').Replace('\', '/') })
  [Array]::Sort($names, [System.StringComparer]::Ordinal)
  $buffer = New-Object System.IO.MemoryStream
  $head = [Text.Encoding]::UTF8.GetBytes("updater-tree-v1`n")
  $buffer.Write($head, 0, $head.Length)
  foreach ($name in $names) {
    $file = Join-Path $Path $name
    $digest = [Text.Encoding]::ASCII.GetBytes((Get-Sha256 $file))
    $nameBytes = [Text.Encoding]::UTF8.GetBytes($name)
    $buffer.Write($nameBytes, 0, $nameBytes.Length)
    $buffer.WriteByte(0)
    $buffer.Write($digest, 0, $digest.Length)
    $buffer.WriteByte(10)
  }
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    return ([BitConverter]::ToString($sha.ComputeHash($buffer.ToArray())) -replace '-', '').ToLowerInvariant()
  }
  finally {
    $sha.Dispose()
    $buffer.Dispose()
  }
}

function Invoke-Tool([string]$Exe, [string[]]$Arguments, [string]$LogFile) {
  $out = & $Exe @Arguments 2>&1
  $code = $LASTEXITCODE
  if ($LogFile) { $out | Set-Content -LiteralPath $LogFile -Encoding UTF8 }
  return $code
}

function New-SignedFeed([string]$CaseDir, [string]$Mode) {
  $payload = Join-Path $CaseDir 'feed\payload'
  $feed = Join-Path $CaseDir 'feed'
  if ($Mode -eq 'file') {
    $file = Join-Path $payload 'MyApp.exe'
    $digest = Get-Sha256 $file
    $size = (Get-Item -LiteralPath $file).Length
    $url = 'payload/MyApp.exe'
  }
  else {
    $digest = Get-TreeSha256 $payload
    $size = 0
    $url = 'payload'
  }
  # v3：先写未签名 payload，再 seal 成统一信封 manifest.json（无 detached manifest.sig）。
  $payloadManifest = '{"version":"2.0.0","build":2,"artifact":{"url":"' +
    $url + '","size":' + $size + ',"sha256":"' + $digest + '"}}'
  $payloadPath = Join-Path $feed 'manifest.payload.json'
  $manifestPath = Join-Path $feed 'manifest.json'
  $utf8 = New-Object Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($payloadPath, $payloadManifest, $utf8)
  if ((Invoke-Tool $signer @('seal', '--key', (Join-Path $Root 'signing-key.secret'),
        '--input', $payloadPath, '--output', $manifestPath) (Join-Path $evidence 'seal.log')) -ne 0) {
    throw 'seal failed'
  }
  return [pscustomobject]@{ Digest = $digest; Size = $size; Url = $url }
}

function Find-Journal([string]$CaseDir) {
  if (-not (Test-Path -LiteralPath $CaseDir)) { return $null }
  # 事务目录可能在安装根旁（回退）或同卷 work 下，递归查找两种布局。
  $journals = @(Get-ChildItem -LiteralPath $CaseDir -Directory -Recurse -Filter '.relayup-demo-*' -Force `
      -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'journal\journal.json' } |
    Where-Object { Test-Path -LiteralPath $_ })
  if ($journals.Count -eq 0) { return $null }
  return ($journals | Sort-Object { (Get-Item $_).LastWriteTimeUtc } -Descending | Select-Object -First 1)
}

function Wait-Terminal {
  param([string]$CaseDir, [int]$Timeout, [int64]$AfterRevision = -1)
  $states = New-Object System.Collections.Generic.List[string]
  $last = ''
  $deadline = (Get-Date).AddSeconds($Timeout)
  while ((Get-Date) -lt $deadline) {
    $journal = Find-Journal $CaseDir
    if ($journal) {
      try {
        $obj = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
        if ($AfterRevision -ge 0 -and [int64]$obj.revision -le $AfterRevision) {
          Start-Sleep -Milliseconds 20
          continue
        }
        if ($obj.state -ne $last) {
          $last = $obj.state
          $states.Add($obj.state)
          Write-Log ("  journal state={0} revision={1} recovery_count={2}" -f $obj.state, $obj.revision, $obj.recovery_count)
        }
        if ($obj.state -eq 'committed' -or $obj.state -eq 'rolled_back') { break }
      }
      catch { }
    }
    Start-Sleep -Milliseconds 20
  }
  return @($states)
}

function Invoke-Demo {
  param([string]$CaseDir, [string]$Label)
  $install = Join-Path $CaseDir 'app\install'
  $work = Join-Path $CaseDir 'work'
  New-Item -ItemType Directory -Force $work | Out-Null
  $demoArgs = @(
    '--source', (Join-Path $CaseDir 'feed'),
    '--install', $install,
    '--work', $work,
    '--updater', $updater,
    '--relaunch', 'MyApp.exe',
    '--current-version', '1.0.0',
    '--current-build', '1',
    '--public-key', $script:publicKey,
    '--apply'
  )
  if (-not $Label) { $Label = Split-Path -Leaf $CaseDir }
  $out = Join-Path $evidence "$Label-demo.out.log"
  $err = Join-Path $evidence "$Label-demo.err.log"
  $proc = Start-Process -FilePath $demo -ArgumentList $demoArgs -PassThru -NoNewWindow `
    -RedirectStandardOutput $out -RedirectStandardError $err
  $proc.WaitForExit()
  return $proc.ExitCode
}

function New-WorkerVariant([string]$Destination, [string]$Marker) {
  $bytes = [IO.File]::ReadAllBytes($fakeWorker)
  $tail = [Text.Encoding]::ASCII.GetBytes($Marker)
  $out = New-Object byte[] ($bytes.Length + $tail.Length)
  [Array]::Copy($bytes, 0, $out, 0, $bytes.Length)
  [Array]::Copy($tail, 0, $out, $bytes.Length, $tail.Length)
  [IO.File]::WriteAllBytes($Destination, $out)
}

function New-Case([string]$CaseDir, [string]$Mode) {
  if (Test-Path -LiteralPath $CaseDir) { Remove-Item -LiteralPath $CaseDir -Recurse -Force }
  $install = Join-Path $CaseDir 'app\install'
  $payload = Join-Path $CaseDir 'feed\payload'
  New-Item -ItemType Directory -Force $install, $payload | Out-Null
  if ($Mode -eq 'file') {
    New-WorkerVariant (Join-Path $install 'MyApp.exe') 'OLD'
    New-WorkerVariant (Join-Path $payload 'MyApp.exe') 'NEW'
    Set-Content -LiteralPath (Join-Path $install 'old.txt') -Value 'old' -NoNewline
  }
  else {
    Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $install 'MyApp.exe')
    Set-Content -LiteralPath (Join-Path $install 'old.txt') -Value 'old' -NoNewline
    Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $payload 'MyApp.exe')
    Set-Content -LiteralPath (Join-Path $payload 'new.txt') -Value 'new' -NoNewline
  }
  return (New-SignedFeed $CaseDir $Mode)
}

$lockerScript = Join-Path $evidence 'hold-lock.ps1'
@'
param(
  [Parameter(Mandatory = $true)][string]$Target,
  [Parameter(Mandatory = $true)][string]$HeldMarker,
  [Parameter(Mandatory = $true)][string]$ReleaseMarker
)
$stream = [IO.File]::Open($Target, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
try {
  Set-Content -LiteralPath $HeldMarker -Value ("pid={0} at={1} target={2}" -f $PID, (Get-Date).ToString('o'), $Target) -Encoding UTF8
  $deadline = (Get-Date).AddSeconds(120)
  while (-not (Test-Path -LiteralPath $ReleaseMarker) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 50
  }
}
finally {
  $stream.Dispose()
  Set-Content -LiteralPath ($ReleaseMarker + '.closed') -Value 'closed' -Encoding UTF8
}
'@ | Set-Content -LiteralPath $lockerScript -Encoding ASCII

try {
  $keygen = & $signer keygen --id ci --out (Join-Path $Root 'signing-key')
  $keyline = @($keygen | Where-Object { $_ -like 'public_key=*' })[0]
  if (-not $keyline) { throw 'keygen did not print public_key' }
  $script:publicKey = $keyline -replace '^public_key=', ''
  Write-Log "public key: $script:publicKey"

  # ---------------------------------------------------------------- locked
  # Single-file install mode: the transaction renames the target file itself,
  # so a FileShare.None handle on install\MyApp.exe must fail that rename.
  $lockedDir = Join-Path $Root 'cases\locked'
  $artifact = New-Case $lockedDir 'file'
  $install = Join-Path $lockedDir 'app\install'
  $target = Join-Path $install 'MyApp.exe'
  $before = Get-FileRecord $target
  $heldMarker = Join-Path $evidence 'lock-held.txt'
  $releaseMarker = Join-Path $evidence 'lock-release.txt'
  Remove-Item -LiteralPath $heldMarker, $releaseMarker, ($releaseMarker + '.closed') -ErrorAction SilentlyContinue
  $locker = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $lockerScript,
    '-Target', $target, '-HeldMarker', $heldMarker, '-ReleaseMarker', $releaseMarker
  ) -PassThru -WindowStyle Hidden
  $deadline = (Get-Date).AddSeconds(10)
  while (-not (Test-Path -LiteralPath $heldMarker) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 50
  }
  if (-not (Test-Path -LiteralPath $heldMarker)) { throw 'lock holder did not report a held handle' }
  Write-Log "lock held: $(Get-Content -LiteralPath $heldMarker -Raw)"

  $env:RELAYUP_FAKE_MODE = 'ready'
  $code = Invoke-Demo $lockedDir 'locked'
  $states = Wait-Terminal $lockedDir $TimeoutSeconds
  $journal = Find-Journal $lockedDir
  $final = if ($journal) { (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json).state } else { '' }
  $during = Get-MetaRecord $target
  $relayupLog = Join-Path $lockedDir 'work\relayup.log'
  # The updater records the failure after the rollback; give it a moment.
  $logDeadline = (Get-Date).AddSeconds(5)
  while ((Get-Date) -lt $logDeadline) {
    if ((Test-Path -LiteralPath $relayupLog) -and
        ((Get-Content -LiteralPath $relayupLog -Raw) -match 'apply failed')) { break }
    Start-Sleep -Milliseconds 100
  }
  $logText = if (Test-Path -LiteralPath $relayupLog) {
    [IO.File]::ReadAllText($relayupLog, [Text.Encoding]::UTF8)
  } else { '' }

  Set-Content -LiteralPath $releaseMarker -Value 'release' -Encoding UTF8
  if (-not $locker.WaitForExit(10000)) { Stop-Process -Id $locker.Id -Force }
  $after = Get-FileRecord $target

  $transactionRoot = if ($journal) { Split-Path -Parent (Split-Path -Parent $journal) } else { '' }
  $transactionNew = if ($transactionRoot) { Join-Path $transactionRoot 'new' } else { '' }
  $transactionOld = if ($transactionRoot) { Join-Path $transactionRoot 'old' } else { '' }
  $lockedProblems = @()
  if ($final -ne 'rolled_back') { $lockedProblems += "final state $final != rolled_back" }
  if (-not $after.Exists) { $lockedProblems += 'target disappeared' }
  if ($after.Sha256 -ne $before.Sha256) { $lockedProblems += 'target content changed' }
  if (-not (Test-Path -LiteralPath (Join-Path $install 'old.txt'))) { $lockedProblems += 'old.txt disappeared' }
  if ($logText -notmatch 'apply failed') { $lockedProblems += 'relayup.log does not record apply failed' }
  # In file mode the first swap step is rename(target -> old). A held
  # FileShare.None handle must fail that rename, so the transaction still owns
  # "new" and never created "old" when the rollback matrix runs.
  if ($transactionNew -and -not (Test-Path -LiteralPath $transactionNew)) {
    $lockedProblems += 'transaction new is missing; rename was not the failing step'
  }
  if ($transactionOld -and (Test-Path -LiteralPath $transactionOld)) {
    $lockedProblems += 'transaction old exists; target was renamed despite the lock'
  }
  $lockedResult = [ordered]@{
    Case = 'locked'
    InstallMode = 'file'
    States = @($states)
    FinalState = $final
    DemoExitCode = $code
    Before = $before
    WhileLocked = $during
    After = $after
    ArtifactSha256 = $artifact.Digest
    ArtifactSize = $artifact.Size
    TransactionRoot = $transactionRoot
    TransactionNewExists = if ($transactionNew) { Test-Path -LiteralPath $transactionNew } else { $false }
    TransactionOldExists = if ($transactionOld) { Test-Path -LiteralPath $transactionOld } else { $false }
    RelayupLog = Convert-SafeText $logText
  }
  $lockedResult | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'locked-result.json') -Encoding UTF8
  if ($journal) { Copy-Item -LiteralPath $journal -Destination (Join-Path $evidence 'locked-journal.json') -Force -ErrorAction SilentlyContinue }
  if (Test-Path -LiteralPath $relayupLog) { Copy-Item -LiteralPath $relayupLog -Destination (Join-Path $evidence 'locked-relayup.log') -Force }

  if ($lockedProblems.Count -eq 0) {
    Write-Log "case=locked PASS (states=$($states -join '>'))"
  }
  else {
    Write-Log "case=locked FAIL: $($lockedProblems -join '; ')"
    $lockedProblems | Set-Content -LiteralPath (Join-Path $evidence 'locked-FAILED.txt') -Encoding UTF8
  }

  # ---------------------------------------------------------------- retry
  Remove-Item Env:RELAYUP_FAKE_MODE -ErrorAction SilentlyContinue
  $baseline = 0
  $baselineJournal = Find-Journal $lockedDir
  if ($baselineJournal) {
    $baseline = [int64](Get-Content -LiteralPath $baselineJournal -Raw | ConvertFrom-Json).revision
  }
  $retryCode = Invoke-Demo $lockedDir 'retry'
  $retryStates = Wait-Terminal $lockedDir $TimeoutSeconds $baseline
  $retryJournal = Find-Journal $lockedDir
  $retryFinal = if ($retryJournal) { (Get-Content -LiteralPath $retryJournal -Raw | ConvertFrom-Json).state } else { '' }
  $retryTarget = Get-FileRecord $target
  $retryProblems = @()
  if ($retryFinal -ne 'committed') { $retryProblems += "final state $retryFinal != committed" }
  if ($retryTarget.Sha256 -ne $artifact.Digest) { $retryProblems += 'target hash != new payload hash' }
  if (-not (Test-Path -LiteralPath (Join-Path $install 'old.txt'))) { $retryProblems += 'old.txt disappeared' }
  $retryResult = [ordered]@{
    Case = 'retry'
    InstallMode = 'file'
    BaselineRevision = $baseline
    States = @($retryStates)
    FinalState = $retryFinal
    DemoExitCode = $retryCode
    Target = $retryTarget
    ArtifactSha256 = $artifact.Digest
    InstallRecords = Get-TreeRecords $install
  }
  $retryResult | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'retry-result.json') -Encoding UTF8
  if ($retryJournal) { Copy-Item -LiteralPath $retryJournal -Destination (Join-Path $evidence 'retry-journal.json') -Force -ErrorAction SilentlyContinue }
  if ($retryProblems.Count -eq 0) {
    Write-Log "case=retry PASS (states=$($retryStates -join '>'))"
  }
  else {
    Write-Log "case=retry FAIL: $($retryProblems -join '; ')"
    $retryProblems | Set-Content -LiteralPath (Join-Path $evidence 'retry-FAILED.txt') -Encoding UTF8
  }

  # ---------------------------------------------------------- health-rollback
  $rollbackDir = Join-Path $Root 'cases\health-rollback'
  New-Case $rollbackDir 'tree' | Out-Null
  $rollbackInstall = Join-Path $rollbackDir 'app\install'
  $oldRecord = Get-FileRecord (Join-Path $rollbackInstall 'MyApp.exe')
  $env:RELAYUP_FAKE_MODE = 'early-exit'
  $rollbackCode = Invoke-Demo $rollbackDir 'health-rollback'
  $rollbackStates = Wait-Terminal $rollbackDir $TimeoutSeconds
  $rollbackJournal = Find-Journal $rollbackDir
  $rollbackFinal = if ($rollbackJournal) { (Get-Content -LiteralPath $rollbackJournal -Raw | ConvertFrom-Json).state } else { '' }
  $rollbackProblems = @()
  if ($rollbackFinal -ne 'rolled_back') { $rollbackProblems += "final state $rollbackFinal != rolled_back" }
  if (-not (Test-Path -LiteralPath (Join-Path $rollbackInstall 'old.txt'))) { $rollbackProblems += 'old.txt not restored' }
  if (Test-Path -LiteralPath (Join-Path $rollbackInstall 'new.txt')) { $rollbackProblems += 'new.txt left behind' }
  $rollbackResult = [ordered]@{
    Case = 'health-rollback'
    States = @($rollbackStates)
    FinalState = $rollbackFinal
    DemoExitCode = $rollbackCode
    Old = $oldRecord
    InstallRecords = Get-TreeRecords $rollbackInstall
  }
  $rollbackResult | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'health-rollback-result.json') -Encoding UTF8
  if ($rollbackJournal) { Copy-Item -LiteralPath $rollbackJournal -Destination (Join-Path $evidence 'health-rollback-journal.json') -Force -ErrorAction SilentlyContinue }
  if ($rollbackProblems.Count -eq 0) {
    Write-Log "case=health-rollback PASS (states=$($rollbackStates -join '>'))"
  }
  else {
    Write-Log "case=health-rollback FAIL: $($rollbackProblems -join '; ')"
    $rollbackProblems | Set-Content -LiteralPath (Join-Path $evidence 'health-rollback-FAILED.txt') -Encoding UTF8
  }

  $summary = [ordered]@{
    Locked = ($lockedProblems.Count -eq 0)
    Retry = ($retryProblems.Count -eq 0)
    HealthRollback = ($rollbackProblems.Count -eq 0)
  }
  $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $evidence 'summary.json') -Encoding UTF8
  if (-not ($summary.Locked -and $summary.Retry -and $summary.HealthRollback)) {
    throw 'one or more file-lock cases failed'
  }
  Write-Log 'FILE_LOCK_OK'
}
finally {
  Remove-Item Env:RELAYUP_FAKE_MODE -ErrorAction SilentlyContinue
}
