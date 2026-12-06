# Windows file-lock E2E for the install transaction.
#
# Cases:
#   locked           a PowerShell process holds install\MyApp.exe open with
#                    FileShare.None; the updater must fail the same-volume
#                    rename, roll back, and leave the old version untouched.
#   retry            after the lock is released, the same update must commit.
#   health-rollback  a health failure (early exit) must restore the old version.
#
# AV 同形性对照（issue #20 块一）：-LockMode External 跳过自建 hold-lock，等待
# 真实杀软实时防护把目标文件占住（以 harness 侧 CreateFileW 探针的 gle 为准），
# 然后走完全相同的注入 -> 观测 -> 记录 -> retry 流程。两种模式共用同一套记录
# schema（windows-attribution.json）：解包 / 换入 / 回滚三个窗口的
# RejectStage / RejectWindow / RejectReason / AuditSysError / TerminalState /
# DenyGles / DenyCount，以及 retry 是否同样能提交（RetryCommitted、
# RetryLockReleased）。真机 AV 轮与自建 FileShare.None 轮逐字段比同形性。
# External 模式下 retry 等到超时仍未释放时打 case=retry N/A（不算红，字段留档）。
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
  [int]$TimeoutSeconds = 60,
  [ValidateSet('SelfHosted', 'External')][string]$LockMode = 'SelfHosted',
  [int]$ExternalLockWaitSeconds = 120,
  [int]$WindowSampleMs = 50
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

# ------------------------------------------------- AV 同形性记录（纯文本，可离线单测）
# 采样行形状（sample-windows.ps1 每 tick 一行）：
#   ts=<o> target=<0/1> size=<n> new=<0/1> old=<0/1> state=<journal state|none> open=<OK|DENIED> gle=<n>
function Get-ProbeDeniedSummary([string[]]$SampleLines) {
  $count = 0
  $gles = @()
  foreach ($line in @($SampleLines)) {
    if ($line -notmatch 'open=DENIED') { continue }
    $count = $count + 1
    $m = [regex]::Match($line, 'gle=(\d+)')
    if ($m.Success -and $gles -notcontains $m.Groups[1].Value) { $gles += $m.Groups[1].Value }
  }
  [Array]::Sort($gles, [System.StringComparer]::Ordinal)
  return [pscustomobject]@{ DenyCount = $count; DenyGles = @($gles) }
}

# 三个窗口（unpack/swap/health/rollback）的归因只依赖已有文案：
# SRC-LITERAL apply failed at
# SRC-LITERAL transaction acl staged:
# SRC-LITERAL 同卷 rename 失败
#   "apply failed at <stage>: ..."（relayup_main 209）、
#   "transaction acl staged: ... sys=<n>"（transaction_apply 审计行），
#   swap 窗口预期拒绝原因即 transaction_apply 的"同卷 rename 失败"。
function Get-LockWindowAttribution {
  param([string]$LogText, [string[]]$States, [string[]]$SampleLines)
  $stage = ''
  $reason = ''
  $window = 'none'
  $m = [regex]::Match($LogText, 'apply failed at ([A-Za-z_]+): (.+)')
  if ($m.Success) {
    $stage = $m.Groups[1].Value
    $reason = $m.Groups[2].Value.Trim()
  }
  switch ($stage) {
    'materialize' { $window = 'unpack' }
    'verify' { $window = 'unpack' }
    'rename' { $window = 'swap' }
    'health' { $window = 'health' }
    'recover' { $window = 'health' }
    default { if ($stage) { $window = 'other' } }
  }
  $audit = [regex]::Match($LogText, 'transaction acl staged: [^\r\n]*sys=(-?\d+)')
  $states = @($States)
  $terminal = if ($states.Count -gt 0) { $states[$states.Count - 1] } else { '' }
  $denied = Get-ProbeDeniedSummary $SampleLines
  return [ordered]@{
    RejectStage = $stage
    RejectWindow = $window
    RejectReason = $reason
    AuditSysError = if ($audit.Success) { $audit.Groups[1].Value } else { '' }
    TerminalState = $terminal
    DenyCount = $denied.DenyCount
    DenyGles = @($denied.DenyGles)
  }
}

# 采样器以 kernel32 CreateFileW 探针记录窗口内的拒绝时机与 gle——
# 自建 FileShare.None 轮与真实 AV 轮走同一段代码，字段天然同形。
$samplerScript = Join-Path $evidence 'sample-windows.ps1'
@'
param(
  [Parameter(Mandatory = $true)][string]$Target,
  [Parameter(Mandatory = $true)][string]$CaseDir,
  [Parameter(Mandatory = $true)][string]$OutFile,
  [Parameter(Mandatory = $true)][string]$StopMarker,
  [int]$IntervalMs = 50,
  [int]$MaxSeconds = 600,
  # ProbeOpen 只对"已知被独占持有"的 locked 窗口开启：短暂打开探针若落在换入
  # rename 的一瞬，会把本来要提交的用例自己锁红（自建与 AV 轮同伪）。
  # 其余窗口采元数据（存在性/大小/journal 态），不做打开尝试。
  [switch]$ProbeOpen
)
$ErrorActionPreference = 'Continue'
# NOTE: the nested here-string markers are placeholders (HEREOPEN/HERECLOSE)
# rewritten below, because a column-0 '@ inside this outer here-string would
# terminate it early.
Add-Type -Namespace RcWin32 -Name FileProbe -MemberDefinition HEREOPEN
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr CreateFileW(string name, uint access, uint share,
    IntPtr sa, uint disp, uint flags, IntPtr template);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr h);
HERECLOSE
$deadline = (Get-Date).AddSeconds($MaxSeconds)
$lines = New-Object System.Collections.Generic.List[string]
while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $StopMarker)) {
  $targetExists = if (Test-Path -LiteralPath $Target) { 1 } else { 0 }
  $size = 0
  if ($targetExists -eq 1) {
    $item = Get-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue
    if ($item) { $size = $item.Length }
  }
  $new = 0
  $old = 0
  $state = 'none'
  $txDirs = @(Get-ChildItem -LiteralPath $CaseDir -Directory -Recurse -Force `
      -Filter '.relayup-demo-*' -ErrorAction SilentlyContinue)
  foreach ($tx in $txDirs) {
    if (Test-Path -LiteralPath (Join-Path $tx.FullName 'new')) { $new = 1 }
    if (Test-Path -LiteralPath (Join-Path $tx.FullName 'old')) { $old = 1 }
    $journal = Join-Path $tx.FullName 'journal\journal.json'
    if (Test-Path -LiteralPath $journal) {
      try {
        $state = (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json).state
      } catch { }
    }
  }
  $open = 'NA'
  $gle = 0
  if ($ProbeOpen) {
    $handle = [RcWin32.FileProbe]::CreateFileW($Target, 0xC0000000, 0, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
    if ($handle -eq [IntPtr](-1)) {
      $open = 'DENIED'
      $gle = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    }
    else {
      $open = 'OK'
      [void][RcWin32.FileProbe]::CloseHandle($handle)
    }
  }
  $lines.Add(('ts={0} target={1} size={2} new={3} old={4} state={5} open={6} gle={7}' -f `
      (Get-Date).ToUniversalTime().ToString('o'), $targetExists, $size, $new, $old, $state, $open, $gle))
  Start-Sleep -Milliseconds $IntervalMs
}
$lines | Set-Content -LiteralPath $OutFile -Encoding ASCII
'@ | Set-Content -LiteralPath $samplerScript -Encoding ASCII
# 把占位符还原成真正的嵌套 here-string 标记（ASCII，单引号字面量拼接避开解析歧义）。
$hereOpen = ('' + [char]64 + [char]39)
$hereClose = ('' + [char]39 + [char]64)
$samplerText = [IO.File]::ReadAllText($samplerScript, [Text.Encoding]::ASCII)
$samplerText = $samplerText.Replace('HEREOPEN', $hereOpen).Replace('HERECLOSE', $hereClose)
[IO.File]::WriteAllText($samplerScript, $samplerText, [Text.Encoding]::ASCII)

function Start-WindowSampler([string]$CaseDir, [string]$Target, [string]$Label, [bool]$OpenProbe) {
  $out = Join-Path $evidence "$Label-samples.txt"
  $stop = Join-Path $evidence "$Label-sampler-stop.txt"
  Remove-Item -LiteralPath $out, $stop -ErrorAction SilentlyContinue
  $samplerArgs = @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $samplerScript,
    '-Target', $Target, '-CaseDir', $CaseDir, '-OutFile', $out,
    '-StopMarker', $stop, '-IntervalMs', "$WindowSampleMs"
  )
  if ($OpenProbe) { $samplerArgs += '-ProbeOpen' }
  $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $samplerArgs -PassThru -WindowStyle Hidden
  return [pscustomobject]@{ Process = $proc; Out = $out; Stop = $stop }
}

function Stop-WindowSampler([object]$Sampler, [string]$Label) {
  Set-Content -LiteralPath $Sampler.Stop -Value 'stop' -Encoding ASCII
  if (-not $Sampler.Process.WaitForExit(15000)) {
    Stop-Process -Id $Sampler.Process.Id -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path -LiteralPath $Sampler.Out) {
    return @(Get-Content -LiteralPath $Sampler.Out)
  }
  Write-Log "sampler produced no lines for $Label"
  return @()
}

# 自建锁与真实 AV 的同形判据：harness 侧对目标文件的独占打开探针。
function Test-TargetExcluded([string]$Target) {
  $handle = [RcWin32.FileProbe]::CreateFileW($Target, 0xC0000000, 0, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
  if ($handle -eq [IntPtr](-1)) {
    return [pscustomobject]@{ Held = $true; Gle = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() }
  }
  [void][RcWin32.FileProbe]::CloseHandle($handle)
  return [pscustomobject]@{ Held = $false; Gle = 0 }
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
  # External mode: the lock is whatever the real AV scanner holds on the same
  # path; the harness waits for an exclusive-open probe to be denied instead of
  # launching hold-lock.ps1. Everything downstream of "lock held" is identical.
  Add-Type -Namespace RcWin32 -Name FileProbe -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr CreateFileW(string name, uint access, uint share,
    IntPtr sa, uint disp, uint flags, IntPtr template);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr h);
'@
  $lockedDir = Join-Path $Root 'cases\locked'
  $artifact = New-Case $lockedDir 'file'
  $install = Join-Path $lockedDir 'app\install'
  $target = Join-Path $install 'MyApp.exe'
  $before = Get-FileRecord $target
  $heldMarker = Join-Path $evidence 'lock-held.txt'
  $releaseMarker = Join-Path $evidence 'lock-release.txt'
  Remove-Item -LiteralPath $heldMarker, $releaseMarker, ($releaseMarker + '.closed') -ErrorAction SilentlyContinue
  $locker = $null
  $injectGle = 0
  # locked 窗口目标必被持有，独占打开探针必拒（不会干扰事务——事务本就要红）；
  # retry/health 窗口目标可达，开探针反而可能自造锁红，故仅元数据采样。
  $sampler = Start-WindowSampler $lockedDir $target 'locked' $true
  if ($LockMode -eq 'SelfHosted') {
    $locker = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
      '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $lockerScript,
      '-Target', $target, '-HeldMarker', $heldMarker, '-ReleaseMarker', $releaseMarker
    ) -PassThru -WindowStyle Hidden
  }
  else {
    $waitDeadline = (Get-Date).AddSeconds($ExternalLockWaitSeconds)
    while ((Get-Date) -lt $waitDeadline) {
      $probe = Test-TargetExcluded $target
      if ($probe.Held) { $injectGle = $probe.Gle; break }
      Start-Sleep -Milliseconds 200
    }
    if (-not $injectGle) { throw 'external lock never appeared (AV did not hold the target)' }
    Set-Content -LiteralPath $heldMarker -Value ("external-probe gle=$injectGle at=$(Get-Date -Format o)") -Encoding UTF8
  }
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

  $lockReleasedAt = if ($LockMode -eq 'SelfHosted') { Get-Date } else { $null }
  Set-Content -LiteralPath $releaseMarker -Value 'release' -Encoding UTF8
  if ($locker -and -not $locker.WaitForExit(10000)) { Stop-Process -Id $locker.Id -Force }
  $after = Get-FileRecord $target
  $sampleLines = @(Stop-WindowSampler $sampler 'locked')

  $transactionRoot = if ($journal) { Split-Path -Parent (Split-Path -Parent $journal) } else { '' }
  $transactionNew = if ($transactionRoot) { Join-Path $transactionRoot 'new' } else { '' }
  $transactionOld = if ($transactionRoot) { Join-Path $transactionRoot 'old' } else { '' }
  $lockedProblems = @()
  if ($final -ne 'rolled_back') { $lockedProblems += "final state $final != rolled_back" }
  $lockedAttribution = Get-LockWindowAttribution -LogText $logText -States $states -SampleLines $sampleLines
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
  if ($lockedAttribution.DenyCount -eq 0) {
    $lockedProblems += 'window sampler saw no exclusive-open denial while the lock was held'
  }
  $lockedResult = [ordered]@{
    Case = 'locked'
    InstallMode = 'file'
    LockSource = $LockMode
    InjectProbeGle = $injectGle
    LockReleasedUtc = if ($lockReleasedAt) { $lockReleasedAt.ToUniversalTime().ToString('o') } else { '' }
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
    WindowAttribution = $lockedAttribution
  }
  $lockedResult | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'locked-result.json') -Encoding UTF8
  $lockedAttribution | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $evidence 'locked-window-attribution.json') -Encoding UTF8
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
  # 自建轮锁随 release marker 必然释放；External 轮只能等 AV 自己收手。
  # 未释放时不判红：case=retry N/A，RetryCommitted=false 进对照 schema。
  $retryLockReleased = $true
  $retryReleaseGle = 0
  if ($LockMode -eq 'External') {
    $relDeadline = (Get-Date).AddSeconds($ExternalLockWaitSeconds)
    while ((Get-Date) -lt $relDeadline) {
      $probe = Test-TargetExcluded $target
      if (-not $probe.Held) { $retryLockReleased = $true; break }
      $retryReleaseGle = $probe.Gle
      Start-Sleep -Milliseconds 500
    }
  }
  $baseline = 0
  $baselineJournal = Find-Journal $lockedDir
  if ($baselineJournal) {
    $baseline = [int64](Get-Content -LiteralPath $baselineJournal -Raw | ConvertFrom-Json).revision
  }
  $retryVerdict = 'N/A'
  $retryProblems = @()
  $retryStates = @()
  $retryCode = -1
  $retryFinal = ''
  $retryJournal = $null
  $retryTarget = Get-FileRecord $target
  $retryLogText = ''
  # retry 窗口绝不开独占探针：若 AV 复扫恰在 rename 瞬间被我们的探针卡住，
  # 会把"重试必须能提交"这一判据伪红。持有/释放事实由门控探针
  # RetryLockReleased/RetryReleaseGle 记录，窗口内只采元数据时间线。
  $retrySampler = Start-WindowSampler $lockedDir $target 'retry' $false
  if ($retryLockReleased) {
    $retryCode = Invoke-Demo $lockedDir 'retry'
    $retryStates = Wait-Terminal $lockedDir $TimeoutSeconds $baseline
    $retryJournal = Find-Journal $lockedDir
    $retryFinal = if ($retryJournal) { (Get-Content -LiteralPath $retryJournal -Raw | ConvertFrom-Json).state } else { '' }
    $retryTarget = Get-FileRecord $target
    $retryLogPath = Join-Path $lockedDir 'work\relayup.log'
    $retryLogText = if (Test-Path -LiteralPath $retryLogPath) {
      [IO.File]::ReadAllText($retryLogPath, [Text.Encoding]::UTF8)
    } else { '' }
    if ($retryFinal -ne 'committed') { $retryProblems += "final state $retryFinal != committed" }
    if ($retryTarget.Sha256 -ne $artifact.Digest) { $retryProblems += 'target hash != new payload hash' }
    if (-not (Test-Path -LiteralPath (Join-Path $install 'old.txt'))) { $retryProblems += 'old.txt disappeared' }
    if ($retryProblems.Count -eq 0) { $retryVerdict = 'PASS' } else { $retryVerdict = 'FAIL' }
  }
  $retrySampleLines = @(Stop-WindowSampler $retrySampler 'retry')
  $retryAttribution = Get-LockWindowAttribution -LogText $retryLogText -States $retryStates -SampleLines $retrySampleLines
  $retryResult = [ordered]@{
    Case = 'retry'
    InstallMode = 'file'
    LockSource = $LockMode
    RetryLockReleased = $retryLockReleased
    RetryReleaseGle = $retryReleaseGle
    RetryCommitted = ($retryFinal -eq 'committed')
    BaselineRevision = $baseline
    States = @($retryStates)
    FinalState = $retryFinal
    DemoExitCode = $retryCode
    Target = $retryTarget
    ArtifactSha256 = $artifact.Digest
    InstallRecords = Get-TreeRecords $install
    WindowAttribution = $retryAttribution
  }
  $retryResult | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'retry-result.json') -Encoding UTF8
  $retryAttribution | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $evidence 'retry-window-attribution.json') -Encoding UTF8
  if (Test-Path -LiteralPath (Join-Path $lockedDir 'work\relayup.log')) {
    Copy-Item -LiteralPath (Join-Path $lockedDir 'work\relayup.log') -Destination (Join-Path $evidence 'retry-relayup.log') -Force
  }
  if ($retryJournal) { Copy-Item -LiteralPath $retryJournal -Destination (Join-Path $evidence 'retry-journal.json') -Force -ErrorAction SilentlyContinue }
  if ($retryVerdict -eq 'N/A') {
    Write-Log "case=retry N/A (lock-persists; gle=$retryReleaseGle)"
  }
  elseif ($retryProblems.Count -eq 0) {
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
  # 回滚窗口与锁定/重试窗口同 schema 记录（AV 对照第三栏）：目标可达，
  # 只采元数据（new/old 事务目录生命周期 + journal 状态推进），不开独占探针。
  $rollbackSampler = Start-WindowSampler $rollbackDir (Join-Path $rollbackInstall 'MyApp.exe') 'health-rollback' $false
  $env:RELAYUP_FAKE_MODE = 'early-exit'
  $rollbackCode = Invoke-Demo $rollbackDir 'health-rollback'
  $rollbackStates = Wait-Terminal $rollbackDir $TimeoutSeconds
  $rollbackSampleLines = @(Stop-WindowSampler $rollbackSampler 'health-rollback')
  $rollbackJournal = Find-Journal $rollbackDir
  $rollbackFinal = if ($rollbackJournal) { (Get-Content -LiteralPath $rollbackJournal -Raw | ConvertFrom-Json).state } else { '' }
  $rollbackLogPath = Join-Path $rollbackDir 'work\relayup.log'
  $rollbackLogText = if (Test-Path -LiteralPath $rollbackLogPath) {
    [IO.File]::ReadAllText($rollbackLogPath, [Text.Encoding]::UTF8)
  } else { '' }
  $rollbackProblems = @()
  if ($rollbackFinal -ne 'rolled_back') { $rollbackProblems += "final state $rollbackFinal != rolled_back" }
  if (-not (Test-Path -LiteralPath (Join-Path $rollbackInstall 'old.txt'))) { $rollbackProblems += 'old.txt not restored' }
  if (Test-Path -LiteralPath (Join-Path $rollbackInstall 'new.txt')) { $rollbackProblems += 'new.txt left behind' }
  $rollbackAttribution = Get-LockWindowAttribution -LogText $rollbackLogText -States $rollbackStates -SampleLines $rollbackSampleLines
  # early-exit 场景没有文件锁：拒绝应归因到健康窗口，且不应出现 rename 拒绝文案。
  if ($rollbackAttribution.RejectWindow -eq 'swap') { $rollbackProblems += 'health-rollback rejected in swap window (expected health)' }
  $rollbackResult = [ordered]@{
    Case = 'health-rollback'
    LockSource = $LockMode
    States = @($rollbackStates)
    FinalState = $rollbackFinal
    DemoExitCode = $rollbackCode
    Old = $oldRecord
    InstallRecords = Get-TreeRecords $rollbackInstall
    RelayupLog = Convert-SafeText $rollbackLogText
    WindowAttribution = $rollbackAttribution
  }
  $rollbackResult | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'health-rollback-result.json') -Encoding UTF8
  $rollbackAttribution | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $evidence 'health-rollback-window-attribution.json') -Encoding UTF8
  if ($rollbackJournal) { Copy-Item -LiteralPath $rollbackJournal -Destination (Join-Path $evidence 'health-rollback-journal.json') -Force -ErrorAction SilentlyContinue }
  if (Test-Path -LiteralPath $rollbackLogPath) {
    Copy-Item -LiteralPath $rollbackLogPath -Destination (Join-Path $evidence 'health-rollback-relayup.log') -Force
  }
  if ($rollbackProblems.Count -eq 0) {
    Write-Log "case=health-rollback PASS (states=$($rollbackStates -join '>'))"
  }
  else {
    Write-Log "case=health-rollback FAIL: $($rollbackProblems -join '; ')"
    $rollbackProblems | Set-Content -LiteralPath (Join-Path $evidence 'health-rollback-FAILED.txt') -Encoding UTF8
  }

  $summary = [ordered]@{
    LockSource = $LockMode
    Locked = ($lockedProblems.Count -eq 0)
    Retry = ($retryVerdict -eq 'PASS')
    RetryVerdict = $retryVerdict
    HealthRollback = ($rollbackProblems.Count -eq 0)
  }
  $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $evidence 'summary.json') -Encoding UTF8
  # 外部锁（真实 AV）长期不放时，retry 判据无从执行：记 N/A，不判红也不放行——
  # 只要没出现"锁已释放却提交失败"（FAIL），门依然可以绿；locked 与
  # health-rollback 必须真绿。自建轮 retry 恒可执行，N/A 不可能出现。
  if (-not ($summary.Locked -and ($retryVerdict -ne 'FAIL') -and $summary.HealthRollback)) {
    throw 'one or more file-lock cases failed'
  }
  Write-Log 'FILE_LOCK_OK'
}
finally {
  Remove-Item Env:RELAYUP_FAKE_MODE -ErrorAction SilentlyContinue
}
