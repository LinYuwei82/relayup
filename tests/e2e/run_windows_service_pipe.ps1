# Windows service named-pipe E2E for the privileged helper.
#
# Cases:
#   success   install-helper.ps1 installs the SCM service; a non-elevated client
#             (scheduled task, RunLevel Limited) sends the journal through
#             \\.\pipe\relayup-helper; the helper replaces the tree, the new app
#             completes the health handshake, the journal commits and the client
#             exits 0. No UAC consent prompt is involved. The journal also asks
#             for one preserved entry (data\keep.txt) that the payload ships with
#             different content, so the ceiling -> authorization -> carry chain is
#             exercised end to end: the retained file must stay old, the unlisted
#             old.txt must still be wiped, both the helper config and the recovery
#             task must carry the entry, and the old-side copy must be dropped once
#             the journal is committed.
#   failure   the same client sends a second update while install\MyApp.exe is
#             held open without delete sharing. The same-volume rename fails, the
#             transaction rolls back, the old install is left untouched and the
#             helper returns the error text through the pipe (client exit 8).
#
# Evidence (hashes, sizes, mtimes, journal transitions, helper/client logs,
# pipe framing bytes, token integrity) is written under <Root>\<case>\evidence.
#
# Requires an elevated PowerShell and an interactive desktop session for the
# RunLevel Limited scheduled task.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_service_pipe.ps1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$Root = 'C:\relayup-verify-2026-12-03\pipe',
  [string]$Product = 'windows-service-pipe-e2e',
  [string]$ServiceName = 'relayup-helper',
  [string]$ServiceAccount = 'relayup-helper',
  [int]$HealthTimeoutMs = 15000,
  [int]$TimeoutSeconds = 180,
  [int]$JournalTimeoutSeconds = 20
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if ([string]::IsNullOrWhiteSpace($Bin)) {
  $Bin = Join-Path $Repo 'build\Release'
}
$journalTool = Join-Path $PSScriptRoot 'write_windows_journal.py'
$installScript = Join-Path $Repo 'platform\windows\install-helper.ps1'
$uninstallScript = Join-Path $Repo 'platform\windows\uninstall-helper.ps1'
foreach ($path in @($journalTool, $installScript, $uninstallScript)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "missing script: $path" }
}
foreach ($exe in @('relayup_helper.exe', 'relayup_boot.exe', 'relayup_app.exe',
                   'relayup_sign.exe', 'relayup_fake_worker.exe')) {
  if (-not (Test-Path -LiteralPath (Join-Path $Bin $exe) -PathType Leaf)) {
    throw "missing build artifact: $(Join-Path $Bin $exe)"
  }
}

$destination = Join-Path $env:ProgramFiles 'relayup'
$configPath = Join-Path $destination 'relayup-helper.json'
$success = Join-Path $Root 'success'
$failure = Join-Path $Root 'failure'
$install = Join-Path $success 'install'
$payload = Join-Path $success 'payload'
$feed = Join-Path $success 'feed'
$clientWork = Join-Path $success 'client-work'
$clientWorkFailure = Join-Path $success 'client-work-failure'
$helperWork = Join-Path $success 'helper-work'
$binDir = Join-Path $success 'bin'
$successEvidence = Join-Path $success 'evidence'
$failurePayload = Join-Path $failure 'payload'
$failureFeed = Join-Path $failure 'feed'
$failureEvidence = Join-Path $failure 'evidence'
$adminSid = 'S-1-5-32-544'
# 服务模式保留上限（journal 只能申请它的子集）：一个条目贯穿安装配置、journal、换入断言。
$preserveEntry = 'data/keep.txt'
$systemSid = 'S-1-5-18'
$usersSid = 'S-1-5-32-545'
$clientSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$serviceSid = $null
$installed = $false

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Message
  Write-Host $line
  foreach ($dir in @($successEvidence, $failureEvidence)) {
    if (Test-Path -LiteralPath $dir) {
      Add-Content -LiteralPath (Join-Path $dir 'run.log') -Value $line -Encoding UTF8
    }
  }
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
  if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]@{ Path = $Path; Exists = $false } }
  $item = Get-Item -LiteralPath $Path -Force
  return [pscustomobject]@{
    Path = $Path; Exists = $true; Length = $item.Length
    LastWriteUtc = $item.LastWriteTimeUtc.ToString('o'); Sha256 = Get-Sha256 $Path
  }
}

function Get-TreeRecords([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return @() }
  return @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force | Sort-Object FullName |
    ForEach-Object {
      [pscustomobject]@{
        RelativePath = $_.FullName.Substring($Path.Length).TrimStart('\')
        Length = $_.Length; LastWriteUtc = $_.LastWriteTimeUtc.ToString('o')
        Sha256 = Get-Sha256 $_.FullName
      }
    })
}

function New-WorkerVariant([string]$Source, [string]$Destination, [string]$Marker) {
  $bytes = [IO.File]::ReadAllBytes($Source)
  $tail = [Text.Encoding]::ASCII.GetBytes($Marker)
  $out = New-Object byte[] ($bytes.Length + $tail.Length)
  [Array]::Copy($bytes, 0, $out, 0, $bytes.Length)
  [Array]::Copy($tail, 0, $out, $bytes.Length, $tail.Length)
  [IO.File]::WriteAllBytes($Destination, $out)
}

function Get-Rights([string]$Name) {
  switch ($Name) {
    'FullControl' { return [Security.AccessControl.FileSystemRights]::FullControl }
    'Modify' { return [Security.AccessControl.FileSystemRights]::Modify }
    'ReadAndExecute' { return [Security.AccessControl.FileSystemRights]::ReadAndExecute }
    default { throw "unknown rights: $Name" }
  }
}

# icacls propagates (OI)(CI) grants to existing child files by dropping the ACE
# and leaving an empty DACL. Use the .NET ACL API instead: it lets Windows apply
# the inherited-only part of the ACE to files and keeps the ACL readable.
function Set-DirAcl([string]$Path, [hashtable[]]$Rules) {
  & takeown.exe /a /f $Path /r /d Y 2>&1 | Out-Null
  $acl = Get-Acl -LiteralPath $Path
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRule($rule) | Out-Null }
  $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor `
    [Security.AccessControl.InheritanceFlags]::ObjectInherit
  foreach ($rule in $Rules) {
    $sid = New-Object Security.Principal.SecurityIdentifier($rule.Sid)
    $ace = New-Object Security.AccessControl.FileSystemAccessRule($sid,
      (Get-Rights $rule.Rights), $inherit,
      [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($ace) | Out-Null
  }
  Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-FileAcl([string]$Path, [hashtable[]]$Rules) {
  $acl = Get-Acl -LiteralPath $Path
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRule($rule) | Out-Null }
  foreach ($rule in $Rules) {
    $sid = New-Object Security.Principal.SecurityIdentifier($rule.Sid)
    $ace = New-Object Security.AccessControl.FileSystemAccessRule($sid,
      (Get-Rights $rule.Rights),
      [Security.AccessControl.InheritanceFlags]::None,
      [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($ace) | Out-Null
  }
  Set-Acl -LiteralPath $Path -AclObject $acl
}

function New-Journal([string]$CaseRoot, [string]$KeySpec, [string[]]$Preserved = @()) {
  # $args 是 PowerShell 自动变量，不能挪用。
  $toolArgs = @($CaseRoot, $Product, (Join-Path $Bin 'relayup_sign.exe'), $KeySpec)
  foreach ($entry in @($Preserved)) { $toolArgs += @('--preserve', $entry) }
  $output = & python $journalTool @toolArgs 2>&1
  if ($LASTEXITCODE -ne 0) { throw "journal generation failed ($CaseRoot): $($output -join ' ')" }
  $path = Join-Path $CaseRoot 'journal.json'
  if (-not (Test-Path -LiteralPath $path)) { throw "journal not created: $path" }
  return $path
}

function Find-TransactionJournal([string]$CaseRoot, [string]$UpdateId) {
  # 事务目录可能在安装根旁（回退放置）或同卷 work_root（helper-work）下，递归查找两种布局。
  $dirs = @(Get-ChildItem -LiteralPath $CaseRoot -Directory -Force -Recurse -Filter '.relayup-*' `
      -ErrorAction SilentlyContinue)
  foreach ($dir in $dirs) {
    $candidate = Join-Path $dir.FullName 'journal\journal.json'
    if (-not (Test-Path -LiteralPath $candidate)) { continue }
    try {
      if ((Get-Content -LiteralPath $candidate -Raw | ConvertFrom-Json).update_id -eq $UpdateId) {
        return $candidate
      }
    } catch { }
  }
  return $null
}

function Wait-Journal([string]$CaseRoot, [string]$UpdateId, [int]$Timeout) {
  $states = New-Object System.Collections.Generic.List[string]
  $last = ''
  $journal = $null
  $deadline = (Get-Date).AddSeconds($Timeout)
  while ((Get-Date) -lt $deadline) {
    $journal = Find-TransactionJournal $CaseRoot $UpdateId
    if ($journal) {
      try {
        $obj = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
        if ($obj.state -ne $last) {
          $last = $obj.state
          $states.Add($obj.state)
        }
        if ($obj.state -in @('committed', 'rolled_back')) { break }
      } catch { }
    }
    Start-Sleep -Milliseconds 50
  }
  return [pscustomobject]@{ Journal = $journal; States = @($states) }
}

function Invoke-LimitedClient([string]$Wrapper, [string]$Label, [string]$ClientExit, [int]$Timeout) {
  $taskName = "relayup-pipe-e2e-$Label"
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $ClientExit -ErrorAction SilentlyContinue
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $Wrapper)
  $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(365)
  $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Force | Out-Null
  $started = Get-Date
  Start-ScheduledTask -TaskName $taskName
  Write-Log "$Label client scheduled (RunLevel Limited, interactive session)"

  $consent = New-Object System.Collections.Generic.List[object]
  $deadline = (Get-Date).AddSeconds($Timeout)
  while ((Get-Date) -lt $deadline) {
    foreach ($process in @(Get-Process consent -ErrorAction SilentlyContinue)) {
      if ($process.StartTime -ge $started.AddSeconds(-2)) { $consent.Add($process) }
    }
    if (Test-Path -LiteralPath $ClientExit) { break }
    Start-Sleep -Milliseconds 200
  }
  $info = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
  $exit = $null
  if (Test-Path -LiteralPath $ClientExit) {
    $exit = [int](Get-Content -LiteralPath $ClientExit -Raw).Trim()
  }
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  if ($null -eq $exit) {
    throw ("$Label client did not exit; task LastTaskResult=" +
      $(if ($info) { $info.LastTaskResult } else { 'n/a' }))
  }
  return [pscustomobject]@{
    Exit = $exit; ConsentDetected = ($consent.Count -gt 0)
    Consent = @($consent | ForEach-Object { $_.Id }); TaskLastResult = $info.LastTaskResult
  }
}

function New-ClientWrapper([string]$Label, [string]$Journal, [string]$PayloadPath,
                           [string]$Work, [bool]$Probe, [string]$EvidenceDir) {
  $evidence = $EvidenceDir
  $wrapper = Join-Path $EvidenceDir "run-client-$Label.ps1"
  $text = @'
$ErrorActionPreference = 'Continue'
$evidence = '__EVIDENCE__'
$label = '__LABEL__'
$journal = '__JOURNAL__'
$payload = '__PAYLOAD__'
$work = '__WORK__'
$install = '__INSTALL__'
$helper = '__HELPER__'
$product = '__PRODUCT__'
$exe = '__APP__'
$log = Join-Path $evidence "$label-client.log"
$marker = Join-Path $evidence "$label-client-started.marker"
if (Test-Path -LiteralPath $marker) { exit 0 }
New-Item -ItemType File -Path $marker -Force | Out-Null
$code = 99
try {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $sessionId = (Get-Process -Id $PID).SessionId
  & whoami.exe /groups 2>&1 | Out-File -FilePath (Join-Path $evidence "$label-client-whoami.txt") -Encoding utf8
  "identity=$($identity.Name) sid=$($identity.User.Value) session=$sessionId" |
    Out-File -FilePath (Join-Path $evidence "$label-client-identity.txt") -Encoding utf8
  try {
    Set-Content -LiteralPath (Join-Path $install 'client-write-probe.txt') -Value 'probe' -NoNewline -ErrorAction Stop
    'WRITE_OK' | Out-File -FilePath (Join-Path $evidence "$label-client-write.txt") -Encoding utf8
  } catch {
    'WRITE_DENIED: ' + $_.Exception.Message |
      Out-File -FilePath (Join-Path $evidence "$label-client-write.txt") -Encoding utf8
  }
  if ('__PROBE__' -eq '1') {
    $probeLog = Join-Path $evidence "$label-pipe-framing.txt"
    try {
      $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', $helper,
        [System.IO.Pipes.PipeDirection]::InOut)
      $pipe.Connect(5000)
      $request = [Text.Encoding]::UTF8.GetBytes('{}')
      $frame = [BitConverter]::GetBytes([uint32]$request.Length)
      [Array]::Reverse($frame)
      $pipe.Write($frame, 0, 4)
      $pipe.Write($request, 0, $request.Length)
      $pipe.Flush()
      function Read-Exact([System.IO.Stream]$stream, [int]$count) {
        $buffer = New-Object byte[] $count
        $offset = 0
        while ($offset -lt $count) {
          $got = $stream.Read($buffer, $offset, $count - $offset)
          if ($got -le 0) { throw 'pipe closed' }
          $offset += $got
        }
        return ,$buffer
      }
      $replyFrame = Read-Exact $pipe 4
      [Array]::Reverse($replyFrame)
      $replySize = [BitConverter]::ToUInt32($replyFrame, 0)
      $replyBody = Read-Exact $pipe ([int]$replySize)
      $pipe.Dispose()
      @(
        "send:  frame_be32=$([BitConverter]::ToString($frame)) body=$([BitConverter]::ToString($request)) text={}",
        "recv:  frame_be32=$([BitConverter]::ToString($replyFrame)) size=$replySize",
        "recv:  body=$([BitConverter]::ToString($replyBody))",
        "recv:  text=$([Text.Encoding]::UTF8.GetString($replyBody))"
      ) | Out-File -FilePath $probeLog -Encoding utf8
    } catch {
      "probe failed: $($_.Exception.GetType().FullName): $($_.Exception.Message)" |
        Out-File -FilePath $probeLog -Encoding utf8
    }
  }

  $arguments = @(
    '--apply', $journal,
    '--work', $work,
    '--product', $product,
    '--install-root', $install,
    '--payload', $payload,
    '--relaunch-exe', 'MyApp.exe',
    '--helper-service', $helper,
    '--helper-timeout-ms', '120000',
    '--no-self-update'
  )
  & $exe @arguments *> $log
  $code = $LASTEXITCODE
}
catch {
  $_ | Out-String | Out-File -FilePath $log -Append -Encoding utf8
  $code = 99
}
Set-Content -LiteralPath (Join-Path $evidence "$label-client-exit.txt") -Value $code -Encoding ASCII
'@
  $text = $text.Replace('__EVIDENCE__', $evidence).Replace('__LABEL__', $Label)
  $text = $text.Replace('__JOURNAL__', $Journal).Replace('__PAYLOAD__', $PayloadPath)
  $text = $text.Replace('__WORK__', $Work).Replace('__INSTALL__', $install)
  $text = $text.Replace('__HELPER__', $ServiceName).Replace('__PRODUCT__', $Product)
  $text = $text.Replace('__APP__', (Join-Path $binDir 'relayup_app.exe'))
  $text = $text.Replace('__PROBE__', $(if ($Probe) { '1' } else { '0' }))
  $utf8NoBom = New-Object Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($wrapper, $text, $utf8NoBom)
  return $wrapper
}

# ------------------------------------------------------------------ prepare

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
  Stop-Service -Name $ServiceName -Force
  (Get-Service -Name $ServiceName).WaitForStatus('Stopped', '00:00:30')
}
foreach ($path in @($success, $failure)) {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
New-Item -ItemType Directory -Force $install, $payload, $feed, $clientWork,
  $clientWorkFailure, $helperWork, $binDir, $successEvidence,
  $failurePayload, $failureFeed, $failureEvidence | Out-Null

$fakeWorker = Join-Path $Bin 'relayup_fake_worker.exe'
New-WorkerVariant $fakeWorker (Join-Path $install 'MyApp.exe') 'OLD'
Set-Content -LiteralPath (Join-Path $install 'old.txt') -Value 'old' -NoNewline
New-WorkerVariant $fakeWorker (Join-Path $payload 'MyApp.exe') 'NEW'
Set-Content -LiteralPath (Join-Path $payload 'new.txt') -Value 'new' -NoNewline
# 保留清单真机面：install 根内的宿主数据**同时在 payload 里带同名新版**，这才是用户实际
# 会踩的形状（包自带配置默认值）。不登记保留时整树换入会把它覆盖成 keep-new，所以
# "旧内容仍是旧的"是保留语义的正判据；old.txt 仍被抹掉那条既有断言不动，用来证
# 保留是按条目生效、不是整根放行。
New-Item -ItemType Directory -Force (Join-Path $install 'data'), (Join-Path $payload 'data') |
  Out-Null
Set-Content -LiteralPath (Join-Path $install 'data\keep.txt') -Value 'keep-old' -NoNewline
Set-Content -LiteralPath (Join-Path $payload 'data\keep.txt') -Value 'keep-new' -NoNewline
Copy-Item -LiteralPath (Join-Path $Bin 'relayup_app.exe') -Destination $binDir -Force

$keygen = & (Join-Path $Bin 'relayup_sign.exe') keygen --id ci --out (Join-Path $success 'signing-key')
$specline = @($keygen | Where-Object { $_ -like 'public_key_spec=*' })[0]
$plainline = @($keygen | Where-Object { $_ -like 'public_key=*' })[0]
if (-not $specline -or -not $plainline) { throw 'keygen did not print public keys' }
$keySpec = $specline -replace '^public_key_spec=', ''
$publicKey = $plainline -replace '^public_key=', ''
$successJournal = New-Journal $success $keySpec @($preserveEntry)
$successJournalObject = Get-Content -LiteralPath $successJournal -Raw | ConvertFrom-Json
$successUpdateId = $successJournalObject.update_id

Copy-Item -LiteralPath (Join-Path $payload 'MyApp.exe') -Destination (Join-Path $failurePayload 'MyApp.exe')
Copy-Item -LiteralPath (Join-Path $payload 'new.txt') -Destination (Join-Path $failurePayload 'new.txt')
Set-Content -LiteralPath (Join-Path $failurePayload 'failure-only.txt') -Value 'failure payload' -NoNewline
Copy-Item -LiteralPath (Join-Path $success 'signing-key.secret') -Destination (Join-Path $failure 'signing-key.secret')
$failureJournal = New-Journal $failure $keySpec
$failureJournalObject = Get-Content -LiteralPath $failureJournal -Raw | ConvertFrom-Json
$failureUpdateId = $failureJournalObject.update_id
if ($successUpdateId -eq $failureUpdateId) { throw 'success and failure journals share an update_id' }

$adminFull = @{ Sid = $adminSid; Rights = 'FullControl' }
$systemFull = @{ Sid = $systemSid; Rights = 'FullControl' }
$usersRead = @{ Sid = $usersSid; Rights = 'ReadAndExecute' }
$clientModify = @{ Sid = $clientSid; Rights = 'Modify' }

Set-DirAcl $Root @($adminFull, $systemFull, $usersRead)
foreach ($path in @($clientWork, $clientWorkFailure, $successEvidence, $failureEvidence)) {
  Set-DirAcl $path @($adminFull, $systemFull, $clientModify)
}
foreach ($path in @($binDir, $feed, $failureFeed)) {
  Set-DirAcl $path @($adminFull, $systemFull, $usersRead)
}
foreach ($path in @((Join-Path $success 'signing-key.secret'), (Join-Path $failure 'signing-key.secret'))) {
  Set-FileAcl $path @($adminFull, $systemFull)
}

# ------------------------------------------------------------- install service

& $installScript `
  -Helper (Join-Path $Bin 'relayup_helper.exe') -Boot (Join-Path $Bin 'relayup_boot.exe') `
  -Product $Product -InstallRoot $install -RelaunchExe 'MyApp.exe' `
  -PublicKey $keySpec -ClientExe (Join-Path $Bin 'relayup_app.exe') -WorkRoot $helperWork `
  -AllowUnsigned -RequirePlatformSignature:$false -HealthTimeoutMs $HealthTimeoutMs -KeepBackups 1 `
  -Preserve $preserveEntry `
  -ClientAccount $env:USERNAME -ServiceName $ServiceName -ServiceAccount $ServiceAccount
$installed = $true
$serviceSid = (Get-LocalUser -Name $ServiceAccount).SID.Value

# 上限要真的落到受保护配置里才算接通：脚本传了但配置丢了，journal 侧的授权子集判定
# 就退化成"永远为空"，保留链在真机上根本没被验证过。
$configPreserved = @((Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).preserved_paths)
if ($configPreserved -notcontains $preserveEntry) {
  throw "helper config lost preserved_paths (has: $($configPreserved -join ','))"
}
# boot 恢复任务同样要吃 --preserve（删 old 的登记在提交之后，恢复侧漏了就会二次丢数据）。
$recoverAction = @(Get-ScheduledTask -TaskName 'relayup-recover-pending' -ErrorAction SilentlyContinue).Actions
$recoverArgs = @($recoverAction | ForEach-Object { $_.Arguments }) -join ' '
if ($recoverArgs -notmatch '--preserve') {
  throw "relayup-recover-pending task arguments do not forward --preserve ($recoverArgs)"
}
Set-Content -LiteralPath (Join-Path $successEvidence 'recover-task-args.txt') -Value $recoverArgs -Encoding UTF8

$serviceModify = @{ Sid = $serviceSid; Rights = 'Modify' }
$serviceRead = @{ Sid = $serviceSid; Rights = 'ReadAndExecute' }

Set-DirAcl $success @($adminFull, $systemFull, $serviceModify, $usersRead)
Set-DirAcl $failure @($adminFull, $systemFull, $serviceModify, $usersRead)
foreach ($path in @($payload, $failurePayload)) {
  Set-DirAcl $path @($adminFull, $systemFull, $serviceRead, $usersRead)
}
foreach ($path in @($successJournal, $failureJournal)) {
  Set-FileAcl $path @($adminFull, $systemFull, $usersRead)
}

# 防掩盖：install-helper 把 work_root 设成"服务可写、桌面用户不可读"（生产形状），
# 但上面的 Set-DirAcl $success 走 Set-Acl/SetNamedSecurityInfo，会把 (OI)(CI) 的 Users
# 授予传播进已存在的 helper-work；事务目录随后在其下创建，暂存树白拿 Users，
# 服务模式判据就被外壳掩盖成绿（v0.4.2 判据 2 二分轮实证）。这里按生产形状重设并留证。
Set-DirAcl $helperWork @($adminFull, $systemFull, $serviceModify)
& icacls.exe $helperWork 2>&1 | Set-Content -LiteralPath (Join-Path $successEvidence 'helper-work-acl.txt') -Encoding UTF8
# 残留 Users 授予＝本轮无效：绿了也证明不了产品的落地权。
$stagingLeak = @((Get-Acl -LiteralPath $helperWork).Access | Where-Object {
  $_.AccessControlType -eq 'Allow' -and
  ($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $usersSid)
})
if ($stagingLeak.Count -gt 0) {
  throw "helper-work still grants Users ($($stagingLeak[0].FileSystemRights)); staging is masked by the harness"
}


Start-Transcript -Path (Join-Path $successEvidence 'transcript.log') -Force | Out-Null
try {
  $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
  @(
    "state=$($serviceInfo.State)",
    "start=$($serviceInfo.StartMode)",
    "account=$($serviceInfo.StartName)",
    "path=$($serviceInfo.PathName)",
    "pid=$($serviceInfo.ProcessId)"
  ) | Set-Content -LiteralPath (Join-Path $successEvidence 'service.txt') -Encoding UTF8
  $helperProcess = Get-Process relayup_helper -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if ($helperProcess) {
    "pid=$($helperProcess.Id) session=$($helperProcess.SessionId)" |
      Set-Content -LiteralPath (Join-Path $successEvidence 'helper-process.txt') -Encoding UTF8
  }
  & (Join-Path $destination 'relayup_helper.exe') --pipe-check $ServiceName --config $configPath 2>&1 |
    Set-Content -LiteralPath (Join-Path $successEvidence 'pipe-check.txt') -Encoding UTF8
  & icacls.exe $install 2>&1 | Set-Content -LiteralPath (Join-Path $successEvidence 'install-acl.txt') -Encoding UTF8
  "pipe_allowed_sid=$((Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).pipe_allowed_sid)" |
    Add-Content -LiteralPath (Join-Path $successEvidence 'service.txt') -Encoding UTF8

  # ------------------------------------------------------------- success case
  $oldApp = Get-FileRecord (Join-Path $install 'MyApp.exe')
  $newApp = Get-FileRecord (Join-Path $payload 'MyApp.exe')
  Write-Log "success before: install MyApp.exe sha256=$($oldApp.Sha256) length=$($oldApp.Length) mtime=$($oldApp.LastWriteUtc)"
  Write-Log "success payload: MyApp.exe sha256=$($newApp.Sha256) length=$($newApp.Length) mtime=$($newApp.LastWriteUtc)"

  $successWrapper = New-ClientWrapper 'success' $successJournal $payload $clientWork $true `
    $successEvidence
  $successRun = Invoke-LimitedClient $successWrapper 'success' `
    (Join-Path $successEvidence 'success-client-exit.txt') $TimeoutSeconds
  Write-Log "success client exit=$($successRun.Exit) consent=$($successRun.ConsentDetected)"
  $successWait = Wait-Journal $success $successUpdateId $JournalTimeoutSeconds
  Write-Log "success journal states=$($successWait.States -join '>')"
  $successJournalPath = $successWait.Journal
  $successFinal = if ($successJournalPath) {
    Get-Content -LiteralPath $successJournalPath -Raw | ConvertFrom-Json
  } else { $null }
  $successTransaction = if ($successJournalPath) {
    Split-Path -Parent (Split-Path -Parent $successJournalPath)
  } else { '' }
  $successAfter = Get-FileRecord (Join-Path $install 'MyApp.exe')
  # 换入后的落地权现场必须在任何清理之前取：判据 A/B 只认这份事后快照。
  & icacls.exe $install 2>&1 | Set-Content -LiteralPath (Join-Path $successEvidence 'install-acl-after.txt') -Encoding UTF8
  & icacls.exe (Join-Path $install 'MyApp.exe') 2>&1 |
    Set-Content -LiteralPath (Join-Path $successEvidence 'install-exe-acl-after.txt') -Encoding UTF8
  $successBackup = if ($successTransaction) {
    Get-FileRecord (Join-Path $successTransaction 'old\MyApp.exe')
  } else { [pscustomobject]@{ Exists = $false } }
  $successOldTxtBackup = if ($successTransaction) {
    Test-Path -LiteralPath (Join-Path $successTransaction 'old\old.txt')
  } else { $false }
  $helperLogPath = Join-Path $helperWork 'relayup-helper.log'
  $helperLog = if (Test-Path -LiteralPath $helperLogPath) {
    [IO.File]::ReadAllText($helperLogPath, [Text.Encoding]::UTF8)
  } else { '' }
  $successClientLog = Join-Path $successEvidence 'success-client.log'
  $successClientText = if (Test-Path -LiteralPath $successClientLog) {
    [IO.File]::ReadAllText($successClientLog, [Text.Encoding]::UTF8)
  } else { '' }
  # 重启审计走 append_platform_log：既进 helper stderr（relayup-helper.log），也落事务
  # work 目录的 relayup.log。两处都收，判据只认本 run 的日志集合；work 目录按同卷放置
  # 可能多深一层，故递归找，不硬编码路径。
  $workRelaunchLogs = @(Get-ChildItem -LiteralPath $helperWork -Recurse -Filter relayup.log -ErrorAction SilentlyContinue)
  $relaunchAuditText = "$helperLog`n"
  foreach ($workLog in $workRelaunchLogs) {
    $relaunchAuditText += [IO.File]::ReadAllText($workLog.FullName, [Text.Encoding]::UTF8) + "`n"
  }

  $successProblems = @()
  if ($successRun.Exit -ne 0) { $successProblems += "client exit $($successRun.Exit)" }
  if ($successRun.ConsentDetected) { $successProblems += 'UAC consent prompt appeared' }
  $whoami = Get-Content -LiteralPath (Join-Path $successEvidence 'success-client-whoami.txt') -Raw
  if ($whoami -notmatch 'S-1-16-8192') { $successProblems += 'client is not at medium integrity (S-1-16-8192)' }
  $writeProbe = Get-Content -LiteralPath (Join-Path $successEvidence 'success-client-write.txt') -Raw
  if ($writeProbe -notmatch 'WRITE_DENIED') { $successProblems += 'non-elevated client could write the install root' }
  if (-not $successFinal -or $successFinal.state -ne 'committed') {
    $successProblems += "journal state $($successFinal.state) != committed"
  }
  if (-not $successFinal -or -not $successFinal.health_passed) {
    $successProblems += 'journal health_passed is not true'
  }
  if (-not (Test-Path -LiteralPath (Join-Path $install 'new.txt'))) {
    $successProblems += 'install/new.txt missing'
  }
  if (Test-Path -LiteralPath (Join-Path $install 'old.txt')) {
    $successProblems += 'install/old.txt still present'
  }
  # 保留清单生效路径（正判据）：payload 带同名新版时，登记的条目必须仍是旧内容。
  $keptPath = Join-Path $install 'data\keep.txt'
  $keptText = if (Test-Path -LiteralPath $keptPath) {
    [IO.File]::ReadAllText($keptPath, [Text.Encoding]::UTF8)
  } else { '<missing>' }
  if ($keptText -ne 'keep-old') {
    $successProblems += "preserved $preserveEntry is '$keptText' != keep-old"
  }
  & icacls.exe $keptPath 2>&1 |
    Set-Content -LiteralPath (Join-Path $successEvidence 'install-keep-acl-after.txt') -Encoding UTF8
  # 两段式搬运的顺序判据：原件在 committed 之后才从 old/ 摘除（keep_backups>0 时备份树
  # 整体保留，但被保留的数据不在 old 里再存一份）。所以此处断"不存在"而不是"存在"。
  $preservedDropped = if ($successTransaction) {
    -not (Test-Path -LiteralPath (Join-Path $successTransaction 'old\data\keep.txt'))
  } else { $false }
  if (-not $preservedDropped) {
    $successProblems += "old/$preserveEntry still present after commit (drop ordering)"
  }
  if ($relaunchAuditText -match 'preserved source remove failed') {
    $successProblems += 'logs contain "preserved source remove failed"'
  }
  if ($successTransaction -and (Test-Path -LiteralPath (Join-Path $successTransaction 'old'))) {
    & icacls.exe (Join-Path $successTransaction 'old\data') 2>&1 |
      Set-Content -LiteralPath (Join-Path $successEvidence 'old-data-dir-after.txt') -Encoding UTF8
  }
  $journalPreserved = @($successFinal.preserved_paths)
  if ($journalPreserved -notcontains $preserveEntry) {
    $successProblems += 'committed journal lost preserved_paths'
  }
  $journalCarried = @($successFinal.preserved_carried)
  if ($journalCarried -notcontains $preserveEntry) {
    $successProblems += 'committed journal lacks preserved_carried for the entry'
  }
  if ($successAfter.Sha256 -ne $newApp.Sha256) { $successProblems += 'installed MyApp.exe hash != payload hash' }
  if ($helperLog -notmatch 'apply committed via pipe') {
    $successProblems += 'helper log does not contain "apply committed via pipe"'
  }
  # §5.2 判据 3 取证扩展：acquisition 行与 api 行必须同现于同一次 run。
  # 只有 api 行说明重启走的是令牌原状态，§3.6 的特权启用分支未被验证。
  if ($relaunchAuditText -notmatch 'relaunch privilege acquire:') {
    $successProblems += 'relaunch logs do not contain "relaunch privilege acquire:"'
  }
  if ($relaunchAuditText -notmatch 'relaunch api=create-process-as-user') {
    $successProblems += 'relaunch logs do not contain "relaunch api=create-process-as-user"'
  }
  # 落地权（docs/win-transaction-file-acl.md §5「剧本防掩盖」）：审计缺行＝该分支未被真机验证过；
  # 换入后的可执行文件必须真的带着 Users 授予，否则绿灯只是祖先传播的假象。
  if ($relaunchAuditText -notmatch 'transaction acl staged:') {
    $successProblems += 'relaunch logs do not contain "transaction acl staged:"'
  }
  if ($relaunchAuditText -match 'transaction acl staged: .*failed=1') {
    $successProblems += 'transaction acl staging reported failed=1'
  }
  $landedUsers = @((Get-Acl -LiteralPath (Join-Path $install 'MyApp.exe')).Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    ($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $usersSid)
  })
  if ($landedUsers.Count -eq 0) {
    $successProblems += 'landed MyApp.exe has no Users allow ACE (transaction acl not replayed)'
  }
  $stagedUsers = [regex]::Match($relaunchAuditText, 'transaction acl staged: [^\r\n]*users=(\S+)')
  # 行在但 users= 取不出来＝审计串形状漂移，必须红：否则这条强判据静默退化成
  # "只要写了那行就算过"，users=absent 永远查不出来。
  if (-not $stagedUsers.Success) {
    $successProblems += 'transaction acl staging line carries no users= field (audit format drift?)'
  }
  if ($stagedUsers.Success -and $stagedUsers.Groups[1].Value -eq 'absent') {
    $successProblems += 'transaction acl staging recorded users=absent'
  }
  if (-not $successBackup.Exists) { $successProblems += 'transaction old/MyApp.exe backup missing' }
  elseif ($successBackup.Sha256 -ne $oldApp.Sha256) {
    $successProblems += 'backup MyApp.exe hash != old install hash'
  }
  if (-not $successOldTxtBackup) { $successProblems += 'transaction old/old.txt backup missing' }

  $successResult = [ordered]@{
    Case = 'success'
    ClientExit = $successRun.Exit
    ConsentDetected = $successRun.ConsentDetected
    ClientIdentity = Convert-SafeText $whoami
    ClientWriteProbe = Convert-SafeText $writeProbe
    PreservedEntry = Convert-SafeText $preserveEntry
    PreservedCeiling = Convert-SafeText ($configPreserved -join ',')
    PreservedKeptContent = Convert-SafeText $keptText
    PreservedDropped = $preservedDropped
    JournalPreserved = Convert-SafeText ($journalPreserved -join ',')
    JournalCarried = Convert-SafeText ($journalCarried -join ',')
    PipeFraming = if (Test-Path -LiteralPath (Join-Path $successEvidence 'success-pipe-framing.txt')) {
      Convert-SafeText ([IO.File]::ReadAllText((Join-Path $successEvidence 'success-pipe-framing.txt'), [Text.Encoding]::UTF8))
    } else { '' }
    Journal = $successJournalPath
    JournalStates = @($successWait.States)
    JournalFinal = $successFinal
    TransactionRoot = $successTransaction
    Before = $oldApp
    After = $successAfter
    Backup = $successBackup
    BackupOldTxt = $successOldTxtBackup
    InstallRecords = Get-TreeRecords $install
    HelperLog = Convert-SafeText $helperLog
    RelaunchAudit = Convert-SafeText $relaunchAuditText
    RelaunchAuditLogs = @($workRelaunchLogs | ForEach-Object { Convert-SafeText $_.FullName })
    ClientLog = Convert-SafeText $successClientText
    Problems = @($successProblems | ForEach-Object { Convert-SafeText $_ })
  }
  $successResult | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $successEvidence 'success-result.json') -Encoding UTF8
  foreach ($workLog in $workRelaunchLogs) {
    Copy-Item -LiteralPath $workLog.FullName -Destination (
      Join-Path $successEvidence ("success-" + $workLog.Directory.Name + "-relayup.log")) -Force
  }
  foreach ($source in @($helperLogPath, $successJournalPath)) {
    if ($source -and (Test-Path -LiteralPath $source)) {
      Copy-Item -LiteralPath $source -Destination $successEvidence -Force
    }
  }
  if ($successProblems.Count -eq 0) {
    Write-Log "case=success PASS states=$($successWait.States -join '>')"
  } else {
    Write-Log "case=success FAIL: $($successProblems -join '; ')"
  }

  # ------------------------------------------------------------- failure case
  $beforeFailure = Get-FileRecord (Join-Path $install 'MyApp.exe')
  $beforeFailureTree = Get-TreeRecords $install
  Write-Log "failure before: install MyApp.exe sha256=$($beforeFailure.Sha256) length=$($beforeFailure.Length) mtime=$($beforeFailure.LastWriteUtc)"

  $lock = [IO.File]::Open((Join-Path $install 'MyApp.exe'), [IO.FileMode]::Open,
    [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  try {
    Write-Log 'target locked: install\MyApp.exe opened read-only with FileShare.ReadWrite (no delete sharing)'
    $failureWrapper = New-ClientWrapper 'failure' $failureJournal $failurePayload `
      $clientWorkFailure $false $failureEvidence
    $failureRun = Invoke-LimitedClient $failureWrapper 'failure' `
      (Join-Path $failureEvidence 'failure-client-exit.txt') $TimeoutSeconds
    Write-Log "failure client exit=$($failureRun.Exit) consent=$($failureRun.ConsentDetected)"
    # 服务模式事务目录统一落在服务 work_root（success\helper-work）下，失败用例也一样，
    # 所以 journal 要扫 helper-work 而不是 failure 根。
    $failureWait = Wait-Journal $helperWork $failureUpdateId $JournalTimeoutSeconds
    Write-Log "failure journal states=$($failureWait.States -join '>')"
  }
  finally {
    $lock.Dispose()
    Write-Log 'target lock released'
  }
  $failureJournalPath = $failureWait.Journal
  $failureFinal = if ($failureJournalPath) {
    Get-Content -LiteralPath $failureJournalPath -Raw | ConvertFrom-Json
  } else { $null }
  $failureTransaction = if ($failureJournalPath) {
    Split-Path -Parent (Split-Path -Parent $failureJournalPath)
  } else { '' }
  $afterFailure = Get-FileRecord (Join-Path $install 'MyApp.exe')
  $helperLogFailure = if (Test-Path -LiteralPath $helperLogPath) {
    [IO.File]::ReadAllText($helperLogPath, [Text.Encoding]::UTF8)
  } else { '' }
  # relayup_main 的 "helper rejected:" 走 append_log 写到 --work 目录的 relayup.log，
  # stdout 重定向的 failure-client.log 是空的，检查必须读应用自己的日志。
  $failureAppLogPath = Join-Path $clientWorkFailure 'relayup.log'
  $failureClientLog = Join-Path $failureEvidence 'failure-client.log'
  $failureClientText = if (Test-Path -LiteralPath $failureAppLogPath) {
    [IO.File]::ReadAllText($failureAppLogPath, [Text.Encoding]::UTF8)
  } else { '' }
  if (Test-Path -LiteralPath $failureAppLogPath) {
    Copy-Item -LiteralPath $failureAppLogPath -Destination (Join-Path $failureEvidence 'failure-relayup.log') -Force
  }

  $failureProblems = @()
  if ($failureRun.Exit -ne 8) { $failureProblems += "client exit $($failureRun.Exit) != 8" }
  if ($failureRun.ConsentDetected) { $failureProblems += 'UAC consent prompt appeared' }
  if (-not $failureFinal -or $failureFinal.state -ne 'rolled_back') {
    $failureProblems += "journal state $($failureFinal.state) != rolled_back"
  }
  if ($afterFailure.Sha256 -ne $beforeFailure.Sha256) {
    $failureProblems += 'install MyApp.exe content changed after rollback'
  }
  if ($afterFailure.LastWriteUtc -ne $beforeFailure.LastWriteUtc) {
    $failureProblems += 'install MyApp.exe mtime changed after rollback'
  }
  if (-not (Test-Path -LiteralPath (Join-Path $install 'new.txt'))) {
    $failureProblems += 'install/new.txt disappeared'
  }
  if (Test-Path -LiteralPath (Join-Path $install 'failure-only.txt')) {
    $failureProblems += 'failed payload leaked into the install root'
  }
  if ($failureTransaction -and -not (Test-Path -LiteralPath (Join-Path $failureTransaction 'new'))) {
    $failureProblems += 'transaction new is missing; failure happened before materialize'
  }
  if ($failureTransaction -and (Test-Path -LiteralPath (Join-Path $failureTransaction 'old'))) {
    $failureProblems += 'transaction old exists; the install was renamed despite the lock'
  }
  if ($failureClientText -notmatch 'helper rejected:') {
    $failureProblems += 'client log does not contain "helper rejected:"'
  }
  if ($failureClientText -notmatch '同卷 rename 失败') {
    $failureProblems += 'client log does not contain the rename error text'
  }
  if ($helperLogFailure -notmatch 'apply failed via pipe: .*同卷 rename 失败') {
    $failureProblems += 'helper log does not contain "apply failed via pipe: ...同卷 rename 失败"'
  }

  $failureResult = [ordered]@{
    Case = 'failure'
    ClientExit = $failureRun.Exit
    ConsentDetected = $failureRun.ConsentDetected
    Before = $beforeFailure
    After = $afterFailure
    BeforeTree = $beforeFailureTree
    AfterTree = Get-TreeRecords $install
    Journal = $failureJournalPath
    JournalStates = @($failureWait.States)
    JournalFinal = $failureFinal
    TransactionRoot = $failureTransaction
    TransactionNewExists = if ($failureTransaction) { Test-Path -LiteralPath (Join-Path $failureTransaction 'new') } else { $false }
    TransactionOldExists = if ($failureTransaction) { Test-Path -LiteralPath (Join-Path $failureTransaction 'old') } else { $false }
    HelperLogTail = Convert-SafeText $helperLogFailure
    ClientLog = Convert-SafeText $failureClientText
    Problems = @($failureProblems | ForEach-Object { Convert-SafeText $_ })
  }
  $failureResult | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $failureEvidence 'failure-result.json') -Encoding UTF8
  foreach ($source in @($helperLogPath, $failureJournalPath)) {
    if ($source -and (Test-Path -LiteralPath $source)) {
      Copy-Item -LiteralPath $source -Destination $failureEvidence -Force
    }
  }
  if ($failureProblems.Count -eq 0) {
    Write-Log "case=failure PASS states=$($failureWait.States -join '>') exit=$($failureRun.Exit)"
  } else {
    Write-Log "case=failure FAIL: $($failureProblems -join '; ')"
  }

  $summary = [ordered]@{
    Success = ($successProblems.Count -eq 0)
    Failure = ($failureProblems.Count -eq 0)
    SuccessProblems = @($successProblems | ForEach-Object { Convert-SafeText $_ })
    FailureProblems = @($failureProblems | ForEach-Object { Convert-SafeText $_ })
    Evidence = @($successEvidence, $failureEvidence)
  }
  $summary | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $successEvidence 'summary.json') -Encoding UTF8
  if ($successProblems.Count -gt 0 -or $failureProblems.Count -gt 0) {
    throw 'one or more service-pipe cases failed'
  }
  Write-Log 'SERVICE_PIPE_OK'
}
finally {
  try { Stop-Transcript | Out-Null } catch { }
  if ($installed) {
    try { & $uninstallScript -Destination $destination 2>&1 | Out-Null } catch { }
  }
}
