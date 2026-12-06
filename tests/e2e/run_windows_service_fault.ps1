# Windows 服务故障矩阵 E2E（issue #20 块二，真机取证件，不进默认 CI）。
#
# 前提：本机已按 run_windows_service_pipe.ps1 的配方装好 relayup-helper 服务
# （install-helper.ps1 -Mode Service，pipe_allowed_sid = 当前交互用户）。本剧本
# 只做故障注入与恢复，不安装也不卸载服务——运行结束后的服务态必须与运行前一致。
#
# 四个形状（每段自带注入 -> 客户端请求 -> 断言 -> 恢复 -> 记录恢复动作）：
#   disabled          Set-Service -StartupType Disabled + Stop-Service 后，客户端
#                     必须拿到带内层原因的拒绝：
#                     "helper request failed: 无法连接 relayup helper 服务（错误 2）"（exit 7）
#   crash             Stop-Process 杀掉 relayup_helper 进程后立即发起客户端请求，
#                     同一 conn-refused 形状；随后 SCM 失败重启动作必须把服务带回
#                     Running（作为记录字段，超时未回升判 FAIL）。
#   stale-endpoint    停服务后用 harness 自建"有名字、无人应答"的命名管道实例占住
#                     \\.\pipe\<service>（上一轮未清理端点的同形替身），客户端连接
#                     成功但等不到回复：
#                     "helper request failed: 等待 relayup helper 回复超时"（exit 7）
#   account-rotation  Set-LocalUser 轮换服务账户密码（与 NetSetAccountsInformation
#                     同形的登录凭据失效），sc.exe start 必须报 1069 类登录失败，
#                     客户端拿到与 disabled 同形的 conn-refused 拒绝。
#
# 每个形状的实际拒绝文本原样入档（rejection.txt + case-result.json），哨兵行：
#   case=<名> PASS/FAIL   全部通过再打 SERVICE_FAULT_OK；恢复全部落日志后打
#   SERVICE_FAULT_RESTORED。Ctrl-C / 中断走 finally 的紧急恢复（恢复动作本身也记日志）。
#
# 取证先于删树：本剧本不删除 evidence；用例目录重建只发生在该用例自己的开始处。
#
# 需要管理员 PowerShell 与交互桌面会话：
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_service_fault.ps1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$Root = 'C:\relayup-verify-2026-12-03\servicefault',
  [string]$Product = 'windows-service-pipe-e2e',
  [string]$ServiceName = 'relayup-helper',
  [string]$ServiceAccount = 'relayup-helper',
  [int]$HelperTimeoutMs = 8000,
  [int]$CaseTimeoutSeconds = 90,
  [int]$ServiceStartTimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
# ProtectedData（账户轮换用例的恢复路径）在 PS5.1 需要显式加载 System.Security。
Add-Type -AssemblyName System.Security

# ---------------------------------------------------------------- 客户端期望文本
# 这些串必须与 src 里的产品文案逐字一致（静态门会 grep -F 交叉核对 src）。
# 断言只引用这里的常量，不在用例里散写。
# SRC-LITERAL helper request failed:
# SRC-LITERAL helper rejected:
# SRC-LITERAL 无法连接 relayup helper 服务（错误
# SRC-LITERAL 等待 relayup helper 回复超时
# SRC-LITERAL 同卷 rename 失败
$ExpectRequestFailed = 'helper request failed:'
$ExpectRejected = 'helper rejected:'
$ExpectConnRefused = '无法连接 relayup helper 服务（错误 '
$ExpectPipeTimeout = '等待 relayup helper 回复超时'

if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if ([string]::IsNullOrWhiteSpace($Bin)) {
  $Bin = Join-Path $Repo 'build\Debug'
}
$journalTool = Join-Path $PSScriptRoot 'write_windows_journal.py'
$updater = Join-Path $Bin 'relayup_app.exe'
$signer = Join-Path $Bin 'relayup_sign.exe'
$fakeWorker = Join-Path $Bin 'relayup_fake_worker.exe'
$helperExe = Join-Path $Bin 'relayup_helper.exe'
foreach ($path in @($journalTool, $updater, $signer, $fakeWorker, $helperExe)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "missing build artifact: $path"
  }
}

$destination = Join-Path $env:ProgramFiles 'relayup'
$configPath = Join-Path $destination 'relayup-helper.json'
$credentialFile = Join-Path $env:ProgramData 'relayup\service.credential'
foreach ($path in @($configPath)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "missing installed helper config: $path (run install-helper first)"
  }
}

$caseNames = @('disabled', 'crash', 'stale-endpoint', 'account-rotation')
$runLogDir = Join-Path $Root 'evidence'
New-Item -ItemType Directory -Force $Root, $runLogDir | Out-Null
$runLog = Join-Path $runLogDir 'run.log'

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Message
  Write-Host $line
  Add-Content -LiteralPath $runLog -Value $line -Encoding UTF8
}

# PS5.1 ConvertTo-Json expands certain strings exponentially; normalize free text.
function Convert-SafeText([string]$Text) {
  if ([string]::IsNullOrEmpty($Text)) { return '' }
  return ($Text -replace '[^\x20-\x7E\r\n]', '?')
}

# PS5.1 把原生工具结尾的空 stderr 行变成 Exception.Message 为空的 ErrorRecord
# （ToString() 只剩 RemoteRecordException 类型名）。取文本一律走这里。
function Get-NativeText([object[]]$Records) {
  $texts = @()
  foreach ($record in @($Records)) {
    if ($null -eq $record) { continue }
    if ($record -is [System.Management.Automation.ErrorRecord]) {
      $message = [string]$record.Exception.Message
      if (-not [string]::IsNullOrEmpty($message)) { $texts += $message }
      continue
    }
    $texts += [string]$record
  }
  return @($texts)
}

# argv 数组调用外部工具，绝不拼字符串；EAP 临时降级，避免原生 stderr 升级为终止错误。
function Invoke-Native([string]$Exe, [string[]]$Arguments, [string]$OutFile) {
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $raw = & $Exe @Arguments 2>&1
    $code = $LASTEXITCODE
  }
  finally {
    $ErrorActionPreference = $previous
  }
  $texts = @(Get-NativeText @($raw))
  if ($OutFile) { $texts | Set-Content -LiteralPath $OutFile -Encoding UTF8 }
  return [pscustomobject]@{ Exit = $code; Text = ($texts -join "`n") }
}

# 纯文本判据（静态门离线单测这个函数）。Expect: conn-refused | timeout。
# 返回问题列表：空 = 客户端拿到了可读的、形状正确的拒绝。
function Get-RejectionVerdict {
  param(
    [string]$LogText,
    [int]$Exit,
    [string]$Expect,
    [int]$ExpectErrorNumber = 2
  )
  $problems = @()
  if ($LogText -notmatch [regex]::Escape($ExpectRequestFailed)) {
    $problems += 'client log has no "helper request failed:" line'
  }
  if ($LogText -match [regex]::Escape($ExpectRejected)) {
    $problems += 'unexpected "helper rejected:" line (service actually served the request)'
  }
  if ($Expect -eq 'conn-refused') {
    $needle = $ExpectRequestFailed + ' ' + $ExpectConnRefused + $ExpectErrorNumber + '）'
    if ($LogText -notmatch [regex]::Escape($needle)) {
      $problems += "log lacks '$needle'"
    }
  }
  elseif ($Expect -eq 'timeout') {
    $needle = $ExpectRequestFailed + ' ' + $ExpectPipeTimeout
    if ($LogText -notmatch [regex]::Escape($needle)) {
      $problems += "log lacks '$needle'"
    }
  }
  else {
    $problems += "unknown expectation '$Expect'"
  }
  if ($Exit -ne 7) { $problems += "client exit $Exit != 7" }
  return @($problems)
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

function Get-ServiceState([string]$Name, [string]$OutFile) {
  $query = Invoke-Native 'sc.exe' @('query', $Name) ''
  $qc = Invoke-Native 'sc.exe' @('qc', $Name) ''
  $lines = @("sc-query-exit=$($query.Exit)", $query.Text, "sc-qc-exit=$($qc.Exit)", $qc.Text)
  if ($OutFile) { $lines | Set-Content -LiteralPath $OutFile -Encoding UTF8 }
  return ($lines -join "`n")
}

function Wait-ServiceStatus([string]$Name, [string]$Status, [int]$TimeoutSeconds) {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($service -and $service.Status -eq $Status) { return $true }
    Start-Sleep -Milliseconds 200
  }
  return $false
}

function Restore-ServiceBaseline {
  # 紧急恢复（finally 走这里）：启动类型回到基线、服务回到 Running、杀残留占管进程。
  if ($script:restoreDone) { return }
  $script:restoreDone = $true
  try {
    if ($null -eq $script:baseline) { return }
    $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $current) {
      Write-Log 'restore: service vanished; manual intervention required'
      return
    }
    if ($current.StartType -ne $script:baseline.StartType) {
      Write-Log "restore: Set-Service -StartupType $($script:baseline.StartType)"
      Set-Service -Name $ServiceName -StartupType $script:baseline.StartType
    }
    if ($current.Status -ne 'Running') {
      Write-Log 'restore: Start-Service relayup-helper'
      Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    }
    if ($script:staleEndpointHolder -and -not $script:staleEndpointHolder.HasExited) {
      Write-Log "restore: stop pipe holder pid=$($script:staleEndpointHolder.Id)"
      Stop-Process -Id $script:staleEndpointHolder.Id -Force -ErrorAction SilentlyContinue
    }
    if (Wait-ServiceStatus $ServiceName 'Running' $ServiceStartTimeoutSeconds) {
      Write-Log 'SERVICE_FAULT_RESTORED status=Running'
    }
    else {
      Write-Log 'SERVICE_FAULT_RESTORED status=NOT-RUNNING (manual check required)'
    }
  }
  catch {
    Write-Log ('restore-failed: ' + $_.Exception.Message)
  }
}

function New-JournalForCase([string]$CaseRoot, [string]$KeySpec) {
  # $args 是 PowerShell 自动变量，不能挪用。
  $toolArgs = @($CaseRoot, $Product, $signer, $KeySpec)
  $output = & python $journalTool @toolArgs 2>&1
  if ($LASTEXITCODE -ne 0) { throw "journal generation failed ($CaseRoot): $($output -join ' ')" }
  $path = Join-Path $CaseRoot 'journal.json'
  if (-not (Test-Path -LiteralPath $path)) { throw "journal not created: $path" }
  return $path
}

function Prepare-CaseRoot([string]$Name) {
  $caseRoot = Join-Path $Root "cases\$Name"
  # 重建只发生在本用例开始处：本轮 evidence 永远写在删树之后，不会被本轮删除。
  if (Test-Path -LiteralPath $caseRoot) { Remove-Item -LiteralPath $caseRoot -Recurse -Force }
  $install = Join-Path $caseRoot 'install'
  $payload = Join-Path $caseRoot 'payload'
  $feed = Join-Path $caseRoot 'feed'
  $work = Join-Path $caseRoot 'client-work'
  $evidence = Join-Path $caseRoot 'evidence'
  New-Item -ItemType Directory -Force $caseRoot, $install, $payload, $feed, $work, $evidence | Out-Null
  Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $install 'MyApp.exe')
  Set-Content -LiteralPath (Join-Path $install 'old.txt') -Value 'old' -NoNewline
  Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $payload 'MyApp.exe')
  Set-Content -LiteralPath (Join-Path $payload 'new.txt') -Value 'new' -NoNewline
  Copy-Item -LiteralPath (Join-Path $Root 'signing-key.secret') -Destination (Join-Path $caseRoot 'signing-key.secret')
  $journal = New-JournalForCase $caseRoot $script:keySpec
  return [pscustomobject]@{
    Root = $caseRoot; Install = $install; Payload = $payload; Feed = $feed
    Work = $work; Evidence = $evidence; Journal = $journal
  }
}

function Invoke-FaultClient([object]$Case, [string]$Label) {
  $arguments = @(
    '--apply', $Case.Journal,
    '--work', $Case.Work,
    '--product', $Product,
    '--install-root', $Case.Install,
    '--payload', $Case.Payload,
    '--relaunch-exe', 'MyApp.exe',
    '--helper-service', $ServiceName,
    '--helper-timeout-ms', "$HelperTimeoutMs",
    '--no-self-update'
  )
  $stdout = Join-Path $Case.Evidence "$Label-client.out.log"
  $stderr = Join-Path $Case.Evidence "$Label-client.err.log"
  $proc = Start-Process -FilePath $updater -ArgumentList $arguments -PassThru -NoNewWindow `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  if (-not $proc.WaitForExit(($CaseTimeoutSeconds * 1000))) {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    $proc.WaitForExit(5000) | Out-Null
  }
  $appLog = Join-Path $Case.Work 'relayup.log'
  $logText = ''
  $logDeadline = (Get-Date).AddSeconds(5)
  while ((Get-Date) -lt $logDeadline) {
    if ((Test-Path -LiteralPath $appLog) -and
        ((Get-Content -LiteralPath $appLog -Raw) -match 'helper ')) { break }
    Start-Sleep -Milliseconds 100
  }
  if (Test-Path -LiteralPath $appLog) {
    $logText = [IO.File]::ReadAllText($appLog, [Text.Encoding]::UTF8)
    Copy-Item -LiteralPath $appLog -Destination (Join-Path $Case.Evidence "$Label-relayup.log") -Force
  }
  $rejectionLines = @($logText -split "\r?\n" | Where-Object {
    $_ -match [regex]::Escape($ExpectRequestFailed) -or $_ -match [regex]::Escape($ExpectRejected)
  })
  $rejectionLines | Set-Content -LiteralPath (Join-Path $Case.Evidence "$Label-rejection.txt") -Encoding UTF8
  return [pscustomobject]@{
    Exit = $proc.ExitCode; LogText = $logText; Rejection = ($rejectionLines -join "`n")
  }
}

function Write-CaseEvidence([object]$Case, [string]$Name, [string]$Expect, [object]$Run,
                            [string[]]$Problems, [hashtable]$Extra) {
  $record = [ordered]@{
    Case = $Name
    Expect = $Expect
    ClientExit = $Run.Exit
    RejectionText = Convert-SafeText $Run.Rejection
    Problems = @($Problems | ForEach-Object { Convert-SafeText $_ })
  }
  foreach ($key in $Extra.Keys) {
    $record[[string]$key] = if ($Extra[$key] -is [string]) { Convert-SafeText ([string]$Extra[$key]) } else { $Extra[$key] }
  }
  $record | ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath (Join-Path $Case.Evidence "case-$Name.json") -Encoding UTF8
  if (@($Problems).Count -eq 0) {
    Write-Log "case=$Name PASS"
  }
  else {
    Write-Log "case=$Name FAIL: $($Problems -join '; ')"
    $Problems | Set-Content -LiteralPath (Join-Path $Case.Evidence "case-$Name-FAILED.txt") -Encoding UTF8
  }
  return (@($Problems).Count -eq 0)
}

# ------------------------------------------------------------------- 主流程

$script:baseline = $null
$script:restoreDone = $false
$script:staleEndpointHolder = $null
$results = [ordered]@{}

try {
  # 基线捕获 + 健康前提（不满足就在任何注入之前退出，现场保持原样）。
  $baselineService = Get-Service -Name $ServiceName -ErrorAction Stop
  if ($baselineService.Status -ne 'Running') {
    Write-Log 'baseline service is not Running; starting it once'
    Start-Service -Name $ServiceName
    if (-not (Wait-ServiceStatus $ServiceName 'Running' $ServiceStartTimeoutSeconds)) {
      throw 'baseline service cannot reach Running; abort before any fault injection'
    }
  }
  $script:baseline = [pscustomobject]@{
    StartType = $baselineService.StartType
    Status = 'Running'
  }
  $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
  $pipeCheck = Invoke-Native $helperExe @('--pipe-check', $ServiceName, '--config', $configPath) `
    (Join-Path $runLogDir 'baseline-pipe-check.txt')
  if ($pipeCheck.Exit -ne 0) {
    throw "baseline pipe-check failed exit=$($pipeCheck.Exit); abort before any fault injection"
  }
  Get-ServiceState $ServiceName (Join-Path $runLogDir 'baseline-service.txt') | Out-Null
  Write-Log "baseline start=$($script:baseline.StartType) status=Running pipe-check=0"
  Write-Log "baseline config install_root=$($config.install_root) work_root=$($config.work_root) pipe_allowed_sid=$($config.pipe_allowed_sid)"

  $keygen = & $signer keygen --id ci --out (Join-Path $Root 'signing-key')
  $specline = @($keygen | Where-Object { $_ -like 'public_key_spec=*' })[0]
  if (-not $specline) { throw 'keygen did not print public_key_spec' }
  $script:keySpec = $specline -replace '^public_key_spec=', ''

  # ------------------------------------------------------------------- disabled
  try {
    $case = Prepare-CaseRoot 'disabled'
    $before = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
    Set-Service -Name $ServiceName -StartupType Disabled
    Write-Log 'inject: Set-Service -StartupType Disabled'
    Stop-Service -Name $ServiceName -Force
    Write-Log 'inject: Stop-Service'
    if (-not (Wait-ServiceStatus $ServiceName 'Stopped' 30)) { throw 'service did not stop' }
    Get-ServiceState $ServiceName (Join-Path $case.Evidence 'sc-state-after-inject.txt') | Out-Null
    $run = Invoke-FaultClient $case 'disabled'
    $problems = @(Get-RejectionVerdict -LogText $run.LogText -Exit $run.Exit -Expect 'conn-refused')
    $after = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
    if ($after.Sha256 -ne $before.Sha256 -or -not $after.Exists) {
      $problems += 'install tree changed despite conn-refused rejection'
    }
    $results['disabled'] = Write-CaseEvidence $case 'disabled' 'conn-refused' $run $problems @{
      InstallBefore = $before; InstallAfter = $after
    }
  }
  finally {
    Set-Service -Name $ServiceName -StartupType Automatic
    Write-Log 'restore: Set-Service -StartupType Automatic'
    Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not (Wait-ServiceStatus $ServiceName 'Running' $ServiceStartTimeoutSeconds)) {
      Write-Log 'restore: disabled case did not reach Running'
    }
    Get-ServiceState $ServiceName (Join-Path $runLogDir 'after-disabled-restore.txt') | Out-Null
  }

  # ----------------------------------------------------------------------- crash
  try {
    $case = Prepare-CaseRoot 'crash'
    $before = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
    $helperProcess = @(Get-Process relayup_helper -ErrorAction SilentlyContinue)
    if ($helperProcess.Count -eq 0) { throw 'no relayup_helper process to crash' }
    Stop-Process -Id $helperProcess[0].Id -Force
    Write-Log "inject: Stop-Process relayup_helper pid=$($helperProcess[0].Id)"
    $run = Invoke-FaultClient $case 'crash'
    $problems = @(Get-RejectionVerdict -LogText $run.LogText -Exit $run.Exit -Expect 'conn-refused')
    # SCM 失败动作（install-helper 注册 restart/5000/10000/30000）必须把服务带回 Running。
    $restarted = Wait-ServiceStatus $ServiceName 'Running' 120
    if (-not $restarted) { $problems += 'SCM failure action did not restart the service within 120s' }
    $after = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
    if ($after.Sha256 -ne $before.Sha256 -or -not $after.Exists) {
      $problems += 'install tree changed despite conn-refused rejection'
    }
    $results['crash'] = Write-CaseEvidence $case 'crash' 'conn-refused' $run $problems @{
      ScmRestarted = $restarted; InstallBefore = $before; InstallAfter = $after
    }
  }
  finally {
    if ((Get-Service -Name $ServiceName).Status -ne 'Running') {
      Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
      Write-Log 'restore: crash case Start-Service'
    }
    Get-ServiceState $ServiceName (Join-Path $runLogDir 'after-crash-restore.txt') | Out-Null
  }

  # -------------------------------------------------------------- stale-endpoint
  try {
    $case = Prepare-CaseRoot 'stale-endpoint'
    $before = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
    Stop-Service -Name $ServiceName -Force
    Write-Log 'inject: Stop-Service'
    if (-not (Wait-ServiceStatus $ServiceName 'Stopped' 30)) { throw 'service did not stop' }
    $holderScript = Join-Path $case.Evidence 'hold-pipe.ps1'
    # 残留端点的同形替身：管道实例存在但永远没人 WaitForConnection/回复。
    # 生成文件保持纯 ASCII（PS5.1 无 BOM 按 ANSI 读）。
    @'
param(
  [Parameter(Mandatory = $true)][string]$Pipe,
  [Parameter(Mandatory = $true)][string]$UserSid,
  [Parameter(Mandatory = $true)][string]$HeldMarker,
  [Parameter(Mandatory = $true)][string]$ReleaseMarker
)
$ErrorActionPreference = 'Stop'
$security = New-Object System.IO.Pipes.PipeSecurity
$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$rule = New-Object System.IO.Pipes.PipeAccessRule(
  $everyone, [System.IO.Pipes.PipeAccessRights]::ReadWrite, 'Allow')
$security.AddAccessRule($rule)
$server = New-Object System.IO.Pipes.NamedPipeServerStream(
  $Pipe, [System.IO.Pipes.PipeDirection]::InOut, 1,
  [System.IO.Pipes.PipeTransmissionMode]::Byte,
  [System.IO.Pipes.PipeOptions]::Asynchronous, 4096, 4096, $security)
try {
  Set-Content -LiteralPath $HeldMarker -Value ('pid=' + $PID) -Encoding ASCII
  $deadline = (Get-Date).AddSeconds(300)
  while (-not (Test-Path -LiteralPath $ReleaseMarker) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 100
  }
}
finally {
  $server.Dispose()
  Set-Content -LiteralPath ($ReleaseMarker + '.closed') -Value 'closed' -Encoding ASCII
}
'@ | Set-Content -LiteralPath $holderScript -Encoding ASCII
    $heldMarker = Join-Path $case.Evidence 'holder-held.txt'
    $releaseMarker = Join-Path $case.Evidence 'holder-release.txt'
    $script:staleEndpointHolder = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
      '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $holderScript,
      '-Pipe', $ServiceName, '-UserSid', ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value,
      '-HeldMarker', $heldMarker, '-ReleaseMarker', $releaseMarker
    ) -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(15)
    while (-not (Test-Path -LiteralPath $heldMarker) -and (Get-Date) -lt $deadline) {
      Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $heldMarker)) { throw 'pipe holder did not report a held endpoint' }
    Write-Log "inject: stale pipe endpoint held pid=$($script:staleEndpointHolder.Id)"
    $pipeExists = Test-Path -LiteralPath ("\\.\pipe\" + $ServiceName)
    if (-not $pipeExists) { throw 'stale endpoint did not materialize under the pipe namespace' }
    $run = Invoke-FaultClient $case 'stale-endpoint'
    $problems = @(Get-RejectionVerdict -LogText $run.LogText -Exit $run.Exit -Expect 'timeout')
    $after = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
    if ($after.Sha256 -ne $before.Sha256 -or -not $after.Exists) {
      $problems += 'install tree changed despite timeout rejection'
    }
    $results['stale-endpoint'] = Write-CaseEvidence $case 'stale-endpoint' 'timeout' $run $problems @{
      PipeNamespaceExists = $pipeExists; InstallBefore = $before; InstallAfter = $after
    }
  }
  finally {
    if ($script:staleEndpointHolder -and -not $script:staleEndpointHolder.HasExited) {
      Set-Content -LiteralPath (Join-Path $case.Evidence 'holder-release.txt') -Value 'release' -Encoding ASCII
      if (-not $script:staleEndpointHolder.WaitForExit(10000)) {
        Stop-Process -Id $script:staleEndpointHolder.Id -Force -ErrorAction SilentlyContinue
      }
      Write-Log 'restore: stale pipe holder released'
    }
    $script:staleEndpointHolder = $null
    Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not (Wait-ServiceStatus $ServiceName 'Running' $ServiceStartTimeoutSeconds)) {
      Write-Log 'restore: stale-endpoint case did not reach Running'
    }
    Get-ServiceState $ServiceName (Join-Path $runLogDir 'after-stale-endpoint-restore.txt') | Out-Null
  }

  # ------------------------------------------------------------ account-rotation
  # 恢复依赖 service.credential（DPAPI LocalMachine 密文，管理员可解）。读不回原密码
  # 就禁止注入——先守卫后动手。
  $originalPlain = $null
  if (-not (Test-Path -LiteralPath $credentialFile)) {
    Write-Log "case=account-rotation SKIP: credential file absent ($credentialFile); refusing to rotate without a restore path"
    $results['account-rotation'] = $null
  }
  else {
    try {
      $case = Prepare-CaseRoot 'account-rotation'
      $before = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
      $encrypted = [IO.File]::ReadAllBytes($credentialFile)
      $originalPlain = [Text.Encoding]::UTF8.GetString(
        [Security.Cryptography.ProtectedData]::Unprotect(
          $encrypted, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
      $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
      $randomBytes = New-Object byte[] 24
      [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($randomBytes)
      $rotated = -join ($randomBytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] }) + '!A2'
      Set-LocalUser -Name $ServiceAccount -Password (ConvertTo-SecureString $rotated -AsPlainText -Force)
      Write-Log 'inject: Set-LocalUser rotated service account password'
      Stop-Service -Name $ServiceName -Force
      if (-not (Wait-ServiceStatus $ServiceName 'Stopped' 30)) { throw 'service did not stop' }
      $startAttempt = Invoke-Native 'sc.exe' @('start', $ServiceName) `
        (Join-Path $case.Evidence 'sc-start-after-rotation.txt')
      Write-Log "inject: sc start exit=$($startAttempt.Exit)"
      $run = Invoke-FaultClient $case 'account-rotation'
      $problems = @(Get-RejectionVerdict -LogText $run.LogText -Exit $run.Exit -Expect 'conn-refused')
      if ($startAttempt.Exit -eq 0 -and (Get-Service -Name $ServiceName).Status -eq 'Running') {
        $problems += 'service restarted despite rotated password (credential not in effect)'
      }
      $after = Get-FileRecord (Join-Path $case.Install 'MyApp.exe')
      if ($after.Sha256 -ne $before.Sha256 -or -not $after.Exists) {
        $problems += 'install tree changed despite conn-refused rejection'
      }
      $results['account-rotation'] = Write-CaseEvidence $case 'account-rotation' 'conn-refused' $run $problems @{
        ScStartExit = $startAttempt.Exit
        ScStartText = Convert-SafeText $startAttempt.Text
        InstallBefore = $before; InstallAfter = $after
      }
    }
    finally {
      try {
        if ($originalPlain) {
          Set-LocalUser -Name $ServiceAccount -Password (ConvertTo-SecureString $originalPlain -AsPlainText -Force)
          Write-Log 'restore: Set-LocalUser original password'
          $originalPlain = $null
        }
      }
      catch {
        Write-Log ('restore-password-failed: ' + $_.Exception.Message)
      }
      Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
      if (-not (Wait-ServiceStatus $ServiceName 'Running' $ServiceStartTimeoutSeconds)) {
        Write-Log 'restore: account-rotation case did not reach Running'
      }
      Get-ServiceState $ServiceName (Join-Path $runLogDir 'after-account-rotation-restore.txt') | Out-Null
    }
  }

  $executed = @($results.Keys | Where-Object { $null -ne $results[$_] })
  $allPass = @($executed | Where-Object { -not $results[$_] }).Count -eq 0
  [ordered]@{
    Cases = $results
    Executed = @($executed)
    AllPass = $allPass
    BaselineStartType = [string]$script:baseline.StartType
  } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $runLogDir 'summary.json') -Encoding UTF8
  if (-not $allPass) { throw 'one or more service-fault cases failed' }
  Write-Log 'SERVICE_FAULT_OK'
}
finally {
  Restore-ServiceBaseline
}
