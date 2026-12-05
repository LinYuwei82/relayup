# Windows one-shot UAC helper E2E (interactive session required).
#
# The client (relayup_app.exe) is started by a scheduled task in the logged-on
# interactive session with RunLevel Limited, so ShellExecuteEx("runas") raises a
# real UAC consent prompt. The elevated relayup_helper.exe applies the update and
# relaunches MyApp.exe as the desktop user.
#
# Phases:
#   Prepare  build the tree/journal/config, start the limited scheduled task and
#            wait until consent.exe is visible (or the client exits early)
#   Status   snapshot task/process/journal state
#   Finish   wait for the client to exit, verify the committed journal and the
#            installed files, copy evidence, remove the scheduled task
#
# Nothing is installed as a service and no local accounts are created; only the
# scheduled task is registered and it is removed by Finish.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_uac_once.ps1 -Phase Prepare
#   (the operator clicks Yes on the UAC prompt)
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_uac_once.ps1 -Phase Finish
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [ValidateSet('Prepare', 'Status', 'Finish')][string]$Phase = 'Prepare',
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$Root = 'C:\relayup-verify-2026-12-03\uac',
  [int]$ConsentTimeoutSeconds = 90,
  [int]$FinishTimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if ([string]::IsNullOrWhiteSpace($Bin)) {
  $Bin = Join-Path $Repo 'build\Debug'
}
foreach ($name in @('relayup_app.exe', 'relayup_helper.exe', 'relayup_boot.exe',
                    'relayup_sign.exe', 'relayup_fake_worker.exe')) {
  $full = Join-Path $Bin $name
  if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "missing build artifact: $full" }
}

$evidence = Join-Path $Root 'evidence'
$statePath = Join-Path $evidence 'phase.json'
$taskName = 'relayup-uac-verify'
$clientExit = Join-Path $evidence 'client-exit.txt'
$product = 'uac-verify'
$adminSid = 'S-1-5-32-544'
$systemSid = 'S-1-5-18'
$usersSid = 'S-1-5-32-545'

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Message
  Write-Host $line
  New-Item -ItemType Directory -Force $evidence | Out-Null
  Add-Content -LiteralPath (Join-Path $evidence 'run.log') -Value $line -Encoding UTF8
}

function Write-State([hashtable]$State) {
  New-Item -ItemType Directory -Force $evidence | Out-Null
  $State | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statePath -Encoding UTF8
}

function Set-Owner([string]$Path) {
  & takeown.exe /a /f $Path /r /d Y 2>&1 | Out-Null
}

function Set-DirectoryPolicy([string]$Path, [bool]$AllowUsersRead, [bool]$AllowClientWrite) {
  $grants = @("*${adminSid}:(OI)(CI)F", "*${systemSid}:(OI)(CI)F")
  if ($AllowUsersRead) { $grants += "*${usersSid}:(OI)(CI)RX" }
  if ($AllowClientWrite) { $grants += "*${script:clientSid}:(OI)(CI)M" }
  $icaclsArgs = @($Path, '/inheritance:r', '/grant:r') + $grants
  & icacls.exe @icaclsArgs | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

function Set-FilePolicy([string]$Path, [bool]$AllowUsersRead) {
  $grants = @("*${adminSid}:F", "*${systemSid}:F")
  if ($AllowUsersRead) { $grants += "*${usersSid}:RX" }
  $icaclsArgs = @($Path, '/inheritance:r', '/grant:r') + $grants
  & icacls.exe @icaclsArgs | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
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

function Find-Journal {
  if (-not (Test-Path -LiteralPath $Root)) { return $null }
  # 事务目录可能在安装根旁（回退）或同卷 work/helper-work 下，递归查找两种布局。
  $journals = @(Get-ChildItem -LiteralPath $Root -Directory -Recurse -Filter ".relayup-$product-*" -Force `
      -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'journal\journal.json' } |
    Where-Object { Test-Path -LiteralPath $_ })
  if ($journals.Count -eq 0) { return $null }
  return ($journals | Sort-Object { (Get-Item $_).LastWriteTimeUtc } -Descending | Select -First 1)
}

function Get-Snapshot {
  $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  $info = $null
  if ($task) { $info = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue }
  $journal = Find-Journal
  $journalState = ''
  if ($journal) {
    try { $journalState = (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json).state } catch { }
  }
  return [ordered]@{
    Time = (Get-Date).ToString('o')
    TaskExists = [bool]$task
    TaskState = if ($task) { $task.State } else { '' }
    TaskLastResult = if ($info) { $info.LastTaskResult } else { $null }
    ClientExited = Test-Path -LiteralPath $clientExit
    ClientExitCode = if (Test-Path -LiteralPath $clientExit) { (Get-Content -LiteralPath $clientExit -Raw).Trim() } else { $null }
    Journal = $journal
    JournalState = $journalState
    Consent = @(Get-Process consent -ErrorAction SilentlyContinue | Select-Object Id, StartTime)
    Helper = @(Get-Process relayup_helper -ErrorAction SilentlyContinue | Select-Object Id, SessionId, StartTime)
    Client = @(Get-Process relayup_app -ErrorAction SilentlyContinue | Select-Object Id, SessionId, StartTime)
  }
}

$script:clientSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value

if ($Phase -eq 'Status') {
  $snapshot = Get-Snapshot
  $snapshot | ConvertTo-Json -Depth 5
  exit 0
}

if ($Phase -eq 'Prepare') {
  if (Test-Path -LiteralPath $Root) {
    # Keep prior evidence, but rebuild only this run's tree.
    $old = Join-Path $Root ('old-' + (Get-Date).ToString('yyyyMMddHHmmss'))
    Rename-Item -LiteralPath $Root -NewName (Split-Path -Leaf $old)
  }
  New-Item -ItemType Directory -Force $Root, $evidence | Out-Null
  $appRoot = Join-Path $Root 'app'
  $install = Join-Path $appRoot 'install'
  $payload = Join-Path $Root 'payload'
  $feed = Join-Path $Root 'feed'
  $clientWork = Join-Path $Root 'client-work'
  $helperWork = Join-Path $Root 'helper-work'
  $helperBin = Join-Path $Root 'helper-bin'
  $binDir = Join-Path $Root 'bin'
  New-Item -ItemType Directory -Force $appRoot, $install, $payload, $feed, $clientWork,
    $helperWork, $helperBin, $binDir | Out-Null

  $fakeWorker = Join-Path $Bin 'relayup_fake_worker.exe'
  Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $install 'MyApp.exe')
  Set-Content -LiteralPath (Join-Path $install 'old.txt') -Value 'old' -NoNewline
  Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $payload 'MyApp.exe')
  Set-Content -LiteralPath (Join-Path $payload 'new.txt') -Value 'new' -NoNewline

  Copy-Item -LiteralPath (Join-Path $Bin 'relayup_app.exe') -Destination $binDir -Force
  Copy-Item -LiteralPath (Join-Path $Bin 'relayup_helper.exe') -Destination $helperBin -Force
  Copy-Item -LiteralPath (Join-Path $Bin 'relayup_boot.exe') -Destination $helperBin -Force

  $keygen = & (Join-Path $Bin 'relayup_sign.exe') keygen --id ci --out (Join-Path $Root 'signing-key')
  $specline = @($keygen | Where-Object { $_ -like 'public_key_spec=*' })[0]
  $plainline = @($keygen | Where-Object { $_ -like 'public_key=*' })[0]
  if (-not $specline -or -not $plainline) { throw 'keygen did not print public keys' }
  $publicKeySpec = $specline -replace '^public_key_spec=', ''
  $publicKey = $plainline -replace '^public_key=', ''

  $journalTool = Join-Path $Repo 'tests\e2e\write_windows_journal.py'
  if (-not (Test-Path -LiteralPath $journalTool)) { throw "missing journal tool: $journalTool" }
  $journalOutput = & python $journalTool $Root $product (Join-Path $Bin 'relayup_sign.exe') $publicKeySpec 2>&1
  if ($LASTEXITCODE -ne 0) { throw "journal generation failed: $($journalOutput -join ' ')" }
  $journalPath = Join-Path $Root 'journal.json'
  if (-not (Test-Path -LiteralPath $journalPath)) { throw 'journal.json was not created' }

  $config = [ordered]@{
    product                            = $product
    install_root                       = $install
    work_root                          = $helperWork
    relaunch_exe                       = 'MyApp.exe'
    relaunch_args                      = @()
    service_name                       = 'relayup-uac-verify-pipe'
    public_keys                        = @($publicKeySpec)
    client_identifier                  = ''
    client_team_id                     = ''
    client_exe                         = (Join-Path $binDir 'relayup_app.exe')
    pipe_allowed_sid                   = $script:clientSid
    service_account_sid                = ''
    require_signed_client              = $false
    require_platform_signature         = $false
    require_notarization               = $false
    require_signing_identity           = $false
    allow_untrusted_platform_signature = $false
    keep_backups                       = 1
    health_timeout_ms                  = 15000
    max_payload_bytes                  = 8589934592
    max_payload_files                  = 100000
  }
  $utf8NoBom = New-Object Text.UTF8Encoding($false)
  $configPath = Join-Path $helperBin 'relayup-helper.json'
  [IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json -Depth 4), $utf8NoBom)

  $wrapper = Join-Path $binDir 'run-client.ps1'
  $wrapperText = @'
$ErrorActionPreference = 'Continue'
$root = '__ROOT__'
$evidence = Join-Path $root 'evidence'
$log = Join-Path $evidence 'client.log'
$marker = Join-Path $evidence 'client-started.marker'
if (Test-Path -LiteralPath $marker) { exit 0 }
New-Item -ItemType File -Path $marker -Force | Out-Null
try {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $pidSession = (Get-Process -Id $PID).SessionId
  & whoami.exe /groups 2>&1 | Out-File -FilePath (Join-Path $evidence 'client-whoami.txt') -Encoding utf8
  "identity=$identity session=$pidSession" | Out-File -FilePath (Join-Path $evidence 'client-identity.txt') -Encoding utf8
  $exe = Join-Path $root 'bin\relayup_app.exe'
  $arguments = @(
    '--apply', (Join-Path $root 'journal.json'),
    '--work', (Join-Path $root 'client-work'),
    '--product', '__PRODUCT__',
    '--install-root', (Join-Path $root 'app\install'),
    '--payload', (Join-Path $root 'payload'),
    '--relaunch-exe', 'MyApp.exe',
    '--public-key', '__KEY__',
    '--helper-service', (Join-Path $root 'helper-bin\relayup_helper.exe'),
    '--helper-timeout-ms', '120000',
    '--no-self-update'
  )
  & $exe @arguments 2>&1 | Out-File -FilePath $log -Encoding utf8
  $code = $LASTEXITCODE
}
catch {
  $_ | Out-String | Out-File -FilePath $log -Append -Encoding utf8
  $code = 99
}
Set-Content -LiteralPath (Join-Path $evidence 'client-exit.txt') -Value $code -Encoding ASCII
'@
  $wrapperText = $wrapperText.Replace('__ROOT__', $Root).Replace('__PRODUCT__', $product).Replace('__KEY__', $publicKey)
  [IO.File]::WriteAllText($wrapper, $wrapperText, $utf8NoBom)

  Set-Owner $Root
  & icacls.exe $Root /reset /T /C | Out-Null

  Set-DirectoryPolicy $Root $true $false
  Set-DirectoryPolicy $appRoot $true $false
  Set-DirectoryPolicy $install $true $false
  Set-DirectoryPolicy $payload $true $false
  Set-DirectoryPolicy $feed $true $false
  Set-DirectoryPolicy $binDir $true $false
  Set-DirectoryPolicy $helperBin $true $false
  Set-DirectoryPolicy $helperWork $false $false
  Set-DirectoryPolicy $clientWork $true $true
  Set-DirectoryPolicy $evidence $true $true
  Set-FilePolicy $configPath $true
  foreach ($file in @((Join-Path $binDir 'relayup_app.exe'), (Join-Path $binDir 'run-client.ps1'),
                     (Join-Path $helperBin 'relayup_helper.exe'), (Join-Path $helperBin 'relayup_boot.exe'),
                     $journalPath)) {
    Set-FilePolicy $file $true
  }

  Write-Log "client sid: $script:clientSid"
  Write-Log "public key spec: $publicKeySpec"
  Write-Log "journal: $journalPath"
  Write-Log "helper config: $configPath"

  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $wrapper)
  $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(365)
  # ssh/服务会话里 $env:USERDOMAIN 可能是登录域名而非机器名（如 WORKGROUP），
  # 拼出的账号名无法映射 SID；与第 235 行同源，取当前登录身份限定的账户名。
  $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
    -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Force | Out-Null
  $taskStart = Get-Date
  Start-ScheduledTask -TaskName $taskName
  Write-Log 'scheduled task started (RunLevel Limited, interactive session)'

  $consent = $null
  $deadline = (Get-Date).AddSeconds($ConsentTimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    $consent = Get-Process consent -ErrorAction SilentlyContinue |
      Where-Object { $_.StartTime -ge $taskStart.AddSeconds(-2) } | Select-Object -First 1
    if ($consent) { break }
    if (Test-Path -LiteralPath $clientExit) { break }
    Start-Sleep -Milliseconds 200
  }

  $snapshot = Get-Snapshot
  $snapshot | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'prepare-snapshot.json') -Encoding UTF8
  if ($consent) {
    Write-Log ("UAC consent prompt visible: pid={0} start={1}" -f $consent.Id, $consent.StartTime)
    Write-State @{ Phase = 'waiting_for_user_click'; ConsentPid = $consent.Id; DetectedAt = (Get-Date).ToString('o') }
    Write-Host 'UAC_CONSENT_VISIBLE: stop and let the operator approve the prompt.'
    exit 0
  }
  if (Test-Path -LiteralPath $clientExit) {
    Write-Log 'client exited before a UAC prompt was detected'
    Write-State @{ Phase = 'client_exited_before_consent'; ExitCode = (Get-Content -LiteralPath $clientExit -Raw).Trim() }
    exit 1
  }
  Write-Log "no consent prompt detected within $ConsentTimeoutSeconds s; task may still be waiting"
  Write-State @{ Phase = 'consent_not_detected' }
  exit 2
}

if ($Phase -eq 'Finish') {
  $deadline = (Get-Date).AddSeconds($FinishTimeoutSeconds)
  $journal = $null
  $journalState = ''
  # The app exits right after handoff; wait for the helper's transaction journal
  # to reach a terminal state instead of treating client exit as completion.
  while ((Get-Date) -lt $deadline) {
    $journal = Find-Journal
    if ($journal) {
      try { $journalState = (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json).state } catch { }
    }
    if ($journalState -in @('committed', 'rolled_back', 'failed')) { break }
    Start-Sleep -Milliseconds 250
  }
  $exitDeadline = (Get-Date).AddSeconds(10)
  while (-not (Test-Path -LiteralPath $clientExit) -and (Get-Date) -lt $exitDeadline) {
    Start-Sleep -Milliseconds 200
  }
  $snapshot = Get-Snapshot
  $snapshot | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'finish-snapshot.json') -Encoding UTF8

  if ($journal) {
    Copy-Item -LiteralPath $journal -Destination (Join-Path $evidence 'journal-final.json') -Force -ErrorAction SilentlyContinue
    $journalState = (Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json).state
  }
  foreach ($log in @((Join-Path $Root 'helper-work\relayup.log'),
                     (Join-Path $Root 'helper-work\relayup-helper.log'))) {
    if (Test-Path -LiteralPath $log) {
      Copy-Item -LiteralPath $log -Destination (Join-Path $evidence (Split-Path -Leaf $log)) -Force -ErrorAction SilentlyContinue
    }
  }

  $install = Join-Path $Root 'app\install'
  # Branch evidence, read from the helper's own log lines instead of inferred from the
  # journal state (docs/win-relaunch-token-privileges.md §5.2, docs/win-transaction-file-acl.md
  # §5 判据 B). The staging area is deliberately granted no Users ACE above, so a green run
  # here means the landed entity got its access rights re-shaped, not inherited.
  # Both audit lines are appended to policy.work_root, and the helper side has used two names
  # for that log across layouts, so scan every candidate instead of betting on one file.
  $aclLines = @()
  $relaunchLines = @()
  $helperLogs = @()
  foreach ($name in @('relayup.log', 'relayup-helper.log')) {
    $candidate = Join-Path $Root (Join-Path 'helper-work' $name)
    if (Test-Path -LiteralPath $candidate) {
      $helperLogs += $candidate
      $aclLines += @(Select-String -LiteralPath $candidate -Pattern 'transaction acl staged:' |
        ForEach-Object { $_.Line })
      $relaunchLines += @(Select-String -LiteralPath $candidate -Pattern 'relaunch ' |
        ForEach-Object { $_.Line })
    }
  }
  $result = [ordered]@{
    Phase            = 'Finish'
    ClientExited     = Test-Path -LiteralPath $clientExit
    ClientExitCode   = if (Test-Path -LiteralPath $clientExit) { (Get-Content -LiteralPath $clientExit -Raw).Trim() } else { $null }
    Journal          = $journal
    JournalState     = $journalState
    AclStagingLines  = $aclLines
    RelaunchLines    = $relaunchLines
    HelperLogs       = $helperLogs
    InstallRecords   = Get-TreeRecords $install
    HelperWork       = Get-TreeRecords (Join-Path $Root 'helper-work')
    ClientWork       = Get-TreeRecords (Join-Path $Root 'client-work')
    AppliedBuild     = Get-FileRecord (Join-Path $Root 'helper-work\applied-build.json')
  }
  $result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $evidence 'finish-result.json') -Encoding UTF8

  $problems = @()
  if (-not $result.ClientExited) { $problems += 'client did not exit' }
  elseif ($result.ClientExitCode -ne '0') { $problems += "client exit code $($result.ClientExitCode)" }
  if ($journalState -ne 'committed') { $problems += "journal state $journalState != committed" }
  if (-not (Test-Path -LiteralPath (Join-Path $install 'new.txt'))) { $problems += 'install/new.txt missing' }
  if (Test-Path -LiteralPath (Join-Path $install 'old.txt')) { $problems += 'install/old.txt still present' }

  if ($helperLogs.Count -eq 0) {
    $problems += 'no helper log under helper-work (neither relayup.log nor relayup-helper.log)'
  } elseif ($aclLines.Count -eq 0) {
    $problems += 'no "transaction acl staged:" line in the helper-work logs'
  } elseif ((($aclLines -join ' ') -match 'failed=1')) {
    $problems += 'transaction acl staging reported failed=1'
  } elseif ((($aclLines -join ' ') -match 'users=absent')) {
    $problems += 'staged acl has no Users mask (users=absent)'
  }
  $apiText = ($relaunchLines -join ' ')
  if ($apiText -notmatch 'relaunch api=') {
    $problems += 'no "relaunch api=" line in the helper-work logs'
  } elseif ($apiText -notmatch 'relaunch api=create-process-with-token') {
    # AsUser would mean the desktop token carried SeAssignPrimaryToken after all, so this
    # run does not cover the WithToken branch and 判据 B stays open.
    $problems += 'relaunch api is not create-process-with-token (WithToken branch uncovered)'
  }
  if ($apiText -notmatch 'relaunch privilege acquire:') {
    $problems += 'no "relaunch privilege acquire:" audit line'
  }
  foreach ($probe in @(@{ Name = 'install-root'; Path = $install },
                       @{ Name = 'relaunch-exe'; Path = (Join-Path $install 'MyApp.exe') })) {
    if (-not (Test-Path -LiteralPath $probe.Path)) { $problems += "$($probe.Name) missing for acl probe"; continue }
    $aclText = (& icacls.exe $probe.Path 2>&1 | Out-String)
    if ($aclText -notmatch 'BUILTIN\\Users' -and $aclText -notmatch 'S-1-5-32-545') {
      $problems += "$($probe.Name) acl has no Users grant"
    }
  }

  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  if ($problems.Count -eq 0) {
    Write-Log 'UAC_ONCE_OK'
    Write-State @{ Phase = 'done'; Result = 'pass' }
    exit 0
  }
  Write-Log ("UAC_ONCE_FAILED: " + ($problems -join '; '))
  $problems | Set-Content -LiteralPath (Join-Path $evidence 'finish-FAILED.txt') -Encoding UTF8
  Write-State @{ Phase = 'done'; Result = 'fail'; Problems = $problems }
  exit 1
}
