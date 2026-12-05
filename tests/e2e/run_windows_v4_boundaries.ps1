#Requires -RunAsAdministrator
<#
  v0.5.0 协议边界真机取证（issue #8 残项）：
    A. 旧 journal schema（3 与 99）在 schema 4 二进制上被拒，且拒的是 schema 精确等值判定，
       不是解析失败（journal 读侧只放行 SCHEMA_VERSION）。
    B. preserved re-carry 真机注入：RELAYUP_TEST_CRASH_POINT=preserve-copy 让 updater 在
       "载体已复制、carried 已落盘、第二段改名未做"处硬退出，再把 new 侧两个载体删净，
       relayup_boot --recover-pending 必须从 old 侧补搬并记 preserved re-carry，装上的仍是旧内容。
    C. 同一注入下再抹掉 old 侧原件（两侧同失）：必须判红，不得换入包内容。
  用法：
    powershell -ExecutionPolicy Bypass -File tests/e2e/run_windows_v4_boundaries.ps1 `
      -Bin "C:\path\to\build\Release"
  依赖：同目录的 write_windows_journal.py 与 Python（relayup_fake_worker.exe / relayup_boot.exe /
        relayup_sign.exe 均在 -Bin 下）。
  注意：Remove-Item 放在 finally，取证的 relayup.log 与 journal 快照会先复制到证据目录。
#>
[CmdletBinding()]
param(
  [string]$Bin = '',
  [string]$RootPath = '',
  [string]$PythonExe = 'python'
)

$ErrorActionPreference = 'Stop'
$problems = @()
$exitCode = 0
$suffix = 'bnd' + (Get-Random -Maximum 999999).ToString('x6')
$root = if ($RootPath) { $RootPath } else { Join-Path $env:SystemDrive "relayup-v4bnd-$suffix" }
$install = Join-Path $root 'install'
$oldWork = Join-Path $root 'work-old'
$recarryWork = Join-Path $root 'work-recarry'
$lostWork = Join-Path $root 'work-lost'
# write_windows_journal.py 的输入契约：<root>/payload/**（调用时算树摘要）、<root>/feed/、
# <root>/signing-key.secret；输出固定是 <root>/journal.json，用完必须改名。
$payload = Join-Path $root 'payload'
$feedDir = Join-Path $root 'feed'
$writer = Join-Path $PSScriptRoot 'write_windows_journal.py'
# 证据目录必须与 $root 分离：finally 里整树 Remove-Item 会把删前的 relayup.log 与 journal 一起抹掉。
$evidence = Join-Path $env:SystemDrive "relayup-v4bnd-$suffix-evidence"

function Step([string]$Message) { Write-Host "[v4bnd] $Message" }
function Want-True([bool]$Condition, [string]$Message) {
  if (-not $Condition) { $script:problems += $Message; Write-Host "PROBLEM: $Message" }
}
function Get-CaseLog([string]$WorkRoot) {
  # relayup.log 是 UTF-8；PS 5.1 的 Get-Content 默认按 ANSI 码页解，中文原因行会变成乱码，
  # 任何按中文判的断言都会假红。
  $logPath = Join-Path $WorkRoot 'relayup.log'
  if (Test-Path -LiteralPath $logPath) { return (Get-Content -LiteralPath $logPath -Raw -Encoding UTF8) }
  return ''
}
function Get-JournalObject([string]$WorkRoot) {
  $found = @(Get-ChildItem -LiteralPath $WorkRoot -Recurse -Force -Filter 'journal.json' -ErrorAction SilentlyContinue)
  if ($found.Count -eq 0) { return $null }
  $target = $found | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  return (Get-Content -LiteralPath $target.FullName -Raw | ConvertFrom-Json)
}
function Get-TransactionRoot([string]$WorkRoot) {
  $found = @(Get-ChildItem -LiteralPath $WorkRoot -Recurse -Force -Filter 'journal.json' -ErrorAction SilentlyContinue)
  if ($found.Count -eq 0) { return $null }
  return (Split-Path -Parent (Split-Path -Parent $found[0].FullName))
}
function New-InstallTree([string]$Path, [string]$WorkRoot) {
  if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force }
  New-Item -ItemType Directory -Force -Path (Join-Path $Path 'data') | Out-Null
  # app.bin 必须是可执行的假程序：恢复路径最终按 relaunch_exe 找它，文本桩会让回滚先报
  # "回滚后旧程序不存在"，把补搬用例带成无关的第二个红因。
  Copy-Item -LiteralPath (Join-Path $script:Bin 'relayup_fake_worker.exe') (Join-Path $Path 'app.bin') -Force
  Set-Content -LiteralPath (Join-Path $Path 'data\keep.txt') -Value 'OLD' -Encoding ascii -NoNewline
  Set-Content -LiteralPath (Join-Path $Path 'other.txt') -Value 'old' -Encoding ascii -NoNewline
  New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null
}

try {
  if (-not $Bin) { throw '-Bin is required' }
  foreach ($name in @('relayup_app.exe', 'relayup_boot.exe', 'relayup_sign.exe', 'relayup_fake_worker.exe')) {
    Want-True (Test-Path -LiteralPath (Join-Path $Bin $name)) "missing $name under $Bin"
  }
  Want-True (Test-Path -LiteralPath $writer) "missing journal writer: $writer"
  if ($problems.Count -gt 0) { throw 'preconditions failed' }
  # 子进程按 UTF-8 写诊断，控制台默认 cp936 解码会把中文原因变成乱码，判据即失配。
  $script:prevOutputEncoding = [Console]::OutputEncoding
  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
  New-Item -ItemType Directory -Force -Path $root | Out-Null
  New-Item -ItemType Directory -Force -Path $evidence | Out-Null
  New-Item -ItemType Directory -Force -Path (Join-Path $payload 'data') | Out-Null
  New-Item -ItemType Directory -Force -Path $feedDir | Out-Null

  # 包内容必须先落地再生成 journal：树摘要在 writer 调用时计算，事后补文件等于换个摘要。
  # app.bin 两侧都是可执行的假程序（恢复路径会按 relaunch_exe 起它做健康握手）；
  # 补搬是否成功只靠 data/keep.txt 的内容区分：包里那份给 PKG，旧树那份是 OLD。
  Copy-Item -LiteralPath (Join-Path $Bin 'relayup_fake_worker.exe') (Join-Path $payload 'app.bin') -Force
  Set-Content -LiteralPath (Join-Path $payload 'data\keep.txt') -Value 'PKG' -Encoding ascii -NoNewline

  $keygen = & (Join-Path $Bin 'relayup_sign.exe') keygen --id ci --out (Join-Path $root 'signing-key') 2>&1
  $key = (@($keygen | Where-Object { $_ -like 'public_key_spec=*' }) -replace '^public_key_spec=', '') |
    Select-Object -First 1
  Want-True ($key -ne '') 'keygen produced no public_key_spec line'
  Want-True (Test-Path -LiteralPath (Join-Path $root 'signing-key.secret')) 'keygen produced no secret key'
  if ($problems.Count -gt 0) { throw 'keygen failed' }
  Step 'signing key pair generated'

  $app = Join-Path $Bin 'relayup_app.exe'

  function New-Journal([string]$Name, [string[]]$ExtraArgs, [string]$JournalProduct = 'v4-boundary') {
    $pyArgs = @($writer, $root, $JournalProduct, (Join-Path $Bin 'relayup_sign.exe'), $key) + $ExtraArgs
    & $PythonExe @pyArgs | Out-Null
    Want-True ($LASTEXITCODE -eq 0) "${Name}: journal writer exited $LASTEXITCODE"
    $source = Join-Path $root 'journal.json'
    Want-True (Test-Path -LiteralPath $source) "${Name}: journal writer produced no journal.json"
    $target = Join-Path $root "$Name.json"
    if (Test-Path -LiteralPath $source) { Move-Item -LiteralPath $source -Destination $target -Force }
    Copy-Item -LiteralPath $target (Join-Path $evidence (Split-Path -Leaf $target)) -Force
    return $target
  }

  # ---- A. 旧 schema 被拒（拒的是精确等值判定，不是解析失败）----
  Step 'T7: journal schema 3/99 rejected by exact schema equality'
  New-InstallTree $install $oldWork
  $exeBefore = Get-FileHash -LiteralPath (Join-Path $install 'app.bin')
  foreach ($badSchema in @(3, 99)) {
    $journalPath = New-Journal "journal-schema$badSchema" @('--schema', "$badSchema")
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $out = & $app --apply $journalPath --product 'v4-boundary' --install-root $install `
        --payload $payload --relaunch-exe 'app.bin' --work $oldWork --public-key $key 2>&1
      $code = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $prevEap
    }
    $text = '' + ($out | Out-String)
    $log = Get-CaseLog $oldWork
    Want-True ($code -eq 5) "schema $badSchema : expected exit 5 (journal rejected), got $code"
    Want-True ($text -notlike '*SERVICE_PIPE_OK*') "schema $badSchema : unexpectedly reported success"
    # 判据核心：失败行必须点名 schema，说明它走到了 schema 等值判定，而不是 JSON 解析失败。
    Want-True ($log -like '*read journal failed*' -and $log -match '(?i)schema') `
      "schema $badSchema : relayup.log lacks a schema-specific journal failure (parse-error regression?)"
    Want-True ($exeBefore.Hash -eq (Get-FileHash -LiteralPath (Join-Path $install 'app.bin')).Hash) `
      "schema $badSchema : install root changed despite rejection"
    Step "schema $badSchema -> exit $code, rejection names the schema"
  }
  if (Test-Path -LiteralPath (Join-Path $oldWork 'relayup.log')) {
    Copy-Item -LiteralPath (Join-Path $oldWork 'relayup.log') (Join-Path $evidence 'schema-relayup.log') -Force
  }

  # ---- B/C 共用：带保留条目的 journal ----
  # C 案用独立的 journal 与 product：apply 会把终态写回交接 journal 的原位，B 案提交后
  # 那个文件已是 committed，C 案若复用它就从健康等待处续跑，注入点不再由本案自己控制。
  $rcvJournal = New-Journal 'journal-recarry' @('--preserve', 'data/keep.txt')
  $journalText = Get-Content -LiteralPath $rcvJournal -Raw
  Want-True ($journalText -match '"schema":\s*4') 'preserved journal is not schema 4'
  Want-True ($journalText -match '"preserved_paths":\s*\[\s*"data/keep.txt"\s*\]') `
    'preserved journal lacks preserved_paths=["data/keep.txt"]'

  function Invoke-CrashedApply([string]$CaseWorkRoot, [string]$CaseInstall, [string]$CaseJournal,
                               [string]$CaseProduct) {
    # updater 在 preserve-copy 崩溃点 _Exit(90)：此刻 old 侧原件与 new 侧暂名载体都在，
    # carried 已落盘、第二段改名未做——正是"进度已记、载体将丢"的窗口。
    $env:RELAYUP_TEST_CRASH_POINT = 'preserve-copy'
    $env:RELAYUP_FAKE_MODE = 'hang'
    $out = ''
    # Stop 模式下原生命令的 stderr 会被包成终止错误（relayup 的 [relayup] 审计行走的就是
    # stderr），这里按 Continue 收帧再判退出码，否则审计行本身把剧本打断。
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $out = & $script:app --apply $CaseJournal --product $CaseProduct `
        --install-root $CaseInstall --payload $script:payload --relaunch-exe 'app.bin' `
        --work $CaseWorkRoot --public-key $script:key --preserve 'data/keep.txt' `
        --health-timeout-ms 60000 2>&1
      $code = $LASTEXITCODE
      $applyLog = Join-Path $CaseWorkRoot 'apply.log'
      ($out | Out-String) | Out-File -LiteralPath $applyLog -Encoding utf8
    } finally {
      $ErrorActionPreference = $prevEap
      Remove-Item Env:RELAYUP_TEST_CRASH_POINT -ErrorAction SilentlyContinue
      Remove-Item Env:RELAYUP_FAKE_MODE -ErrorAction SilentlyContinue
    }
    # $root 在 finally 里整树删除，apply.log 只有复制进证据目录才留得下来。
    Copy-Item -LiteralPath (Join-Path $CaseWorkRoot 'apply.log') `
      -Destination (Join-Path $evidence ("{0}-apply.log" -f (Split-Path -Leaf $CaseWorkRoot))) `
      -Force -ErrorAction SilentlyContinue
    # 崩溃点落位证明以 journal 状态与暂名载体为准：Windows 上 relayup_app 可能把子进程的
    # _Exit(90) 转译成自己的退出码，退出值只记不判（判 90 会把平台转译当成用例红因）。
    Write-Host "NOTE: crashed apply exit=$code"
    Want-True ($code -ne 0) 'crash-round: apply exited 0 despite the crash point'
    $j = Get-JournalObject $CaseWorkRoot
    Want-True ($null -ne $j) 'crash-round: no journal under the work root'
    if ($null -ne $j) {
      Want-True ($j.state -eq 'applying') "crash-round: expected applying, got $($j.state)"
      Want-True (@($j.preserved_carried).Count -eq 1) 'crash-round: preserved_carried is not 1 entry'
    }
  }

  function Invoke-Recover([string]$CaseWorkRoot, [string]$CaseInstall, [string]$CaseProduct) {
    $env:RELAYUP_FAKE_MODE = 'ready'
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $out = & (Join-Path $script:Bin 'relayup_boot.exe') --recover-pending --product $CaseProduct `
        --install-root $CaseInstall --work $CaseWorkRoot --relaunch-exe 'app.bin' `
        --public-key $script:key --preserve 'data/keep.txt' 2>&1
      $code = $LASTEXITCODE
      $text = '' + ($out | Out-String)
      $text | Out-File -LiteralPath (Join-Path $CaseWorkRoot 'recover.log') -Encoding utf8
    } finally {
      $ErrorActionPreference = $prevEap
      Remove-Item Env:RELAYUP_FAKE_MODE -ErrorAction SilentlyContinue
    }
    Copy-Item -LiteralPath (Join-Path $CaseWorkRoot 'recover.log') `
      -Destination (Join-Path $evidence ("{0}-recover.log" -f (Split-Path -Leaf $CaseWorkRoot))) `
      -Force -ErrorAction SilentlyContinue
    return @{ code = $code; text = $text }
  }

  # ---- B. new 侧载体全失、old 侧仍在 -> 补搬 ----
  $recarryInstall = Join-Path $root 'recarry-install'
  Step 'T8: preserved re-carry after both new-side carriers are deleted'
  New-InstallTree $recarryInstall $recarryWork
  Invoke-CrashedApply $recarryWork $recarryInstall $rcvJournal 'v4-boundary'
  $tx = Get-TransactionRoot $recarryWork
  Want-True ($null -ne $tx) 'recarry: transaction root not found'
  if ($null -ne $tx) {
    $scratch = Join-Path $tx 'new\data\keep.txt.relayup-preserved'
    $landing = Join-Path $tx 'new\data\keep.txt'
    $oldSrc = Join-Path $tx 'old\data\keep.txt'
    # 崩溃点落位证明：暂名载体在、old 侧原件仍是旧值。缺这条等于用例空转。
    Want-True (Test-Path -LiteralPath $scratch) 'recarry: no staged carrier (crash point not reached)'
    Want-True ((Get-Content -LiteralPath $oldSrc -Raw) -eq 'OLD') 'recarry: old-side source is not OLD'
    Remove-Item -LiteralPath $scratch -Force
    if (Test-Path -LiteralPath $landing) { Remove-Item -LiteralPath $landing -Force }
    Want-True (-not (Test-Path -LiteralPath $scratch) -and -not (Test-Path -LiteralPath $landing)) `
      'recarry: new-side carriers survived deletion'
    $recover = Invoke-Recover $recarryWork $recarryInstall 'v4-boundary'
    Want-True ($recover.code -eq 0) "recarry: recover-pending exit $($recover.code)"
    $log = Get-CaseLog $recarryWork
    Copy-Item -LiteralPath (Join-Path $recarryWork 'relayup.log') (Join-Path $evidence 'recarry-relayup.log') -Force
    Copy-Item -LiteralPath (Join-Path $tx 'journal\journal.json') (Join-Path $evidence 'recarry-journal.json') -Force
    Want-True ($log -like '*preserved re-carry: data/keep.txt*') `
      'recarry: no "preserved re-carry" line in relayup.log'
    Want-True ((Get-Content -LiteralPath (Join-Path $recarryInstall 'data\keep.txt') -Raw) -eq 'OLD') `
      'recarry: landed content is not the old data'
    $j2 = Get-JournalObject $recarryWork
    Want-True ($j2.state -eq 'committed') "recarry: expected committed, got $($j2.state)"
    Want-True (@($j2.preserved_carried).Count -eq 1) 'recarry: preserved_carried grew duplicates'
    # old 侧原件只能在 committed 之后摘除：此刻既已提交又无原件，才是设计 §3.6 的收尾
    Want-True (-not (Test-Path -LiteralPath $oldSrc)) 'recarry: old-side source still present after commit'
    Step 'recarry injection complete'
  }

  # ---- C. 两侧同失 -> 判红，不换入包内容 ----
  $lostInstall = Join-Path $root 'lost-install'
  Step 'T8b: carriers and the old-side source all lost -> fail closed'
  New-InstallTree $lostInstall $lostWork
  $lostJournal = New-Journal 'journal-lost' @('--preserve', 'data/keep.txt') 'v4-bound-lost'
  Invoke-CrashedApply $lostWork $lostInstall $lostJournal 'v4-bound-lost'
  $tx2 = Get-TransactionRoot $lostWork
  Want-True ($null -ne $tx2) 'lost-round: transaction root not found'
  if ($null -ne $tx2) {
    # 落位快照：本轮的拒绝语义全靠"注入确实做在崩溃点之后"这一点，缺快照就无法复核。
    $snapshot = @("tx=$tx2") + @(Get-ChildItem -LiteralPath $tx2 -Recurse -Force |
      ForEach-Object { $_.FullName.Substring($tx2.Length + 1) })
    $snapshot | Out-File -LiteralPath (Join-Path $evidence 'lost-tx-before-injection.txt') -Encoding utf8
    Remove-Item -LiteralPath (Join-Path $tx2 'new\data\keep.txt.relayup-preserved') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $tx2 'new\data\keep.txt') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $tx2 'old\data\keep.txt') -Force -ErrorAction SilentlyContinue
    $recover2 = Invoke-Recover $lostWork $lostInstall 'v4-bound-lost'
    Want-True ($recover2.code -ne 0) 'lost-round: recovery claimed success without any source'
    $log2 = Get-CaseLog $lostWork
    Copy-Item -LiteralPath (Join-Path $lostWork 'relayup.log') (Join-Path $evidence 'lost-relayup.log') -Force
    if (Test-Path -LiteralPath (Join-Path $lostWork 'recover.log')) {
      Copy-Item -LiteralPath (Join-Path $lostWork 'recover.log') (Join-Path $evidence 'lost-recover.log') -Force
    }
    Want-True ($log2 -like '*preserved re-carry: data/keep.txt*') 'lost-round: re-carry not attempted'
    # 判红原因可能只随 boot 的 stderr 出来，不一定落进 work 日志：两处任一处出现即算可见。
    $reason2 = '' + ($log2 + "`n" + $recover2.text)
    Write-Host "NOTE: lost-round reason text captured: $($reason2.Length) chars"
    # 中文原因串是首选判据；控制台码页异常时退回"apply 阶段失败 + 点名条目"同形判据，
    # 两者都要求条目名出现在文本里，不接受任意非零退出冒充判红。
    Want-True (($reason2 -match '均已丢失|载体与原件') -or
               ($reason2 -match 'bootstrap failed at apply' -and $reason2 -like '*data/keep.txt*')) `
      'lost-round: no fail-closed reason naming the preserved entry'
    $j3 = Get-JournalObject $lostWork
    Want-True ($j3.state -eq 'rolled_back') "lost-round: expected rolled_back, got $($j3.state)"
    # 判红的意义＝包内容没换入：回滚装回旧树，keep.txt 不得是包里的 PKG
    $keepPath = Join-Path $lostInstall 'data\keep.txt'
    if (Test-Path -LiteralPath $keepPath) {
      Want-True ((Get-Content -LiteralPath $keepPath -Raw) -ne 'PKG') 'lost-round: package content landed'
    }
    Want-True (Test-Path -LiteralPath (Join-Path $lostInstall 'other.txt')) `
      'lost-round: rollback lost the rest of the old tree'
    Step 'fail-closed injection complete'
  }

  if ($problems.Count -gt 0) { throw 'v4 boundary checks failed' }
  Write-Host 'WINDOWS_V4_BOUNDARIES_OK'
} catch {
  Write-Host "WINDOWS_V4_BOUNDARIES_FAILED: $($_.Exception.Message)"
  $exitCode = 1
} finally {
  if ($script:prevOutputEncoding) {
    [Console]::OutputEncoding = $script:prevOutputEncoding
  }
  if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
}
if ($exitCode) { exit $exitCode } else { exit 0 }
