# S3 fault-harness offline gate (CI-safe; no service, no admin, no network).
# Parses the two real-machine fault scripts and AST-extracts their PURE text
# functions, then runs fixture assertions on the extracted logic. The extracted
# script block MUST be dot-sourced (`. $loader`), never invoked with `&`:
# dot-sourcing keeps variables and function definitions in this scope, which is
# exactly how the originals resolve script-scope constants.
# Chinese fixture strings are built from code points so this gate stays ASCII
# (BOM rules only apply to the real-machine scripts, not to ASCII gates).
#
# Registered by CTest as relayup_ci_evidence_fault_harness_parse.
[CmdletBinding()]
param([string]$Repo = '')

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$faultScript = Join-Path $Repo 'tests\e2e\run_windows_service_fault.ps1'
$lockScript = Join-Path $Repo 'tests\e2e\run_windows_file_lock.ps1'
foreach ($p in @($faultScript, $lockScript)) {
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
    Write-Host "VERDICT FAIL: missing $p"
    exit 1
  }
}

# ---- code-point-built Chinese fixtures -------------------------------------
# tong3 juan4 rename shi1 bai4  (same-volume rename failed) -- built from code
# points so this gate stays ASCII. Chinese fixture strings below are an
# INDEPENDENT oracle: they are not read from the scripts under test, so a
# corrupted constant on the script side also turns this gate red (the bash
# static gate cross-checks the same literals against src/ independently).
$cnRename = [string]::Join('', [char[]]@(0x540C, 0x5377)) + ' rename ' +
  [string]::Join('', [char[]]@(0x5931, 0x8D25))
# "cannot connect relayup helper service (error " -- product text incl. trailing space.
$cnConn = [string]::Join('', [char[]]@(0x65E0, 0x6CD5, 0x8FDE, 0x63A5)) +
  ' relayup helper ' + [string]::Join('', [char[]]@(0x670D, 0x52A1)) +
  [string][char]0xFF08 + [string]::Join('', [char[]]@(0x9519, 0x8BEF)) + ' '
# "waiting for relayup helper reply timed out"
$cnTimeout = [string]::Join('', [char[]]@(0x7B49, 0x5F85)) + ' relayup helper ' +
  [string]::Join('', [char[]]@(0x56DE, 0x590D, 0x8D85, 0x65F6))
# fullwidth right paren
$cnRParen = [string][char]0xFF09

$failures = @()
function Report([string]$Name, [string[]]$Problems) {
  if (@($Problems).Count -eq 0) {
    Write-Host "case=$Name PASS"
  }
  else {
    Write-Host "case=$Name FAIL: $($Problems -join '; ')"
    $script:failures += $Name
  }
}

# ---- 1. parse gates ---------------------------------------------------------
function Get-ParseProblems([string]$Path) {
  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
  $problems = @()
  if (@($errors).Count -ne 0) {
    $first = @($errors)[0]
    $problems += "Parser::ParseFile reported $(@($errors).Count) errors (first: $($first.Message) @ line $($first.Extent.StartLineNumber))"
  }
  return @($problems, $ast)
}
$r = Get-ParseProblems $faultScript
Report 'parse-service-fault' @($r[0])
$astFault = $r[1]
$r = Get-ParseProblems $lockScript
Report 'parse-file-lock' @($r[0])
$astLock = $r[1]

# ---- 2. AST extraction helpers ---------------------------------------------
function Get-FunctionAst([System.Management.Automation.Language.Ast]$Root, [string[]]$Names) {
  $pred = {
    param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst]
  }
  $all = @($Root.FindAll([Func[object, bool]]$pred, $true))
  $found = @($all | Where-Object { $Names -contains $_.Name })
  $problems = @()
  foreach ($name in $Names) {
    $hits = @($found | Where-Object { $_.Name -eq $name })
    if ($hits.Count -ne 1) {
      $problems += "expected exactly 1 definition of $name, found $($hits.Count)"
    }
  }
  return [pscustomobject]@{ Problems = @($problems); Asts = @($found) }
}

# NOTE: do not reference [Language.VariableAssignmentAst] directly -- it is not
# a public type in every PowerShell build and crashes the FindAll predicate.
# Use AssignmentStatementAst + VariableExpressionAst on the left side instead
# (works on Windows PowerShell 5.1 and pwsh alike). The predicate deliberately
# captures no outer variables (scope is unreliable after delegate conversion);
# filtering by name happens locally on the returned nodes.
function Get-AssignmentAst([System.Management.Automation.Language.Ast]$Root, [string[]]$VarNames) {
  $pred = {
    param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left -is [System.Management.Automation.Language.VariableExpressionAst]
  }
  $all = @($Root.FindAll([Func[object, bool]]$pred, $true))
  $found = @($all | Where-Object { $VarNames -contains $_.Left.VariablePath.UserPath })
  $problems = @()
  foreach ($name in $VarNames) {
    $hits = @($found | Where-Object { $_.Left.VariablePath.UserPath -eq $name })
    if ($hits.Count -lt 1) {
      $problems += "expected script-level assignment of \$$name, found $($hits.Count)"
    }
  }
  return [pscustomobject]@{ Problems = @($problems); Asts = @($found) }
}

# ---- 3. load the fault harness pure functions -------------------------------
$fnFault = Get-FunctionAst $astFault @('Get-RejectionVerdict', 'Get-NativeText')
Report 'extract-fault-functions' $fnFault.Problems
$constFault = Get-AssignmentAst $astFault @(
  'ExpectRequestFailed', 'ExpectRejected', 'ExpectConnRefused', 'ExpectPipeTimeout')
Report 'extract-fault-constants' $constFault.Problems
if (@($fnFault.Problems).Count -eq 0 -and @($constFault.Problems).Count -eq 0) {
  $loaderText = (@($fnFault.Asts.Extent.Text) + @($constFault.Asts.Extent.Text)) -join "`r`n"
  $loader = [ScriptBlock]::Create($loaderText)
  . $loader

  # 3a. Get-RejectionVerdict: a readable conn-refused rejection with the inner
  # reason must be accepted; an exit-code-only or off-shape log must be flagged.
  $goodConn = 'helper request failed: ' + $cnConn + '2' + $cnRParen
  $p = @(Get-RejectionVerdict -LogText "2026-01-01 00:00:00.000 $goodConn" -Exit 7 -Expect 'conn-refused')
  Report 'verdict-conn-refused-positive' $p

  $p = @(Get-RejectionVerdict -LogText 'apply failed at rename: unrelated' -Exit 7 -Expect 'conn-refused')
  if ($p.Count -lt 2) { Report 'verdict-exit-code-only-negative' @('expected >=2 problems (missing request-failed line + needle)') }
  else { Report 'verdict-exit-code-only-negative' @() }

  $p = @(Get-RejectionVerdict -LogText 'helper rejected: whatever' -Exit 8 -Expect 'conn-refused')
  if (@($p | Where-Object { $_ -like '*helper rejected:*' }).Count -eq 1) {
    Report 'verdict-served-request-negative' @()
  }
  else { $p = @('expected unexpected-helper-rejected problem'); Report 'verdict-served-request-negative' $p }

  $goodTimeout = 'helper request failed: ' + $cnTimeout
  $p = @(Get-RejectionVerdict -LogText $goodTimeout -Exit 7 -Expect 'timeout')
  Report 'verdict-timeout-positive' $p
  $p = @(Get-RejectionVerdict -LogText $goodTimeout -Exit 7 -Expect 'conn-refused')
  if ($p.Count -eq 0) { Report 'verdict-timeout-vs-connrefused-negative' @('shape confusion accepted') }
  else { Report 'verdict-timeout-vs-connrefused-negative' @() }
  $p = @(Get-RejectionVerdict -LogText $goodConn -Exit 8 -Expect 'conn-refused')
  if (@($p | Where-Object { $_ -like '*exit 8 != 7*' }).Count -eq 1) {
    Report 'verdict-wrong-exit-negative' @()
  }
  else { Report 'verdict-wrong-exit-negative' @('missing exit mismatch problem') }
  $p = @(Get-RejectionVerdict -LogText $goodConn -Exit 7 -Expect 'bogus')
  if (@($p | Where-Object { $_ -like '*unknown expectation*' }).Count -eq 1) {
    Report 'verdict-unknown-expectation-negative' @()
  }
  else { Report 'verdict-unknown-expectation-negative' @('unknown expectation not flagged') }

  # 3b. Get-NativeText: empty-message ErrorRecords (the RemoteRecordException
  # trap in PS5.1) must be skipped; real messages and plain strings kept.
  $emptyRec = [System.Management.Automation.ErrorRecord]::new(
    (New-Object System.Exception('')), 'id', 'NotSpecified', $null)
  $realRec = [System.Management.Automation.ErrorRecord]::new(
    (New-Object System.Exception('kept-message')), 'id2', 'NotSpecified', $null)
  $mixed = @(,$emptyRec) + @(,$realRec) + @('plain-line')
  $texts = @(Get-NativeText -Records $mixed)
  $p = @()
  if ($texts.Count -ne 2) { $p += "expected 2 texts, got $($texts.Count)" }
  if ($texts -notcontains 'kept-message') { $p += 'exception message dropped' }
  if ($texts -notcontains 'plain-line') { $p += 'plain string dropped' }
  foreach ($t in $texts) { if ([string]::IsNullOrEmpty($t)) { $p += 'empty record leaked' } }
  Report 'native-text-empty-errorrecord' $p
}
else {
  $failures += 'fault-loader'
}

# ---- 4. load the file-lock pure functions -----------------------------------
$fnLock = Get-FunctionAst $astLock @('Get-ProbeDeniedSummary', 'Get-LockWindowAttribution')
Report 'extract-lock-functions' $fnLock.Problems
if (@($fnLock.Problems).Count -eq 0) {
  $loaderText2 = (@($fnLock.Asts.Extent.Text)) -join "`r`n"
  $loader2 = [ScriptBlock]::Create($loaderText2)
  . $loader2

  $samples = @(
    ('ts=2026-01-01T00:00:00.0000000Z target=1 size=1 new=1 old=0 state=applying open=DENIED gle=32'),
    ('ts=2026-01-01T00:00:00.0500000Z target=1 size=1 new=1 old=0 state=applying open=DENIED gle=33'),
    ('ts=2026-01-01T00:00:00.1000000Z target=1 size=1 new=1 old=0 state=applying open=NA gle=0')
  )
  $denied = Get-ProbeDeniedSummary -SampleLines $samples
  $p = @()
  if ($denied.DenyCount -ne 2) { $p += "DenyCount=$($denied.DenyCount) != 2" }
  if (($denied.DenyGles -join ',') -ne '32,33') { $p += "DenyGles=$($denied.DenyGles -join ',') != 32,33" }
  Report 'probe-denied-summary' $p

  # swap window: rename failure + acl audit line with sys=32
  $logSwap = "2026 apply failed at rename: $cnRename" + [string][char]0xFF1A + 'C:\a -> C:\b' + "`r`n" +
    '2026 transaction acl staged: source=d users=present entries=2/2 sys=32 code=PermissionDenied reason=x' + "`r`n" +
    "2026 apply failed at rename: $cnRename" + [string][char]0xFF1A + 'again'
  $attr = Get-LockWindowAttribution -LogText $logSwap -States @('staged', 'rolled_back') -SampleLines $samples
  $p = @()
  if ($attr.RejectStage -ne 'rename') { $p += "RejectStage=$($attr.RejectStage)" }
  if ($attr.RejectWindow -ne 'swap') { $p += "RejectWindow=$($attr.RejectWindow)" }
  if ($attr.AuditSysError -ne '32') { $p += "AuditSysError=$($attr.AuditSysError)" }
  if ($attr.TerminalState -ne 'rolled_back') { $p += "TerminalState=$($attr.TerminalState)" }
  if ($attr.DenyCount -ne 2) { $p += 'DenyCount not wired through attribution' }
  Report 'attribution-swap-window' $p

  $attr = Get-LockWindowAttribution -LogText 'apply failed at materialize: boom' -States @() -SampleLines @()
  $p = @()
  if ($attr.RejectWindow -ne 'unpack') { $p += "materialize mapped to $($attr.RejectWindow)" }
  if ($attr.TerminalState -ne '') { $p += 'empty states leaked terminal' }
  Report 'attribution-unpack-window' $p

  $attr = Get-LockWindowAttribution -LogText 'apply failed at health: eof' -States @('applying', 'rolling_back') -SampleLines @()
  $p = @()
  if ($attr.RejectWindow -ne 'health') { $p += "health mapped to $($attr.RejectWindow)" }
  if ($attr.TerminalState -ne 'rolling_back') { $p += 'terminal state wrong' }
  Report 'attribution-health-window' $p

  $attr = Get-LockWindowAttribution -LogText 'nothing interesting' -States @() -SampleLines @()
  $p = @()
  if ($attr.RejectWindow -ne 'none' -or $attr.RejectStage -ne '') { $p += 'no-rejection case misattributed' }
  Report 'attribution-no-rejection' $p
}
else {
  $failures += 'lock-loader'
}

# ---- 5. verdict --------------------------------------------------------------
if (@($failures).Count -eq 0) {
  Write-Host 'VERDICT PASS'
  exit 0
}
Write-Host "VERDICT FAIL: $($failures -join '; ')"
exit 1
