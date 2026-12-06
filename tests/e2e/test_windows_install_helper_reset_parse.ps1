# Regression gate for the install-helper ACL reset parsing (issue #16).
# The reset loop used to pipe takeown/icacls into Out-Null, so a stale DACL that
# survived /reset left the log carriers with zero ACEs and no trace in the output.
# This test reads the product script itself: it extracts the real function body from
# the AST (no copy that can drift) and asserts the path rule against the exact line
# shapes captured on a real machine, then fails if the reset pair is swallowed again.
$ErrorActionPreference = 'Stop'

$helperScript = Join-Path $PSScriptRoot '..\..\platform\windows\install-helper.ps1'
if (-not (Test-Path -LiteralPath $helperScript)) {
  Write-Host ('FAIL missing-script ' + $helperScript)
  exit 1
}
$helperScript = (Resolve-Path -LiteralPath $helperScript).Path

$failures = @()
function Note-Fail([string]$reason) { $script:failures += $reason; Write-Host ('FAIL ' + $reason) }

# Parse gate: the product script must still be valid PS 5.1 syntax.
$parseErrors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($helperScript, [ref]$tokens, [ref]$parseErrors)
$parseErrorCount = @($parseErrors).Count
Write-Host ('PARSE_ERRORS=' + $parseErrorCount + ' TOKENS=' + @($tokens).Count + ' BYTES=' + (Get-Item -LiteralPath $helperScript).Length)
if ($parseErrorCount -ne 0) { Note-Fail 'product-script-has-parse-errors'; Write-Host 'VERDICT FAIL'; exit 1 }

# Load Get-NativeAclRefusals straight out of the product script text.
$funcAst = @($ast.FindAll({ param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
  $node.Name -eq 'Get-NativeAclRefusals'
}, $true))
if ($funcAst.Count -ne 1) { Note-Fail ('helper-function-found-' + $funcAst.Count); Write-Host 'VERDICT FAIL'; exit 1 }
# Dot-sourced, not invoked: a child scope would define the function where nothing can see it.
$loader = [ScriptBlock]::Create($funcAst[0].Extent.Text)
. $loader
if (-not (Get-Command Get-NativeAclRefusals -ErrorAction SilentlyContinue)) {
  Note-Fail 'helper-function-not-loadable'
  Write-Host 'VERDICT FAIL'
  exit 1
}

# The Chinese reason is built from code points so this file stays pure ASCII:
# PS 5.1 reads a BOM-less file in the ANSI codepage.
$cnReason = -join @([char]0x62D2, [char]0x7EDD, [char]0x8BBF, [char]0x95EE)
$logA = 'C:\ProgramData\relayup\work\relayup-helper.log'
$logB = 'C:\ProgramData\relayup\work\relayup.log'

# Positive anchors: the refusals actually captured on a Windows machine on 2026-12-06.
# Each case pins the reason text too: a path-only report cannot distinguish a stale lock
# from a private DACL once the round is over, so dropping it is the same defect returning.
$cases = @(
  @{ Name = 'english-both-logs'; Out = @(($logA + ': Access is denied.'), (($logB + ': Access is denied.')));
     Want = @($logA, $logB); WantReason = @('Access is denied.', 'Access is denied.') },
  @{ Name = 'chinese-reason'; Out = @(($logA + ': ' + $cnReason)); Want = @($logA); WantReason = @($cnReason) },
  @{ Name = 'colon-in-reason'; Out = @(($logA + ': Access is denied.  (ACCESS_DENIED): detail'));
     Want = @($logA); WantReason = @('Access is denied.  (ACCESS_DENIED): detail') },
  @{ Name = 'newline-flattened'; Out = @(($logA + ': Access is denied.' + "`n" + 'held by pid 12'));
     Want = @($logA); WantReason = @('Access is denied. held by pid 12') },
  @{ Name = 'duplicate-path-keeps-first'; Out = @(($logA + ': first reason'), ($logA + ': second reason'));
     Want = @($logA); WantReason = @('first reason') },
  @{ Name = 'noise-only'; Out = @('processed file: ' + $logA,
                                 'Successfully processed 1 files; Failed processing 2 files',
                                 'SUCCESS: The file "C:\ProgramData\relayup\work" (or folder) is now owned by the administrators group.');
     Want = @(); WantReason = @() },
  @{ Name = 'unc-not-crushed'; Out = @('\\\\fileserver\\share\\relayup.log: Access is denied.');
     Want = @(); WantReason = @() }
)
foreach ($case in $cases) {
  $got = @(Get-NativeAclRefusals -Lines $case.Out)
  $gotPaths = @($got | ForEach-Object { [string]$_.Path })
  $gotReasons = @($got | ForEach-Object { [string]$_.Reason })
  $want = @($case.Want)
  $wantReason = @($case.WantReason)
  $same = (($gotPaths.Count -eq $want.Count) -and ($gotReasons.Count -eq $wantReason.Count))
  if ($same) {
    for ($i = 0; $i -lt $want.Count; $i++) { if ($gotPaths[$i] -ne $want[$i]) { $same = $false } }
  }
  if ($same) {
    for ($i = 0; $i -lt $wantReason.Count; $i++) { if ($gotReasons[$i] -ne $wantReason[$i]) { $same = $false } }
  }
  Write-Host ('CASE=' + $case.Name + ' got=' + $gotPaths.Count + ' want=' + $want.Count +
    ' reasons=' + $gotReasons.Count + ' ok=' + $same)
  if (-not $same) { Note-Fail ('extraction-case-' + $case.Name) }
  if (@($got | Where-Object { -not $_.PSObject.Properties['Reason'] }).Count -gt 0) {
    Note-Fail ('extraction-drops-reason-' + $case.Name)
  }
}

# Structural anchors on the reset pair: the swallowing pattern must stay out.
$lines = @(Get-Content -LiteralPath $helperScript)
$resetCalls = @($lines | Where-Object { $_ -match '/reset' })
$swallowed = @($resetCalls | Where-Object { $_ -match 'Out-Null' })
Write-Host ('RESET_LINES=' + $resetCalls.Count + ' SWALLOWED_LINES=' + $swallowed.Count)
if ($swallowed.Count -ne 0) { Note-Fail 'reset-pair-piped-to-out-null' }
if (@($lines | Where-Object { $_ -match 'Reset-RootAcl -Path \$path' }).Count -eq 0) {
  Note-Fail 'reset-loop-does-not-call-reset-rootacl'
}

# The refusal line must carry the native reason, not just the path: the reason is what
# tells a stale lock apart from a private DACL once the round is over.
$refusalPrint = @($lines | Where-Object { $_ -match 'acl reset refused: ' -and $_ -match 'Reason' })
Write-Host ('REFUSAL_PRINT_WITH_REASON=' + $refusalPrint.Count)
if ($refusalPrint.Count -eq 0) { Note-Fail 'refusal-line-drops-reason' }
if (@($lines | Where-Object { $_ -match 'refusedPath' }).Count -ne 0) {
  Note-Fail 'path-only-refusal-shape-still-present'
}

# The carriers must be granted explicitly instead of relying on inheritance propagation.
$carrierGrant = @($lines | Where-Object { $_ -match 'relayup-helper\.log' -and $_ -match 'relayup\.log' })
if ($carrierGrant.Count -eq 0) { Note-Fail 'carriers-not-listed-for-explicit-grant' }
if (@($lines | Where-Object { $_ -match 'Set-ProtectedFileAcl \$carrierPath' }).Count -eq 0) {
  Note-Fail 'carriers-not-explicitly-granted'
}

if ($failures.Count -eq 0) { Write-Host 'VERDICT PASS'; exit 0 }
Write-Host ('VERDICT FAIL count=' + $failures.Count)
exit 1
