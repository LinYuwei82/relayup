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
$cases = @(
  @{ Name = 'english-both-logs'; Out = @(($logA + ': Access is denied.'), (($logB + ': Access is denied.'))); Want = @($logA, $logB) },
  @{ Name = 'chinese-reason'; Out = @(($logA + ': ' + $cnReason)); Want = @($logA) },
  @{ Name = 'colon-in-reason'; Out = @(($logA + ': Access is denied.  (ACCESS_DENIED): detail')); Want = @($logA) },
  @{ Name = 'noise-only'; Out = @('processed file: ' + $logA,
                                 'Successfully processed 1 files; Failed processing 2 files',
                                 'SUCCESS: The file "C:\ProgramData\relayup\work" (or folder) is now owned by the administrators group.'); Want = @() },
  @{ Name = 'unc-not-crushed'; Out = @('\\\\fileserver\\share\\relayup.log: Access is denied.'); Want = @() }
)
foreach ($case in $cases) {
  $got = @(Get-NativeAclRefusals -Lines $case.Out)
  $want = @($case.Want)
  $same = ($got.Count -eq $want.Count)
  if ($same) {
    for ($i = 0; $i -lt $want.Count; $i++) { if ($got[$i] -ne $want[$i]) { $same = $false } }
  }
  Write-Host ('CASE=' + $case.Name + ' got=' + $got.Count + ' want=' + $want.Count + ' ok=' + $same)
  if (-not $same) { Note-Fail ('extraction-case-' + $case.Name) }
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

# The carriers must be granted explicitly instead of relying on inheritance propagation.
$carrierGrant = @($lines | Where-Object { $_ -match 'relayup-helper\.log' -and $_ -match 'relayup\.log' })
if ($carrierGrant.Count -eq 0) { Note-Fail 'carriers-not-listed-for-explicit-grant' }
if (@($lines | Where-Object { $_ -match 'Set-ProtectedFileAcl \$carrierPath' }).Count -eq 0) {
  Note-Fail 'carriers-not-explicitly-granted'
}

if ($failures.Count -eq 0) { Write-Host 'VERDICT PASS'; exit 0 }
Write-Host ('VERDICT FAIL count=' + $failures.Count)
exit 1
