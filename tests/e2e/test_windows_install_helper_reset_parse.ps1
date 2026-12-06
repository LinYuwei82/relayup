# Regression gate for the install-helper ACL reset (issue #16).
# The reset loop used to pipe takeown/icacls into Out-Null, so a stale DACL that
# survived /reset left the log carriers with zero ACEs and no trace in the output.
# This test reads the product script itself: it extracts the real function bodies from
# the AST (no copy that can drift) and asserts the path rule against the exact line
# shapes captured on a real machine, then fails if the reset pair is swallowed again,
# if a refusal stops reaching the install log, or if the parent-directory orphan ACE
# reclamation widens its scope.
$ErrorActionPreference = 'Stop'

$helperScript = Join-Path $PSScriptRoot '..\..\platform\windows\install-helper.ps1'
$profileScript = Join-Path $PSScriptRoot '..\..\platform\windows\relayup-helper-profile.ps1'
if (-not (Test-Path -LiteralPath $helperScript)) {
  Write-Host ('FAIL missing-script ' + $helperScript)
  exit 1
}
if (-not (Test-Path -LiteralPath $profileScript)) {
  Write-Host ('FAIL missing-script ' + $profileScript)
  exit 1
}
$helperScript = (Resolve-Path -LiteralPath $helperScript).Path
$profileScript = (Resolve-Path -LiteralPath $profileScript).Path

$failures = @()
function Note-Fail([string]$reason) { $script:failures += $reason; Write-Host ('FAIL ' + $reason) }
function Count-Containing([string[]]$lines, [string]$needle) {
  return @($lines | Where-Object { $_.Contains($needle) }).Count
}
function Get-Window([string[]]$lines, [string]$anchor, [int]$width, [int]$back = 0) {
  # Statements in the product script wrap, so an argument that must survive a mutation
  # is checked across the whole statement rather than the line it starts on.
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i].Contains($anchor)) {
      $first = [Math]::Max(0, $i - $back)
      $last = [Math]::Min($i + $width, $lines.Count - 1)
      return @($lines[$first..$last])
    }
  }
  return @()
}

# Parse gate: both product scripts must still be valid PS 5.1 syntax.
foreach ($probe in @(@{ Name = 'helper'; Path = $helperScript }, @{ Name = 'profile'; Path = $profileScript })) {
  $parseErrors = $null
  $tokens = $null
  $null = [System.Management.Automation.Language.Parser]::ParseFile($probe.Path, [ref]$tokens, [ref]$parseErrors)
  $count = @($parseErrors).Count
  Write-Host ('PARSE_ERRORS ' + $probe.Name + '=' + $count + ' TOKENS=' + @($tokens).Count +
    ' BYTES=' + (Get-Item -LiteralPath $probe.Path).Length)
  if ($count -ne 0) { Note-Fail ('product-script-has-parse-errors-' + $probe.Name) }
}
if ($failures.Count -gt 0) { Write-Host 'VERDICT FAIL'; exit 1 }

$ast = $null
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($helperScript, [ref]$tokens, [ref]$parseErrors)

# Take every function body out of the product text, and load the ones that are self-contained
# enough to run here. Dot-sourced, not invoked: a child scope would define them where nothing
# sees them.
$allFuncs = @($ast.FindAll({ param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $true))
$funcText = @{}
foreach ($fn in $allFuncs) {
  if ($funcText.ContainsKey($fn.Name)) { Note-Fail ('duplicate-function-' + $fn.Name) }
  $funcText[$fn.Name] = $fn.Extent.Text
}
$needed = @('Get-NativeAclRefusals', 'Select-OrphanSids', 'Remove-OrphanSidAclEntries', 'Reset-RootAcl',
  'Get-SidAccountStatus', 'Test-AccountSidForm', 'Test-OrphanWriteRight')
foreach ($name in $needed) {
  if (-not $funcText.ContainsKey($name)) { Note-Fail ('missing-function-' + $name) }
}
if ($failures.Count -gt 0) { Write-Host 'VERDICT FAIL'; exit 1 }
$loadable = @('Get-NativeAclRefusals', 'Select-OrphanSids', 'Get-SidAccountStatus',
  'Test-AccountSidForm', 'Test-OrphanWriteRight')
foreach ($name in $loadable) {
  . ([ScriptBlock]::Create($funcText[$name]))
  if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
    Note-Fail ('helper-function-not-loadable-' + $name)
  }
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

# Orphan judgement, against fake resolvers so no real DACL is needed. The shape mirrors the
# 2026-12-06 host: the deleted account's SID is the only entry that fails to translate.
$orphanSid = 'S-1-5-21-4077335276-4064090070-885625207-1007'
$liveSid = 'S-1-5-21-4077335276-4064090070-885625207-1008'
$emptyResolve = {
  param([string]$Sid)
  if ($Sid -eq $orphanSid) { return '' }
  return 'H255\relayup-helper'
}
$throwingResolve = {
  param([string]$Sid)
  if ($Sid -eq $orphanSid) { throw 'no mapping done' }
  return 'H255\relayup-helper'
}
$whitespaceResolve = {
  param([string]$Sid)
  return '   '
}
$orphanCases = @(
  @{ Name = 'mixed-one-orphan'; Sids = @($liveSid, $orphanSid); Resolve = $emptyResolve; Want = 1 },
  @{ Name = 'resolver-throws'; Sids = @($liveSid, $orphanSid); Resolve = $throwingResolve; Want = 1 },
  @{ Name = 'duplicate-orphan-deduped'; Sids = @($orphanSid, $orphanSid); Resolve = $emptyResolve; Want = 1 },
  @{ Name = 'all-live'; Sids = @($liveSid, 'S-1-5-18', 'S-1-5-32-544'); Resolve = $emptyResolve; Want = 0 },
  @{ Name = 'blank-and-null-skipped'; Sids = @('', '   ', $null); Resolve = $whitespaceResolve; Want = 0 },
  @{ Name = 'unresolvable-everything'; Sids = @($orphanSid, 'S-1-5-21-0-0-0-4321');
     Resolve = $whitespaceResolve; Want = 2 }
)
foreach ($case in $orphanCases) {
  $got = @(Select-OrphanSids -Sids $case.Sids -Resolve $case.Resolve)
  $ok = ($got.Count -eq $case.Want)
  Write-Host ('ORPHAN_CASE=' + $case.Name + ' got=' + $got.Count + ' want=' + $case.Want + ' ok=' + $ok)
  if (-not $ok) { Note-Fail ('orphan-case-' + $case.Name) }
  if (@($got | Where-Object { [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0) {
    Note-Fail ('orphan-case-blank-leaks-' + $case.Name)
  }
}
$deduped = @(Select-OrphanSids -Sids @($orphanSid, $orphanSid, $orphanSid) -Resolve $emptyResolve)
Write-Host ('ORPHAN_DEDUP=' + $deduped.Count)
if ($deduped.Count -ne 1) { Note-Fail 'orphan-duplicate-not-collapsed' }

# The seam the fake resolvers cannot cover: what the product actually hands Select-OrphanSids.
# On 2026-12-06 that seam was inverted (the caller returned the failure text, the kernel read
# empty as "gone") and every well-known principal on the parent lost its ACE, so the polarity is
# pinned against real translations here. Built-in SIDs resolve on any Windows install.
$knownSids = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-11', 'S-1-5-32-544', 'S-1-5-32-545')
$statusOk = 0
foreach ($sid in $knownSids) {
  $st = Get-SidAccountStatus -SidText $sid
  if ([string]::IsNullOrWhiteSpace([string]$st.Name)) {
    Note-Fail ('wellknown-sid-must-resolve-' + $sid)
  } elseif ([string]$st.Reason -ne '') {
    Note-Fail ('wellknown-sid-carries-reason-' + $sid)
  } else { $statusOk = $statusOk + 1 }
}
$ghostSid = 'S-1-5-21-1111111111-2222222222-3333333333-4444'
$ghostStatus = Get-SidAccountStatus -SidText $ghostSid
if ([string]$ghostStatus.Name -ne '') { Note-Fail 'ghost-sid-must-not-resolve' }
if ([string]::IsNullOrWhiteSpace([string]$ghostStatus.Reason)) { Note-Fail 'ghost-sid-loses-reason' }
$blankStatus = Get-SidAccountStatus -SidText ''
Write-Host ('STATUS_KNOWN_OK=' + $statusOk + ' GHOST_REASON=' + ([string]$ghostStatus.Reason).Length +
  ' BLANK_NAME=' + ([string]$blankStatus.Name).Length + ' BLANK_REASON=' + ([string]$blankStatus.Reason).Length)
if ($statusOk -ne $knownSids.Count) { Note-Fail 'wellknown-sid-status-set-incomplete' }
if ([string]$blankStatus.Reason -eq '') { Note-Fail 'blank-sid-loses-reason' }

# Take the resolver out of the product function body rather than restating it: a fixture that
# agrees with the kernel but not with the caller is exactly how the inversion survived a
# green gate last round. Line-based because PS 5.1 will not resolve the assignment AST type
# inside a FindAll filter, and the whole point is to run the product's own block.
$orphanBody = $funcText['Remove-OrphanSidAclEntries']
$orphanBodyLines = @($orphanBody -split "`r?`n")
$resolverText = ''
for ($i = 0; $i -lt $orphanBodyLines.Count; $i++) {
  if ($orphanBodyLines[$i].Contains('$resolver = {')) {
    $collected = @($orphanBodyLines[$i])
    for ($j = $i + 1; $j -lt $orphanBodyLines.Count; $j++) {
      $collected += $orphanBodyLines[$j]
      if ($orphanBodyLines[$j].Trim() -eq '}') { break }
    }
    $resolverText = ($collected -join "`n")
    break
  }
}
if ([string]::IsNullOrWhiteSpace($resolverText) -or -not $resolverText.Contains('Get-SidAccountStatus')) {
  Note-Fail 'product-resolver-not-extractable'
} else {
  Write-Host ('PRODUCT_RESOLVER_LINES=' + @($resolverText -split "`n").Count)
  . ([ScriptBlock]::Create($resolverText))
  $productOrphans = @(Select-OrphanSids -Sids $knownSids -Resolve $resolver)
  $ghostOrphans = @(Select-OrphanSids -Sids @($ghostSid, 'S-1-5-18') -Resolve $resolver)
  Write-Host ('PRODUCT_RESOLVER known_orphans=' + $productOrphans.Count + ' want=0 ghost_orphans=' +
    $ghostOrphans.Count + ' want=1')
  if ($productOrphans.Count -ne 0) { Note-Fail 'product-resolver-inverts-known-principals' }
  if ($ghostOrphans.Count -ne 1) { Note-Fail 'product-resolver-misses-real-orphan' }
  if ($ghostOrphans.Count -eq 1 -and [string]$ghostOrphans[0] -ne $ghostSid) {
    Note-Fail 'product-resolver-flags-the-wrong-sid'
  }
}

# Write-capability table, bit by bit. The values are the ones this host actually produced:
# BUILTIN\Users held ReadAndExecute|Synchronize and the reclaim leg called that a write.
$bitCases = @(
  @{ Name = 'write-data'; Mask = 0x2; Want = $true },
  @{ Name = 'append-data'; Mask = 0x4; Want = $true },
  @{ Name = 'write-extended-attributes'; Mask = 0x10; Want = $true },
  @{ Name = 'write-attributes'; Mask = 0x100; Want = $true },
  @{ Name = 'generic-write'; Mask = 0x40000000; Want = $true },
  @{ Name = 'generic-all'; Mask = 0x10000000; Want = $true },
  @{ Name = 'full-control'; Mask = 0x1F01FF; Want = $true },
  @{ Name = 'generic-read-union-signed'; Mask = -536805376; Want = $true },
  @{ Name = 'read-and-execute-synchronize'; Mask = 0x200A9; Want = $false },
  @{ Name = 'read-extended-attributes'; Mask = 0x8; Want = $false },
  @{ Name = 'list-directory'; Mask = 0x1; Want = $false },
  @{ Name = 'read-attributes'; Mask = 0x80; Want = $false },
  @{ Name = 'traverse'; Mask = 0x20; Want = $false },
  @{ Name = 'read-permissions'; Mask = 0x20000; Want = $false },
  @{ Name = 'synchronize'; Mask = 0x100000; Want = $false },
  @{ Name = 'delete'; Mask = 0x10000; Want = $false },
  @{ Name = 'generic-read'; Mask = 0x80000000; Want = $false },
  @{ Name = 'zero'; Mask = 0; Want = $false }
)
$bitOk = 0
foreach ($case in $bitCases) {
  $got = Test-OrphanWriteRight -Mask $case.Mask
  $want = [bool]$case.Want
  if ($got -eq $want) { $bitOk = $bitOk + 1 } else {
    Write-Host ('BIT-MISMATCH ' + $case.Name + ' mask=' + ('{0:X}' -f [Int64]$case.Mask) +
      ' got=' + $got + ' want=' + $want)
    Note-Fail ('bit-case-' + $case.Name)
  }
}
Write-Host ('BIT_CASES=' + $bitCases.Count + ' OK=' + $bitOk)
if ($bitOk -ne $bitCases.Count) { Note-Fail 'bit-table-incomplete' }

# Only account-shaped SIDs may be reclaimed, so a well-known or capability principal can never
# be purged even if a future resolver loosens.
$formCases = @(
  @{ Name = 'local-account'; Sid = 'S-1-5-21-4077335276-4064090070-885625207-1007'; Want = $true },
  @{ Name = 'short-account'; Sid = 'S-1-5-21-1-2-3-4'; Want = $true },
  @{ Name = 'system'; Sid = 'S-1-5-18'; Want = $false },
  @{ Name = 'local-service'; Sid = 'S-1-5-19'; Want = $false },
  @{ Name = 'admins-group'; Sid = 'S-1-5-32-544'; Want = $false },
  @{ Name = 'authenticated-users'; Sid = 'S-1-5-11'; Want = $false },
  @{ Name = 'integrity-label'; Sid = 'S-1-16-4096'; Want = $false },
  @{ Name = 'app-capability'; Sid = 'S-1-15-3-1-2'; Want = $false },
  @{ Name = 'too-short'; Sid = 'S-1-5-21-1-2-3'; Want = $false },
  @{ Name = 'empty'; Sid = ''; Want = $false },
  @{ Name = 'garbage'; Sid = 'not-a-sid'; Want = $false }
)
$formOk = 0
foreach ($case in $formCases) {
  $got = Test-AccountSidForm -SidText $case.Sid
  if ($got -eq [bool]$case.Want) { $formOk = $formOk + 1 } else {
    Write-Host ('FORM-MISMATCH ' + $case.Name + ' sid=' + $case.Sid + ' got=' + $got)
    Note-Fail ('form-case-' + $case.Name)
  }
}
Write-Host ('FORM_CASES=' + $formCases.Count + ' OK=' + $formOk)
if ($formOk -ne $formCases.Count) { Note-Fail 'account-form-table-incomplete' }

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

# Refused-not-fatal means the finding outlives the console: takeown's recursive listing
# scrolls the refusal lines away, so the same pair must also reach the install log.
$resetBody = $funcText['Reset-RootAcl']
$resetBodyLines = @($resetBody -split "`r?`n")
# Not wrapped in @(): an array holding 0 unwraps to a false condition, so this anchor
# would never fire. The scalar form is what -eq 0 needs.
$persist = Count-Containing $resetBodyLines 'Write-RelayupHelperProfileLog'
Write-Host ('RESET_PERSIST_LINES=' + $persist + ' RESET_NOCONSOLE=' +
  (Count-Containing $resetBodyLines '-NoConsole') + ' RESET_INSTALLLOG=' +
  (Count-Containing $resetBodyLines '$installLog'))
if ($persist -eq 0) { Note-Fail 'refusals-not-persisted' }
if ((Count-Containing $resetBodyLines '-NoConsole') -eq 0) { Note-Fail 'reset-persist-echoes-twice' }
if ((Count-Containing $resetBodyLines '$installLog') -eq 0) { Note-Fail 'reset-persist-drops-install-log' }
$persistReason = @(Get-Window $resetBodyLines 'acl reset refused root:' 2 1)
Write-Host ('PERSIST_REFUSAL_WINDOW=' + $persistReason.Count + ' WITH_REASON=' +
  @(Count-Containing $persistReason 'Reason'))
if (@($persistReason | Where-Object { $_.Contains('Reason') }).Count -eq 0) {
  Note-Fail 'persisted-refusal-drops-reason'
}
$persistStderr = @(Get-Window $resetBodyLines 'acl reset stderr root:' 1 1)
if (@($persistStderr | Where-Object { $_.Contains('-NoConsole') }).Count -eq 0) {
  Note-Fail 'persisted-stderr-echoes-twice'
}
$profileLines = @(Get-Content -LiteralPath $profileScript)
Write-Host ('PROFILE_NOCONSOLE=' + (Count-Containing $profileLines '[switch]$NoConsole'))
if ((Count-Containing $profileLines '[switch]$NoConsole') -eq 0) {
  Note-Fail 'profile-log-lacks-noconsole-switch'
}
if (@($profileLines | Where-Object { $_.Contains('if (-not $NoConsole)') }).Count -eq 0) {
  Note-Fail 'profile-log-ignores-noconsole'
}

# Parent-directory reclamation: it must be wired to the parent, scan only explicit entries,
# keep out of inheritance stripping and volume roots, and never abort the round.
$callLines = @($lines | Where-Object { $_.Contains('Remove-OrphanSidAclEntries -Path $installParentPath') })
$parentLines = @($lines | Where-Object { $_.Contains('Split-Path -Parent $resolvedInstallRoot') })
Write-Host ('ORPHAN_CALL=' + $callLines.Count + ' ORPHAN_PARENT=' + $parentLines.Count +
  ' ORPHAN_PURGE=' + (Count-Containing $orphanBodyLines 'PurgeAccessRules') +
  ' ORPHAN_NONINHERITED=' + (Count-Containing $orphanBodyLines 'GetAccessRules($true, $false,') +
  ' ORPHAN_VERIFY=' + (Count-Containing $orphanBodyLines 'orphan acl verify:'))
if ($callLines.Count -eq 0) { Note-Fail 'orphan-leg-not-called-with-parent' }
if ($parentLines.Count -eq 0) { Note-Fail 'orphan-parent-not-derived-from-install-root' }
if ((Count-Containing $orphanBodyLines 'PurgeAccessRules') -eq 0) { Note-Fail 'orphan-leg-does-not-purge' }
if ((Count-Containing $orphanBodyLines 'GetAccessRules($true, $false,') -eq 0) {
  Note-Fail 'orphan-scan-includes-inherited'
}
if ((Count-Containing $orphanBodyLines 'orphan acl verify:') -eq 0) { Note-Fail 'orphan-leg-skips-read-back' }
if (@($orphanBodyLines | Where-Object { $_.Contains('/inheritance:r') }).Count -ne 0) {
  Note-Fail 'orphan-leg-strips-inheritance'
}
if (@($orphanBodyLines | Where-Object { $_.Contains('takeown') }).Count -ne 0) {
  Note-Fail 'orphan-leg-takes-ownership'
}
$volumeGuard = @(Get-Window $orphanBodyLines '''^[A-Za-z]:$''' 1)
Write-Host ('VOLUME_GUARD_WINDOW=' + $volumeGuard.Count)
if (@($volumeGuard | Where-Object { $_.Contains("TrimEnd('\')") }).Count -eq 0) {
  Note-Fail 'orphan-leg-has-no-volume-root-guard'
}
$throwLines = @($orphanBodyLines | Where-Object { $_ -match '(^|\s)throw(\s|$)' })
Write-Host ('ORPHAN_THROW_LINES=' + $throwLines.Count)
if ($throwLines.Count -ne 0) { Note-Fail 'orphan-leg-is-fatal' }
$orphanReport = @($orphanBodyLines | Where-Object {
  $_.Contains('Write-Host ("orphan acl') -or $_.Contains('-Message ("orphan acl')
})
if (@($orphanReport | Where-Object { $_.Contains('reason: ') }).Count -eq 0) {
  Note-Fail 'orphan-leg-drops-reason'
}
$purgeWindow = @(Get-Window $orphanBodyLines 'orphan acl purged' 3)
if (@($purgeWindow | Where-Object { $_.Contains('reason: ') }).Count -eq 0) {
  Note-Fail 'orphan-purge-line-drops-reason'
}
$summaryWindow = @(Get-Window $lines 'orphan acl reclaimed' 3)
Write-Host ('ORPHAN_SUMMARY_WINDOW=' + $summaryWindow.Count)
if (@($summaryWindow | Where-Object { $_.Contains('-Message (') }).Count -eq 0) {
  Note-Fail 'orphan-summary-not-persisted'
}
if (@($orphanBodyLines | Where-Object { $_.Contains('AccessControlType') }).Count -eq 0) {
  Note-Fail 'orphan-leg-ignores-allow-vs-deny'
}
if (@($orphanBodyLines | Where-Object { $_.Contains('report_only') }).Count -eq 0) {
  Note-Fail 'orphan-leg-lacks-report-only-tier'
}
if (@($lines | Where-Object { $_.Contains('$orphanEntries = @(Remove-OrphanSidAclEntries') }).Count -eq 0) {
  Note-Fail 'orphan-leg-result-unused'
}

# The three bounds the 2026-12-06 round proved were missing, each wired to code that runs:
# the write mask comes from the named-enum predicate, only account-shaped SIDs may be purged,
# and the protected-DACL floor has to stop the write before SetAccessControl.
$idxFloor = -1
$idxSet = -1
for ($i = 0; $i -lt $orphanBodyLines.Count; $i++) {
  if ($idxFloor -lt 0 -and $orphanBodyLines[$i].Contains('AreAccessRulesProtected')) { $idxFloor = $i }
  if ($idxSet -lt 0 -and $orphanBodyLines[$i].Contains('SetAccessControl')) { $idxSet = $i }
}
Write-Host ('ORPHAN_FLOOR_IDX=' + $idxFloor + ' SET_ACL_IDX=' + $idxSet +
  ' WRITE_CALLS=' + (Count-Containing $orphanBodyLines 'Test-OrphanWriteRight') +
  ' FORM_CALLS=' + (Count-Containing $orphanBodyLines 'Test-AccountSidForm') +
  ' STATUS_CALLS=' + (Count-Containing $orphanBodyLines 'Get-SidAccountStatus'))
if ($idxFloor -lt 0) { Note-Fail 'orphan-leg-has-no-empty-dacl-floor' }
if ($idxFloor -ge 0 -and $idxSet -ge 0 -and $idxFloor -gt $idxSet) {
  Note-Fail 'orphan-floor-runs-after-the-write'
}
# The floor has to abort the statement it guards. The later "nothing changed" return uses the
# same wording, so the stop is looked for inside the guard block only: between the guard line
# and the first line closing that block.
$floorBlockEnd = -1
if ($idxFloor -ge 0) {
  for ($i = $idxFloor + 1; $i -lt $orphanBodyLines.Count; $i++) {
    if ($orphanBodyLines[$i] -match '^  \}') { $floorBlockEnd = $i; break }
  }
}
$floorStops = 0
if ($floorBlockEnd -gt $idxFloor) {
  $floorStops = Count-Containing @($orphanBodyLines[$idxFloor..$floorBlockEnd]) 'return $reported'
}
Write-Host ('ORPHAN_FLOOR_BLOCK_END=' + $floorBlockEnd + ' ORPHAN_FLOOR_STOPS=' + $floorStops)
if ($floorStops -eq 0) {
  Note-Fail 'orphan-floor-does-not-stop-the-write'
}
if ((Count-Containing $orphanBodyLines 'Test-OrphanWriteRight') -lt 2) {
  Note-Fail 'orphan-leg-bypasses-write-predicate'
}
if ((Count-Containing $orphanBodyLines 'Test-AccountSidForm') -lt 2) {
  Note-Fail 'orphan-leg-bypasses-account-form'
}
if ((Count-Containing $orphanBodyLines 'Get-SidAccountStatus') -lt 2) {
  Note-Fail 'orphan-leg-bypasses-account-status'
}
if (@($orphanBodyLines | Where-Object { $_.Contains('0x') }).Count -ne 0) {
  Note-Fail 'orphan-leg-reintroduces-hand-copied-bits'
}

# The write mask itself, read from the product's own function text. It has to keep the named
# Write composite (the shape that makes attribute writes explicit), keep both generic write
# bits, avoid the stale hand-copied granular table, and never compose with a .NET Framework
# member name that Windows PowerShell 5.1 resolves to 0.
$writeMaskLines = @(($funcText['Test-OrphanWriteRight'] -split "`r?`n"))
Write-Host ('WRITE_MASK_LINES=' + $writeMaskLines.Count)
if ($writeMaskLines.Count -lt 3) { Note-Fail 'write-mask-body-not-extractable' }
if ((Count-Containing $writeMaskLines 'FileSystemRights]::Write') -eq 0) {
  Note-Fail 'write-mask-drops-the-named-write-composite'
}
if ((Count-Containing $writeMaskLines '0x8 -bor 0x20') -ne 0) {
  Note-Fail 'write-mask-reintroduces-hand-copied-attribute-bits'
}
if ((Count-Containing $writeMaskLines '0x10000000') -eq 0) {
  Note-Fail 'write-mask-drops-generic-all'
}
if ((Count-Containing $writeMaskLines '0x40000000') -eq 0) {
  Note-Fail 'write-mask-drops-generic-write'
}
$namedZero = 0
foreach ($name in @('Write', 'Modify', 'FullControl', 'WriteExtendedAttributes', 'WriteAttributes',
                    'WriteData', 'AppendData')) {
  $namedVal = [Int64]([Security.AccessControl.FileSystemRights]::$name)
  if ($namedVal -eq 0) { Write-Host ('NAMED_ZERO name=' + $name); $namedZero += 1 }
}
Write-Host ('NAMED_NONZERO_CASES=7 OK=' + (7 - $namedZero))
if ($namedZero -ne 0) { Note-Fail 'named-enum-member-casts-to-zero' }
$absentUsed = 0
foreach ($name in @('GenericWrite', 'GenericAll', 'GenericRead', 'ChangeControl')) {
  $pattern = 'FileSystemRights]::' + $name
  if (@($writeMaskLines | Where-Object { $_.Contains($pattern) }).Count -ne 0) {
    Write-Host ('ABSENT_NAMED_USED name=' + $name)
    $absentUsed += 1
  }
}
if ($absentUsed -ne 0) { Note-Fail 'write-mask-uses-a-net-absent-enum-name' }
if ((Count-Containing $lines 'Get-SidResolveFailure') -ne 0) {
  Note-Fail 'single-sentinel-resolver-still-present'
}
if ((Count-Containing $lines 'writeBits') -ne 0) {
  Note-Fail 'stale-write-bit-table-still-present'
}
if ((Count-Containing $orphanBodyLines 'form_skipped=') -eq 0) {
  Note-Fail 'orphan-leg-drops-form-skip-count'
}
if ((Count-Containing $orphanBodyLines 'residual_nonaccount=') -eq 0) {
  Note-Fail 'orphan-verify-drops-nonaccount-count'
}

if ($failures.Count -eq 0) { Write-Host 'VERDICT PASS'; exit 0 }
Write-Host ('VERDICT FAIL count=' + $failures.Count)
exit 1
