# Unit tests for platform/windows/relayup-helper-profile.ps1.
#
# Runs without administrator rights and without touching real user profiles:
# every case uses a temporary directory as the fake C:\Users root. The script is
# registered with CTest on Windows; it can also be run directly:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/test_windows_helper_profile.ps1

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot (Join-Path 'platform' (Join-Path 'windows' 'relayup-helper-profile.ps1'))
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
  throw "missing profile module: $modulePath"
}
. $modulePath

$script:failures = 0
$script:assertions = 0

function Assert-True {
  param([bool]$Condition, [string]$Message)
  $script:assertions++
  if ($Condition) {
    Write-Host "ok - $Message"
  } else {
    $script:failures++
    Write-Host "FAIL - $Message"
  }
}

function New-TestRoot {
  $root = Join-Path $env:TEMP ('relayup-profile-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $root | Out-Null
  return $root
}

function New-ProfileDir {
  param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][datetime]$LastWriteUtc
  )
  $path = Join-Path $Root $Name
  New-Item -ItemType Directory -Force -Path $path | Out-Null
  (Get-Item -LiteralPath $path -Force).LastWriteTimeUtc = $LastWriteUtc
  return $path
}

$computerName = 'TESTHOST'
$account = 'relayup-helper'
$baseTime = [datetime]::UtcNow

# ---------------------------------------------------------------- candidates

$root = New-TestRoot
try {
  $paths = @{}
  $paths['base'] = New-ProfileDir -Root $root -Name $account -LastWriteUtc $baseTime.AddMinutes(-300)
  $paths['hostOnly'] = New-ProfileDir -Root $root -Name "$account.$computerName" `
    -LastWriteUtc $baseTime.AddMinutes(-250)
  for ($i = 0; $i -le 7; $i++) {
    $name = '{0}.{1}.{2:D3}' -f $account, $computerName, $i
    # Higher suffix number is newer.
    $paths["$i"] = New-ProfileDir -Root $root -Name $name -LastWriteUtc $baseTime.AddMinutes(-100 + $i * 5)
  }
  $unrelated = New-ProfileDir -Root $root -Name "other.$computerName.000" -LastWriteUtc $baseTime
  $similar = New-ProfileDir -Root $root -Name 'relayup-helper2' -LastWriteUtc $baseTime

  $candidates = @(Get-RelayupHelperProfileCandidates -UsersRoot $root -Account $account `
      -ComputerName $computerName)
  Assert-True ($candidates.Count -eq 10) "candidate count is 10 (base + host + 8 numbered)"
  Assert-True (-not ($candidates | Where-Object { $_.Path -eq $unrelated })) `
    'unrelated directory is ignored'
  Assert-True (-not ($candidates | Where-Object { $_.Path -eq $similar })) `
    'similarly named directory is ignored'

  $baseCandidates = @(Get-RelayupHelperProfileCandidates -UsersRoot $root -Account $account `
      -ComputerName $computerName -ActiveProfilePath $paths['base'])
  # Compare by directory name: CI temp paths may use a differently cased or
  # 8.3 form, which would make a raw Path string comparison unreliable.
  $marked = @($baseCandidates | Where-Object { $_.IsActive })
  Assert-True ($marked.Count -eq 1 -and $marked[0].Name -eq $account) `
    ("active profile is marked (marked: {0}; base: {1})" -f `
      (($marked | ForEach-Object { $_.Path }) -join ','), $paths['base'])

  # ------------------------------------------------------------- retention plan

  $plan = Get-RelayupHelperProfileRetentionPlan -Candidates $candidates -Keep 3
  $keep = @($plan | Where-Object { $_.Action -eq 'Keep' } | ForEach-Object { $_.Name })
  $remove = @($plan | Where-Object { $_.Action -eq 'Remove' } | ForEach-Object { $_.Name })
  Assert-True ($keep.Count -eq 3) 'keep 3 newest without active profile'
  Assert-True ($keep -contains "$account.$computerName.007" -and
    $keep -contains "$account.$computerName.006" -and
    $keep -contains "$account.$computerName.005") 'kept the three newest numbered profiles'
  Assert-True ($remove.Count -eq 7) 'remaining 7 candidates are removable'

  $activePlan = Get-RelayupHelperProfileRetentionPlan -Candidates $baseCandidates -Keep 3
  $activeKeep = @($activePlan | Where-Object { $_.Action -eq 'Keep' })
  Assert-True ($activeKeep.Count -eq 3) 'active profile occupies one of the keep slots'
  Assert-True (@($activeKeep | Where-Object { $_.Name -eq $account }).Count -eq 1) `
    'oldest active profile is never removed'
  Assert-True (-not ($activePlan | Where-Object { $_.Name -eq "$account.$computerName.007" -and $_.Action -eq 'Remove' })) `
    'newest non-active profile still kept when active is old'

  $zeroPlan = Get-RelayupHelperProfileRetentionPlan -Candidates $baseCandidates -Keep 0
  $zeroKeep = @($zeroPlan | Where-Object { $_.Action -eq 'Keep' })
  Assert-True ($zeroKeep.Count -eq 1 -and $zeroKeep[0].Name -eq $account) `
    'Keep=0 still protects the active profile'

  # --------------------------------------------------------------- removal

  $logPath = Join-Path $root 'install.log'
  $result = Remove-RelayupHelperProfiles -UsersRoot $root -Account $account `
    -ComputerName $computerName -Keep 2 -ActiveProfilePath '' `
    -LoadedProfilePaths @($paths['5']) -LogPath $logPath
  Assert-True ($result.Removed.Count -eq 7) 'seven profiles removed with Keep=2'
  Assert-True ($result.Skipped.Count -eq 1 -and $result.Skipped[0].Reason -eq 'loaded') `
    'loaded profile is skipped'
  Assert-True (Test-Path -LiteralPath $paths['5']) 'loaded profile directory still exists'
  Assert-True (-not (Test-Path -LiteralPath $paths['4'])) 'stale profile directory was removed'
  Assert-True (Test-Path -LiteralPath $unrelated) 'unrelated directory survives cleanup'
  Assert-True (Test-Path -LiteralPath $similar) 'similarly named directory survives cleanup'
  Assert-True (Test-Path -LiteralPath $paths['7']) 'newest profile is kept'
  Assert-True (Test-Path -LiteralPath $paths['6']) 'second newest profile is kept'
  Assert-True (Test-Path -LiteralPath $logPath) 'cleanup writes a log file'
  Assert-True ((Get-Content -LiteralPath $logPath -Raw) -match 'removed legacy helper profile') `
    'log records removals'

  $empty = Remove-RelayupHelperProfiles -UsersRoot (Join-Path $root 'missing') -Account $account `
    -ComputerName $computerName -Keep 3 -LoadedProfilePaths @()
  Assert-True ($empty.Removed.Count -eq 0 -and $empty.Failed.Count -eq 0) `
    'missing users root is a no-op'
}
finally {
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

# ------------------------------------------------------------- missing module

Assert-True ($null -ne (Get-Command Get-RelayupHelperProfileCandidates -ErrorAction SilentlyContinue)) `
  'module exposes candidate enumeration'

Write-Host ("{0} assertions, {1} failure(s)" -f $script:assertions, $script:failures)
if ($script:failures -gt 0) {
  throw "$script:failures assertion(s) failed"
}
