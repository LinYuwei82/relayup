# Real cross-volume E2E for Windows.
#
# Layout:
#   install root / transaction root : C:\... (system volume)
#   feed payload / work / staging    : V:\... (a VHD-backed second volume)
#
# Cases:
#   commit      normal check -> stage -> apply -> health -> commit
#   rollback    health handshake fails (early exit) -> rollback
#   materialize forced rename failure after materialization -> rollback,
#               transaction "new" is kept so the cross-volume copy can be
#               inspected after the run
#
# Evidence (journals, logs, hashes, sizes, mtimes, volume identity) is written
# under <Root>\evidence. This script is self-contained: it creates and mounts
# the VHD when the requested drive letter is free.
#
# Requires an elevated PowerShell. Run:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/e2e/run_windows_cross_volume.ps1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$Root = 'C:\relayup-verify-2026-12-03\cross',
  [string]$VhdPath = 'C:\relayup-verify-2026-12-03\vhd\second.vhdx',
  [ValidatePattern('^[A-Za-z]$')][string]$VolumeLetter = 'V',
  [int]$VhdSizeGB = 4,
  [int]$TimeoutSeconds = 90,
  [switch]$KeepMounted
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
# BUILTIN\Users is a well-known SID, identical on every host (same idiom as the service-pipe
# script); the read/execute sets below are compared as SIDs, never as display names.
$usersSid = 'S-1-5-32-545'
$logPath = Join-Path $evidence 'run.log'

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Message
  Write-Host $line
  Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

function Get-Sha256([string]$Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Identities holding read+execute on a path, as SID strings (docs/win-transaction-file-acl.md
# I1/I3: the landed entity must keep the pre-swap read/execute face). SIDs rather than display
# names, so a localized or machine-local account name cannot silently break the comparison.
function Get-ReadExecuteSidSet([string]$Path) {
  $access = @()
  try { $access = @((Get-Acl -LiteralPath $Path -ErrorAction Stop).Access) } catch { return @() }
  $sids = New-Object System.Collections.Generic.List[string]
  foreach ($entry in $access) {
    if ($entry.AccessControlType.ToString() -ne 'Allow') { continue }
    $rights = [int]$entry.FileSystemRights
    # FILE_LIST_DIRECTORY(0x1) or GENERIC_READ (sign bit set on Int32), plus FILE_TRAVERSE(0x20).
    $canRead = (($rights -band 0x1) -ne 0) -or ($rights -lt 0)
    $canExecute = ($rights -band 0x20) -ne 0
    if (-not ($canRead -and $canExecute)) { continue }
    try {
      $sid = $entry.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
      $sids.Add($sid)
    } catch { }
  }
  return @($sids | Sort-Object -Unique)
}

function Get-FileRecord([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    return [pscustomobject]@{ Path = $Path; Exists = $false }
  }
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer) {
    return [pscustomobject]@{
      Path           = $Path
      Exists         = $true
      IsDirectory    = $true
      LastWriteUtc   = $item.LastWriteTimeUtc.ToString('o')
    }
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

# updater-tree-v1: "updater-tree-v1\n" then, for each file sorted by relative
# UTF-8 bytes, "<relative>\0<sha256-hex>\n". The test payload uses ASCII names,
# so Ordinal sorting matches the byte order used by src/sha256.cpp.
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

function Get-VolumeIdentity([string]$Path) {
  $root = [IO.Path]::GetPathRoot($Path)
  $letter = $root.TrimEnd('\', ':')
  $volume = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
  $partition = $null
  if ($null -ne $volume) {
    $partition = Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue | Select-Object -First 1
  }
  return [pscustomobject]@{
    Path          = $Path
    Root          = $root
    DriveLetter   = $letter
    FileSystem    = if ($volume) { $volume.FileSystem } else { '' }
    Label         = if ($volume) { $volume.FileSystemLabel } else { '' }
    DiskNumber    = if ($partition) { $partition.DiskNumber } else { $null }
    PartitionNo   = if ($partition) { $partition.PartitionNumber } else { $null }
    Size          = if ($volume) { $volume.Size } else { $null }
  }
}

function Invoke-Tool([string]$Exe, [string[]]$Arguments, [string]$LogFile) {
  $out = & $Exe @Arguments 2>&1
  $code = $LASTEXITCODE
  if ($LogFile) { $out | Set-Content -LiteralPath $LogFile -Encoding UTF8 }
  return $code
}

function New-SignedFeed([string]$CaseDir) {
  $payload = Join-Path $CaseDir 'feed\payload'
  $feed = Join-Path $CaseDir 'feed'
  $digest = Get-TreeSha256 $payload
  # v3：先写未签名 payload，再 seal 成统一信封 manifest.json（无 detached manifest.sig）。
  $payloadManifest = '{"version":"2.0.0","build":2,"artifact":{"url":"payload","size":0,"sha256":"' + $digest + '"}}'
  $payloadPath = Join-Path $feed 'manifest.payload.json'
  $manifestPath = Join-Path $feed 'manifest.json'
  $utf8 = New-Object Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($payloadPath, $payloadManifest, $utf8)
  $sealCode = Invoke-Tool $signer @(
    'seal', '--key', (Join-Path $Root 'signing-key.secret'),
    '--input', $payloadPath, '--output', $manifestPath
  ) (Join-Path $evidence 'seal.log')
  if ($sealCode -ne 0) { throw "seal failed ($sealCode)" }
  return $digest
}

function Find-Journal([string]$CaseDir) {
  $appRoot = Join-Path $CaseDir 'app'
  if (-not (Test-Path -LiteralPath $appRoot)) { return $null }
  $journals = @(Get-ChildItem -LiteralPath $appRoot -Directory -Filter '.relayup-demo-*' -Force `
      -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'journal\journal.json' } |
    Where-Object { Test-Path -LiteralPath $_ })
  if ($journals.Count -eq 0) { return $null }
  return ($journals | Sort-Object { (Get-Item $_).LastWriteTimeUtc } -Descending | Select-Object -First 1)
}

function Copy-Evidence([string]$CaseDir, [string]$Name, [string]$Text) {
  $dir = Join-Path $evidence $Name
  New-Item -ItemType Directory -Force $dir | Out-Null
  Add-Content -LiteralPath (Join-Path $dir 'observations.txt') -Value $Text -Encoding UTF8
  return $dir
}

function Invoke-Case {
  param(
    [string]$Name,
    [string]$FakeMode = 'ready',
    [string]$FailPoint = '',
    [string]$Expect = 'committed'
  )

  Write-Log "case=$Name start (fake=$FakeMode fail_point=$FailPoint expect=$Expect)"
  $caseDir = Join-Path $Root "cases\$Name"
  if (Test-Path -LiteralPath $caseDir) { Remove-Item -LiteralPath $caseDir -Recurse -Force }
  $appRoot = Join-Path $caseDir 'app'
  $install = Join-Path $appRoot 'install'
  New-Item -ItemType Directory -Force $appRoot, $install | Out-Null

  $payload = Join-Path $caseDir 'feed\payload'
  New-Item -ItemType Directory -Force $payload | Out-Null
  Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $install 'MyApp.exe')
  Set-Content -LiteralPath (Join-Path $install 'old.txt') -Value 'old' -NoNewline
  # Pre-swap access face, captured before any product code touches this tree. This install
  # root is an inherited-only DACL (no explicit ACE at all), which is exactly the shape the
  # transaction staging has to survive without failing closed.
  $aclEvidence = Join-Path $evidence $Name
  New-Item -ItemType Directory -Force $aclEvidence | Out-Null
  & icacls.exe $install 2>&1 | Set-Content -LiteralPath (Join-Path $aclEvidence 'install-acl-before.txt') -Encoding UTF8
  & icacls.exe (Join-Path $install 'MyApp.exe') 2>&1 |
    Set-Content -LiteralPath (Join-Path $aclEvidence 'install-exe-acl-before.txt') -Encoding UTF8
  $rxBeforeRoot = @(Get-ReadExecuteSidSet $install)
  $rxBeforeApp = @(Get-ReadExecuteSidSet (Join-Path $install 'MyApp.exe'))
  Copy-Item -LiteralPath $fakeWorker -Destination (Join-Path $payload 'MyApp.exe')
  Set-Content -LiteralPath (Join-Path $payload 'new.txt') -Value 'new' -NoNewline
  # A larger blob widens the materialization window so the ready state can be
  # captured while it is still on the destination volume.
  $blob = Join-Path $payload 'blob.bin'
  $bytes = New-Object byte[] (16 * 1024 * 1024)
  (New-Object Random 12600).NextBytes($bytes)
  [IO.File]::WriteAllBytes($blob, $bytes)

  $artifactSha = New-SignedFeed $caseDir
  $oldAppSha = Get-Sha256 (Join-Path $install 'MyApp.exe')
  $newAppSha = Get-Sha256 (Join-Path $payload 'MyApp.exe')

  $work = "$VolumeLetter`:\relayup-verify\cross\$Name\work"
  New-Item -ItemType Directory -Force $work | Out-Null

  $env:RELAYUP_FAKE_MODE = $FakeMode
  if ($FailPoint) { $env:RELAYUP_TEST_FAIL_POINT = $FailPoint } else { Remove-Item Env:RELAYUP_TEST_FAIL_POINT -ErrorAction SilentlyContinue }

  $demoOut = Join-Path $evidence "$Name-demo.out.log"
  $demoErr = Join-Path $evidence "$Name-demo.err.log"
  $demoArgs = @(
    '--source', (Join-Path $caseDir 'feed'),
    '--install', $install,
    '--work', $work,
    '--updater', $updater,
    '--relaunch', 'MyApp.exe',
    '--current-version', '1.0.0',
    '--current-build', '1',
    '--public-key', $script:publicKey,
    '--apply'
  )
  $proc = Start-Process -FilePath $demo -ArgumentList $demoArgs -PassThru -NoNewWindow `
    -RedirectStandardOutput $demoOut -RedirectStandardError $demoErr

  $states = New-Object System.Collections.Generic.List[string]
  $snapshots = @{}
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  $terminal = $false
  $lastState = ''
  while ((Get-Date) -lt $deadline) {
    $journal = Find-Journal $caseDir
    if ($journal) {
      try {
        $text = Get-Content -LiteralPath $journal -Raw
        $obj = $text | ConvertFrom-Json
        if ($obj.state -ne $lastState) {
          $lastState = $obj.state
          $states.Add($obj.state)
          $seq = $states.Count
          $dir = Copy-Evidence $caseDir $Name ("{0} state={1} revision={2} recovery_count={3}" -f (Get-Date).ToString('HH:mm:ss.fff'), $obj.state, $obj.revision, $obj.recovery_count)
          Copy-Item -LiteralPath $journal -Destination (Join-Path $dir ("journal-{0:D2}-{1}.json" -f $seq, $obj.state)) -Force -ErrorAction SilentlyContinue
          if ($obj.state -eq 'ready' -or $obj.state -eq 'applying') {
            $transactionRoot = Split-Path -Parent (Split-Path -Parent $journal)
            $newPath = Join-Path $transactionRoot 'new'
            $snapshots[$obj.state] = [pscustomobject]@{
              TransactionRoot = Get-VolumeIdentity $transactionRoot
              NewPath         = $newPath
              NewRecords      = Get-TreeRecords $newPath
            }
          }
        }
        if ($obj.state -eq 'committed' -or $obj.state -eq 'rolled_back') {
          $terminal = $true
          break
        }
      }
      catch {
        # A journal write may be in flight; retry on the next tick.
      }
    }
    Start-Sleep -Milliseconds 25
  }

  if ($proc -and -not $proc.HasExited) {
    $proc.WaitForExit()
  }
  $demoCode = if ($proc) { $proc.ExitCode } else { $null }

  $journal = Find-Journal $caseDir
  $finalState = ''
  $finalJournal = $null
  if ($journal) {
    $finalJournal = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
    $finalState = $finalJournal.state
  }

  $transactionRoot = $null
  if ($journal) { $transactionRoot = Split-Path -Parent (Split-Path -Parent $journal) }
  $resultDir = Join-Path $evidence $Name
  New-Item -ItemType Directory -Force $resultDir | Out-Null

  $result = [ordered]@{
    Case             = $Name
    FakeMode         = $FakeMode
    FailPoint        = $FailPoint
    Expect           = $Expect
    DemoExitCode     = $demoCode
    FinalState       = $finalState
    StatesObserved   = @($states)
    Terminal         = $terminal
    Journal          = $journal
    TransactionRoot  = $transactionRoot
    InstallRoot      = $install
    WorkRoot         = $work
    ArtifactSha256   = $artifactSha
    InstallVolume    = Get-VolumeIdentity $install
    WorkVolume       = Get-VolumeIdentity $work
    OldAppSha256     = $oldAppSha
    NewAppSha256     = $newAppSha
    InstallRecords   = Get-TreeRecords $install
    TransactionNew   = if ($transactionRoot) { Get-TreeRecords (Join-Path $transactionRoot 'new') } else { @() }
    TransactionOld   = if ($transactionRoot) { Get-TreeRecords (Join-Path $transactionRoot 'old') } else { @() }
    SnapshotStates   = @($snapshots.Keys)
    SnapshotDetail   = $snapshots
  }
  $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $resultDir 'result.json') -Encoding UTF8

  if ($journal) {
    Copy-Item -LiteralPath $journal -Destination (Join-Path $resultDir 'journal-final.json') -Force
  }
  foreach ($log in @((Join-Path $work 'relayup.log'), $demoOut, $demoErr)) {
    if (Test-Path -LiteralPath $log) {
      Copy-Item -LiteralPath $log -Destination (Join-Path $resultDir (Split-Path -Leaf $log)) -Force -ErrorAction SilentlyContinue
    }
  }

  $installNew = Test-Path -LiteralPath (Join-Path $install 'new.txt')
  $installOld = Test-Path -LiteralPath (Join-Path $install 'old.txt')
  $installAppSha = Get-Sha256 (Join-Path $install 'MyApp.exe')

  $problems = @()
  if (-not $terminal) { $problems += "did not reach a terminal state within $TimeoutSeconds s" }
  if ($finalState -ne $Expect) { $problems += "final state $finalState != $Expect" }
  if ($Expect -eq 'committed') {
    if (-not $installNew) { $problems += 'install/new.txt missing' }
    if ($installOld) { $problems += 'install/old.txt still present' }
    if ($installAppSha -ne $newAppSha) { $problems += 'installed MyApp.exe hash != payload hash' }
  }
  else {
    if (-not $installOld) { $problems += 'install/old.txt not restored' }
    if ($installNew) { $problems += 'install/new.txt left behind' }
    if ($installAppSha -ne $oldAppSha) { $problems += 'installed MyApp.exe hash != old hash' }
  }

  # Landed access face (docs/win-transaction-file-acl.md I1 + I3). This harness has no relaunch,
  # so the DACL itself is the whole assertion: the swap must not lose a read/execute grant the
  # old root had, and the staging branch must leave evidence on disk. A missing audit line means
  # the branch was never exercised, which is a failure of the run, not a pass.
  & icacls.exe $install 2>&1 | Set-Content -LiteralPath (Join-Path $resultDir 'install-acl-after.txt') -Encoding UTF8
  & icacls.exe (Join-Path $install 'MyApp.exe') 2>&1 |
    Set-Content -LiteralPath (Join-Path $resultDir 'install-exe-acl-after.txt') -Encoding UTF8
  $aclAuditText = ''
  foreach ($log in @((Join-Path $work 'relayup.log'), $demoErr)) {
    if (Test-Path -LiteralPath $log) {
      $aclAuditText += @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue) -join "`n"
    }
  }
  if ($aclAuditText -notmatch 'transaction acl staged:') {
    $problems += 'no "transaction acl staged:" audit line (staging branch not exercised)'
  }
  if ($aclAuditText -match 'transaction acl staged: .*failed=1') {
    $problems += 'transaction acl staging reported failed=1'
  }
  $rxAfterRoot = @(Get-ReadExecuteSidSet $install)
  $rxAfterApp = @(Get-ReadExecuteSidSet (Join-Path $install 'MyApp.exe'))
  # An empty pre-snapshot proves nothing: Get-ReadExecuteSidSet returns an empty set when
  # Get-Acl fails, so without this guard both lost* comparisons and the Users clause below
  # would pass vacuously. Under this harness the install root always carries at least
  # SYSTEM/Administrators read+execute (inherited from the temp ancestor), so empty means
  # the probe failed, not that the face is genuinely bare.
  if ($rxBeforeRoot.Count -eq 0) {
    $problems += 'install root read/execute set empty before swap (Get-Acl probe failed?)'
  }
  if ($rxBeforeApp.Count -eq 0) {
    $problems += 'installed MyApp.exe read/execute set empty before swap (Get-Acl probe failed?)'
  }
  $lostRoot = @($rxBeforeRoot | Where-Object { $rxAfterRoot -notcontains $_ })
  $lostApp = @($rxBeforeApp | Where-Object { $rxAfterApp -notcontains $_ })
  if ($lostRoot.Count -gt 0) {
    $problems += "install root lost read/execute for: $($lostRoot -join ',')"
  }
  if ($lostApp.Count -gt 0) {
    $problems += "installed MyApp.exe lost read/execute for: $($lostApp -join ',')"
  }
  if ($Expect -eq 'committed' -and $rxBeforeRoot -contains $usersSid -and
      $rxAfterRoot -notcontains $usersSid) {
    $problems += "committed tree no longer grants $usersSid read/execute"
  }

  if ($Name -eq 'materialize') {
    # The forced rename failure happens after materialization, so "new" must
    # still be present on C: with the complete payload.
    $newPath = Join-Path $transactionRoot 'new'
    $newRecords = Get-TreeRecords $newPath
    if ($newRecords.Count -lt 3) { $problems += "'new' materialized tree incomplete" }
    if (-not (Test-Path -LiteralPath $newPath)) { $problems += "transaction new missing on install volume" }
  }

  if ($problems.Count -eq 0) {
    Write-Log "case=$Name PASS (final=$finalState states=$($states -join '>'))"
    return $true
  }
  Write-Log "case=$Name FAIL: $($problems -join '; ') (final=$finalState states=$($states -join '>'))"
  $problems | Set-Content -LiteralPath (Join-Path $resultDir 'FAILED.txt') -Encoding UTF8
  return $false
}

$mountedHere = $false
$driveRoot = "$VolumeLetter`:\"
try {
  if (-not (Test-Path -LiteralPath $driveRoot)) {
    Write-Log "volume $driveRoot is absent; creating/mounting VHD $VhdPath"
    New-Item -ItemType Directory -Force (Split-Path -Parent $VhdPath) | Out-Null
    if (-not (Test-Path -LiteralPath $VhdPath)) {
      New-VHD -Path $VhdPath -SizeBytes ([int64]$VhdSizeGB * 1GB) -Dynamic | Out-Null
    }
    $image = Mount-DiskImage -ImagePath $VhdPath -PassThru
    $disk = $image | Get-Disk
    if ($disk.PartitionStyle -eq 'RAW') {
      Initialize-Disk -Number $disk.Number -PartitionStyle GPT -Confirm:$false | Out-Null
    }
    $partition = Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue |
      Where-Object { $_.Type -eq 'Basic' } | Select-Object -First 1
    if ($null -eq $partition) {
      $partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $VolumeLetter
      Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'relayup-verify' -Confirm:$false | Out-Null
    }
    elseif ($partition.DriveLetter -ne [char]$VolumeLetter) {
      $partition | Set-Partition -NewDriveLetter $VolumeLetter.ToUpperInvariant()
    }
    $volume = Get-Volume -DriveLetter $VolumeLetter
    if ($null -eq $volume -or $volume.FileSystem -ne 'NTFS') {
      Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'relayup-verify' -Confirm:$false | Out-Null
    }
    $mountedHere = $true
    Write-Log "VHD mounted at $driveRoot"
  }

  $volumeInfo = Get-Volume -DriveLetter $VolumeLetter
  Write-Log ("second volume: letter={0} fs={1} label={2} size={3} free={4} vhd={5}" -f `
      $VolumeLetter, $volumeInfo.FileSystem, $volumeInfo.FileSystemLabel,
      $volumeInfo.Size, $volumeInfo.SizeRemaining, $VhdPath)
  Write-Log ("system volume: {0}" -f (Get-Volume -DriveLetter C | Select-Object -ExpandProperty FileSystemLabel))
  Get-Disk | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence 'disks.json') -Encoding UTF8
  Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, DriveType, Size, SizeRemaining |
    ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $evidence 'volumes-before.json') -Encoding UTF8

  $keygen = & $signer keygen --id ci --out (Join-Path $Root 'signing-key')
  $keyline = @($keygen | Where-Object { $_ -like 'public_key=*' })[0]
  if (-not $keyline) { throw 'keygen did not print public_key' }
  $script:publicKey = $keyline -replace '^public_key=', ''
  Write-Log "public key: $script:publicKey"

  $okCommit = Invoke-Case -Name 'commit' -FakeMode 'ready' -Expect 'committed'
  $okRollback = Invoke-Case -Name 'rollback' -FakeMode 'early-exit' -Expect 'rolled_back'
  $okMaterialize = Invoke-Case -Name 'materialize' -FailPoint 'rename' -Expect 'rolled_back'

  $summary = [ordered]@{
    Commit      = $okCommit
    Rollback    = $okRollback
    Materialize = $okMaterialize
    VolumeLetter = $VolumeLetter
    VhdPath     = $VhdPath
  }
  $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $evidence 'summary.json') -Encoding UTF8
  if (-not ($okCommit -and $okRollback -and $okMaterialize)) { throw 'one or more cross-volume cases failed' }
  Write-Log 'CROSS_VOLUME_OK'
}
finally {
  Remove-Item Env:RELAYUP_FAKE_MODE -ErrorAction SilentlyContinue
  Remove-Item Env:RELAYUP_TEST_FAIL_POINT -ErrorAction SilentlyContinue
  if ($mountedHere -and -not $KeepMounted) {
    Write-Log "dismounting $VhdPath"
    Dismount-DiskImage -ImagePath $VhdPath -ErrorAction SilentlyContinue | Out-Null
  }
}
