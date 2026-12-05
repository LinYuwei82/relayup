# Read-only forensic probe for issue #16.
#
# Purpose: decide whether install-helper.ps1's stale-work-file downgrade
# (takeown /a /r + icacls /reset /T /C) actually fails on relayup-helper.log
# left behind by a previous, now-deleted service account, and whether that file
# is still writable by the account that is registered today.
#
# This script must not repair anything: no takeown, no icacls, no Set-Acl, no
# removal. The only writes are the evidence file under the private evidence
# directory. -ProbeWrite additionally opens the existing log for write access
# without writing bytes (FileMode Open never creates); it is off by default.
#
# Keep this file ASCII-only: Windows PowerShell 5.1 loads a BOM-less file with
# the system ANSI codepage, so any non-ASCII byte can shift quote parsing.

param(
    [string]$EvidenceDir = "",
    [string]$Label = "baseline",
    [switch]$ProbeWrite
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$script:Lines = New-Object System.Collections.ArrayList

function Add-Line([string]$Text)
{
    [void]$script:Lines.Add($Text)
    Write-Host $Text
}

function Get-OwnerName($Acl)
{
    try { return $Acl.Owner } catch { return "<owner-unreadable>" }
}

function Resolve-SidName([string]$Sid)
{
    try {
        $id = New-Object System.Security.Principal.SecurityIdentifier($Sid)
        return $id.Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        return "<sid-unresolvable>"
    }
}

if ($EvidenceDir -eq "") {
    $EvidenceDir = Join-Path $env:USERPROFILE "relayup-evidence\win-p11-stalelog"
}
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null

$stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
Add-Line "probe start=$stamp label=$Label host=$env:COMPUTERNAME user=$env:USERNAME"
Add-Line "probe elevated=$(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
Add-Line "probe pid-session=$((Get-Process -Id $PID).SessionId)"

# Roots that a previous install round may have left behind.
$roots = @(
    (Join-Path $env:ProgramData "relayup"),
    (Join-Path $env:ProgramData "relayup-profile"),
    (Join-Path $env:ProgramFiles "relayup")
)
foreach ($root in $roots) {
    Add-Line "root path=$root exists=$(Test-Path -LiteralPath $root)"
}

# SIDs that legitimately own a helper log today.
$trusted = New-Object System.Collections.ArrayList
foreach ($wellKnown in @("S-1-5-18", "S-1-5-32-544")) {
    [void]$trusted.Add($wellKnown)
    Add-Line "trusted sid=$wellKnown name=$(Resolve-SidName $wellKnown)"
}

$services = @(Get-Service -Name "relayup*" -EA SilentlyContinue)
Add-Line "service count=$($services.Count)"
foreach ($svc in $services) {
    $svcName = $svc.Name
    Add-Line "service name=$svcName status=$($svc.Status) startmode=$($svc.StartType)"
    $wmi = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -EA SilentlyContinue)
    if ($wmi.Count -eq 0) {
        Add-Line "service name=$svcName wmi=<absent>"
        continue
    }
    Add-Line "service name=$svcName startname=$($wmi[0].StartName) pathname=$($wmi[0].PathName)"
}

$accounts = @(Get-LocalUser -EA SilentlyContinue | Where-Object { $_.Name -like "relayup*" })
Add-Line "account count=$($accounts.Count)"
foreach ($acct in $accounts) {
    $acctSid = $acct.SID.ToString()
    [void]$trusted.Add($acctSid)
    Add-Line "account name=$($acct.Name) sid=$acctSid enabled=$($acct.Enabled)"
}

# A helper service that was removed without -RemoveAccount leaves the account
# and its profile behind, so enumerate ProfileList entries that no longer map.
foreach ($profileKey in @(Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -EA SilentlyContinue)) {
    $sidText = $profileKey.PSChildName
    if ($sidText -notmatch "^S-1-5-21-") { continue }
    $name = Resolve-SidName $sidText
    if ($name -notlike "*relayup*") { continue }
    $path = (Get-ItemProperty -Path $profileKey.PSPath -Name ProfileImagePath -EA SilentlyContinue).ProfileImagePath
    Add-Line "profilelist sid=$sidText name=$name path=$path exists=$(Test-Path -LiteralPath $path)"
}

Add-Line "probe-write=$ProbeWrite (opens existing files for write access, never creates, never writes bytes)"

$targets = New-Object System.Collections.ArrayList
foreach ($root in $roots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -EA SilentlyContinue)) {
        if ($file.Name -eq "relayup-helper.log") { [void]$targets.Add($file.FullName) }
    }
}
Add-Line "log count=$($targets.Count)"
if ($targets.Count -eq 0) {
    Add-Line "NOTE no relayup-helper.log under the enumerated roots: the observation site is gone."
    Add-Line "NOTE a clean scan is not a passing test; rerun after the install round described in issue #16."
}

$orphanTotal = 0
$deniedTotal = 0
foreach ($path in $targets) {
    Add-Line "log path=$path"
    $item = Get-Item -LiteralPath $path -Force -EA SilentlyContinue
    if ($null -eq $item) {
        Add-Line "log path=$path stat=<unreadable>"
        continue
    }
    Add-Line ("log path=$path bytes={0} mtime={1} ctime={2}" -f $item.Length,
        $item.LastWriteTime.ToString("s"), $item.CreationTime.ToString("s"))

    $acl = $null
    try {
        $acl = Get-Acl -LiteralPath $path -EA Stop
    } catch {
        # READ_CONTROL was refused. That is itself a finding, not a tooling gap.
        Add-Line "log path=$path acl=<read-denied> detail=$($_.Exception.Message)"
        $deniedTotal = $deniedTotal + 1
        continue
    }
    Add-Line "log path=$path owner=$(Get-OwnerName $acl) protected=$($acl.AreAccessRulesProtected)"

    $explicitSids = New-Object System.Collections.ArrayList
    foreach ($ace in $acl.Access) {
        $sidText = ""
        try { $sidText = $ace.SecurityIdentifier.ToString() } catch { $sidText = "<no-sid>" }
        $tag = "inherit"
        if (-not $ace.IsInherited) { $tag = "explicit"; [void]$explicitSids.Add($sidText) }
        Add-Line ("log path=$path ace=$tag sid=$sidText who={0} type={1} rights={2}" -f `
            $ace.IdentityReference.Value, $ace.AccessControlType, $ace.FileSystemRights)
    }

    foreach ($sidText in $explicitSids) {
        if ($trusted.Contains($sidText)) { continue }
        $resolved = Resolve-SidName $sidText
        if ($resolved -eq "<sid-unresolvable>") {
            Add-Line "log path=$path orphan-ace=sid-unresolvable sid=$sidText"
            $orphanTotal = $orphanTotal + 1
            continue
        }
        $stillLocal = $false
        try {
            $lookup = New-Object System.Security.Principal.SecurityIdentifier($sidText)
            $account = @(Get-LocalUser -EA SilentlyContinue | Where-Object { $_.SID.ToString() -eq $lookup.ToString() })
            if ($account.Count -gt 0) { $stillLocal = $true }
        } catch {
            Add-Line "log path=$path orphan-check-error=$($_.Exception.Message)"
        }
        if (-not $stillLocal) {
            Add-Line "log path=$path orphan-ace=no-such-account sid=$sidText name=$resolved"
            $orphanTotal = $orphanTotal + 1
        } else {
            Add-Line "log path=$path ace-current-account sid=$sidText name=$resolved"
        }
    }

    if ($ProbeWrite) {
        $handle = $null
        try {
            $handle = [System.IO.File]::Open($path, "Open", "Write", "None")
            Add-Line "log path=$path open-write=OK"
        } catch {
            Add-Line "log path=$path open-write=DENIED detail=$($_.Exception.Message)"
        } finally {
            if ($null -ne $handle) { $handle.Dispose() }
        }
    }
}

$outFile = Join-Path $EvidenceDir ("probe-$stamp-$Label.txt")
Set-Content -LiteralPath $outFile -Value $script:Lines -Encoding ASCII
Add-Line "evidence file=$outFile lines=$($script:Lines.Count)"
Add-Line "STALELOG_PROBE_RAN logs=$($targets.Count) orphan-ace=$orphanTotal acl-denied=$deniedTotal write=$ProbeWrite"
