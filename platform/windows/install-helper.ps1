#Requires -RunAsAdministrator
<#
  Install the Windows relayup helper.

  Service-first (default):
    - a dedicated local low-privilege account owns the helper service;
    - the account gets write access only to InstallRoot and WorkRoot;
    - the helper named pipe DACL allows only Administrators and ClientAccount;
    - SCM restarts the helper on failure.

  Task mode (-Mode Task) is a fallback for environments without service control:
    - a startup scheduled task runs the same helper under the same low-priv account;
    - it is intentionally less complete (no SCM failure actions).

  Helper self-update is done by re-running this script: it stops the service,
  replaces the binaries/config, and starts it again. The helper never replaces
  its own running image.

  Account/profile lifecycle:
    - the local account (default relayup-helper) is created once and reused by
      name on every later run; the script never deletes it;
    - the account SID keeps its existing ProfileList registration, or gets the
      fixed %ProgramData%\relayup-profile path on first install. Re-running the
      installer therefore reuses one profile directory instead of allocating
      C:\Users\relayup-helper.<host>.NNN;
    - after the install commits (service Running + pipe check), legacy profile
      directories from older installers are pruned to the newest
      -KeepLegacyProfiles (default 3). Loaded, locked, or reparse-point
      directories are skipped; cleanup failures are written to
      %ProgramData%\relayup\install.log and never block the install.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Helper,
  [Parameter(Mandatory = $true)][string]$Boot,
  [Parameter(Mandatory = $true)][string]$Product,
  [Parameter(Mandatory = $true)][string]$InstallRoot,
  [Parameter(Mandatory = $true)][string]$RelaunchExe,
  [Parameter(Mandatory = $true)][string[]]$PublicKey,
  [Parameter(Mandatory = $true)][string]$ClientExe,
  [string]$WorkRoot = (Join-Path $env:ProgramData "relayup\work"),
  [string[]]$RelaunchArg = @(),
  [string[]]$Preserve = @(),
  [string]$Destination = (Join-Path $env:ProgramFiles "relayup"),
  [string]$ServiceName = "relayup-helper",
  [string]$ServiceAccount = "relayup-helper",
  [string]$ClientAccount = $env:USERNAME,
  [ValidateSet("Service", "Task")][string]$Mode = "Service",
  [int]$KeepBackups = 1,
  [int]$KeepLegacyProfiles = 3,
  [switch]$SkipLegacyProfileCleanup,
  [int]$HealthTimeoutMs = 30000,
  [UInt64]$MaxPayloadBytes = 8589934592,
  [UInt64]$MaxPayloadFiles = 100000,
  [bool]$RequirePlatformSignature = $true,
  [switch]$RequireNotarization,
  [switch]$RequireSigningIdentity,
  [switch]$AllowUntrustedPlatformSignature,
  [switch]$AllowUnsigned
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security
. (Join-Path $PSScriptRoot "relayup-helper-profile.ps1")

$administratorsSid = "S-1-5-32-544"
$systemSid = "S-1-5-18"
$usersSid = "S-1-5-32-545"
$credentialDir = Join-Path $env:ProgramData "relayup"
$helperProfileRoot = Join-Path $env:ProgramData "relayup-profile"
$installLog = Join-Path $credentialDir "install.log"

function Resolve-Sid([string]$Account) {
  $identity = [Security.Principal.NTAccount]::new($Account)
  return $identity.Translate([Security.Principal.SecurityIdentifier]).Value
}

function Set-DirectoryAcl([string]$Path, [string]$ServiceSid, [bool]$AllowUsersRead, [bool]$ServiceWrite) {
  $serviceRights = if ($ServiceWrite) { "M" } else { "RX" }
  # Do not pass /T here: applying the (OI)(CI) grant to existing files makes
  # icacls drop the grant (inheritance flags are invalid on files) after
  # /inheritance:r has stripped their ACEs, leaving an empty DACL. The caller
  # resets child ACLs beforehand, so granting on the directory is enough.
  $icaclsArgs = @($Path, "/inheritance:r",
    "/grant:r", "*${administratorsSid}:(OI)(CI)F",
    "*${systemSid}:(OI)(CI)F",
    "*${ServiceSid}:(OI)(CI)$serviceRights")
  if ($AllowUsersRead) {
    $icaclsArgs += "/grant:r"
    $icaclsArgs += "*${usersSid}:(OI)(CI)RX"
  }
  & icacls.exe @icaclsArgs | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

function Set-ProtectedFileAcl([string]$Path, [string]$ServiceSid, [bool]$ServiceWrite, [string]$UsersRights = "") {
  $rights = if ($ServiceWrite) { "M" } else { "RX" }
  $icaclsArgs = @($Path, "/inheritance:r", "/grant:r",
    "*${administratorsSid}:F", "*${systemSid}:F", "*${ServiceSid}:$rights")
  if ($UsersRights) {
    $icaclsArgs += "/grant:r"
    $icaclsArgs += "*${usersSid}:$UsersRights"
  }
  & icacls.exe @icaclsArgs | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

function Get-NativeAclRefusals {
  # icacls writes "<path>: <localised reason>" for every entry it could not apply
  # and stays silent about the ones it did, so the refused lines are the record.
  # Matching the drive prefix rather than the reason text keeps this working on
  # non-English builds, where the reason itself is localised. The separator is the
  # first ": " because no Windows file name may contain a colon, while the reason can.
  # The reason travels with the path: a refusal whose cause is unknown cannot be told
  # apart from a stale lock, a private DACL, or a sharing violation after the round ends.
  param([string[]]$Lines)
  $refused = @()
  foreach ($line in @($Lines)) {
    $text = ([string]$line).Trim()
    if ($text -notmatch '^[A-Za-z]:\\') { continue }
    $cut = $text.IndexOf(": ")
    if ($cut -lt 3) { continue }
    # Newlines are flattened: takeown/icacls text is not ours to shape, and a raw line
    # would forge entries in whatever the operator pipes this console into.
    $reason = ($text.Substring($cut + 2).Trim()) -replace '\r?\n', ' '
    $path = $text.Substring(0, $cut)
    $duplicate = $false
    foreach ($seen in $refused) { if ($seen.Path -eq $path) { $duplicate = $true; break } }
    if ($duplicate) { continue }
    $refused += [pscustomobject]@{ Path = $path; Reason = $reason }
  }
  return @($refused)
}

function Reset-RootAcl {
  # Returns one entry per path takeown/icacls refused, with the native reason text.
  # /C means "continue on error", so the exit code is 0 even when files in the tree
  # were skipped: reading the streams is the only way to learn that a stale DACL
  # survived the reset.
  param([string]$Path)
  # /a gives ownership to Administrators instead of the invoking user: the helper
  # rejects install/work roots owned by a plain user SID.
  $previousPreference = $ErrorActionPreference
  # Native stderr becomes an ErrorRecord, which under "Stop" would abort the round
  # on a refusal that is being reported as data instead.
  $ErrorActionPreference = "Continue"
  try {
    $takeownOut = & takeown.exe /a /f $Path /r /d Y 2>&1
    $takeownCode = $LASTEXITCODE
    $resetOut = & icacls.exe $Path /reset /T /C 2>&1
    $resetCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousPreference
  }
  $refused = @(Get-NativeAclRefusals -Lines $takeownOut)
  foreach ($extra in @(Get-NativeAclRefusals -Lines $resetOut)) {
    $duplicate = $false
    foreach ($seen in $refused) { if ($seen.Path -eq $extra.Path) { $duplicate = $true; break } }
    if (-not $duplicate) { $refused += $extra }
  }
  $refused = @($refused)
  $errorMessages = @()
  foreach ($streamItem in @(@($takeownOut) + @($resetOut))) {
    if ($streamItem -isnot [System.Management.Automation.ErrorRecord]) { continue }
    # PS 5.1 turns a trailing empty stderr line into a record with no message, whose text
    # is just the exception type name. Only the message is evidence, and for native tools
    # the message is the raw line.
    $text = ([string]$streamItem.Exception.Message).Trim()
    if ($text -eq '') { continue }
    $errorMessages += $text
  }
  $errorMessages = @($errorMessages | Select-Object -Unique)
  Write-Host ("acl reset: $Path takeown=$takeownCode icacls=$resetCode refused=" + $refused.Count +
    " stderr_lines=" + $errorMessages.Count)
  foreach ($refusedEntry in $refused) {
    Write-Host ("acl reset refused: " + $refusedEntry.Path + " reason: " + $refusedEntry.Reason)
  }
  foreach ($errorText in $errorMessages) {
    # Path-prefixed lines are refusals and already reported above. Anything else (takeown
    # phrases its errors without a leading path) would otherwise vanish again.
    if ($errorText -notmatch '^[A-Za-z]:\\') {
      Write-Host ("acl reset stderr: " + $errorText)
    }
  }
  return $refused
}

function Set-ProfileAcl([string]$Path, [string]$ServiceSid) {
  # The service account must own the profile directory; Administrators/System keep
  # full control so the installer can repair or remove it later.
  & icacls.exe $Path "/inheritance:r" "/grant:r" `
    "*${administratorsSid}:(OI)(CI)F" "*${systemSid}:(OI)(CI)F" `
    "*${ServiceSid}:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

function Get-ServicePassword {
  New-Item -ItemType Directory -Force -Path $credentialDir | Out-Null
  & icacls.exe $credentialDir "/inheritance:r" "/grant:r" `
    "*${administratorsSid}:F" "*${systemSid}:F" | Out-Null
  $credentialFile = Join-Path $credentialDir "service.credential"
  if (Test-Path -LiteralPath $credentialFile) {
    $encrypted = [IO.File]::ReadAllBytes($credentialFile)
    $plain = [Security.Cryptography.ProtectedData]::Unprotect(
      $encrypted, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Text.Encoding]::UTF8.GetString($plain)
  }
  $alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%+-_"
  $random = [Security.Cryptography.RandomNumberGenerator]::Create()
  $bytes = New-Object byte[] 32
  $random.GetBytes($bytes)
  $chars = for ($i = 0; $i -lt $bytes.Length; $i++) { $alphabet[$bytes[$i] % $alphabet.Length] }
  $plain = -join $chars
  $encrypted = [Security.Cryptography.ProtectedData]::Protect(
    [Text.Encoding]::UTF8.GetBytes($plain), $null,
    [Security.Cryptography.DataProtectionScope]::LocalMachine)
  [IO.File]::WriteAllBytes($credentialFile, $encrypted)
  & icacls.exe $credentialFile "/inheritance:r" "/grant:r" `
    "*${administratorsSid}:F" "*${systemSid}:F" | Out-Null
  return $plain
}

function Ensure-ServiceAccount([string]$Account, [string]$Password) {
  $existing = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
  if ($null -eq $existing) {
    $secure = ConvertTo-SecureString $Password -AsPlainText -Force
    New-LocalUser -Name $Account -Password $secure -PasswordNeverExpires `
      -AccountNeverExpires -Description "relayup helper service account" | Out-Null
  } else {
    $secure = ConvertTo-SecureString $Password -AsPlainText -Force
    Set-LocalUser -Name $Account -Password $secure
  }
  $accountSid = Resolve-Sid "$env:COMPUTERNAME\$Account"
  $isAdmin = Get-LocalGroupMember -SID $administratorsSid -ErrorAction SilentlyContinue |
    Where-Object { $_.SID.Value -eq $accountSid }
  if ($isAdmin) { throw "service account $Account must not be a member of Administrators" }
}

function Grant-ServicePrivileges([string]$Account) {
  if (-not ("RelayupLsa" -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class RelayupLsa {
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaOpenPolicy(IntPtr SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, uint DesiredAccess, out IntPtr PolicyHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaAddAccountRights(IntPtr PolicyHandle, byte[] AccountSid, LSA_UNICODE_STRING[] UserRights, uint CountOfRights);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaClose(IntPtr ObjectHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaNtStatusToWinError(uint Status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupAccountName(string SystemName, string AccountName, byte[] Sid, ref uint SidSize, System.Text.StringBuilder DomainName, ref uint DomainNameSize, out uint Use);

    public static void AddRights(string account, string[] rights) {
        uint sidSize = 0;
        uint domainSize = 0;
        uint use;
        LookupAccountName(null, account, null, ref sidSize, null, ref domainSize, out use);
        byte[] sid = new byte[sidSize];
        var domain = new System.Text.StringBuilder((int)domainSize);
        if (!LookupAccountName(null, account, sid, ref sidSize, domain, ref domainSize, out use))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        var attributes = new LSA_OBJECT_ATTRIBUTES();
        attributes.Length = Marshal.SizeOf(attributes);
        IntPtr policy;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x00F0FFF, out policy);
        if (status != 0) throw new System.ComponentModel.Win32Exception((int)LsaNtStatusToWinError(status));
        var entries = new LSA_UNICODE_STRING[rights.Length];
        IntPtr[] buffers = new IntPtr[rights.Length];
        try {
            for (int i = 0; i < rights.Length; i++) {
                buffers[i] = Marshal.StringToHGlobalUni(rights[i]);
                entries[i].Buffer = buffers[i];
                entries[i].Length = (ushort)(rights[i].Length * 2);
                entries[i].MaximumLength = (ushort)((rights[i].Length + 1) * 2);
            }
            status = LsaAddAccountRights(policy, sid, entries, (uint)entries.Length);
            if (status != 0) throw new System.ComponentModel.Win32Exception((int)LsaNtStatusToWinError(status));
        } finally {
            foreach (var buffer in buffers) { if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer); }
            LsaClose(policy);
        }
    }
}
"@
  }
  [RelayupLsa]::AddRights($Account, @(
    "SeServiceLogonRight",
    "SeBatchLogonRight",
    "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeIncreaseQuotaPrivilege"
  ))
}

function Stop-RelayupService {
  $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($null -eq $service) { return }
  if ($service.Status -ne "Stopped") {
    & sc.exe stop $ServiceName | Out-Null
    for ($i = 0; $i -lt 30; $i++) {
      Start-Sleep -Milliseconds 500
      if ((Get-Service -Name $ServiceName).Status -eq "Stopped") { return }
    }
    throw "service $ServiceName did not stop"
  }
}

function Wait-ServiceRunning {
  for ($i = 0; $i -lt 40; $i++) {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $service -and $service.Status -eq "Running") { return }
    Start-Sleep -Milliseconds 500
  }
  throw "service $ServiceName did not reach Running"
}

# ------------------------------------------------------------------ validation

if (-not (Test-Path -LiteralPath $Helper -PathType Leaf)) { throw "helper not found: $Helper" }
if (-not (Test-Path -LiteralPath $Boot -PathType Leaf)) { throw "boot not found: $Boot" }
if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) { throw "install root not found: $InstallRoot" }
if ([IO.Path]::IsPathRooted($RelaunchExe) -or [string]::IsNullOrWhiteSpace($RelaunchExe)) {
  throw "RelaunchExe must be relative to InstallRoot"
}
if (-not (Test-Path -LiteralPath $ClientExe -PathType Leaf)) { throw "client not found: $ClientExe" }
if ($PublicKey.Count -eq 0) { throw "at least one PublicKey is required" }

# -Preserve is the service-mode retention ceiling (an authorization surface): a malformed
# entry would only surface as a red update chain later, so reject the obvious shapes here.
# The authority is still the "relayup_helper --check" below, which aborts before any system
# write. Report the index only, never the entry: it is operator-controlled text and a newline
# would forge lines in the install log (same rule as the C++ side).
for ($index = 0; $index -lt @($Preserve).Count; $index++) {
  $entry = @($Preserve)[$index]
  if ([string]::IsNullOrWhiteSpace($entry) -or [IO.Path]::IsPathRooted($entry) -or
      $entry -match '^[A-Za-z]:' -or $entry -match '(^|[/\\])\.\.?([/\\]|$)') {
    throw "Preserve entry $index must be a safe relative path inside InstallRoot"
  }
}

$clientThumbprint = ""
if (-not $AllowUnsigned) {
  foreach ($binary in @($Helper, $Boot, $ClientExe)) {
    $signature = Get-AuthenticodeSignature -LiteralPath $binary
    if ($signature.Status -ne "Valid") {
      throw "binary signature invalid ($binary): $($signature.Status); use -AllowUnsigned for development"
    }
  }
  $clientThumbprint = $signature.SignerCertificate.Thumbprint
}

$password = Get-ServicePassword
Ensure-ServiceAccount $ServiceAccount $password
Grant-ServicePrivileges "$env:COMPUTERNAME\$ServiceAccount"
$serviceAccountSid = Resolve-Sid "$env:COMPUTERNAME\$ServiceAccount"
$clientSid = Resolve-Sid $ClientAccount

# ------------------------------------------------------------------ profile

# Reuse the profile path already registered for this SID. Windows records the
# profile in ProfileList on first logon; keeping that value (and the account SID)
# stable is what stops C:\Users\relayup-helper.<host>.NNN from growing.
# Only a SID without a registration gets the fixed %ProgramData%\relayup-profile
# path, so later updates never allocate another directory.
$activeProfilePath = Get-RelayupHelperProfileRegistration -ServiceSid $serviceAccountSid
if ([string]::IsNullOrWhiteSpace($activeProfilePath)) {
  try {
    New-Item -ItemType Directory -Force -Path $helperProfileRoot | Out-Null
    Set-ProfileAcl $helperProfileRoot $serviceAccountSid
    $activeProfilePath = Register-RelayupHelperProfile -ServiceSid $serviceAccountSid `
      -ProfilePath $helperProfileRoot -LogPath $installLog
  } catch {
    Write-RelayupHelperProfileLog -LogPath $installLog `
      -Message "helper profile setup failed: $($_.Exception.Message)"
  }
}
if ([string]::IsNullOrWhiteSpace($activeProfilePath)) {
  # Registration failed or is unavailable; fall back to the profile Windows is
  # actually using so retention never deletes the live directory.
  $activeProfilePath = Get-RelayupProfilePathForSid -ServiceSid $serviceAccountSid
}

# ------------------------------------------------------------------ files / ACL

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null
$resolvedInstallRoot = (Resolve-Path -LiteralPath $InstallRoot).Path
$resolvedWorkRoot = (Resolve-Path -LiteralPath $WorkRoot).Path

# Stop any running helper before touching ACLs or binaries: an open log/helper
# image would otherwise make icacls/copy fail with access denied.
Stop-RelayupService
$taskName = "$ServiceName-task"
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 20; $i++) {
  if ($null -eq (Get-Process relayup_helper -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 500
}
if ($null -ne (Get-Process relayup_helper -ErrorAction SilentlyContinue)) {
  throw "a relayup_helper process is still running; stop it before reinstalling"
}

# Old work files may have been created with a narrower DACL; reset ownership/ACLs
# before applying the explicit policy so icacls cannot fail on a stale lock/log.
$refusedEntries = @()
foreach ($path in @($resolvedInstallRoot, $resolvedWorkRoot, $Destination)) {
  $refusedEntries += @(Reset-RootAcl -Path $path)
}

Set-DirectoryAcl $resolvedInstallRoot $serviceAccountSid $true $true
Set-DirectoryAcl $resolvedWorkRoot $serviceAccountSid $false $true
Set-DirectoryAcl $Destination $serviceAccountSid $true $false

# The log carriers are the one thing a reset can leave without a single usable ACE:
# stripping the work root's grants takes their inherited ACEs with it, and
# Set-DirectoryAcl deliberately does not reach files. Granting on the file removes
# that dependency on propagation, which is the window where every runtime log line
# opened for append, failed, and was dropped without a trace.
foreach ($carrier in @("relayup-helper.log", "relayup.log")) {
  $carrierPath = Join-Path $resolvedWorkRoot $carrier
  if (Test-Path -LiteralPath $carrierPath) {
    Set-ProtectedFileAcl $carrierPath $serviceAccountSid $true
  }
}

if (@($refusedEntries).Count -gt 0) {
  # Kept as a single greppable line: the per-path reports above scroll with takeown's
  # recursive output, and a round that refused anything is not a clean round.
  Write-Host ("acl reset refused " + @($refusedEntries).Count + " path(s); carriers granted explicitly")
}

$helperTarget = Join-Path $Destination "relayup_helper.exe"
$bootTarget = Join-Path $Destination "relayup_boot.exe"
$configTarget = Join-Path $Destination "relayup-helper.json"

foreach ($target in @($helperTarget, $bootTarget, $configTarget)) {
  if (Test-Path -LiteralPath $target) {
    Remove-Item -LiteralPath $target -Force
  }
}
Copy-Item -LiteralPath $Helper -Destination $helperTarget -Force
Copy-Item -LiteralPath $Boot -Destination $bootTarget -Force
Set-ProtectedFileAcl $helperTarget $serviceAccountSid $false "RX"
Set-ProtectedFileAcl $bootTarget $serviceAccountSid $false

$config = [ordered]@{
  product                             = $Product
  install_root                        = $resolvedInstallRoot
  work_root                           = $resolvedWorkRoot
  relaunch_exe                        = $RelaunchExe
  relaunch_args                       = @($RelaunchArg)
  preserved_paths                     = @($Preserve)
  service_name                        = $ServiceName
  public_keys                         = @($PublicKey)
  client_identifier                   = $clientThumbprint
  client_team_id                      = ""
  client_exe                          = (Resolve-Path -LiteralPath $ClientExe).Path
  pipe_allowed_sid                    = $clientSid
  service_account_sid                 = $serviceAccountSid
  require_signed_client               = $false
  require_platform_signature          = $RequirePlatformSignature
  require_notarization                = $RequireNotarization.IsPresent
  require_signing_identity            = $RequireSigningIdentity.IsPresent
  allow_untrusted_platform_signature  = $AllowUntrustedPlatformSignature.IsPresent
  keep_backups                        = $KeepBackups
  health_timeout_ms                   = $HealthTimeoutMs
  max_payload_bytes                   = $MaxPayloadBytes
  max_payload_files                   = $MaxPayloadFiles
}
$utf8NoBom = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($configTarget, ($config | ConvertTo-Json -Depth 4), $utf8NoBom)
Set-ProtectedFileAcl $configTarget $serviceAccountSid $false

& $helperTarget --check --config $configTarget
if ($LASTEXITCODE -ne 0) { throw "helper config self-check failed ($LASTEXITCODE)" }

# ------------------------------------------------------------------ service / task

$binPath = "`"$helperTarget`" --service --service-name $ServiceName --config `"$configTarget`""
# Windows PowerShell 5.1 does not escape embedded quotes when it builds the
# native command line, so sc.exe receives a broken binPath and fails with
# exit 1639 whenever the destination contains spaces (the default
# "C:\Program Files\relayup"). Escape the inner quotes ourselves.
$scBinPath = $binPath -replace '"', '\"'
if ($Mode -eq "Service") {
  $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($null -eq $service) {
    & sc.exe create $ServiceName binPath= $scBinPath obj= ".\$ServiceAccount" `
      password= $password start= auto DisplayName= "relayup helper" | Out-Null
  } else {
    & sc.exe config $ServiceName binPath= $scBinPath obj= ".\$ServiceAccount" `
      password= $password start= auto DisplayName= "relayup helper" | Out-Null
  }
  if ($LASTEXITCODE -ne 0) { throw "sc.exe create/config failed ($LASTEXITCODE)" }
  & sc.exe description $ServiceName "relayup privileged helper (named pipe + apply)" | Out-Null
  & sc.exe failure $ServiceName reset= 86400 `
    actions= restart/5000/restart/10000/restart/30000 | Out-Null
  & sc.exe failureflag $ServiceName 1 | Out-Null
  # The helper never reads HKCU. Keep LoadUserProfile explicit at 0 so SCM cannot
  # create a C:\Users profile for the low-privilege account on hardened hosts.
  try {
    New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" `
      -Name "LoadUserProfile" -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
  } catch {
    Write-Warning "could not set LoadUserProfile=0 for $ServiceName : $($_.Exception.Message)"
  }
  & sc.exe start $ServiceName | Out-Null
  Wait-ServiceRunning
} else {
  & sc.exe stop $ServiceName 2>$null | Out-Null
  & sc.exe delete $ServiceName 2>$null | Out-Null
  $action = New-ScheduledTaskAction -Execute $helperTarget `
    -Argument "--serve --config `"$configTarget`""
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -User "$env:COMPUTERNAME\$ServiceAccount" -Password $password `
    -RunLevel Limited -Settings $settings -Force | Out-Null
  Start-ScheduledTask -TaskName $taskName
  Start-Sleep -Seconds 2
}

# boot recovery task stays SYSTEM: it only replays journals, it is not the helper.
$bootArguments = @(
  "--recover-pending", "--product", $Product,
  "--install-root", $resolvedInstallRoot, "--work", $resolvedWorkRoot,
  "--relaunch-exe", $RelaunchExe,
  "--health-timeout-ms", "$HealthTimeoutMs", "--keep-backups", "$KeepBackups",
  "--max-payload-bytes", "$MaxPayloadBytes", "--max-payload-files", "$MaxPayloadFiles"
)
foreach ($key in $PublicKey) { $bootArguments += @("--public-key", $key) }
foreach ($arg in $RelaunchArg) { $bootArguments += @("--relaunch-arg", $arg) }
# The boot task replays the same journals, so it needs the same retention ceiling: an
# empty -Preserve here would make recovery reject a journal the helper authorized.
foreach ($entry in @($Preserve)) { $bootArguments += @("--preserve", $entry) }
if ($RequirePlatformSignature) { $bootArguments += "--require-platform-signature" }
if ($RequireNotarization) { $bootArguments += "--require-notarization" }
if ($RequireSigningIdentity) { $bootArguments += "--require-signing-identity" }
if ($AllowUntrustedPlatformSignature) { $bootArguments += "--allow-untrusted-platform-signature" }
function Quote-WindowsArgument([string]$Value) {
  if ($Value.Length -eq 0) { return '""' }
  $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
  $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
  return '"' + $escaped + '"'
}
$quotedBootArguments = ($bootArguments | ForEach-Object { Quote-WindowsArgument $_ }) -join " "
$bootAction = New-ScheduledTaskAction -Execute $bootTarget -Argument $quotedBootArguments
$bootTrigger = New-ScheduledTaskTrigger -AtStartup
$bootPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$bootSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
  -ExecutionTimeLimit ([TimeSpan]::FromHours(1))
Register-ScheduledTask -TaskName "relayup-recover-pending" -Action $bootAction `
  -Trigger $bootTrigger -Principal $bootPrincipal -Settings $bootSettings -Force | Out-Null

& $helperTarget --pipe-check $ServiceName --config $configTarget
if ($LASTEXITCODE -ne 0) { throw "helper pipe check failed ($LASTEXITCODE)" }

# ------------------------------------------------------------------ retention

# Only after the helper is running and the pipe check passed (install committed)
# apply bounded retention to profile directories left by older installs.
# Failures are logged and never block the install.
if (-not $SkipLegacyProfileCleanup) {
  try {
    $retention = Remove-RelayupHelperProfiles -Account $ServiceAccount `
      -ComputerName $env:COMPUTERNAME -Keep $KeepLegacyProfiles `
      -ActiveProfilePath $activeProfilePath -LogPath $installLog
    if ($retention.Removed.Count -gt 0 -or $retention.Failed.Count -gt 0) {
      Write-Host ("  profiles:      removed {0}, skipped {1}, failed {2} (keep {3})" -f
        $retention.Removed.Count, $retention.Skipped.Count, $retention.Failed.Count,
        $KeepLegacyProfiles)
    }
  } catch {
    Write-RelayupHelperProfileLog -LogPath $installLog `
      -Message "legacy profile retention skipped: $($_.Exception.Message)"
  }
}

Write-Host "relayup helper installed"
Write-Host "  mode:          $Mode"
Write-Host "  service:       $ServiceName"
Write-Host "  account:       .\$ServiceAccount (not in Administrators)"
Write-Host "  profile:       $activeProfilePath"
Write-Host "  pipe:          \\.\pipe\$ServiceName (Administrators + $ClientAccount)"
Write-Host "  install root:  $resolvedInstallRoot (write: service account only)"
Write-Host "  work root:     $resolvedWorkRoot"
Write-Host "  config:        $configTarget"
Write-Host "  client target: --helper-service `"$ServiceName`" (pipe name, not exe path)"
