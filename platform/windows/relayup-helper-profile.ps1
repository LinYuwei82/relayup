# Shared Windows helper-account profile helpers.
#
# Dot-source this file from install-helper.ps1 / uninstall-helper.ps1. It is
# intentionally side-effect free so tests can import it without installing.
#
# Background: Windows creates the profile directory the first time an account
# logs on in a profile-loading context. For a local account named `relayup-helper`
# the canonical directory is C:\Users\relayup-helper. When that directory is not
# usable for the current account SID (for example after the account was deleted
# and recreated), User Profile Service falls back to
# C:\Users\relayup-helper.<COMPUTERNAME>, then C:\Users\relayup-helper.<COMPUTERNAME>.000,
# .001, ... and so on. Nothing in the old installer removed those directories.

function Get-RelayupHelperProfileNaming {
    param(
        [Parameter(Mandatory = $true)][string]$Account,
        [Parameter(Mandatory = $true)][string]$ComputerName
    )
    $accountPattern = [regex]::Escape($Account)
    $computerPattern = [regex]::Escape($ComputerName)
    # Canonical name, host-suffixed name, and the numbered host-suffixed names.
    $pattern = '^(?:' + $accountPattern + '|' + $accountPattern + '\.' +
        $computerPattern + '(?:\.\d{3})?)$'
    return [pscustomobject]@{
        Account      = $Account
        ComputerName = $ComputerName
        Pattern      = $pattern
    }
}

function Get-RelayupHelperProfileCandidates {
    param(
        [string]$UsersRoot = (Join-Path $env:SystemDrive 'Users'),
        [Parameter(Mandatory = $true)][string]$Account,
        [Parameter(Mandatory = $true)][string]$ComputerName,
        [string]$ActiveProfilePath = ''
    )
    if ([string]::IsNullOrWhiteSpace($UsersRoot) -or
        -not (Test-Path -LiteralPath $UsersRoot -PathType Container)) {
        return @()
    }
    $naming = Get-RelayupHelperProfileNaming -Account $Account -ComputerName $ComputerName
    $active = ''
    if (-not [string]::IsNullOrWhiteSpace($ActiveProfilePath)) {
        try {
            $active = [IO.Path]::GetFullPath($ActiveProfilePath).TrimEnd('\')
        }
        catch {
            $active = ''
        }
    }

    $items = @()
    foreach ($dir in @(Get-ChildItem -LiteralPath $UsersRoot -Directory -ErrorAction SilentlyContinue)) {
        if ($dir.Name -notmatch $naming.Pattern) {
            continue
        }
        $suffixRank = 0
        if ($dir.Name -match '\.(\d{3})$') {
            $suffixRank = [int]$Matches[1]
        }
        $full = $dir.FullName.TrimEnd('\')
        $items += [pscustomobject]@{
            Name             = $dir.Name
            Path             = $dir.FullName
            LastWriteTimeUtc = $dir.LastWriteTimeUtc
            SuffixRank       = $suffixRank
            IsActive         = ($active -ne '' -and $full -ieq $active)
        }
    }
    return $items
}

function Get-RelayupHelperProfileRetentionPlan {
    param(
        [AllowEmptyCollection()][object[]]$Candidates = @(),
        [int]$Keep = 3
    )
    if ($Keep -lt 0) {
        $Keep = 0
    }
    $ordered = @($Candidates | Sort-Object -Property `
            @{ Expression = 'LastWriteTimeUtc'; Descending = $true },
            @{ Expression = 'SuffixRank'; Descending = $true },
            @{ Expression = 'Name'; Descending = $true })

    $active = @($ordered | Where-Object { $_.IsActive }) | Select-Object -First 1
    $keepPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $active) {
        [void]$keepPaths.Add([string]$active.Path)
    }
    $remaining = [Math]::Max(0, $Keep - $(if ($null -ne $active) { 1 } else { 0 }))
    if ($remaining -gt 0) {
        foreach ($candidate in @($ordered | Where-Object { -not $_.IsActive } |
                Select-Object -First $remaining)) {
            [void]$keepPaths.Add([string]$candidate.Path)
        }
    }

    $plan = @()
    foreach ($candidate in $ordered) {
        $plan += [pscustomobject]@{
            Name     = $candidate.Name
            Path     = $candidate.Path
            IsActive = [bool]$candidate.IsActive
            Action   = if ($keepPaths.Contains([string]$candidate.Path)) { 'Keep' } else { 'Remove' }
        }
    }
    return $plan
}

function Write-RelayupHelperProfileLog {
    param(
        [string]$LogPath,
        [Parameter(Mandatory = $true)][string]$Message,
        # Callers that already print their own shaped line pass this so the same finding
        # does not reach the console twice in two different formats.
        [switch]$NoConsole
    )
    $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    if (-not $NoConsole) {
        Write-Host "[relayup-helper] $Message"
    }
    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        return
    }
    try {
        $directory = Split-Path -Parent $LogPath
        if (-not [string]::IsNullOrWhiteSpace($directory) -and
            -not (Test-Path -LiteralPath $directory)) {
            New-Item -ItemType Directory -Force -Path $directory | Out-Null
        }
        Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        # Logging must never break installation or cleanup.
    }
}

function Get-RelayupLoadedProfilePaths {
    # Deliberately lets failures surface: the caller must be able to distinguish
    # "no loaded profiles" from "cannot tell", and skip deletion in the latter case.
    return @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
        Where-Object { $_.Loaded } | ForEach-Object { $_.LocalPath })
}

function Get-RelayupProfilePathForSid {
    param([string]$ServiceSid)
    if ([string]::IsNullOrWhiteSpace($ServiceSid)) {
        return $null
    }
    try {
        $profile = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
            Where-Object { $_.SID -ieq $ServiceSid } | Select-Object -First 1
        if ($null -ne $profile -and -not [string]::IsNullOrWhiteSpace($profile.LocalPath)) {
            return $profile.LocalPath
        }
    }
    catch {
    }
    return $null
}

function Get-RelayupHelperProfileRegistration {
    param([Parameter(Mandatory = $true)][string]$ServiceSid)
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $ServiceSid
    if (-not (Test-Path -LiteralPath $key)) {
        return $null
    }
    $value = (Get-ItemProperty -Path $key -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
    if ([string]::IsNullOrWhiteSpace($value)) {
        return $null
    }
    return [Environment]::ExpandEnvironmentVariables($value)
}

# Registers a stable profile path for a SID that does not have one yet. An
# existing registration is always reused as-is: repointing a profile that may be
# loaded would break the running logon session and can strand its files.
function Register-RelayupHelperProfile {
    param(
        [Parameter(Mandatory = $true)][string]$ServiceSid,
        [Parameter(Mandatory = $true)][string]$ProfilePath,
        [string]$LogPath = ''
    )
    if ([string]::IsNullOrWhiteSpace($ServiceSid)) {
        return $null
    }
    try {
        $existing = Get-RelayupHelperProfileRegistration -ServiceSid $ServiceSid
        if (-not [string]::IsNullOrWhiteSpace($existing)) {
            Write-RelayupHelperProfileLog -LogPath $LogPath `
                -Message "reusing existing helper profile registration: $existing"
            return $existing
        }
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $ServiceSid
        New-Item -Path $key -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -Path $key -Name 'ProfileImagePath' -Value $ProfilePath `
            -PropertyType ExpandString -Force -ErrorAction Stop | Out-Null
        Write-RelayupHelperProfileLog -LogPath $LogPath `
            -Message "registered stable helper profile: $ProfilePath"
        return $ProfilePath
    }
    catch {
        Write-RelayupHelperProfileLog -LogPath $LogPath `
            -Message "could not register helper profile ($ServiceSid): $($_.Exception.Message)"
        return $null
    }
}

function Remove-RelayupHelperProfileRegistration {
    param(
        [string]$ServiceSid,
        [string]$LogPath = ''
    )
    if ([string]::IsNullOrWhiteSpace($ServiceSid)) {
        return
    }
    try {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $ServiceSid
        if (Test-Path -LiteralPath $key) {
            Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop
            Write-RelayupHelperProfileLog -LogPath $LogPath `
                -Message "removed helper profile registration: $ServiceSid"
        }
    }
    catch {
        Write-RelayupHelperProfileLog -LogPath $LogPath `
            -Message "could not remove helper profile registration ($ServiceSid): $($_.Exception.Message)"
    }
}

# Best-effort retention for legacy C:\Users\relayup-helper* profile directories.
# Never deletes the active profile or a profile reported as loaded; skips
# reparse points; failures are logged and never bubble up to the installer.
function Remove-RelayupHelperProfiles {
    param(
        [string]$UsersRoot = (Join-Path $env:SystemDrive 'Users'),
        [Parameter(Mandatory = $true)][string]$Account,
        [Parameter(Mandatory = $true)][string]$ComputerName,
        [int]$Keep = 3,
        [string]$ActiveProfilePath = '',
        [AllowNull()][string[]]$LoadedProfilePaths = $null,
        [string]$LogPath = ''
    )
    $removed = @()
    $skipped = @()
    $failed = @()
    try {
        $candidates = @(Get-RelayupHelperProfileCandidates -UsersRoot $UsersRoot `
                -Account $Account -ComputerName $ComputerName -ActiveProfilePath $ActiveProfilePath)
        if ($candidates.Count -eq 0) {
            return [pscustomobject]@{
                Removed = @()
                Skipped = @()
                Failed  = @()
            }
        }

        if ($null -eq $LoadedProfilePaths) {
            try {
                $LoadedProfilePaths = @(Get-RelayupLoadedProfilePaths)
            }
            catch {
                # Without a reliable loaded-profile view, deleting could truncate
                # a profile that is still in use. Skip the whole cleanup instead.
                Write-RelayupHelperProfileLog -LogPath $LogPath `
                    -Message "cannot enumerate loaded profiles; skipping legacy profile cleanup"
                return [pscustomobject]@{
                    Removed = @()
                    Skipped = @()
                    Failed  = @()
                }
            }
        }
        $loaded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($loadedPath in @($LoadedProfilePaths)) {
            if ([string]::IsNullOrWhiteSpace($loadedPath)) {
                continue
            }
            try {
                [void]$loaded.Add(([IO.Path]::GetFullPath($loadedPath)).TrimEnd('\'))
            }
            catch {
            }
        }

        $plan = Get-RelayupHelperProfileRetentionPlan -Candidates $candidates -Keep $Keep
        foreach ($entry in @($plan | Where-Object { $_.Action -eq 'Remove' })) {
            if ($entry.IsActive) {
                $skipped += [pscustomobject]@{ Path = $entry.Path; Reason = 'active' }
                Write-RelayupHelperProfileLog -LogPath $LogPath `
                    -Message "keeping active helper profile: $($entry.Path)"
                continue
            }
            $full = $entry.Path
            try {
                $full = ([IO.Path]::GetFullPath($entry.Path)).TrimEnd('\')
            }
            catch {
            }
            if ($loaded.Contains($full)) {
                $skipped += [pscustomobject]@{ Path = $entry.Path; Reason = 'loaded' }
                Write-RelayupHelperProfileLog -LogPath $LogPath `
                    -Message "skipping loaded helper profile: $($entry.Path)"
                continue
            }
            $item = Get-Item -LiteralPath $entry.Path -Force -ErrorAction SilentlyContinue
            if ($null -eq $item) {
                continue
            }
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                $skipped += [pscustomobject]@{ Path = $entry.Path; Reason = 'reparse-point' }
                Write-RelayupHelperProfileLog -LogPath $LogPath `
                    -Message "skipping reparse-point helper profile: $($entry.Path)"
                continue
            }
            try {
                Remove-Item -LiteralPath $entry.Path -Recurse -Force -ErrorAction Stop
                $removed += $entry.Path
                Write-RelayupHelperProfileLog -LogPath $LogPath `
                    -Message "removed legacy helper profile: $($entry.Path)"
            }
            catch {
                $failed += [pscustomobject]@{ Path = $entry.Path; Error = $_.Exception.Message }
                Write-RelayupHelperProfileLog -LogPath $LogPath `
                    -Message "could not remove legacy helper profile $($entry.Path): $($_.Exception.Message)"
            }
        }
    }
    catch {
        Write-RelayupHelperProfileLog -LogPath $LogPath `
            -Message "profile retention skipped: $($_.Exception.Message)"
    }
    return [pscustomobject]@{
        Removed = @($removed)
        Skipped = @($skipped)
        Failed  = @($failed)
    }
}
