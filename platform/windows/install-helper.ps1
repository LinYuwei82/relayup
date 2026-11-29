#Requires -RunAsAdministrator
<#
  安装 Windows 提权安装器与恢复引导器：
  - 复制 relayup_helper.exe / relayup_boot.exe 到受保护目录；
  - 写入完整 relayup-helper.json 并设置显式安全 ACL；
  - 注册 SYSTEM 开机任务，执行 relayup_boot.exe --recover-pending；
  - 运行 helper --check 并复核计划任务命令行。
  更新器用 --helper-service "<Destination>\relayup_helper.exe" 通过 UAC 调起它。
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
  [string]$Destination = (Join-Path $env:ProgramFiles "relayup"),
  [string]$TaskName = "relayup-recover-pending",
  [int]$KeepBackups = 1,
  [int]$HealthTimeoutMs = 30000,
  [UInt64]$MaxPayloadBytes = 8589934592,
  [UInt64]$MaxPayloadFiles = 100000,
  [switch]$RequirePlatformSignature = $true,
  [switch]$RequireNotarization,
  [switch]$RequireSigningIdentity,
  [switch]$AllowUnsigned
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Helper -PathType Leaf)) {
  throw "助手不存在: $Helper"
}
if (-not (Test-Path -LiteralPath $Boot -PathType Leaf)) {
  throw "恢复引导器不存在: $Boot"
}
if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
  throw "安装目录不存在: $InstallRoot"
}
if ([IO.Path]::IsPathRooted($RelaunchExe) -or [string]::IsNullOrWhiteSpace($RelaunchExe)) {
  throw "-RelaunchExe 必须是相对安装根的路径"
}
if (-not (Test-Path -LiteralPath $ClientExe -PathType Leaf)) {
  throw "受信任的更新器不存在: $ClientExe"
}
if ($PublicKey.Count -eq 0) {
  throw "至少需要一个 -PublicKey"
}
if ($HealthTimeoutMs -le 0 -or $MaxPayloadBytes -eq 0 -or $MaxPayloadFiles -eq 0) {
  throw "健康超时与资源上限必须大于零"
}
$clientThumbprint = ""
if (-not $AllowUnsigned) {
  # 受信任更新器同样必须签名；其证书指纹写入 client_identifier 供助手固定。
  foreach ($binary in @($Helper, $Boot, $ClientExe)) {
    $signature = Get-AuthenticodeSignature -LiteralPath $binary
    if ($signature.Status -ne "Valid") {
      throw "二进制签名无效（${binary}: $($signature.Status)）；生产环境必须 Authenticode 签名，开发可用 -AllowUnsigned"
    }
  }
  $clientThumbprint = $signature.SignerCertificate.Thumbprint
}

$systemSid = [Security.Principal.SecurityIdentifier]::new("S-1-5-18")
$administratorsSid = [Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")
$usersSid = [Security.Principal.SecurityIdentifier]::new("S-1-5-32-545")
$inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
  [Security.AccessControl.InheritanceFlags]::ObjectInherit
$propagation = [Security.AccessControl.PropagationFlags]::None
$allow = [Security.AccessControl.AccessControlType]::Allow

function Set-ProtectedDirectoryAcl([string]$Path, [bool]$UserRead) {
  $acl = [Security.AccessControl.DirectorySecurity]::new()
  $acl.SetOwner($administratorsSid)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @($systemSid, $administratorsSid)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      $sid, [Security.AccessControl.FileSystemRights]::FullControl,
      $inheritance, $propagation, $allow))
  }
  if ($UserRead) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      $usersSid, [Security.AccessControl.FileSystemRights]::ReadAndExecute,
      $inheritance, $propagation, $allow))
  }
  Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-ProtectedFileAcl([string]$Path) {
  $acl = [Security.AccessControl.FileSecurity]::new()
  $acl.SetOwner($administratorsSid)
  $acl.SetAccessRuleProtection($true, $false)
  $none = [Security.AccessControl.InheritanceFlags]::None
  foreach ($sid in @($systemSid, $administratorsSid)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      $sid, [Security.AccessControl.FileSystemRights]::FullControl, $none, $propagation, $allow))
  }
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $usersSid, [Security.AccessControl.FileSystemRights]::ReadAndExecute, $none, $propagation, $allow))
  Set-Acl -LiteralPath $Path -AclObject $acl
}

function Quote-WindowsArgument([string]$Value) {
  if ($Value.Length -eq 0) { return '""' }
  $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
  $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
  return '"' + $escaped + '"'
}

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null
$resolvedInstallRoot = (Resolve-Path -LiteralPath $InstallRoot).Path
$resolvedWorkRoot = (Resolve-Path -LiteralPath $WorkRoot).Path
Set-ProtectedDirectoryAcl $Destination $true
Set-ProtectedDirectoryAcl $resolvedWorkRoot $false

$helperTarget = Join-Path $Destination "relayup_helper.exe"
$bootTarget = Join-Path $Destination "relayup_boot.exe"
$configTarget = Join-Path $Destination "relayup-helper.json"
Copy-Item -LiteralPath $Helper -Destination $helperTarget -Force
Copy-Item -LiteralPath $Boot -Destination $bootTarget -Force
Set-ProtectedFileAcl $helperTarget
Set-ProtectedFileAcl $bootTarget

$config = [ordered]@{
  product                    = $Product
  install_root               = $resolvedInstallRoot
  work_root                  = $resolvedWorkRoot
  relaunch_exe               = $RelaunchExe
  relaunch_args              = @($RelaunchArg)
  service_name               = "relayup.helper"
  public_keys                = @($PublicKey)
  client_identifier          = $clientThumbprint
  client_team_id             = ""
  client_exe                 = (Resolve-Path -LiteralPath $ClientExe).Path
  require_signed_client      = (-not $AllowUnsigned)
  require_platform_signature = $RequirePlatformSignature.IsPresent
  require_notarization       = $RequireNotarization.IsPresent
  require_signing_identity   = $RequireSigningIdentity.IsPresent
  keep_backups               = $KeepBackups
  health_timeout_ms          = $HealthTimeoutMs
  max_payload_bytes          = $MaxPayloadBytes
  max_payload_files          = $MaxPayloadFiles
}
$utf8NoBom = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($configTarget, ($config | ConvertTo-Json -Depth 4), $utf8NoBom)
Set-ProtectedFileAcl $configTarget

& $helperTarget --check --config $configTarget
if ($LASTEXITCODE -ne 0) {
  throw "助手配置自检失败（退出码 $LASTEXITCODE）"
}

$bootArguments = @(
  "--recover-pending",
  "--product", $Product,
  "--install-root", $resolvedInstallRoot,
  "--work", $resolvedWorkRoot,
  "--relaunch-exe", $RelaunchExe,
  "--health-timeout-ms", "$HealthTimeoutMs",
  "--keep-backups", "$KeepBackups",
  "--max-payload-bytes", "$MaxPayloadBytes",
  "--max-payload-files", "$MaxPayloadFiles"
)
foreach ($key in $PublicKey) { $bootArguments += @("--public-key", $key) }
foreach ($arg in $RelaunchArg) { $bootArguments += @("--relaunch-arg", $arg) }
if ($RequirePlatformSignature) { $bootArguments += "--require-platform-signature" }
if ($RequireNotarization) { $bootArguments += "--require-notarization" }
if ($RequireSigningIdentity) { $bootArguments += "--require-signing-identity" }
$quotedBootArguments = ($bootArguments | ForEach-Object { Quote-WindowsArgument $_ }) -join " "

$action = New-ScheduledTaskAction -Execute $bootTarget -Argument $quotedBootArguments
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
  -ExecutionTimeLimit ([TimeSpan]::FromHours(1))
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
  -Principal $principal -Settings $settings -Force | Out-Null
$registered = Get-ScheduledTask -TaskName $TaskName
if ($registered.Actions.Count -ne 1 -or
    $registered.Actions[0].Execute -ine $bootTarget -or
    $registered.Actions[0].Arguments -cne $quotedBootArguments) {
  throw "恢复计划任务命令行复核失败"
}

Write-Host "已安装 Windows 提权安装器与恢复任务"
Write-Host "  助手:   $helperTarget"
Write-Host "  引导器: $bootTarget"
Write-Host "  配置:   $configTarget"
Write-Host "  工作根: $resolvedWorkRoot"
Write-Host "  任务:   $TaskName（SYSTEM / AtStartup / --recover-pending）"
Write-Host "  更新器: relayup_app --apply <journal> --helper-service `"$helperTarget`""
Write-Host "  日志:   更新器 stderr / 事件日志（UAC 提权进程）"
