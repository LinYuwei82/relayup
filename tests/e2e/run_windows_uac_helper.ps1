# Windows UAC 提权安装器端到端验证（需要管理员权限）。
#
# 验证内容：
#   1. install-helper.ps1 以 -AllowUnsigned 安装（复制、配置、ACL、SYSTEM 恢复任务）
#   2. 负向：把配置改为 require_signed_client=true 后，未签名更新器必须被助手拒绝，
#      且安装目录不得被替换
#   3. 正向：恢复配置后，更新器经 UAC 调起助手，换入新版本、健康握手并通过提交
#
# 用法（管理员 PowerShell）：
#   pwsh -NoProfile -File tests/e2e/run_windows_uac_helper.ps1
#
# 依赖：已构建的 build/Debug（relayup_helper、relayup_boot、relayup_app、
#       relayup_fake_worker、relayup_sign）与 python。脚本不含任何凭据。
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Repo = '',
  [string]$Bin = '',
  [string]$LogPath = (Join-Path $env:TEMP 'relayup-win-e2e.log'),
  [int]$HealthTimeoutMs = 15000
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if ([string]::IsNullOrWhiteSpace($Bin)) {
  $Bin = Join-Path $Repo 'build\Debug'
}
$journalTool = Join-Path $PSScriptRoot 'write_windows_journal.py'
$installScript = Join-Path $Repo 'platform\windows\install-helper.ps1'
$uninstallScript = Join-Path $Repo 'platform\windows\uninstall-helper.ps1'
foreach ($path in @($journalTool, $installScript, $uninstallScript)) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "缺少脚本: $path"
  }
}
foreach ($exe in @('relayup_helper.exe', 'relayup_boot.exe', 'relayup_app.exe',
                   'relayup_fake_worker.exe', 'relayup_sign.exe')) {
  if (-not (Test-Path -LiteralPath (Join-Path $Bin $exe) -PathType Leaf)) {
    throw "缺少构建产物: $(Join-Path $Bin $exe)；请先构建 Debug"
  }
}

$key = $null
$installed = $false
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$root = "C:\relayup-uac-e2e-$suffix"
$negRoot = "C:\relayup-uac-e2e-neg-$suffix"
$destination = Join-Path $env:ProgramFiles 'relayup'
$work = Join-Path $env:ProgramData "relayup\e2e-$suffix"
$product = 'windows-uac-e2e'
$configPath = Join-Path $destination 'relayup-helper.json'

function Initialize-TestTree([string]$Base) {
  New-Item -ItemType Directory -Force "$Base\install", "$Base\payload", "$Base\feed", "$Base\work" |
    Out-Null
  # 模拟真实安装目录：管理员可写，普通用户只读。
  & icacls $Base /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' `
    'Users:(OI)(CI)RX' | Out-Null
  Copy-Item (Join-Path $Bin 'relayup_fake_worker.exe') "$Base\install\app.exe"
  Set-Content -LiteralPath "$Base\install\old.txt" -Value 'old' -NoNewline
  Copy-Item (Join-Path $Bin 'relayup_fake_worker.exe') "$Base\payload\app.exe"
  Set-Content -LiteralPath "$Base\payload\new.txt" -Value 'new' -NoNewline
}

function New-Journal([string]$Base) {
  $output = & python $journalTool $Base $product (Join-Path $Bin 'relayup_sign.exe') $key 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "journal 生成失败（$Base）: $($output -join ' ')"
  }
}

function Invoke-Apply([string]$Base) {
  & (Join-Path $Bin 'relayup_app.exe') --apply "$Base\journal.json" --work "$Base\work" `
    --product $product --install-root "$Base\install" --payload "$Base\payload" `
    --relaunch-exe app.exe --public-key $key --no-self-update `
    --helper-service (Join-Path $destination 'relayup_helper.exe') `
    --helper-timeout-ms 90000
  return $LASTEXITCODE
}

Start-Transcript -Path $LogPath -Force | Out-Null
try {
  Initialize-TestTree $root
  Initialize-TestTree $negRoot
  New-Item -ItemType Directory -Force $work | Out-Null

  # keygen 输出公钥规范；两个测试树共用同一把签名密钥。
  $keygen = & (Join-Path $Bin 'relayup_sign.exe') keygen --id ci --out "$root\signing-key"
  $key = ($keygen | Where-Object { $_ -like 'public_key_spec=*' }) -replace '^public_key_spec=', ''
  if (-not $key) { throw 'keygen 未输出公钥' }
  Copy-Item "$root\signing-key.secret" "$negRoot\signing-key.secret"
  New-Journal $root
  New-Journal $negRoot

  & $installScript `
    -Helper (Join-Path $Bin 'relayup_helper.exe') -Boot (Join-Path $Bin 'relayup_boot.exe') `
    -Product $product -InstallRoot "$root\install" -RelaunchExe 'app.exe' `
    -PublicKey $key -ClientExe (Join-Path $Bin 'relayup_app.exe') -WorkRoot $work `
    -AllowUnsigned -RequirePlatformSignature:$false -HealthTimeoutMs $HealthTimeoutMs -KeepBackups 1
  $installed = $true

  # 负向：要求客户端签名时，未签名更新器必须被拒绝且不得替换文件。
  $original = Get-Content -LiteralPath $configPath -Raw
  $tampered = $original -replace '"require_signed_client":\s*(true|false)',
    '"require_signed_client": true'
  try {
    Set-Content -LiteralPath $configPath -Value $tampered -NoNewline
    $negativeExit = Invoke-Apply $negRoot
  }
  finally {
    Set-Content -LiteralPath $configPath -Value $original -NoNewline
  }
  if ($negativeExit -eq 0) { throw '未签名客户端未被拒绝' }
  if (Test-Path "$negRoot\install\new.txt") { throw '被拒绝后仍替换了文件' }
  Write-Host "NEGATIVE_UNSIGNED_CLIENT_REJECTED exit=$negativeExit"

  # 正向：开发模式（require_signed_client=false）应完成提权更新并提交事务。
  $exit = Invoke-Apply $root
  if ($exit -ne 0) { throw "更新器退出码 $exit" }

  $deadline = (Get-Date).AddSeconds(30)
  $journal = $null
  while ((Get-Date) -lt $deadline) {
    $journal = Get-ChildItem -Path $root -Recurse -Filter 'journal.json' -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -like '*\.relayup-*\journal\*' } | Select-Object -First 1
    if ($journal -and (Get-Content $journal.FullName -Raw) -match '"state": "committed"') { break }
    Start-Sleep -Milliseconds 300
  }
  if (-not $journal -or (Get-Content $journal.FullName -Raw) -notmatch '"state": "committed"') {
    throw '事务未提交'
  }
  if (-not (Test-Path "$root\install\new.txt")) { throw '缺少新版本文件' }
  if (Test-Path "$root\install\old.txt") { throw '旧版本文件残留' }

  Write-Host 'WINDOWS_UAC_HELPER_OK'
}
catch {
  ($_ | Out-String) | Set-Content "$LogPath.err.txt"
  throw
}
finally {
  if ($installed) {
    try { & $uninstallScript -Destination $destination 2>&1 | Out-Null } catch { }
  }
  Remove-Item -Recurse -Force $root, $negRoot, $work -ErrorAction SilentlyContinue
  Stop-Transcript | Out-Null
}
