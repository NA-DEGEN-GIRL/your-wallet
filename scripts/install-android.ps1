# scripts/install-android.ps1 — 서명한 APK를 adb로 폰의 개인 프로필에 넣는다([15] §14.1·§14.2, §18 128; 2026-12-12 A7-8). 주인이 돈다.
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install-android.ps1 -Apk <서명한 APK> [-Sha256 <그 SHA-256>]
#        [-CertSha256 <인증서 SHA-256>] [-KeyDir <키 폴더>] [-Serial <장치>] [-User 0] [-AdbPort 5037] [-ToolRoot <폴더>]
#   -CertSha256  받는 서명 인증서. 없으면 키 폴더(-KeyDir, 없으면 %LOCALAPPDATA%\signing-keys\android) 옆의 고정 인증서
#            release.cert-sha256.txt(이 사용자만 읽는지와 자리를 본다)를 읽는다 — 키가 있는 PC에서 넣을 때. 키가 없는 PC에서는
#            sign-android.ps1이 찍은 값을 다른 길로 옮겨 와 준다.
#   -Sha256  (선택) 서명한 APK의 SHA-256: 주면 같지 않을 때 넣지 않는다.
#   (2026-12-15, [15] §18 139, 주인 위임 결정(2026-11-23)) 두 값이 선택이 되었다. 전에는 둘 다 꼭 주어야 했고 종이에서 옮겨 쳤다 —
#   같은 PC가 방금 만든 값끼리의 대조라 얻는 것이 적었다. 인증서 대조는 그대로다(키 옆의 고정 값과).
#   -Serial  adb devices에 보이는 장치(하나뿐이면 없어도 된다). 'unauthorized'면 폰의 USB 디버깅 허용 창에 답한 뒤 다시 돈다.
#   -User    넣을 사용자(기본 0 = 개인 프로필). pm list users를 보이고, 작업 프로필·Private Space 같은 프로필 사용자에는 넣지 않는다.
#   -AdbPort adb 서버의 포트(기본 5037). 5037이 아닌데 그 포트에 서버가 없으면 멈춘다(제한 없는 서버를 새로 띄우지 않는다 —
#            에이전트는 실험실의 에뮬레이터 전용 서버에만 쓴다, [09] §2.6).
# 순서: 1 APK의 SHA-256 → 2 apksigner verify(v1 거짓, v2·v3 참, 서명자 하나, 인증서 = -CertSha256) → 3 장치 하나와 그 API →
# 4 pm list users와 대상 사용자 → 5 adb install -r --user <N>(같은 키·더 큰 versionCode의 업데이트는 데이터를 지키고, 다른 키는
# Android가 거부한다 — 이 스크립트는 지우고 다시 넣지 않는다: 지우면 지갑 파일이 지워진다) → 6 설치된 판 → 7 USB 디버깅 끄기
# (확인받고, 장치가 adb에서 사라졌는지 본다; 에뮬레이터는 건너뛴다).
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Apk,
    [string]$Sha256 = "",
    [string]$CertSha256 = "",
    [string]$KeyDir = "",
    [string]$Serial = "",
    [int]$User = 0,
    [int]$AdbPort = 5037,
    [string]$ToolRoot = ""
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$script:YwTag = "install-android"
. (Join-Path $PSScriptRoot "lib\android-release.ps1")
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path

$Tools = Get-YwToolRoot $ToolRoot
$tool = Get-YwTools $RepoRoot $Tools
$wantApk = if ($Sha256) { ConvertTo-YwSha256 $Sha256 "-Sha256" } else { "" }
if ($CertSha256) {
    $wantCert = ConvertTo-YwSha256 $CertSha256 "-CertSha256"
} else {
    $wantCert = (Get-YwKey (Get-YwKeyDir $KeyDir) $RepoRoot $Tools $false).CertSha256
    Write-Host "install-android: the accepted certificate is the one pinned beside the key ($wantCert)"
}
if (-not (Test-Path -LiteralPath $Apk -PathType Leaf)) { Stop-Yw "no file -Apk" }
$Apk = [IO.Path]::GetFullPath($Apk)

# 1–2. 파일과 서명.
$actual = Get-YwSha256 $Apk
if ($wantApk -and $actual -ne $wantApk) { Stop-Yw "the APK's SHA-256 is $actual, not ${wantApk}: not installed" }
$signature = Get-YwSignature $tool.Apksigner $Apk
if (-not $signature.Ok) { Stop-Yw "the signature is not as expected: $($signature.Problems -join '; ')" }
if ($signature.Cert -ne $wantCert) { Stop-Yw "signed with certificate $($signature.Cert), not ${wantCert}: not installed" }
Write-Host "install-android: APK SHA-256 $actual$(if ($wantApk) { ' matches' } else { '' }); certificate matches"

# 3. adb: 늘 -P와 -s를 준다.
$listening = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq $AdbPort })
if ($AdbPort -ne 5037 -and $listening.Count -eq 0) {
    Stop-Yw "no adb server listens on port $AdbPort (this script starts one only on the default port)"
}
function Invoke-YwAdb([string[]]$AdbArgs) {
    # Windows PowerShell turns an empty stderr line into a RemoteException record: dropped.
    $out = @(& $tool.Adb -P "$AdbPort" @AdbArgs 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -ne "System.Management.Automation.RemoteException" })
    $script:AdbExit = $LASTEXITCODE
    return $out
}
$lines = @(Invoke-YwAdb @("devices") | Where-Object { $_ -match '^\S+\s+\S+$' -and $_ -notmatch '^List of devices' })
if ($Serial) {
    $mine = @($lines | Where-Object { ($_ -split '\s+')[0] -eq $Serial })
    if ($mine.Count -ne 1) { Stop-Yw "adb does not list $Serial" }
} else {
    if ($lines.Count -ne 1) { Stop-Yw "adb lists $($lines.Count) devices: connect only the phone, or name it with -Serial" }
    $mine = $lines
    $Serial = ($lines[0] -split '\s+')[0]
}
$state = ($mine[0] -split '\s+')[1]
if ($state -ne "device") { Stop-Yw "$Serial is '$state' (unauthorized: answer the USB debugging prompt on the phone, then run this again)" }
function Invoke-YwDevice([string[]]$AdbArgs) { return Invoke-YwAdb (@("-s", $Serial) + $AdbArgs) }
$sdk = ((Invoke-YwDevice @("shell", "getprop ro.build.version.sdk")) -join "").Trim()
$model = ((Invoke-YwDevice @("shell", "getprop ro.product.model")) -join "").Trim()
Write-Host "install-android: device $Serial ($model, API $sdk)"

# 4. 사용자. UserInfo{<id>:<이름>:<깃발>}; 깃발 0x1000(PROFILE)·0x20(MANAGED_PROFILE)인 사용자에는 넣지 않는다.
$users = @(Invoke-YwDevice @("shell", "pm list users") | Where-Object { $_ -match 'UserInfo\{' })
if ($users.Count -eq 0) { Stop-Yw "pm list users answered nothing" }
Write-Host "install-android: users on the phone:"
$target = $null
foreach ($line in $users) {
    if ($line -match 'UserInfo\{(\d+):[^:]*:([0-9a-fA-F]+)\}') {
        $id = [int]$Matches[1]
        $flags = [Convert]::ToInt32($Matches[2], 16)
        $isProfile = ($flags -band 0x1000) -ne 0 -or ($flags -band 0x20) -ne 0
        Write-Host ("  user {0}{1}" -f $id, $(if ($isProfile) { " (a profile: work profile, Private Space or another; not installed there)" } else { "" }))
        if ($id -eq $User) { $target = -not $isProfile }
    }
}
if ($null -eq $target) { Stop-Yw "the phone has no user $User" }
if (-not $target) { Stop-Yw "user $User is a profile (work profile, Private Space or another): install into the personal user only" }

# 5. 설치(업데이트면 -r이 데이터를 지킨다).
$before = @(Invoke-YwDevice @("shell", "pm list packages --user $User $($script:YwPackage)") | Where-Object { $_ -eq "package:$($script:YwPackage)" })
Write-Host "install-android: $(if ($before.Count -gt 0) { 'updating the installed app (its data stays)' } else { 'first install' }) for user $User"
$result = Invoke-YwDevice @("install", "-r", "--user", "$User", $Apk)
$result | ForEach-Object { Write-Host "  $_" }
if ($script:AdbExit -ne 0 -or -not ($result -match '^Success')) {
    if ($result -match 'INSTALL_FAILED_UPDATE_INCOMPATIBLE') {
        Stop-Yw "the installed app is signed with another key. Android refuses the update. Uninstalling deletes the wallet files on the phone: do it only for a test build with test data (docs/android-install.ko.md)"
    }
    if ($result -match 'INSTALL_FAILED_VERSION_DOWNGRADE') { Stop-Yw "the installed app has a higher versionCode: an older build cannot go over it" }
    Stop-Yw "adb install failed"
}

# 6. 설치된 판.
$info = @(Invoke-YwDevice @("shell", "dumpsys package $($script:YwPackage)") | Where-Object { $_ -match '^\s+(versionCode|versionName|firstInstallTime|lastUpdateTime)=' } | ForEach-Object { $_.Trim() } | Select-Object -Unique)
Write-Host "install-android: installed: $($info -join '; ')"

# 7. USB 디버깅 끄기([15] §14.2, §2.3): 켜진 채면 ADB를 손에 넣은 사람이 다른 앱을 넣거나 화면을 읽을 수 있다.
if ($Serial -match '^emulator-\d+$') {
    Write-Host "install-android: an emulator: USB debugging stays on (the lab needs it)"
} else {
    Write-Host ""
    Write-Host "Now turn USB debugging off on the phone: Settings > Developer options > USB debugging (and Wireless debugging) off."
    [void](Read-Host "Press Enter when it is off")
    Start-Sleep -Seconds 2
    $still = @(Invoke-YwAdb @("devices") | Where-Object { ($_ -split '\s+')[0] -eq $Serial })
    if ($still.Count -gt 0) { Write-Host "install-android: WARNING: $Serial is still listed by adb - USB debugging is still on" }
    else { Write-Host "install-android: $Serial is gone from adb (USB debugging off)" }
}
Write-Host "install-android: OK"
exit 0
