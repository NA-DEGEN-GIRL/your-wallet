# scripts/release-android.ps1 — 넘길 Android 앱을 한 번에: 빌드 → (처음이면 키 만들기) → 서명 → (원하면) 설치([15] §13·§14.2,
# §18 139; 2026-12-15, 주인 위임 결정(2026-11-23)). 주인(또는 저장소를 받아 스스로 빌드하는 사람)이 자기 PC에서 돈다.
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-android.ps1 [-Offline] [-Install [-Serial <장치>] [-User 0]]
#        [-Apk <서명 전 APK> [-Sha256 <값>]] [-KeyDir <키 폴더>] [-ToolRoot <폴더>]
#   (인자 없음)  바뀐 파일 없는 체크아웃에서 build-android.ps1 -Release로 서명 전 APK와 기록을 만들고, sign-android.ps1로 서명한다.
#                키 폴더(기본 %LOCALAPPDATA%\signing-keys\android)가 없거나 비었으면 sign-android.ps1이 'NEW'를 치라고 물은 뒤
#                make-android-key.ps1로 키를 먼저 한 번 만든다(암호를 정해 두 번, 확인으로 한 번). 그다음부터는 암호를 한 번 친다.
#   -Apk         빌드하지 않고 이미 있는 서명 전 APK에 서명한다(예: 넘겨받은 파일). -Sha256이 없으면 그 옆의 기록을 읽고, 그 값이
#                커밋된 android\handover-unsigned.sha256과 같아야 한다(sign-android.ps1). 빌드하는 길은 그 빌드의 값을 넘긴다.
#   -Install     서명한 APK를 install-android.ps1로 USB(adb)의 폰에 넣는다(키 옆의 고정 인증서와 대조; 끝에 USB 디버깅 끄기).
#   -NewKey      키 폴더가 없거나 비었을 때 묻지 않고 새 키를 만든다(없으면 sign-android.ps1이 'NEW'를 치라고 묻는다; 2026-12-15 검토).
#   -Throwaway   시험 전용(에이전트의 버릴 시험 키): 그대로 sign-android.ps1에 넘긴다.
# 이 스크립트는 세 스크립트를 차례로 부를 뿐이고, 검사는 모두 그 스크립트의 것 그대로다(서명 전 파일의 SHA-256, 서명 전·정렬,
# v1 끔·v2·v3, 서명자 하나, 고정 인증서, zip 항목이 그대로, 키 폴더의 자리와 ACL). 암호는 keytool·apksigner가 숨겨 묻는다 —
# 이 스크립트는 암호를 인자·환경 변수·파일로 받지 않는다. 따로 도는 길(make-android-key.ps1 → sign-android.ps1 →
# install-android.ps1)도 그대로 남는다.
[CmdletBinding()]
param(
    [string]$Apk = "",
    [string]$Sha256 = "",
    [switch]$Offline,
    [switch]$Install,
    [string]$Serial = "",
    [int]$User = 0,
    [int]$AdbPort = 5037,
    [string]$KeyDir = "",
    [string]$ToolRoot = "",
    [switch]$Throwaway,
    [switch]$NewKey
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$script:YwTag = "release-android"
. (Join-Path $PSScriptRoot "lib\android-release.ps1")
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$KeyDir = Get-YwKeyDir $KeyDir
if ($Install -and $Throwaway) { Stop-Yw "-Install is not for a throwaway key: install a throwaway build with install-android.ps1 and -CertSha256" }
if ($Sha256 -and -not $Apk) { Stop-Yw "-Sha256 goes with -Apk (a built APK is checked against its own record)" }

# 1. 빌드(없으면 -Apk).
if (-not $Apk) {
    $outDir = Join-Path $RepoRoot "android\app\build\outputs\yw"
    $started = [DateTime]::UtcNow.AddSeconds(-2)
    $buildArgs = @{ Release = $true }
    if ($Offline) { $buildArgs.Offline = $true }
    if ($ToolRoot) { $buildArgs.ToolRoot = $ToolRoot }
    Write-Host "release-android: 1/3 building the unsigned release APK (build-android.ps1 -Release)"
    & (Join-Path $PSScriptRoot "build-android.ps1") @buildArgs
    if ($LASTEXITCODE -ne 0) { Stop-Yw "build-android.ps1 -Release failed (exit $LASTEXITCODE): nothing was signed" }
    $made = @(Get-ChildItem -LiteralPath $outDir -Filter "*-unsigned.apk" -File | Where-Object { $_.LastWriteTimeUtc -ge $started } | Sort-Object LastWriteTimeUtc -Descending)
    if ($made.Count -lt 1) { Stop-Yw "the build made no *-unsigned.apk in android\app\build\outputs\yw" }
    $Apk = $made[0].FullName
    # 2026-12-15 검토([15] §18 139 (5)): 이 실행이 방금 쓴 기록의 값을 넘긴다(sign-android.ps1은 -Sha256 없이 받는 기록을 커밋된
    # 넘길 값과만 대조한다).
    $Sha256 = Get-YwRecordSha256 $Apk
    if (-not $Sha256) { Stop-Yw "the build wrote no record with one 'sha256:' line beside $([IO.Path]::GetFileName($Apk))" }
} else {
    if (-not (Test-Path -LiteralPath $Apk -PathType Leaf)) { Stop-Yw "no file -Apk" }
    $Apk = [IO.Path]::GetFullPath($Apk)
}

# 2. 서명(처음이면 키를 먼저 만든다).
Write-Host "release-android: 2/3 signing $([IO.Path]::GetFileName($Apk))"
$signArgs = @{ Apk = $Apk; KeyDir = $KeyDir }
if ($Sha256) { $signArgs.Sha256 = $Sha256 }
if ($ToolRoot) { $signArgs.ToolRoot = $ToolRoot }
if ($Throwaway) { $signArgs.Throwaway = $true }
if ($NewKey) { $signArgs.NewKey = $true }
& (Join-Path $PSScriptRoot "sign-android.ps1") @signArgs
if ($LASTEXITCODE -ne 0) { Stop-Yw "sign-android.ps1 failed (exit $LASTEXITCODE)" }
$base = [IO.Path]::GetFileNameWithoutExtension($Apk)
if ($base.EndsWith("-unsigned")) { $base = $base.Substring(0, $base.Length - "-unsigned".Length) }
$signed = Join-Path ([IO.Path]::GetDirectoryName($Apk)) "$base-signed.apk"
if (-not (Test-Path -LiteralPath $signed -PathType Leaf)) { Stop-Yw "the signed APK is not where sign-android.ps1 writes it" }

# 3. 설치(원하면).
if (-not $Install) {
    Write-Host ""
    Write-Host "release-android: OK - signed APK $signed"
    Write-Host "release-android: to install it over USB (next time: add -Install): powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install-android.ps1 -Apk `"$signed`""
    exit 0
}
Write-Host "release-android: 3/3 installing over USB (install-android.ps1)"
$installArgs = @{ Apk = $signed; KeyDir = $KeyDir; User = $User; AdbPort = $AdbPort }
if ($Serial) { $installArgs.Serial = $Serial }
if ($ToolRoot) { $installArgs.ToolRoot = $ToolRoot }
& (Join-Path $PSScriptRoot "install-android.ps1") @installArgs
if ($LASTEXITCODE -ne 0) { Stop-Yw "install-android.ps1 failed (exit $LASTEXITCODE)" }
Write-Host "release-android: OK"
exit 0
