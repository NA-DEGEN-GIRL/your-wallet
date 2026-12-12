# scripts/sign-android.ps1 — 확인한 서명 전 APK에 주인의 release 키로 서명한다([15] §13·§14.2, §18 53·128; 2026-12-12 A7-8). 주인이 돈다.
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sign-android.ps1 -Apk <서명 전 APK> -Sha256 <기록된 SHA-256>
#        [-KeyDir <키 폴더>] [-Out <서명한 APK>] [-ToolRoot <폴더>]
#   -Apk     build-android.ps1 -Release가 만든 정렬된 서명 전 APK(android\app\build\outputs\yw\yw-<판>-<번호>-<커밋>-unsigned.apk).
#   -Sha256  그 기록(같은 이름의 .record.txt, 끝난 앱은 docs/acceptance의 A7-9 기록)에 적힌 서명 전 SHA-256. 다른 파일은 거부한다.
#   -KeyDir  make-android-key.ps1이 만든 키 폴더(없으면 %LOCALAPPDATA%\signing-keys\android). 그 옆 release.cert-sha256.txt의
#            인증서만 받는다.
#   -Throwaway  시험 전용(에이전트의 버릴 시험 키): 임시 폴더의 키와 돌린 표준 입력의 암호를 받는다.
# 순서: 1 고정된 JDK·build-tools 확인 → 2 키 폴더의 자리·ACL(이 사용자만)과 고정 인증서 → 3 입력을 출력 폴더의 사본으로 옮겨
# 그 사본의 SHA-256이 -Sha256과 같은지(다르면 멈춤; 이후는 그 사본만 읽는다), 서명 전인지(check-android-deps.mjs unsigned),
# 16 KB 정렬(zipalign -c -P 16) → 4 apksigner sign(v1 끔, v2·v3; 암호는 apksigner가 숨겨 묻는다 — 이 스크립트는 암호를
# 인자·환경 변수·파일로 받지 않는다) → 5 apksigner verify: v1 거짓, v2·v3 참, 서명자 하나, 그 인증서가 고정된 것 → 6 zip 항목이
# 서명 전과 같음(check-android-deps.mjs signed: 이름·순서·압축 방식·CRC·크기·바이트, v1 서명 파일 없음) → 7 정렬 다시. 4–7 중
# 하나라도 어긋나면 출력을 지우고 멈춘다. 끝에 서명한 APK의 크기·SHA-256과 인증서 SHA-256을 찍는다: 폰에 넣기 전에 다른 길로
# 대조한다(docs/android-install.ko.md).
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Apk,
    [Parameter(Mandatory = $true)][string]$Sha256,
    [string]$KeyDir = "",
    [string]$Out = "",
    [string]$ToolRoot = "",
    [switch]$Throwaway
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$script:YwTag = "sign-android"
. (Join-Path $PSScriptRoot "lib\android-release.ps1")
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$CheckDeps = Join-Path $RepoRoot "scripts\check-android-deps.mjs"

$Tools = Get-YwToolRoot $ToolRoot
$tool = Get-YwTools $RepoRoot $Tools
$expected = ConvertTo-YwSha256 $Sha256 "-Sha256"
if (-not $KeyDir) {
    if (-not $env:LOCALAPPDATA) { Stop-Yw "no -KeyDir and LOCALAPPDATA is not set" }
    $KeyDir = Join-Path $env:LOCALAPPDATA "signing-keys\android"
}
$key = Get-YwKey ([IO.Path]::GetFullPath($KeyDir)) $RepoRoot $Tools $Throwaway.IsPresent
if (-not (Test-Path -LiteralPath $Apk -PathType Leaf)) { Stop-Yw "no file -Apk" }
$Apk = [IO.Path]::GetFullPath($Apk)
if (-not $Out) {
    $base = [IO.Path]::GetFileNameWithoutExtension($Apk)
    if ($base.EndsWith("-unsigned")) { $base = $base.Substring(0, $base.Length - "-unsigned".Length) }
    $Out = Join-Path ([IO.Path]::GetDirectoryName($Apk)) "$base-signed.apk"
}
$Out = [IO.Path]::GetFullPath($Out)
if (Test-Path -LiteralPath $Out) { Stop-Yw "the output exists already: move or delete it first" }
if (Test-YwUnder $Out (Join-Path $RepoRoot "android\app\src")) { Stop-Yw "the output may not go into the sources" }

# 3. 입력의 사본: 확인한 바이트만 서명하게(확인과 서명 사이에 입력이 바뀌어도 사본은 그대로다).
$work = "$Out.input"
Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
Copy-Item -LiteralPath $Apk -Destination $work
function Stop-Sign([string]$Message) {
    Remove-Item -LiteralPath $Out -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath "$Out.idsig" -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
    Stop-Yw $Message
}
$actual = Get-YwSha256 $work
if ($actual -ne $expected) { Stop-Sign "the APK's SHA-256 is $actual, not the checked ${expected}: nothing was signed" }
& node $CheckDeps unsigned $work
if ($LASTEXITCODE -ne 0) { Stop-Sign "the input is not an unsigned APK" }
& $tool.Zipalign -c -P 16 4 $work
if ($LASTEXITCODE -ne 0) { Stop-Sign "the input is not 16 KB aligned (zipalign -c -P 16)" }

# 4. 서명. 암호는 apksigner가 묻는다("Keystore password for signer #1").
Assert-YwHiddenPrompt $Throwaway.IsPresent
Write-Host "sign-android: input SHA-256 $actual matches; apksigner asks for the key's password (hidden)."
& $tool.Apksigner sign --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false `
    --ks $key.Key --ks-type PKCS12 --ks-key-alias $script:YwKeyAlias --out $Out $work
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Out -PathType Leaf)) { Stop-Sign "apksigner sign (exit $LASTEXITCODE)" }

# 5. 서명과 인증서.
$signature = Get-YwSignature $tool.Apksigner $Out
if (-not $signature.Ok) { Stop-Sign "the signature is not as expected: $($signature.Problems -join '; ')" }
if ($signature.Cert -ne $key.CertSha256) { Stop-Sign "signed with certificate $($signature.Cert), not the pinned $($key.CertSha256): the output was deleted" }
# 6. 항목이 서명 전과 같은지.
& node $CheckDeps signed $work $Out
if ($LASTEXITCODE -ne 0) { Stop-Sign "the signed APK's entries differ from the checked input" }
# 7. 정렬.
& $tool.Zipalign -c -P 16 4 $Out
if ($LASTEXITCODE -ne 0) { Stop-Sign "the signed APK is not 16 KB aligned" }
Remove-Item -LiteralPath $work -Force
Remove-Item -LiteralPath "$Out.idsig" -Force -ErrorAction SilentlyContinue

$signedSha = Get-YwSha256 $Out
Write-Host ""
Write-Host "sign-android: OK"
Write-Host "  signed APK: $Out"
Write-Host "  size: $((Get-Item -LiteralPath $Out).Length) bytes"
Write-Host "  SHA-256: $signedSha"
Write-Host "  certificate SHA-256: $($signature.Cert) (the pinned one)"
Write-Host "  unsigned input SHA-256: $actual"
Write-Host "Compare the APK's SHA-256 and the certificate SHA-256 over a second channel before installing it."
Write-Host "Install: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install-android.ps1 -Apk `"$Out`" -Sha256 $signedSha -CertSha256 $($signature.Cert)"
exit 0
