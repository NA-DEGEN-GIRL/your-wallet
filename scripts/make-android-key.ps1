# scripts/make-android-key.ps1 — Android release 서명 키를 한 번 만든다([15] §14.2, §18 53·128; 2026-12-12 A7-8). 주인이 자기 PC에서 돈다.
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/make-android-key.ps1 [-KeyDir <폴더>] [-ToolRoot <폴더>]
#   -KeyDir   키 폴더(없으면 %LOCALAPPDATA%\signing-keys\android). 저장소·지갑 데이터·도구 폴더·동기화 폴더·네트워크 경로·
#             접합 밖이어야 하고, 비어 있거나 없어야 한다. 스크립트가 만들고 이 사용자만 읽게 한다(상속 끊음, 규칙 하나).
#   -Throwaway  시험 전용: 임시 폴더(TEMP) 아래의 키 폴더만 받고(2026-12-12 A7-8 검토: 전에는 허락만 했다), 돌린 표준 입력의 암호를 받는다(에이전트의 버릴 시험 키; 진짜 release 키에는 쓰지 않는다).
# 하는 일: 고정된 JDK의 keytool -genkeypair(PKCS12, RSA 4096, SHA256withRSA, 10 000일, 별칭 release, 이름 "CN=Your Wallet")가
# 암호를 숨겨 두 번 묻는다(이 스크립트는 암호를 인자·환경 변수·파일로 받지 않고 보지도 않는다). 그다음 keytool -exportcert가 한 번 더
# 묻고(암호를 기억하는지의 확인), 인증서의 SHA-256을 키 옆의 release.cert-sha256.txt에 적고 찍는다 — 이 값은 sign-android.ps1과
# install-android.ps1이 받는 유일한 인증서다. 저장소에는 넣지 않는다. 키 파일·암호를 잃으면 업데이트할 수 없고, 새 키의 설치는
# 앱을 지워야 하므로 지갑 파일이 지워진다(복구 단어로 다시 만든다).
[CmdletBinding()]
param(
    [string]$KeyDir = "",
    [string]$ToolRoot = "",
    [switch]$Throwaway
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$script:YwTag = "make-android-key"
. (Join-Path $PSScriptRoot "lib\android-release.ps1")
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path

$Tools = Get-YwToolRoot $ToolRoot
$tool = Get-YwTools $RepoRoot $Tools
if (-not $KeyDir) {
    if (-not $env:LOCALAPPDATA) { Stop-Yw "no -KeyDir and LOCALAPPDATA is not set" }
    $KeyDir = Join-Path $env:LOCALAPPDATA "signing-keys\android"
}
$KeyDir = [IO.Path]::GetFullPath($KeyDir)
$problems = @(Get-YwKeyPlaceProblems $KeyDir $RepoRoot $Tools $Throwaway.IsPresent)
if ($problems.Count -gt 0) { Stop-Yw "the key folder is not a safe place: $($problems -join '; ')" }
if (Test-Path -LiteralPath $KeyDir) {
    if (-not (Test-Path -LiteralPath $KeyDir -PathType Container)) { Stop-Yw "-KeyDir is a file" }
    if (@(Get-ChildItem -LiteralPath $KeyDir -Force).Count -gt 0) { Stop-Yw "the key folder is not empty (a key is never made over another; choose a new folder)" }
}
Assert-YwHiddenPrompt $Throwaway.IsPresent

[void](New-Item -ItemType Directory -Force -Path $KeyDir)
Set-YwOwnerOnly $KeyDir
$problem = Get-YwOwnerOnlyProblem $KeyDir $true
if ($problem) { Stop-Yw "could not make the key folder owner-only: it $problem" }

$key = Join-Path $KeyDir $script:YwKeyFile
$der = Join-Path $KeyDir "release.cert.der"
# -Throwaway with a redirected input: the first Java process would read ahead every line of the shared input, so the
# lines are handed to each keytool here (the throwaway test key's password only; a real run types into keytool's prompt).
$fed = $Throwaway -and [Console]::IsInputRedirected
$feed = @()
if ($fed) { $feed = @(1..3 | ForEach-Object { [Console]::In.ReadLine() }) }
$genArgs = @("-genkeypair", "-keystore", $key, "-storetype", "PKCS12", "-alias", $script:YwKeyAlias, "-keyalg", "RSA", "-keysize", "4096",
    "-sigalg", "SHA256withRSA", "-validity", "10000", "-dname", "CN=Your Wallet")
Write-Host "make-android-key: keytool asks for a new password twice (hidden). Use a long one and write it down on paper, apart from the key."
if ($fed) { $exit = Invoke-YwFed $tool.Keytool $genArgs $feed[0..1] } else { & $tool.Keytool @genArgs; $exit = $LASTEXITCODE }
if ($exit -ne 0 -or -not (Test-Path -LiteralPath $key -PathType Leaf)) {
    Remove-Item -LiteralPath $key -Force -ErrorAction SilentlyContinue
    Stop-Yw "keytool -genkeypair (exit $exit); no key was kept"
}
Write-Host "make-android-key: keytool asks for the password once more to read the certificate (this checks that you remember it)."
$exportArgs = @("-exportcert", "-keystore", $key, "-storetype", "PKCS12", "-alias", $script:YwKeyAlias, "-file", $der)
if ($fed) { $exit = Invoke-YwFed $tool.Keytool $exportArgs @($feed[2]) } else { & $tool.Keytool @exportArgs; $exit = $LASTEXITCODE }
$feed = $null
if ($exit -ne 0 -or -not (Test-Path -LiteralPath $der -PathType Leaf)) {
    Remove-Item -LiteralPath $der -Force -ErrorAction SilentlyContinue
    Stop-Yw "keytool -exportcert (exit $exit): the key is in the folder but its certificate is not pinned; if the password was mistyped, delete the folder's contents and run this again"
}
$cert = Get-YwSha256 $der
Remove-Item -LiteralPath $der -Force
[IO.File]::WriteAllText((Join-Path $KeyDir $script:YwCertFile), "$cert`n", (New-Object Text.UTF8Encoding $false))
foreach ($path in $key, (Join-Path $KeyDir $script:YwCertFile)) {
    $problem = Get-YwOwnerOnlyProblem $path $false
    if ($problem) { Stop-Yw "$([IO.Path]::GetFileName($path)) $problem" }
}
Write-Host ""
Write-Host "make-android-key: OK"
Write-Host "  key folder: $KeyDir (owner-only)"
Write-Host "  certificate SHA-256: $cert"
Write-Host "  (also in $($script:YwCertFile) beside the key; sign-android.ps1 and install-android.ps1 accept only this certificate)"
Write-Host "Next: copy the key folder to a second, offline place (a USB drive kept apart), and keep the paper with the password"
Write-Host "apart from both. Without the key and its password no update can be installed over the app."
exit 0
