# scripts/build-testapps.ps1 — 에뮬레이터 전용 적대 시험 앱(android/testapps)을 만든다(spec/15 §8.2·§8.3·§16 P0-13·P0-14,
# spec/09 §2.6; 2026-11-28 A5-1). 게이트에 없고 Gradle 하위 프로젝트도 아니다: 고정된 JDK의 javac, SDK build-tools의
# d8·aapt2·zipalign·apksigner와 platforms 의 android.jar만 쓴다. 지갑 APK에는 들어가지 않는다(scripts/check-android-deps.mjs가
# 모든 classes*.dex에서 dev/yw/lab 클래스 이름을 찾으면 실패). 폰에는 보내지 않는다(주인의 AND-O2만 예외, spec/09 §2.6).
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-testapps.ps1 -OutDir <폴더> -SignKey <키스토어.p12>
#        -SignPassFile <암호 파일> [-ToolRoot <폴더>]
#   만드는 것: <OutDir>\lab-cover.apk(겹침 창 앱), lab-reader.apk(도구 아닌 접근성 서비스, 라벨에 U+202E·U+200B),
#   lab-helper.apk(isAccessibilityTool을 거짓 선언한 같은 서비스), lab-probe.apk(2026-12-04 A5-6: assist 구조·스크린숏을 받는
#   비서, 자동 완성 서비스, MediaProjection 녹화기 — spec/15 §9.1, §16 P0-15의 에뮬레이터 몫). 키는 저장소 밖의 시험 키만 쓴다.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$SignKey,
    [Parameter(Mandatory = $true)][string]$SignPassFile,
    [string]$ToolRoot = ""
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Stop-Build([string]$Message) { throw "testapps: FAIL $Message" }
function Invoke-Tool([string]$What, [string]$Exe, [string[]]$ArgList) {
    $out = @(& $Exe @ArgList 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 20 | ForEach-Object { Write-Host "  $_" }; Stop-Build "$What (exit $LASTEXITCODE)" }
}

$Repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$Tools = if ($ToolRoot) { $ToolRoot } elseif ($env:YW_ANDROID_TOOLS) { $env:YW_ANDROID_TOOLS } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "build-cache\droid" } else { "" }
if (-not $Tools) { Stop-Build "no tool folder" }
$Versions = @{}
foreach ($line in [IO.File]::ReadAllLines((Join-Path $Repo "android\toolchain.sha256"))) {
    if ($line -match '^version (\S+) (\S+)(?: (\S+))?$') { $Versions[$Matches[1]] = @($Matches[2], $Matches[3]) }
}
$JavaHome = Join-Path $Tools ("jdk17\jdk-" + $Versions["jdk"][0])
$Sdk = Join-Path $Tools "sdk"
$BuildTools = Join-Path $Sdk ("build-tools\" + $Versions["build-tools"][0])
$AndroidJar = Join-Path $Sdk ("platforms\" + $Versions["platform"][0] + "\android.jar")
foreach ($need in (Join-Path $JavaHome "bin\javac.exe"), (Join-Path $BuildTools "aapt2.exe"), (Join-Path $BuildTools "d8.bat"), $AndroidJar, $SignKey, $SignPassFile) {
    if (-not (Test-Path -LiteralPath $need)) { Stop-Build "missing $need" }
}
# 2026-12-12 A7-8 검토(spec/15 §14.2, §18 128 (4)): 주인의 release 키(옆에 고정 인증서 파일, 또는 %LOCALAPPDATA%\signing-keys 아래)는
# 받지 않는다 — 시험 앱은 시험 키로만 서명한다(build-android.ps1 -SignKey와 같은 규칙).
$SignKeyFull = [IO.Path]::GetFullPath($SignKey)
$OwnerKeys = if ($env:LOCALAPPDATA) { [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA "signing-keys")).TrimEnd('\') + '\' } else { "" }
if ((Test-Path -LiteralPath (Join-Path ([IO.Path]::GetDirectoryName($SignKeyFull)) "release.cert-sha256.txt")) -or
    ($OwnerKeys -and $SignKeyFull.StartsWith($OwnerKeys, [StringComparison]::OrdinalIgnoreCase))) {
    Stop-Build "-SignKey is for a test key only, never the release key"
}
$env:JAVA_HOME = $JavaHome
$env:PATH = (Join-Path $JavaHome "bin") + ";" + $env:PATH
if ($env:LOCALAPPDATA) { $env:TEMP = Join-Path $env:LOCALAPPDATA "Temp"; $env:TMP = $env:TEMP }

$Source = Join-Path $Repo "android\testapps"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Work = Join-Path $OutDir "work"
if (Test-Path -LiteralPath $Work) { Remove-Item -LiteralPath $Work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Work | Out-Null
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

# 앱 하나 = 매니페스트 폴더, Java 패키지 폴더, 리소스(있으면).
$Apps = @(
    @{ Name = "cover"; Java = "dev\yw\lab\cover" },
    @{ Name = "reader"; Java = "dev\yw\lab\a11y" },
    @{ Name = "helper"; Java = "dev\yw\lab\a11y" },
    @{ Name = "probe"; Java = "dev\yw\lab\probe" }
)
foreach ($app in $Apps) {
    $name = $app.Name
    $dir = Join-Path $Work $name
    $classes = Join-Path $dir "classes"
    $dex = Join-Path $dir "dex"
    New-Item -ItemType Directory -Force -Path $classes, $dex | Out-Null
    $javaFiles = @(Get-ChildItem -LiteralPath (Join-Path (Join-Path $Source "src") $app.Java) -Filter *.java | ForEach-Object { $_.FullName })
    Invoke-Tool "javac $name" (Join-Path $JavaHome "bin\javac.exe") (@("--release", "17", "-encoding", "UTF-8", "-classpath", $AndroidJar, "-d", $classes) + $javaFiles)
    $classFiles = @(Get-ChildItem -LiteralPath $classes -Recurse -Filter *.class | ForEach-Object { $_.FullName })
    Invoke-Tool "d8 $name" (Join-Path $BuildTools "d8.bat") (@("--release", "--min-api", "29", "--lib", $AndroidJar, "--output", $dex) + $classFiles)
    $linkArgs = @("link", "-I", $AndroidJar, "--manifest", (Join-Path (Join-Path $Source $name) "AndroidManifest.xml"),
        "--min-sdk-version", "29", "--target-sdk-version", "36", "-o", (Join-Path $dir "base.apk"))
    $res = Join-Path (Join-Path $Source $name) "res"
    if (Test-Path -LiteralPath $res) {
        $compiled = Join-Path $dir "res.zip"
        Invoke-Tool "aapt2 compile $name" (Join-Path $BuildTools "aapt2.exe") @("compile", "--dir", $res, "-o", $compiled)
        $linkArgs += $compiled
    }
    Invoke-Tool "aapt2 link $name" (Join-Path $BuildTools "aapt2.exe") $linkArgs
    $zip = [IO.Compression.ZipFile]::Open((Join-Path $dir "base.apk"), [IO.Compression.ZipArchiveMode]::Update)
    try { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $dex "classes.dex"), "classes.dex") } finally { $zip.Dispose() }
    $aligned = Join-Path $dir "aligned.apk"
    Invoke-Tool "zipalign $name" (Join-Path $BuildTools "zipalign.exe") @("-f", "4", (Join-Path $dir "base.apk"), $aligned)
    $out = Join-Path $OutDir "lab-$name.apk"
    Invoke-Tool "apksigner $name" (Join-Path $BuildTools "apksigner.bat") @("sign", "--ks", $SignKey, "--ks-pass", "file:$SignPassFile", "--out", $out, $aligned)
    Write-Host "testapps: $out"
}
Remove-Item -LiteralPath $Work -Recurse -Force
Write-Host "testapps: OK"
