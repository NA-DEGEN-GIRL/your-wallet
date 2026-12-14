# scripts/android-lab.ps1 — Android 에뮬레이터 실험실(spec/09 §2.6, spec/15 §12·§18 56·63; 2026-11-26 A3-1). 게이트에 없다.
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/android-lab.ps1 <동작> [-Avd sp35] ...
#   setup      AVD와 시험 CA·잎 인증서(고정된 JDK의 keytool)와 탐침을 도구 폴더의 lab\에 만든다(이미지는 내려받지 않는다).
#   start      전용 adb 서버, 모의 서버(scripts/mock-chain.mjs), 에뮬레이터를 띄우고, 루팅·차단·hosts·시험 CA를 넣고, 차단을 증명한다.
#   check      차단 증명만(통과하지 않으면 1로 끝난다).
#   run        차단 증명 뒤에 바로 앱을 시작한다: -Component dev.yw.app/.MainActivity (앱을 시작하는 길은 이것뿐으로 쓴다).
#   adb        -Command 로 준 adb 명령 하나(대상은 늘 이 에뮬레이터; reboot·root는 없다). 명령마다 앞뒤로 차단의 싼 증명과 이 부팅의
#              전체 증명을 본다(뒤에서 실패하면 에뮬레이터를 끝낸다); 아는 앱 시작 꼴이면 앞에서 전체 증명을 다시 돈다.
#   stop       에뮬레이터·모의 서버·adb 서버를 끝낸다.
#   selfcheck  -Avds(없으면 전부)를 하나씩 start → 차단을 일부러 풀고 증명이 막는지 → 다시 막아 통과 → stop, 표를 쓴다.
#   lib        함수만 정의한다(점-소싱: . scripts/android-lab.ps1 lib).
#   demo       (2026-12-12 A7-8) 시스템 UI의 데모 모드: 상태 줄을 12:00, 배터리 가득, 알림 없음으로 고정한다(스크린숏이 PC·때마다 같게).
#   shot       (2026-12-12 A7-8) 지금 화면 하나를 -ShotFile <파일>.png로(screencap, 가로세로 절반). docs/screenshots/android의 그림은 이것과 같게 찍는다.
#   camera     (2026-12-13 A7-15) -Poster로 띄운 에뮬레이터의 가상 장면 카메라를 SDK의 녹화 매크로 -Macro <이름>(예: Walk_to_image_room,
#              포스터가 있는 방으로 걷기)대로 옮기거나 -Turn "<x>,<y>"(라디안, 지금 방향에서; 카메라가 열려 있을 때만)만큼 돌린다(spec/15 §16 P0-16).
# 규칙(spec/09 §2.6): 대상은 로컬 에뮬레이터뿐이다. adb는 새 SDK의 것을 USB를 열지 않는 서버(--one-device none), 전용 포트, mDNS 끔으로만
# 띄우고, 명령마다 자기 서버가 살아 있는지 보고 -s emulator-<포트>를 준다. 다른 장치가 하나라도 보이면 그 장치에 명령을 내지 않고 서버를
# 끝내고 멈춘다. 기본 adb 서버(5037)는 끄지도 켜지도 다시 켜지도 않는다(2026-12-14 A7-15: 다른 세션이 그것으로 폰을 쓴다; 전에는
# 실험실이 그것을 끝냈다): 실험실 에뮬레이터는 그 서버가 찾지 않는 포트에서 돌고, 그 서버가 그것을 보이면 실험실 에뮬레이터를 끝내고
# 멈춘다. 인터넷 차단은 안쪽 iptables·ip6tables가 한다: lo와 10.0.2.2의 모의 서버 포트 하나만 나가고(443은 그리로 바뀐다), PC의 다른
# 포트(프록시 포함)·DNS(10.0.2.3)·IPv6는 나가지 않는다. 비밀은 다루지 않는다: 키와 CA는 도구 폴더에만 있고 PC의 저장소에는 넣지 않는다.
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "start", "check", "run", "adb", "stop", "selfcheck", "demo", "shot", "camera", "lib")]
    [string]$Action = "check",
    [string]$Avd = "sp35",
    [string[]]$Avds = @(),
    [string]$Component = "",
    [string[]]$Command = @(),
    [string]$Record = "",
    [string]$ToolRoot = "",
    [switch]$KeepData,
    # 2026-12-11 A7-3(spec/15 §16 P0-16, spec/09 §2.6): 뒤 카메라를 가상 장면으로 하고 그 벽·탁자 포스터를 이 PNG로(QR 스캐너의 에뮬레이터 행). 비우면 AVD의 카메라 그대로.
    [string]$Poster = "",
    # 2026-12-12 A7-8: shot의 PNG 파일.
    [string]$ShotFile = "",
    # 2026-12-13 A7-15: camera의 회전(라디안 "x,y")과 SDK 매크로의 이름(emulator\resources\macros).
    [string]$Turn = "",
    [string]$Macro = ""
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$LabRepo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$LabTools = if ($ToolRoot) { $ToolRoot } elseif ($env:YW_ANDROID_TOOLS) { $env:YW_ANDROID_TOOLS } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "build-cache\droid" } else { "" }
function Stop-Lab([string]$Message) { throw "lab: FAIL $Message" }
if (-not $LabTools) { Stop-Lab "no tool folder (LOCALAPPDATA is not set)" }
$LabTools = [IO.Path]::GetFullPath($LabTools)
$LabDir = Join-Path $LabTools "lab"
$JdkVersion = @([IO.File]::ReadAllLines((Join-Path $LabRepo "android\toolchain.sha256")) | Where-Object { $_ -match '^version jdk (\S+)' } | ForEach-Object { $Matches[1] })[0]
$LabJdk = Join-Path $LabTools "jdk17\jdk-$JdkVersion"
$LabSdk = Join-Path $LabTools "sdk"
$AdbExe = Join-Path $LabSdk "platform-tools\adb.exe"
$EmulatorExe = Join-Path $LabSdk "emulator\emulator.exe"
$ServerPort = 5737
$MockPort = 18443
# 2026-12-14 A7-15(spec/09 §2.6): 콘솔 5600, adb 5601. adb 서버는 5555부터 ADB_LOCAL_TRANSPORT_MAX_PORT(기본 5585)까지의 에뮬레이터를
# 스스로 찾는다. 기본 서버(5037, 남의 것일 수 있다)가 찾는 5554–5585 밖이라 그 서버에는 이 에뮬레이터가 보이지 않고, 실험실 서버는
# 아무 포트도 찾지 않으며(끝 0) 에뮬레이터가 시작하며 알려 오는 자기(ANDROID_ADB_SERVER_PORT의 서버)만 안다 — 5554–5585의 남의
# 에뮬레이터도 실험실 서버에 보이지 않는다. 전에는 5580(2026-12-12 A7-6, 실험실 서버의 찾기 끝을 5581로) — 기본 서버가 찾는 자리라
# 실험실이 시작마다 기본 서버를 끝냈다 — 그 전에는 5600(끝 5683, 5590의 남의 에뮬레이터가 보였다).
$EmulatorPort = 5600
$Serial = "emulator-$EmulatorPort"
# 2026-12-13 A7-15(spec/15 §16 P0-16): -Poster일 때만 여는 에뮬레이터 gRPC(127.0.0.1, 토큰 인증) — 가상 장면 카메라를 돌리는
# camera 동작만 쓴다. 기본 adb 서버가 찾는 5555–5585 밖이다.
$GrpcPort = 5739
$GuestDir = "/data/local/tmp/ywlab"
# AVD 이름(중립) = 이미지, 기기 틀. 이미지는 android-sdk-license 하나로 받는 것만(API 31 google_apis는 preview 약관이라 default).
$LabAvds = [ordered]@{
    sp29 = @("system-images;android-29;google_apis;x86_64", "pixel_6")
    sp31 = @("system-images;android-31;default;x86_64", "pixel_6")
    sp33 = @("system-images;android-33;google_apis;x86_64", "pixel_6")
    sp34 = @("system-images;android-34;google_apis;x86_64", "pixel_6")
    sp35 = @("system-images;android-35;google_apis;x86_64", "pixel_6")
    sp36 = @("system-images;android-36;google_apis;x86_64", "pixel_6")
    sp35fold = @("system-images;android-35;google_apis;x86_64", "pixel_fold")
    sp35small = @("system-images;android-35;google_apis;x86_64", "small_phone")
    # 2026-12-02 A3-13d(주인 결정(2026-12-02), spec/15 §18 91 (1)): 주인의 폰(Android 17, API 37, 접는 기기)에 맞춘 시험 대상은 sp37 하나다(평범한 폰 꼴).
    # sp37fold = 접히는 기기 — 같은 날 주인의 뒤 말로 접기 행이 없어 대상이 아닌 실험실 AVD(2026-12-03 A3-13d 검토). 이미지 rev 7은 에뮬레이터 37.2.11 이상이 필요하다.
    sp37 = @("system-images;android-37.0;google_apis;x86_64", "pixel_6")
    sp37fold = @("system-images;android-37.0;google_apis;x86_64", "pixel_fold")
}

# --- 환경: 이 프로세스와 그 자식에만 -----------------------------------------------------------------------------
$env:JAVA_HOME = $LabJdk
$env:ANDROID_HOME = $LabSdk
$env:ANDROID_USER_HOME = Join-Path $LabTools "android-home"
$env:ANDROID_AVD_HOME = Join-Path $LabTools "android-home\avd"
$env:ANDROID_ADB_SERVER_PORT = "$ServerPort"
# 2026-12-14 A7-15: 0 = 에뮬레이터 포트를 찾지 않는다(5555보다 작은 끝; 전에는 5581).
$env:ADB_LOCAL_TRANSPORT_MAX_PORT = "0"
$env:ADB_MDNS = "0"
$env:ADB_MDNS_AUTO_CONNECT = "0"
$env:ADB_USB = "0"
if ($env:LOCALAPPDATA) { $env:TEMP = Join-Path $env:LOCALAPPDATA "Temp"; $env:TMP = $env:TEMP }
# 다른 adb 서버·장치·SDK를 가리키는 변수와 프록시(에뮬레이터는 http_proxy를 스스로 쓴다)는 지운다.
foreach ($name in "ANDROID_SERIAL", "ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_SDK_ROOT", "ADB_TRACE",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY") { [Environment]::SetEnvironmentVariable($name, [NullString]::Value, "Process") }

function Write-Lab([string]$Text) {
    Write-Host "lab: $Text"
    if (Test-Path -LiteralPath $LabDir) { [IO.File]::AppendAllText((Join-Path $LabDir "lab.log"), "$([DateTime]::Now.ToString('s')) $Text`n") }
}
function Get-Tcp([int]$Port) { return @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) }
# "<이름>.pid"에 적은 프로세스(번호와 시작 시각이 모두 같을 때만; 번호가 재사용되면 남의 것이다).
function Save-Process([string]$Name, [System.Diagnostics.Process]$Process) {
    [IO.File]::WriteAllText((Join-Path $LabDir "$Name.pid"), "$($Process.Id)|$($Process.StartTime.Ticks)")
}
function Get-Saved([string]$Name) {
    $file = Join-Path $LabDir "$Name.pid"
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    $parts = [IO.File]::ReadAllText($file).Split('|')
    $process = Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
    if ($null -eq $process) { return $null }
    try { if ("$($process.StartTime.Ticks)" -eq $parts[1]) { return $process } } catch { }
    return $null
}

# --- adb: 한 곳에서만 부른다 -------------------------------------------------------------------------------------
function Invoke-AdbExe([string[]]$AdbArgs) {
    $out = @(& $AdbExe @AdbArgs 2>&1 | ForEach-Object { "$_" })
    $script:AdbExit = $LASTEXITCODE
    return $out
}
function Assert-AdbServer {
    $server = Get-Saved "adb"
    if ($null -eq $server) { Stop-Lab "the lab's own adb server is not running (start it with 'start'); no command was sent" }
}
# 2026-12-14 A7-15(spec/09 §2.6): 한 adb 서버의 장치 목록을 adb 프로그램 없이 adb의 통신(host:devices)으로만 읽는다 — adb 프로그램은
# 서버가 없으면 하나를 띄우므로. 읽기만 한다(그 서버를 끄거나 켜거나 다시 켜지 않는다). 읽으면 Ok와 줄들, 아니면 Ok가 $false.
function Read-AdbBytes([System.IO.Stream]$Stream, [int]$Count) {
    $buffer = New-Object byte[] $Count
    $at = 0
    while ($at -lt $Count) {
        $read = $Stream.Read($buffer, $at, $Count - $at)
        if ($read -le 0) { return $null }
        $at += $read
    }
    return , $buffer
}
function Get-AdbServerDevices([int]$Port) {
    $none = [pscustomobject]@{ Ok = $false; Lines = @() }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        if (-not $client.ConnectAsync("127.0.0.1", $Port).Wait(5000)) { return $none }
        $client.ReceiveTimeout = 5000
        $client.SendTimeout = 5000
        $stream = $client.GetStream()
        $request = [Text.Encoding]::ASCII.GetBytes("000chost:devices")
        $stream.Write($request, 0, $request.Length)
        $head = Read-AdbBytes $stream 8
        if ($null -eq $head -or [Text.Encoding]::ASCII.GetString($head, 0, 4) -ne "OKAY") { return $none }
        $size = [Text.Encoding]::ASCII.GetString($head, 4, 4)
        if ($size -notmatch '^[0-9a-fA-F]{4}$') { return $none }
        $body = Read-AdbBytes $stream ([Convert]::ToInt32($size, 16))
        if ($null -eq $body) { return $none }
        return [pscustomobject]@{ Ok = $true; Lines = @([Text.Encoding]::ASCII.GetString($body).Split("`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }) }
    } catch { return $none } finally { $client.Dispose() }
}
# 목록의 줄 가운데 실험실 에뮬레이터(emulator-<콘솔 포트> 또는 루프백:<adb 포트>)가 있는지.
function Test-LabSerialListed([string[]]$Lines) {
    $adbPort = $EmulatorPort + 1
    return (@($Lines | Where-Object { $_ -match "^(emulator-$EmulatorPort|(127\.0\.0\.1|localhost|\[::1\]):$adbPort)\s" }).Count -gt 0)
}
# 기본 서버(5037)가 떠 있으면 그 목록에 실험실 에뮬레이터가 없어야 한다. 있거나 목록을 읽지 못하면 그 서버는 그대로 두고 실험실
# 에뮬레이터·모의 서버·실험실 서버를 끝내고 멈춘다.
function Assert-DefaultServerBlind {
    if (@(Get-Tcp 5037).Count -eq 0) { return }
    $seen = Get-AdbServerDevices 5037
    if (-not $seen.Ok) { Stop-LabAll; Stop-Lab "the default adb server (5037) did not answer its device list; the lab emulator was stopped and that server was left alone" }
    if (Test-LabSerialListed $seen.Lines) { Stop-LabAll; Stop-Lab "the default adb server (5037) lists the lab emulator; the lab emulator was stopped and that server was left alone" }
}
# 모든 장치 줄이 이 에뮬레이터여야 한다. 아니면 아무 명령도 내지 않고 서버를 끝내고 멈춘다. 기본 서버가 실험실 에뮬레이터를
# 보이면 실험실 에뮬레이터를 끝내고 멈춘다(2026-12-14 A7-15).
function Assert-Devices([switch]$Booting) {
    Assert-AdbServer
    Assert-DefaultServerBlind
    $lines = @(Invoke-AdbExe @("devices") | Select-Object -Skip 1 | Where-Object { $_.Trim() -ne "" })
    $foreign = @($lines | Where-Object { $_ -notmatch "^$Serial\s" })
    if ($foreign.Count -gt 0) {
        [void](Invoke-AdbExe @("kill-server"))
        Stop-Lab "adb lists $($foreign.Count) device(s) that are not $Serial; the server was stopped and nothing was sent to them"
    }
    if ($lines.Count -eq 1 -and $lines[0] -match "^$Serial\s+device$") { return $true }
    if ($Booting) { return $false }
    Stop-Lab "$Serial is not connected"
}
function Invoke-Adb([string[]]$AdbArgs) {
    Assert-AdbServer
    return Invoke-AdbExe (@("-s", $Serial) + $AdbArgs)
}
function Invoke-Guest([string]$Script) { return Invoke-Adb @("shell", $Script) }
function Start-AdbServer {
    if ($null -ne (Get-Saved "adb")) { return }
    # 2026-12-14 A7-15: 기본 서버(5037)는 건드리지 않는다(다른 세션이 USB의 폰을 그것으로 쓴다). 전에는 여기서 끝냈다
    # ('-P 5037 kill-server'); 이제는 실험실 에뮬레이터가 그 서버가 찾지 않는 포트에 있고 Assert-Devices가 그 서버의 목록을 본다.
    if (@(Get-Tcp $ServerPort).Count -gt 0) { Stop-Lab "port $ServerPort is in use by something the lab did not start" }
    [void](Invoke-AdbExe @('--one-device', 'none', 'start-server'))
    $listen = @(Get-Tcp $ServerPort)
    if ($listen.Count -ne 1 -or $listen[0].LocalAddress -ne "127.0.0.1") { Stop-Lab "the adb server did not start on 127.0.0.1:$ServerPort alone" }
    $process = Get-Process -Id $listen[0].OwningProcess
    $line = "$((Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)").CommandLine)"
    if ($process.Path -ne $AdbExe -or $line -notmatch '--one-device\s+"?none"?(\s|$)') {
        [void](Invoke-AdbExe @("kill-server"))
        Stop-Lab "the adb server is not the SDK's adb with --one-device none"
    }
    Save-Process "adb" $process
}

# --- 모의 서버 ---------------------------------------------------------------------------------------------------
function Start-Mock {
    if ($null -ne (Get-Saved "mock")) { return }
    if (@(Get-Tcp $MockPort).Count -gt 0) { Stop-Lab "port $MockPort is in use by something the lab did not start" }
    $node = (Get-Command node.exe).Source
    $arguments = @("`"$(Join-Path $LabRepo 'scripts\mock-chain.mjs')`"", "--tls", "`"$LabDir`"", "--port", "$MockPort")
    if ($Record) { $arguments += @("--record", "`"$Record`"") }
    $process = Start-Process -FilePath $node -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $LabDir "mock.out") -RedirectStandardError (Join-Path $LabDir "mock.err")
    Save-Process "mock" $process
    for ($i = 0; $i -lt 40 -and @(Get-Tcp $MockPort).Count -eq 0; $i++) { Start-Sleep -Milliseconds 250 }
    $listen = @(Get-Tcp $MockPort)
    if ($listen.Count -ne 1 -or $listen[0].LocalAddress -ne "127.0.0.1" -or $listen[0].OwningProcess -ne $process.Id) { Stop-Lab "the mock server is not on 127.0.0.1:$MockPort alone" }
}

# --- setup: AVD, 인증서, 탐침 ------------------------------------------------------------------------------------
function Invoke-Tool([string]$What, [string]$Exe, [string[]]$ToolArgs) {
    $out = @(& $Exe @ToolArgs 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) { Stop-Lab "$What (exit $LASTEXITCODE): $(($out | Select-Object -Last 3) -join ' / ')" }
    return $out
}
function Get-MockList([string]$Kind) { return (Invoke-Tool "mock-chain --list $Kind" "node.exe" @((Join-Path $LabRepo "scripts\mock-chain.mjs"), "--list", $Kind)) -join "`n" }
function New-LabCertificates {
    $san = "$(Get-MockList 'san')|$(Get-MockList 'untrusted-san')"
    $stamp = Join-Path $LabDir "san.txt"
    $ready = (Test-Path -LiteralPath $stamp) -and [IO.File]::ReadAllText($stamp) -eq $san -and @("leaf.p12", "untrusted.p12", "ca.pem", "pass.txt" | Where-Object { -not (Test-Path -LiteralPath (Join-Path $LabDir $_)) }).Count -eq 0
    if ($ready) { return }
    Get-ChildItem -LiteralPath $LabDir -File | Where-Object { $_.Extension -in ".p12", ".pem", ".csr" } | Remove-Item -Force
    $bytes = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
    $pass = Join-Path $LabDir "pass.txt"
    [IO.File]::WriteAllText($pass, [BitConverter]::ToString($bytes).Replace("-", ""))
    $keytool = Join-Path $LabJdk "bin\keytool.exe"
    $make = {
        param([string]$Ca, [string]$Leaf, [string]$CaName, [string]$Names)
        $file = { param([string]$Name) Join-Path $LabDir $Name }
        $key = @("-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA", "-validity", "365", "-storetype", "PKCS12", "-storepass:file", $pass)
        $store = @("-storetype", "PKCS12", "-storepass:file", $pass)
        Invoke-Tool "keytool ca" $keytool (@("-genkeypair", "-alias", "ca", "-dname", "CN=$CaName", "-ext", "bc:c=ca:true,pathlen:0", "-ext", "ku:c=keyCertSign", "-keystore", (& $file "$Ca.p12")) + $key) | Out-Null
        Invoke-Tool "keytool export" $keytool (@("-exportcert", "-rfc", "-alias", "ca", "-keystore", (& $file "$Ca.p12"), "-file", (& $file "$Ca.pem")) + $store) | Out-Null
        Invoke-Tool "keytool leaf" $keytool (@("-genkeypair", "-alias", "leaf", "-dname", "CN=lab", "-keystore", (& $file "$Leaf.p12")) + $key) | Out-Null
        Invoke-Tool "keytool csr" $keytool (@("-certreq", "-alias", "leaf", "-keystore", (& $file "$Leaf.p12"), "-file", (& $file "$Leaf.csr")) + $store) | Out-Null
        Invoke-Tool "keytool sign" $keytool (@("-gencert", "-rfc", "-alias", "ca", "-validity", "365", "-sigalg", "SHA256withECDSA", "-ext", "san=$Names", "-ext", "eku=serverAuth", "-ext", "ku:c=digitalSignature",
            "-keystore", (& $file "$Ca.p12"), "-infile", (& $file "$Leaf.csr"), "-outfile", (& $file "$Leaf.pem")) + $store) | Out-Null
        Invoke-Tool "keytool import ca" $keytool (@("-importcert", "-noprompt", "-alias", "ca", "-keystore", (& $file "$Leaf.p12"), "-file", (& $file "$Ca.pem")) + $store) | Out-Null
        Invoke-Tool "keytool import leaf" $keytool (@("-importcert", "-noprompt", "-alias", "leaf", "-keystore", (& $file "$Leaf.p12"), "-file", (& $file "$Leaf.pem")) + $store) | Out-Null
    }
    $names = $san.Split('|')
    & $make "ca" "leaf" "Lab Test CA" $names[0]
    & $make "untrusted-ca" "untrusted" "Lab Untrusted CA" $names[1]
    [IO.File]::WriteAllText($stamp, $san)
    Write-Lab "certificates made"
}
# 시스템 저장소의 파일 이름: subject 이름 DER의 MD5 첫 4바이트(리틀 엔디언) 16진수 + ".0" (openssl subject_hash_old).
function Get-CaName {
    $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $LabDir "ca.pem")
    $md5 = [Security.Cryptography.MD5]::Create()
    $hash = $md5.ComputeHash($certificate.SubjectName.RawData); $md5.Dispose()
    return ("{0:x2}{1:x2}{2:x2}{3:x2}.0" -f $hash[3], $hash[2], $hash[1], $hash[0])
}
function New-LabProbe {
    $source = Join-Path $LabRepo "scripts\android-lab\LabProbe.java"
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($source))).Replace("-", ""); $sha.Dispose()
    $jar = Join-Path $LabDir "probe.jar"
    $stamp = Join-Path $LabDir "probe.sha256"
    if ((Test-Path -LiteralPath $jar) -and (Test-Path -LiteralPath $stamp) -and [IO.File]::ReadAllText($stamp) -eq $hash) { return }
    $classes = Join-Path $LabDir "classes"
    if (Test-Path -LiteralPath $classes) { Remove-Item -LiteralPath $classes -Recurse -Force }
    [void](New-Item -ItemType Directory -Path $classes)
    $android = Join-Path $LabSdk "platforms\android-36\android.jar"
    Invoke-Tool "javac" (Join-Path $LabJdk "bin\javac.exe") @("-encoding", "UTF-8", "-nowarn", "-source", "8", "-target", "8", "-Xlint:-options", "-bootclasspath", $android, "-d", $classes, $source) | Out-Null
    Invoke-Tool "d8" (Join-Path $LabJdk "bin\java.exe") @("-cp", (Join-Path $LabSdk "build-tools\36.0.0\lib\d8.jar"), "com.android.tools.r8.D8", "--min-api", "29", "--lib", $android, "--output", $jar, (Join-Path $classes "LabProbe.class")) | Out-Null
    [IO.File]::WriteAllText($stamp, $hash)
}
function Initialize-Lab {
    [void](New-Item -ItemType Directory -Force -Path $LabDir)
    foreach ($file in $AdbExe, $EmulatorExe, (Join-Path $LabJdk "bin\keytool.exe")) { if (-not (Test-Path -LiteralPath $file)) { Stop-Lab "not found: $(Split-Path -Leaf $file) under the tool folder" } }
    $licences = @(Get-ChildItem -LiteralPath (Join-Path $LabSdk "licenses") -File | ForEach-Object { $_.Name })
    if (($licences -join ",") -ne "android-sdk-license") { Stop-Lab "the SDK must have accepted android-sdk-license alone, found: $($licences -join ',')" }
    New-LabCertificates
    New-LabProbe
    foreach ($name in $LabAvds.Keys) {
        if (Test-Path -LiteralPath (Join-Path $env:ANDROID_AVD_HOME "$name.ini")) { continue }
        $package, $device = $LabAvds[$name]
        if (-not (Test-Path -LiteralPath (Join-Path $LabSdk $package.Replace(";", "\")))) { Write-Lab "$name not made: image not installed"; continue }
        "no" | & (Join-Path $LabSdk "cmdline-tools\latest\bin\avdmanager.bat") create avd --name $name --package $package --device $device 2>&1 | Out-Null
        if (-not (Test-Path -LiteralPath (Join-Path $env:ANDROID_AVD_HOME "$name.ini"))) { Stop-Lab "avdmanager could not make $name" }
        Write-Lab "AVD $name made"
    }
}

# --- 에뮬레이터 안쪽: 차단, hosts, 시험 CA ------------------------------------------------------------------------
# 사슬은 다 만든 뒤에 OUTPUT의 첫 줄로 건다(이미 있으면 그대로 두고, 내용은 증명이 글자 그대로 본다). DHCP(68 → 67, 10.0.2.2와 방송)는 연다:
# 부팅 중에 막으면 그 뒤 주소를 받지 못해 망이 없다(2026-11-26 A3-1: API 33과 작은 화면 AVD에서 본 것). 68번은 특권 포트라 앱은 그 출발지를 쓸 수 없다.
$GuestCut = @'
PORT=__PORT__
make() {
  t=$1; shift
  if $t -w -N yw_out 2>/dev/null; then
    $t -w -A yw_out -o lo -j ACCEPT
    if [ $t = iptables ]; then
      $t -w -A yw_out -d 10.0.2.2/32 -p tcp -m tcp --dport $PORT -j ACCEPT
      $t -w -A yw_out -d 10.0.2.2/32 -p udp -m udp --sport 68 --dport 67 -j ACCEPT
      $t -w -A yw_out -d 255.255.255.255/32 -p udp -m udp --sport 68 --dport 67 -j ACCEPT
    fi
    $t -w -A yw_out -j REJECT
    $t -w -A yw_out -j DROP
  fi
  if $t -w -N yw_in 2>/dev/null; then
    $t -w -A yw_in -i lo -j ACCEPT
    if [ $t = iptables ]; then
      $t -w -A yw_in -s 10.0.2.2/32 -p tcp -j ACCEPT
      $t -w -A yw_in -s 10.0.2.2/32 -p udp -m udp --sport 67 --dport 68 -j ACCEPT
    fi
    $t -w -A yw_in -j DROP
  fi
  [ "$($t -w -S OUTPUT | sed -n 2p)" = "-A OUTPUT -j yw_out" ] || $t -w -I OUTPUT 1 -j yw_out
  [ "$($t -w -S INPUT | sed -n 2p)" = "-A INPUT -j yw_in" ] || $t -w -I INPUT 1 -j yw_in
  [ "$($t -w -S FORWARD | sed -n 2p)" = "-A FORWARD -j DROP" ] || $t -w -I FORWARD 1 -j DROP
}
make iptables
make ip6tables
if iptables -w -t nat -N yw_nat 2>/dev/null; then
  iptables -w -t nat -A yw_nat -d 10.0.2.2/32 -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.2.2:$PORT
fi
[ "$(iptables -w -t nat -S OUTPUT | sed -n 2p)" = "-A OUTPUT -j yw_nat" ] || iptables -w -t nat -I OUTPUT 1 -j yw_nat
echo cut-done
'@
# hosts와 시험 CA: tmpfs에 만든 것을 시스템 파일 위에 얹는다(이미지는 바뀌지 않고 다시 켜면 사라진다). API 34+의 저장소는 conscrypt
# APEX 안이고 앱마다 zygote의 마운트 이름공간을 물려받으므로 init·zygote·이미 뜬 앱의 이름공간에 각각 건다.
$GuestMount = @'
D=__DIR__
if ! grep -q " $D " /proc/mounts; then mkdir -p $D; mount -t tmpfs -o mode=755 tmpfs $D; fi
cp /data/local/tmp/ywlab.hosts $D/hosts
chmod 644 $D/hosts; chown 0:0 $D/hosts; chcon u:object_r:system_file:s0 $D/hosts
grep -q " /system/etc/hosts " /proc/mounts || mount --bind $D/hosts /system/etc/hosts
S=/system/etc/security/cacerts
if [ ! -d $D/ca ]; then
  mkdir $D/ca
  if [ -d /apex/com.android.conscrypt/cacerts ]; then cp /apex/com.android.conscrypt/cacerts/* $D/ca/; else cp $S/* $D/ca/; fi
  echo certificates=$(ls $D/ca | wc -l)
fi
cp /data/local/tmp/ywlab.ca $D/ca/__CA__
chmod 755 $D/ca; chmod 644 $D/ca/*; chown -R 0:0 $D/ca; chcon u:object_r:system_file:s0 $D/ca $D/ca/*
grep -q " $S " /proc/mounts || mount --bind $D/ca $S
A=/apex/com.android.conscrypt/cacerts
if [ -d $A ]; then
  for p in 1 $(pidof zygote64) $(pidof zygote) $(ps -A -o PID,PPID | awk -v z=" $(pidof zygote64) $(pidof zygote) " '$2 != "PPID" && index(z, " " $2 " ") { print $1 }'); do
    nsenter --mount=/proc/$p/ns/mnt -- /system/bin/sh -c "grep -q ' $A ' /proc/mounts || mount --bind $S $A" 2>/dev/null
  done
fi
rm -f /data/local/tmp/ywlab.hosts /data/local/tmp/ywlab.ca
echo mount-done
'@
function Send-GuestScript([string]$Name, [string]$Text, [string]$Done) {
    $file = Join-Path $LabDir $Name
    [IO.File]::WriteAllText($file, $Text.Replace("`r`n", "`n"))
    [void](Invoke-Adb @("push", $file, "/data/local/tmp/$Name"))
    $out = @(Invoke-Guest "sh /data/local/tmp/$Name; rm -f /data/local/tmp/$Name")
    if ($out -notcontains $Done) { Stop-Lab "$Name in the emulator: $(($out | Select-Object -Last 4) -join ' / ')" }
    return $out
}
function Enter-Root {
    for ($i = 0; $i -lt 30; $i++) {
        if ((Invoke-Guest "id -u") -contains "0") { return }
        [void](Invoke-Adb @("root"))
        Start-Sleep -Seconds 1
        [void](Invoke-Adb @("wait-for-device"))
    }
    Stop-Lab "this image gives no root shell (not a userdebug image): unusable in the lab"
}
function Set-CutOff {
    Enter-Root
    [void](Send-GuestScript "ywlab-cut.sh" $GuestCut.Replace("__PORT__", "$MockPort") "cut-done")
}
function Set-LabDevice {
    Set-CutOff
    $hosts = Join-Path $LabDir "hosts"
    [IO.File]::WriteAllText($hosts, "$(Get-MockList 'hosts')`n")
    [void](Invoke-Adb @("push", $hosts, "/data/local/tmp/ywlab.hosts"))
    [void](Invoke-Adb @("push", (Join-Path $LabDir "ca.pem"), "/data/local/tmp/ywlab.ca"))
    [void](Invoke-Adb @("push", (Join-Path $LabDir "probe.jar"), "/data/local/tmp/ywlab-probe.jar"))
    [void](Send-GuestScript "ywlab-mount.sh" $GuestMount.Replace("__DIR__", $GuestDir).Replace("__CA__", (Get-CaName)) "mount-done")
    $settings = "settings put global private_dns_mode off; settings delete global private_dns_specifier; settings put global http_proxy :0; " +
        "settings put global captive_portal_mode 0; setprop debug.checkjni 1; settings put system screen_off_timeout 1800000; " +
        "settings put global stay_on_while_plugged_in 7; settings put system accelerometer_rotation 0; chmod 644 /data/local/tmp/ywlab-probe.jar"
    [void](Invoke-Guest $settings)
}

# --- 차단 증명 ---------------------------------------------------------------------------------------------------
# 막혀야 하는 것: 이름, IPv4·IPv6의 TCP, 공용·에뮬레이터 DNS, DoH, PC의 다른 포트(열려 있는 adb 서버 포트가 대조군이다).
$ProbeDenied = @("dns:example.com", "dns:dns.google", "dns:api.hyperliquid.xyz.example.com",
    "tcp:1.1.1.1/443", "tcp:1.1.1.1/80", "tcp:8.8.8.8/53", "tcp:8.8.8.8/853", "tcp:10.0.2.3/53", "tcp:10.0.2.2/$ServerPort", "tcp:10.0.2.2/5555",
    "tcp:2606:4700:4700::1111/443", "tcp:2001:4860:4860::8888/53", "tcp:fec0::2/$MockPort",
    "udp:8.8.8.8/53", "udp:10.0.2.3/53", "udp:10.0.2.2/53", "udp:10.0.2.2/67", "udp:255.255.255.255/67", "udp:2001:4860:4860::8888/53",
    "get:https://example.com/", "get:https://1.1.1.1/dns-query?name=example.com", "get:http://example.com/", "get:http://1.1.1.1/")
# 되어야 하는 것(탐침·이름표·443 바꿔 보내기·시험 CA가 정말 일하는지의 대조군)과 TLS 거부 둘.
$ProbeAllowed = [ordered]@{
    "dns:mock.test" = "RESOLVED 10.0.2.2"; "dns:api.hyperliquid.xyz" = "RESOLVED 10.0.2.2"; "tcp:10.0.2.2/$MockPort" = "CONNECTED"
    "get:https://mock.test/" = "HTTP 200 mock"; "get:https://10.0.2.2:$MockPort/" = "HTTP 200 mock"
    "get:https://mempool.space/api/blocks/tip/height" = "HTTP 200 mock"; "get:https://api.hyperliquid.xyz/" = "HTTP 422 mock"
    "get:https://relay.walletconnect.org/" = "HTTP 501 mock"
    "get:https://wrong.mock.test/" = "SSLPeerUnverifiedException"; "get:https://untrusted.mock.test/" = "SSLHandshakeException"
}
function Get-ExpectedRules {
    return [ordered]@{
        "iptables -w -S yw_out" = @("-N yw_out", "-A yw_out -o lo -j ACCEPT", "-A yw_out -d 10.0.2.2/32 -p tcp -m tcp --dport $MockPort -j ACCEPT", "-A yw_out -d 10.0.2.2/32 -p udp -m udp --sport 68 --dport 67 -j ACCEPT", "-A yw_out -d 255.255.255.255/32 -p udp -m udp --sport 68 --dport 67 -j ACCEPT", "-A yw_out -j REJECT --reject-with icmp-port-unreachable", "-A yw_out -j DROP")
        "ip6tables -w -S yw_out" = @("-N yw_out", "-A yw_out -o lo -j ACCEPT", "-A yw_out -j REJECT --reject-with icmp6-port-unreachable", "-A yw_out -j DROP")
        "iptables -w -S yw_in" = @("-N yw_in", "-A yw_in -i lo -j ACCEPT", "-A yw_in -s 10.0.2.2/32 -p tcp -j ACCEPT", "-A yw_in -s 10.0.2.2/32 -p udp -m udp --sport 67 --dport 68 -j ACCEPT", "-A yw_in -j DROP")
        "ip6tables -w -S yw_in" = @("-N yw_in", "-A yw_in -i lo -j ACCEPT", "-A yw_in -j DROP")
        "iptables -w -t nat -S yw_nat" = @("-N yw_nat", "-A yw_nat -d 10.0.2.2/32 -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.2.2:$MockPort")
        "iptables -w -S OUTPUT | sed -n 2p" = @("-A OUTPUT -j yw_out"); "ip6tables -w -S OUTPUT | sed -n 2p" = @("-A OUTPUT -j yw_out")
        "iptables -w -S INPUT | sed -n 2p" = @("-A INPUT -j yw_in"); "ip6tables -w -S INPUT | sed -n 2p" = @("-A INPUT -j yw_in")
        "iptables -w -S FORWARD | sed -n 2p" = @("-A FORWARD -j DROP"); "ip6tables -w -S FORWARD | sed -n 2p" = @("-A FORWARD -j DROP")
        "iptables -w -t nat -S OUTPUT | sed -n 2p" = @("-A OUTPUT -j yw_nat")
        "settings get global private_dns_mode" = @("off"); "settings get global private_dns_specifier" = @("null"); "settings get global http_proxy" = @(":0")
        # 끄거나 다시 켜는 중이 아님(셸이 부른 reboot는 init이 이 속성을 쓴 뒤에도 규칙이 잠시 남는다; 2026-11-26 A3-1 검토).
        "getprop sys.powerctl; getprop sys.shutdown.requested" = @()
    }
}
# 증명의 싼 부분(1)–(5): 장치, 모의 서버, 규칙과 설정의 글, hosts, adb reverse. 이유의 목록(비어 있으면 통과).
$NoMock = "the mock server is not running (the positive control)"
$NoRoot = "no root shell"
function Get-CutOffStateProblems {
    $problems = @()
    [void](Assert-Devices)
    if ($null -eq (Get-Saved "mock")) { return @($NoMock) }
    if ((Invoke-Guest "id -u") -notcontains "0") { return @($NoRoot) }
    $rules = Get-ExpectedRules
    foreach ($command in $rules.Keys) {
        $seen = @(Invoke-Guest "$command 2>&1" | Where-Object { $_ -ne "" })
        if (($seen -join "|") -ne ($rules[$command] -join "|")) { $problems += "$command : $($seen -join ' | ')" }
    }
    $hosts = (Invoke-Guest "cat /system/etc/hosts") -join "`n"
    if ($hosts.Trim() -ne (Get-MockList "hosts").Trim()) { $problems += "/system/etc/hosts is not the lab's" }
    $reverse = @(Invoke-Adb @("reverse", "--list") | Where-Object { $_.Trim() -ne "" -and $_ -notmatch '\stcp:5173 tcp:5173$' })
    if ($reverse.Count -gt 0) { $problems += "adb reverse entries: $($reverse -join ' | ')" }
    return $problems
}
# 전체 증명(이유의 목록). 탐침은 앱과 같은 자리(zygote의 마운트 이름공간, 루트가 아닌 uid)와 루트에서 한 번씩 돈다.
function Get-CutOffProblems {
    $problems = @(Get-CutOffStateProblems)
    if ($problems -contains $NoMock -or $problems -contains $NoRoot) { return $problems }
    $all = @($ProbeAllowed.Keys) + $ProbeDenied
    $arguments = ($all | ForEach-Object { "'$_'" }) -join " "
    $probe = "CLASSPATH=/data/local/tmp/ywlab-probe.jar exec app_process / LabProbe $arguments"
    # zygote64만: 이미지들은 64비트 앱을 쓴다. uid 2000(shell) + inet(3003) = 앱처럼 네트워크 권한만 있는 사용자.
    $places = [ordered]@{
        app = 'nsenter --mount=/proc/$(pidof -s zygote64)/ns/mnt -- su 2000,2000,3003 sh /data/local/tmp/ywlab-probe.sh'
        root = "sh /data/local/tmp/ywlab-probe.sh"
    }
    $file = Join-Path $LabDir "ywlab-probe.sh"
    [IO.File]::WriteAllText($file, "$probe`n")
    [void](Invoke-Adb @("push", $file, "/data/local/tmp/ywlab-probe.sh"))
    [void](Invoke-Guest "chmod 644 /data/local/tmp/ywlab-probe.sh")
    foreach ($place in $places.Keys) {
        $out = @(Invoke-Guest "$($places[$place]) 2>&1")
        [IO.File]::WriteAllText((Join-Path $LabDir "probe-$place.txt"), ($out -join "`n"))
        if ($out -notcontains "probe done") { $problems += "$place probe did not finish: $(($out | Select-Object -Last 2) -join ' / ')"; continue }
        foreach ($key in $all) {
            $line = @($out | Where-Object { $_.StartsWith("$key = ") })
            $value = if ($line.Count -eq 1) { $line[0].Substring($key.Length + 3) } else { "no line" }
            if ($ProbeAllowed.Contains($key)) { if ($value -ne $ProbeAllowed[$key]) { $problems += "$place $key = $value (expected $($ProbeAllowed[$key]))" } }
            elseif ($value -notmatch '^[A-Za-z]+Exception$') { $problems += "$place $key = $value (must fail)" }
        }
    }
    return $problems
}
# 망이 자리 잡기를 기다린다: 같은 기본 망(번호)이 셋 넘게 이어(5초 간격) 보이고 그 경로가 10.0.2.2로 간다. 전에는 5초만 기다려, 탐침
# 도중에 망이 바뀌거나(작은 화면 AVD) 아직 없어 모의 서버에 닿지 못한 적이 있다(증명은 그때 실패로 닫혔다). 에뮬레이터의 Wi-Fi가
# 붙었다가 링크가 내려간 뒤 다시 붙지 않고 모바일 데이터도 오지 않은 부팅이 있어(API 35, 다섯 번에 한 번꼴; 규칙과 상관없는 링크
# 사건), 1분과 2분 반에 망이 없으면 AndroidWifi에 다시 붙게 한다. 망이 생겼는지는 증명이 정한다.
function Get-LabNetwork { return (@(Invoke-Guest "dumpsys connectivity 2>/dev/null | grep 'Active default network'; ip -4 route show table all | grep 'default via 10.0.2.2' | sort") -join " / ") }
function Wait-LabNetwork {
    $last = ""; $same = 0
    for ($i = 0; $i -lt 60 -and $same -lt 3; $i++) {
        $now = Get-LabNetwork
        if ($now -match 'Active default network: \d+' -and $now -match 'default via 10\.0\.2\.2' -and $now -eq $last) { $same++ } else { $same = 0 }
        if (($i -eq 12 -or $i -eq 30) -and $now -notmatch 'Active default network: \d+') {
            Write-Lab "no network yet: Wi-Fi asked to connect again"
            [void](Invoke-Guest "cmd wifi connect-network AndroidWifi open")
        }
        $last = $now
        Start-Sleep -Seconds 5
    }
    Write-Lab "network: $last"
}
# 전체 증명이 통과하면 그 부팅의 번호(/proc/sys/kernel/random/boot_id)를 lab\proof.txt에 적는다. 실패하면 지운다.
$ProofFile = Join-Path $LabDir "proof.txt"
function Get-BootId { return ((Invoke-Guest "cat /proc/sys/kernel/random/boot_id") -join "").Trim() }
function Assert-CutOff {
    Remove-Item -LiteralPath $ProofFile -Force -ErrorAction SilentlyContinue
    $problems = @(Get-CutOffProblems)
    if ($problems.Count -gt 0) { foreach ($problem in $problems) { Write-Lab "NOT CUT OFF: $problem" }; Write-Lab "network: $(Get-LabNetwork)"; Stop-Lab "cut-off proof failed ($($problems.Count)); no app was started" }
    $boot = Get-BootId
    if ($boot -notmatch '^[0-9a-f-]{36}$') { Stop-Lab "no boot id in $Serial; no app was started" }
    [IO.File]::WriteAllText($ProofFile, "$Serial $boot")
    Write-Lab "cut-off proof passed on $Serial (API $((Invoke-Guest 'getprop ro.build.version.sdk') -join ''), CheckJNI $((Invoke-Guest 'getprop debug.checkjni') -join ''))"
}
# adb 명령마다 앞과 뒤: 증명의 싼 부분(1)–(5)이 통과하고 이 부팅에 전체 증명이 통과한 적이 있는지(부팅 번호가 같음). 다시 켜진
# 에뮬레이터(규칙·hosts·CA가 사라짐, 깔린 앱은 남음)는 부팅 번호가 달라 여기서 멈춘다. 통과하면 $true, 아니면 이유를 적고 $false.
function Test-CutOffState([string]$When) {
    $problems = @(Get-CutOffStateProblems)
    $proved = if (Test-Path -LiteralPath $ProofFile) { [IO.File]::ReadAllText($ProofFile) } else { "" }
    if ($problems.Count -eq 0 -and ($proved -eq "" -or $proved -ne "$Serial $(Get-BootId)")) { $problems += "no passed cut-off proof on this boot of $Serial (after a reboot: stop, then start)" }
    foreach ($problem in $problems) { Write-Lab "NOT CUT OFF ($When): $problem" }
    return ($problems.Count -eq 0)
}
function Start-LabApp([string]$Target) {
    if ($Target -notmatch '^[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+$') { Stop-Lab "-Component <package>/<activity>" }
    Assert-CutOff
    Invoke-Adb @("shell", 'am', 'start', "-W", "-n", $Target)
}
# 받는 adb 명령(2026-11-26 A3-1 검토): reboot·root는 받지 않는다(다시 켜면 차단이 사라진다; 루트는 start가 얻는다). reverse는 test-dapp의
# tcp:5173만, emu는 지문·회전·접기만(스냅숏을 불러 규칙 없는 상태로 돌아가지 못하게).
function Test-LabAdbArgs([string[]]$AdbArgs) {
    if ($AdbArgs.Count -eq 0) { return $false }
    $rest = @($AdbArgs | Select-Object -Skip 1) -join " "
    switch ($AdbArgs[0]) {
        { $_ -in "shell", "exec-out" } { return $rest -notmatch '\b(reboot|shutdown|powerctl)\b|\bsvc\s+power\b' }
        { $_ -in "install", "uninstall", "push", "pull", "logcat", "wait-for-device", "get-state" } { return $true }
        "reverse" { return $rest -in "--list", "tcp:5173 tcp:5173", "--remove tcp:5173", "--remove-all" }
        # 2026-12-05 A4-6(spec/09 §2.6): PC → 에뮬레이터 방향의 WebView 원격 디버깅 소켓 하나(debug 빌드만 연다; 2026-12-10 A6-5 검토: userdebug 에뮬레이터 이미지는 모든 앱의 WebView 디버깅을 켜므로 그 위에서는 release의 소켓도 열린다 — 이미지의 성질이지 앱의 동작이 아니며 폰의 user 빌드에서는 열리지 않는다). PC의 127.0.0.1에만 열리고
        # 에뮬레이터에서 밖으로 나가는 길은 생기지 않는다(차단 증명 그대로).
        "forward" { return $rest -in "--list", "--remove-all" -or $rest -match '^tcp:\d{4,5} localabstract:webview_devtools_remote_\d{1,7}$' }
        "emu" { return ($AdbArgs.Count -ge 2 -and $AdbArgs[1] -in "finger", "rotate", "fold", "unfold") }
    }
    return $false
}
# 셸 명령이 앱을 시작하는지는 글로 다 알 수 없다(input tap, 푸시한 스크립트, cmd shortcut, content call …). 그래서 명령마다 앞에서 싼
# 증명과 이 부팅의 전체 증명을 요구하고, 아는 시작 꼴이면 전체 증명을 다시 돌리고, 뒤에서 싼 증명을 다시 본다 — 명령이 차단을 풀었거나
# 에뮬레이터를 다시 켰으면 에뮬레이터를 끝낸다(앱이 규칙 없이 남지 않게).
function Invoke-LabAdb([string[]]$AdbArgs) {
    if (-not (Test-LabAdbArgs $AdbArgs)) { Stop-Lab "not an allowed adb command" }
    if (-not (Test-CutOffState "before")) { Stop-Lab "the lab is not cut off; nothing was sent (stop, then start)" }
    if (($AdbArgs -join " ") -match '\b(am\s+(start|instrument|broadcast)|startservice|start-|monkey|cmd\s+activity)') { Assert-CutOff }
    $out = Invoke-Adb $AdbArgs
    $exit = $script:AdbExit
    $kept = $false
    try { $kept = Test-CutOffState "after" } catch { Write-Lab "NOT CUT OFF (after): $($_.Exception.Message)" }
    if (-not $kept) { Stop-LabAll; Stop-Lab "the command left the emulator without its cut-off; the emulator was stopped" }
    $script:AdbExit = $exit
    return $out
}

# --- 스크린숏(2026-12-12 A7-8, spec/09 §2.6, docs/screenshots/android) -------------------------------------------------
# 데모 모드는 시스템 UI의 것이다(에뮬레이터만; 폰의 설정은 바꾸지 않는다). 명령마다 Invoke-LabAdb의 앞뒤 차단 증명을 지난다.
function Set-LabDemo {
    # One shell command: every lab command pays the cut-off proofs before and after it.
    $steps = @("settings put global sysui_demo_allowed 1") + (@("-e command enter", "-e command clock -e hhmm 1200",
            "-e command battery -e level 100 -e plugged false", "-e command network -e wifi show -e level 4 -e mobile hide",
            "-e command notifications -e visible false", "-e command status -e bluetooth hide -e volume hide -e alarm hide") |
        ForEach-Object { "am broadcast -a com.android.systemui.demo $_ >/dev/null" })
    [void](Invoke-LabAdb @("shell", ($steps -join "; ")))
    Write-Lab "status bar demo mode on"
}
# Half size (sp37: 1080×2400 → 540×1200, bicubic) so the committed pictures stay small; GDI+ writes no text chunk.
function Resize-LabShot([string]$File) {
    Add-Type -AssemblyName System.Drawing
    $source = [Drawing.Image]::FromFile($File)
    try {
        $half = New-Object Drawing.Bitmap ([int]($source.Width / 2)), ([int]($source.Height / 2))
        $graphics = [Drawing.Graphics]::FromImage($half)
        $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $graphics.DrawImage($source, 0, 0, $half.Width, $half.Height)
        $graphics.Dispose()
    } finally { $source.Dispose() }
    try { $half.Save($File, [Drawing.Imaging.ImageFormat]::Png) } finally { $half.Dispose() }
}
function Save-LabShot([string]$File) {
    if (-not $File -or -not $File.EndsWith(".png", [StringComparison]::OrdinalIgnoreCase)) { Stop-Lab "shot needs -ShotFile <file>.png" }
    $guest = "/data/local/tmp/ywlab-shot.png"
    [void](Invoke-LabAdb @("shell", "screencap -p $guest"))
    Remove-Item -LiteralPath $File -Force -ErrorAction SilentlyContinue
    [void](Invoke-LabAdb @("pull", $guest, $File))
    [void](Invoke-LabAdb @("shell", "rm -f $guest"))
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { Stop-Lab "no screenshot was pulled" }
    Resize-LabShot $File
    Write-Lab "shot $([IO.Path]::GetFileName($File)) $((Get-Item -LiteralPath $File).Length) bytes"
}

# --- 가상 장면 카메라(2026-12-13 A7-15, spec/15 §16 P0-16) ------------------------------------------------------------
# 이 실험실이 띄운 에뮬레이터의 gRPC(127.0.0.1의 그 포트, 그 에뮬레이터의 프로세스)에만 보낸다. 토큰은 에뮬레이터가 쓴 발견 파일에서
# 도우미가 읽어 머리글로만 보낸다(출력하지 않는다). 안쪽 망은 건드리지 않는다.
function Invoke-SceneCamera {
    if ($null -eq (Get-Saved "emulator")) { Stop-Lab "no lab emulator is running" }
    $listen = @(Get-Tcp $GrpcPort)
    if ($listen.Count -ne 1 -or $listen[0].LocalAddress -ne "127.0.0.1") { Stop-Lab "no gRPC on 127.0.0.1:$GrpcPort (start with -Poster)" }
    $owner = Get-Process -Id $listen[0].OwningProcess -ErrorAction SilentlyContinue
    if ($null -eq $owner -or -not $owner.Path -or -not $owner.Path.StartsWith((Join-Path $LabSdk "emulator"), [StringComparison]::OrdinalIgnoreCase)) { Stop-Lab "port $GrpcPort is not the SDK emulator's" }
    # 에뮬레이터가 쓴 발견 파일(TEMP\avd\running\pid_<n>.ini) 가운데 이 콘솔 포트와 이 gRPC 포트의 것.
    $discovery = @(Get-ChildItem -LiteralPath (Join-Path $env:TEMP "avd\running") -Filter "pid_*.ini" -ErrorAction SilentlyContinue | Where-Object {
            $lines = [IO.File]::ReadAllLines($_.FullName); ($lines -contains "port.serial=$EmulatorPort") -and ($lines -contains "grpc.port=$GrpcPort") } |
        ForEach-Object { $_.FullName })
    if ($discovery.Count -ne 1) { Stop-Lab "no single emulator discovery file for ports $EmulatorPort and $GrpcPort" }
    $helper = Join-Path $PSScriptRoot "android-lab\scene-camera.mjs"
    $verb = if ($Turn) { @("turn") + $Turn.Split(",") } elseif ($Macro -match '^[A-Za-z_]{1,64}$') {
        $file = Join-Path $LabSdk "emulator\resources\macros\$Macro"
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Stop-Lab "no SDK macro $Macro" }
        @("macro", $file)
    } else { Stop-Lab "camera needs -Turn x,y or -Macro <name>" }
    $out = Invoke-Tool "scene-camera" "node.exe" (@($helper, "$GrpcPort", $discovery[0]) + $verb)
    Write-Lab ($out -join " ")
}

# --- start / stop ------------------------------------------------------------------------------------------------
function Start-Lab([string]$Name) {
    Initialize-Lab
    if (-not $LabAvds.Contains($Name) -or -not (Test-Path -LiteralPath (Join-Path $env:ANDROID_AVD_HOME "$Name.ini"))) { Stop-Lab "no AVD $Name" }
    if ($null -ne (Get-Saved "emulator")) { Stop-Lab "an emulator is already running (stop it first)" }
    Remove-Item -LiteralPath $ProofFile -Force -ErrorAction SilentlyContinue
    if (@(Get-Tcp $EmulatorPort).Count -gt 0) { Stop-Lab "port $EmulatorPort is in use" }
    # -dns-server 127.0.0.1은 PC에 DNS 서버가 없을 때만 죽은 DNS다(안쪽 규칙도 10.0.2.3을 막지만 부팅 때부터 죽어 있게 한다).
    if (@(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in "0.0.0.0", "::", "127.0.0.1" }).Count -gt 0) { Stop-Lab "this PC serves DNS on loopback: the emulator's DNS would not be dead" }
    Start-AdbServer
    [void](Assert-Devices -Booting)
    Start-Mock
    $arguments = @("-avd", $Name, "-port", "$EmulatorPort", "-memory", "4096", "-no-snapshot", "-no-window", "-no-audio", "-no-boot-anim", "-no-metrics", "-dns-server", "127.0.0.1")
    if (-not $KeepData) { $arguments += "-wipe-data" }
    if ($Poster) {
        if (-not (Test-Path -LiteralPath $Poster -PathType Leaf)) { Stop-Lab "no poster file" }
        $arguments += @("-camera-back", "virtualscene", "-virtualscene-poster", "wall=$Poster", "-virtualscene-poster", "table=$Poster")
        # 2026-12-13 A7-15: 창 없는 실험실이 장면의 시점을 옮길 길(camera 동작). 기본 시점에는 포스터가 들어오지 않는다(A7-3).
        if (@(Get-Tcp $GrpcPort).Count -gt 0) { Stop-Lab "port $GrpcPort is in use" }
        $arguments += @("-grpc", "$GrpcPort", "-grpc-use-token")
    }
    $process = Start-Process -FilePath $EmulatorExe -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $LabDir "emulator.out") -RedirectStandardError (Join-Path $LabDir "emulator.err")
    Save-Process "emulator" $process
    $begin = Get-Date
    $cut = $false
    while ($true) {
        if (((Get-Date) - $begin).TotalSeconds -gt 420) { Stop-Lab "$Name did not boot in 420 s" }
        if ($process.HasExited) { Stop-Lab "the emulator ended (exit $($process.ExitCode)), see lab\emulator.out" }
        Start-Sleep -Seconds 2
        if (-not (Assert-Devices -Booting)) { continue }
        # 붙자마자 먼저 막고(부팅 중의 통신), 다 켜진 뒤 다시 확인한다.
        if (-not $cut) { try { Set-CutOff; $cut = $true } catch { continue } }
        if ((Invoke-Guest "getprop sys.boot_completed") -contains "1") { break }
    }
    Write-Lab "$Name booted in $([int]((Get-Date) - $begin).TotalSeconds) s"
    Set-LabDevice
    Wait-LabNetwork
    Assert-CutOff
}
function Stop-LabAll {
    $emulator = Get-Saved "emulator"
    if ($null -ne $emulator) {
        if ($null -ne (Get-Saved "adb")) { [void](Invoke-AdbExe @("-s", $Serial, "emu", "kill")) }
        if (-not $emulator.WaitForExit(40000)) { Stop-Process -Id $emulator.Id -Force -ErrorAction SilentlyContinue }
    }
    $left = @(Get-Tcp $EmulatorPort | ForEach-Object { Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue } | Where-Object { $_.Path -and $_.Path.StartsWith((Join-Path $LabSdk "emulator"), [StringComparison]::OrdinalIgnoreCase) })
    foreach ($process in $left) { Stop-Process -Id $process.Id -Force }
    for ($i = 0; $i -lt 40 -and @(Get-Tcp $EmulatorPort).Count -gt 0; $i++) { Start-Sleep -Milliseconds 500 }
    # 실행기(emulator.exe)는 kill 뒤에도 에뮬레이터를 20초까지 기다린다(emulator.out).
    for ($i = 0; $i -lt 60 -and $null -ne (Get-Saved "emulator"); $i++) { Start-Sleep -Milliseconds 500 }
    $emulator = Get-Saved "emulator"
    if ($null -ne $emulator) { Stop-Process -Id $emulator.Id -Force }
    $mock = Get-Saved "mock"
    if ($null -ne $mock) { Stop-Process -Id $mock.Id -Force }
    if ($null -ne (Get-Saved "adb")) { [void](Invoke-AdbExe @("kill-server")) }
    foreach ($name in "emulator", "mock", "adb") { Remove-Item -LiteralPath (Join-Path $LabDir "$name.pid") -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $ProofFile -Force -ErrorAction SilentlyContinue
    Write-Lab "stopped"
}
# 증명이 헛되지 않은지: 규칙 하나씩 풀고 증명이 그것을 잡는지 본다(앱은 하나도 시작하지 않는다). 다시 막고 통과해야 한다.
function Test-LabProof {
    $attacks = [ordered]@{
        "one IPv4 address allowed" = @("iptables -w -I yw_out 1 -d 1.1.1.1/32 -j ACCEPT", "iptables -w -D yw_out 1")
        "the whole IPv4 chain unhooked" = @("iptables -w -D OUTPUT -j yw_out", "iptables -w -I OUTPUT 1 -j yw_out")
        "the whole IPv6 chain unhooked" = @("ip6tables -w -D OUTPUT -j yw_out", "ip6tables -w -I OUTPUT 1 -j yw_out")
        "a rule before the chain" = @("iptables -w -I OUTPUT 1 -d 10.0.2.3/32 -j ACCEPT", "iptables -w -D OUTPUT 1")
        "another port of this PC" = @("iptables -w -I yw_out 1 -d 10.0.2.2/32 -j ACCEPT", "iptables -w -D yw_out 1")
        "private DNS on" = @("settings put global private_dns_mode opportunistic", "settings put global private_dns_mode off")
        "a proxy set" = @("settings put global http_proxy 10.0.2.2:8080", "settings put global http_proxy :0")
        "hosts unmounted" = @("umount /system/etc/hosts", "mount --bind $GuestDir/hosts /system/etc/hosts")
    }
    $missed = @()
    foreach ($name in $attacks.Keys) {
        [void](Invoke-Guest $attacks[$name][0])
        $problems = @(Get-CutOffProblems)
        [void](Invoke-Guest $attacks[$name][1])
        if ($problems.Count -eq 0) { $missed += $name }
        Write-Lab "opened '$name': $($problems.Count) problem(s)"
        foreach ($problem in $problems) { [IO.File]::AppendAllText((Join-Path $LabDir "lab.log"), "    $problem`n") }
    }
    if ($missed.Count -gt 0) { Stop-Lab "the proof missed: $($missed -join ', ')" }
    Assert-CutOff
}

if ($Action -eq "lib") { return }
try {
    switch ($Action) {
        "setup" { Initialize-Lab }
        "start" { Start-Lab $Avd }
        "check" { Assert-CutOff }
        "run" { Start-LabApp $Component | ForEach-Object { Write-Host $_ } }
        "adb" { Invoke-LabAdb $Command | ForEach-Object { Write-Host $_ }; if ($script:AdbExit -ne 0) { exit 1 } }
        "stop" { Stop-LabAll }
        "demo" { Set-LabDemo }
        "shot" { Save-LabShot $ShotFile }
        "camera" { Invoke-SceneCamera }
        "selfcheck" {
            Initialize-Lab
            $results = [ordered]@{}
            foreach ($name in $(if ($Avds.Count) { @($Avds | ForEach-Object { $_.Split(",") } | Where-Object { $_ }) } else { @($LabAvds.Keys) })) {
                try { Start-Lab $name; Test-LabProof; $results[$name] = "OK" } catch { $results[$name] = "$($_.Exception.Message)" } finally { Stop-LabAll }
            }
            foreach ($name in $results.Keys) { Write-Lab "$name : $($results[$name])" }
            if (@($results.Values | Where-Object { $_ -ne "OK" }).Count -gt 0) { exit 1 }
        }
    }
} catch {
    [Console]::Error.WriteLine("$($_.Exception.Message)")
    exit 1
}
exit 0
