# scripts/lib/android-release.ps1 — Android release 키·서명·설치 스크립트가 함께 쓰는 함수([15] §13·§14; 2026-12-12 A7-8).
# 점-소싱만 한다: . (Join-Path $PSScriptRoot "lib\android-release.ps1"). 아무것도 실행하지 않고 함수만 정의한다.
# scripts/make-android-key.ps1, scripts/sign-android.ps1, scripts/install-android.ps1, scripts/release-android.ps1(2026-12-15)이 쓴다. Windows PowerShell 5.1에서 돈다.
# 규칙([15] §14.2, §18 53·128, 주인 위임 결정(2026-11-26)):
#   - 암호는 인자·환경 변수·파일로 받지 않는다. keytool·apksigner가 스스로 숨긴 입력으로 묻는다(-Throwaway의 시험만 넘겨준 표준 입력,
#     그리고 -Throwaway는 임시 폴더(TEMP) 아래의 키 폴더만 받는다 — 2026-12-12 A7-8 검토).
#   - 키 폴더는 저장소(어느 git 작업 폴더든), 지갑 데이터, 도구 폴더, 동기화 폴더(OneDrive·Dropbox·Google Drive·iCloud 등),
#     네트워크 경로, 재분석 지점(접합·링크) 밖이어야 하고, 이 사용자만 읽는 ACL(상속 끊음, 규칙 하나)이어야 한다.
#   - 인증서 SHA-256은 키 옆의 release.cert-sha256.txt에 두고 저장소에 넣지 않는다.

$script:YwPackage = "dev.yw.app"
$script:YwKeyFile = "release.p12"
$script:YwKeyAlias = "release"
$script:YwCertFile = "release.cert-sha256.txt"

# 기본 키 폴더(2026-12-15, [15] §18 139: 네 스크립트가 같은 값을 쓰게 한 곳으로 모음; 전에는 스크립트마다 같은 줄).
function Get-YwKeyDir([string]$KeyDir) {
    if (-not $KeyDir) {
        if (-not $env:LOCALAPPDATA) { Stop-Yw "no -KeyDir and LOCALAPPDATA is not set" }
        $KeyDir = Join-Path $env:LOCALAPPDATA "signing-keys\android"
    }
    return [IO.Path]::GetFullPath($KeyDir)
}

# 서명 전 APK 옆의 빌드 기록(<이름>.record.txt, build-android.ps1 -Release)의 'sha256:' 줄(2026-12-15, [15] §18 139).
# 없거나 그 줄이 하나가 아니면 빈 문자열.
function Get-YwRecordSha256([string]$Apk) {
    $record = [IO.Path]::Combine([IO.Path]::GetDirectoryName($Apk), [IO.Path]::GetFileNameWithoutExtension($Apk) + ".record.txt")
    if (-not (Test-Path -LiteralPath $record -PathType Leaf)) { return "" }
    $values = @([IO.File]::ReadAllLines($record) | ForEach-Object { if ($_ -match '^sha256: ([0-9a-f]{64})$') { $Matches[1] } })
    if ($values.Count -ne 1) { return "" }
    return $values[0]
}

# 저장소에 커밋된 넘길 서명 전 파일의 SHA-256(android\handover-unsigned.sha256의 첫 낱말; 2026-12-15 검토, [15] §18 139 (5)).
# 넘길 파일을 기록하는 커밋이 이 파일도 바꾼다. 없거나 읽을 수 없으면 빈 문자열.
function Get-YwHandoverSha256([string]$RepoRoot) {
    $file = Join-Path $RepoRoot "android\handover-unsigned.sha256"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return "" }
    $values = @([IO.File]::ReadAllLines($file) | ForEach-Object { if ($_ -match '^([0-9a-f]{64})\s') { $Matches[1] } })
    if ($values.Count -ne 1) { return "" }
    return $values[0]
}

function Stop-Yw([string]$Message) {
    [Console]::Error.WriteLine("$($script:YwTag): FAIL $Message")
    exit 1
}

# 도구 폴더(build-android.ps1과 같은 규칙): -ToolRoot, 없으면 YW_ANDROID_TOOLS, 없으면 %LOCALAPPDATA%\build-cache\droid.
function Get-YwToolRoot([string]$ToolRoot) {
    $tools = if ($ToolRoot) { $ToolRoot } elseif ($env:YW_ANDROID_TOOLS) { $env:YW_ANDROID_TOOLS } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "build-cache\droid" } else { "" }
    if (-not $tools) { Stop-Yw "no tool folder (LOCALAPPDATA is not set)" }
    return [IO.Path]::GetFullPath($tools)
}

function Get-YwProperty([string]$File, [string]$Key) {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { return $null }
    foreach ($line in [IO.File]::ReadAllLines($File)) {
        $at = $line.IndexOf("=")
        if ($at -gt 0 -and $line.Substring(0, $at).Trim() -eq $Key) { return $line.Substring($at + 1).Trim().Trim('"') }
    }
    return $null
}

# 고정된 JDK·build-tools·platform-tools(android/toolchain.sha256의 version 줄, [15] §4.4). 판이 다르면 멈춘다.
function Get-YwTools([string]$RepoRoot, [string]$Tools) {
    $versions = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $RepoRoot "android\toolchain.sha256"))) {
        $parts = $line.Trim() -split '\s+'
        if ($parts.Count -ge 3 -and $parts[0] -eq "version") { $versions[$parts[1]] = @($parts | Select-Object -Skip 2) }
    }
    foreach ($tool in "jdk", "build-tools", "platform-tools") {
        if (-not $versions.ContainsKey($tool)) { Stop-Yw "android/toolchain.sha256 has no version line for $tool" }
    }
    $javaHome = Join-Path $Tools ("jdk17\jdk-" + $versions["jdk"][0])
    $buildTools = Join-Path $Tools ("sdk\build-tools\" + $versions["build-tools"][0])
    $platformTools = Join-Path $Tools "sdk\platform-tools"
    $jdkVersion = Get-YwProperty (Join-Path $javaHome "release") "JAVA_RUNTIME_VERSION"
    $jdkVendor = Get-YwProperty (Join-Path $javaHome "release") "IMPLEMENTOR"
    if ($jdkVersion -ne $versions["jdk"][0] -or $jdkVendor -ne "Eclipse Adoptium") { Stop-Yw "the pinned JDK (Temurin $($versions["jdk"][0])) is not under the tool folder" }
    $found = Get-YwProperty (Join-Path $buildTools "source.properties") "Pkg.Revision"
    if ($found -ne $versions["build-tools"][0]) { Stop-Yw "build-tools $found installed, android/toolchain.sha256 records $($versions["build-tools"][0])" }
    $found = Get-YwProperty (Join-Path $platformTools "source.properties") "Pkg.Revision"
    if ($found -ne $versions["platform-tools"][0]) { Stop-Yw "platform-tools $found installed, android/toolchain.sha256 records $($versions["platform-tools"][0])" }
    # apksigner.bat는 JAVA_HOME(없으면 PATH)의 java를 쓴다: 고정된 JDK만 보이게 한다.
    $env:JAVA_HOME = $javaHome
    $env:JAVA_TOOL_OPTIONS = $null
    $env:Path = (Join-Path $javaHome "bin") + ";" + $env:Path
    return @{
        Keytool = Join-Path $javaHome "bin\keytool.exe"
        Apksigner = Join-Path $buildTools "apksigner.bat"
        Zipalign = Join-Path $buildTools "zipalign.exe"
        Aapt2 = Join-Path $buildTools "aapt2.exe"
        Adb = Join-Path $platformTools "adb.exe"
    }
}

# SHA-256(소문자 16진수). Get-FileHash가 없는 셸에서도 되게 .NET으로 잰다.
function Get-YwSha256([string]$File) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($File)
        try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "").ToLowerInvariant() } finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

# 사람이 준 SHA-256: 공백·콜론을 떼고 소문자 64자여야 한다.
function ConvertTo-YwSha256([string]$Text, [string]$What) {
    $clean = ($Text -replace '[\s:]', '').ToLowerInvariant()
    if ($clean -notmatch '^[0-9a-f]{64}$') { Stop-Yw "$What is not a SHA-256 (64 hexadecimal digits)" }
    return $clean
}

# 전체 경로를 긴 이름으로(2026-12-12 A7-8 검토): 있는 조상까지 조각마다 디렉터리 목록이 주는 실제 이름으로 바꾼다 — FindFirstFile은
# 8.3 짧은 이름(ONEDRI~1)에도 맞고 긴 이름을 돌려준다. 전에는 GetFullPath만 써서, 그것이 짧은 이름을 풀지 않는 셸에서는 짧은
# 경로가 동기화 이름·폴더 비교를 지나갈 수 있었다. 목록을 읽지 못하면 거기서 멈추고 나머지는 그대로 둔다: 남은 '~숫자' 조각은
# Get-YwKeyPlaceProblems가 거부한다(닫힌 쪽).
function Get-YwLongPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    $at = $root
    $expand = $true
    foreach ($segment in $full.Substring($root.Length).Split([char[]]@('\'), [StringSplitOptions]::RemoveEmptyEntries)) {
        $next = $null
        if ($expand) {
            try {
                if ([IO.Directory]::Exists($at)) {
                    $found = @([IO.Directory]::GetFileSystemEntries($at, $segment))
                    if ($found.Count -eq 1) { $next = $found[0] }
                }
            } catch { $next = $null }
        }
        if (-not $next) { $expand = $false; $next = [IO.Path]::Combine($at, $segment) }
        $at = $next
    }
    return $at
}

# 같은 폴더이거나 그 아래인지(긴 이름으로, 대소문자 무시, '\' 경계).
function Test-YwUnder([string]$Path, [string]$Root) {
    if (-not $Root) { return $false }
    $p = (Get-YwLongPath $Path).TrimEnd('\') + '\'
    $r = (Get-YwLongPath $Root).TrimEnd('\') + '\'
    return $p.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)
}

# 동기화되는 폴더의 뿌리(있는 것만): OneDrive 환경 변수, Dropbox의 info.json, 프로필 아래의 흔한 이름.
function Get-YwSyncedRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($name in "OneDrive", "OneDriveConsumer", "OneDriveCommercial") {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $roots.Add($value) }
    }
    foreach ($base in @($env:APPDATA, $env:LOCALAPPDATA)) {
        if (-not $base) { continue }
        $info = Join-Path $base "Dropbox\info.json"
        if (Test-Path -LiteralPath $info -PathType Leaf) {
            foreach ($m in [regex]::Matches([IO.File]::ReadAllText($info), '"path"\s*:\s*"((?:[^"\\]|\\.)*)"')) { $roots.Add(($m.Groups[1].Value -replace '\\\\', '\')) }
        }
    }
    if ($env:USERPROFILE) {
        foreach ($name in "Dropbox", "Google Drive", "My Drive", "iCloudDrive", "iCloud Drive", "Box", "Nextcloud", "ownCloud", "MEGA", "pCloud Drive", "Sync") {
            $roots.Add((Join-Path $env:USERPROFILE $name))
        }
    }
    return $roots
}

# 키 폴더의 문제들(빈 목록이면 받는다). 경고는 Write-Host로만 낸다.
# 2026-12-12 A7-8 검토: 검사 하나가 예외를 내면 그 검사만 건너뛰던 것(ErrorActionPreference Continue: 오류를 찍고 '아래가 아님')을
# 닫았다 — 이제 어느 예외든 문제다. \\?\·\\.\ 경로는 따로 거부하고, 경로는 긴 이름으로 보며(Get-YwLongPath) 풀리지 않은 짧은
# 이름은 거부한다. git 작업 폴더는 git 없이도 조상의 .git으로 찾는다(전에는 git이 PATH에 없으면 조용히 건너뛰었다).
# -Throwaway는 임시 폴더(TEMP) 아래만 받는다(전에는 임시 폴더를 허락할 뿐 요구하지 않아, 돌린 입력의 암호가 주인의 키 폴더에도 쓰일 수 있었다).
function Get-YwKeyPlaceProblems([string]$Dir, [string]$RepoRoot, [string]$Tools, [bool]$Throwaway) {
    $problems = New-Object System.Collections.Generic.List[string]
    if ($Dir -match '^[\\/]{2}[?.][\\/]') { $problems.Add("a device or extended-length path (\\?\ or \\.\)"); return $problems }
    try {
        $ErrorActionPreference = "Stop"
        Add-YwKeyPlaceProblems $problems $Dir $RepoRoot $Tools $Throwaway
    } catch {
        $problems.Add("the place could not be checked ($($_.Exception.GetType().Name))")
    }
    return $problems
}

function Add-YwKeyPlaceProblems($problems, [string]$Dir, [string]$RepoRoot, [string]$Tools, [bool]$Throwaway) {
    $full = Get-YwLongPath $Dir
    if ($full.StartsWith('\\')) { $problems.Add("a network path"); return }
    foreach ($segment in $full.Split('\')) {
        if ($segment -match '~\d') { $problems.Add("a short (8.3) name in the path that could not be read as its long name: give the long path"); break }
    }
    $qualifier = [IO.Path]::GetPathRoot($full)
    try {
        $drive = New-Object System.IO.DriveInfo($qualifier)
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { $problems.Add("not on a fixed local disk ($($drive.DriveType))") }
        elseif ($drive.IsReady -and $drive.VolumeLabel -match '(?i)google\s*drive|onedrive|dropbox') { $problems.Add("on a synced drive") }
    } catch { $problems.Add("its drive cannot be read") }
    if (Test-YwUnder $full $RepoRoot) { $problems.Add("inside this repository") }
    if ($env:LOCALAPPDATA) {
        foreach ($wallet in (Join-Path $env:LOCALAPPDATA "YourWallet"), (Join-Path $env:LOCALAPPDATA "Programs\YourWallet")) {
            if (Test-YwUnder $full $wallet) { $problems.Add("inside the wallet's data or install folder") }
        }
        if (Test-YwUnder $full (Join-Path $env:LOCALAPPDATA "build-cache")) { $problems.Add("inside the build cache (a cache may be deleted)") }
    }
    if (Test-YwUnder $full $Tools) { $problems.Add("inside the Android tool folder") }
    if ($env:APPDATA -and (Test-YwUnder $full $env:APPDATA)) { $problems.Add("inside AppData\Roaming (roaming profiles are copied to other PCs)") }
    foreach ($root in Get-YwSyncedRoots) {
        if (Test-YwUnder $full $root) { $problems.Add("inside a synced folder"); break }
    }
    foreach ($segment in $full.Split('\')) {
        if ($segment -match '^(?i)(onedrive.*|dropbox.*|google ?drive|my drive|icloud ?drive|nextcloud|owncloud|pcloud drive|mega(sync)?)$') { $problems.Add("a folder name of a sync service in the path"); break }
    }
    # 있는 조상마다: 재분석 지점(접합·심볼릭 링크)이면 실제 자리를 알 수 없다. git 작업 폴더 안이면 커밋될 수 있다.
    $at = $full
    while ($at) {
        if (Test-Path -LiteralPath $at) {
            $item = Get-Item -LiteralPath $at -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $problems.Add("a junction or link in the path"); break }
        }
        $parent = [IO.Path]::GetDirectoryName($at)
        if (-not $parent -or $parent -eq $at) { break }
        $at = $parent
    }
    $existing = $full
    while ($existing -and -not (Test-Path -LiteralPath $existing -PathType Container)) { $existing = [IO.Path]::GetDirectoryName($existing) }
    $at = $existing
    while ($at) {
        if (Test-Path -LiteralPath (Join-Path $at ".git")) { $problems.Add("inside a git working tree"); break }
        $parent = [IO.Path]::GetDirectoryName($at)
        if (-not $parent -or $parent -eq $at) { break }
        $at = $parent
    }
    if ($existing -and (Get-Command git -ErrorAction SilentlyContinue)) {
        # git은 밖에서 stderr에 "not a git repository"를 쓴다: 그 줄이 Stop으로 예외가 되지 않게 이 호출만 Continue로.
        $top = & { $ErrorActionPreference = "Continue"; "$(& git -C $existing rev-parse --show-toplevel 2>$null)".Trim() }
        if ($LASTEXITCODE -eq 0 -and $top -and -not $problems.Contains("inside a git working tree")) { $problems.Add("inside a git working tree") }
    }
    $inTemp = $env:TEMP -and (Test-YwUnder $full $env:TEMP)
    if ($Throwaway) {
        if (-not $inTemp) { $problems.Add("-Throwaway takes only a folder under the temporary folder (TEMP): it is never for the release key") }
        elseif ($env:LOCALAPPDATA -and (Test-YwUnder $full (Join-Path $env:LOCALAPPDATA "signing-keys"))) { $problems.Add("-Throwaway is never for the signing-keys folder") }
        else { Write-Host "$($script:YwTag): note: a temporary folder (throwaway key only)" }
    } elseif ($inTemp) {
        $problems.Add("inside the temporary folder (it gets cleaned)")
    }
}

# ACL은 cmdlet(Get-Acl·Set-Acl) 없이 .NET으로 읽고 쓴다: 다른 PowerShell이 물려준 PSModulePath에서는 보안 모듈이 실리지 않아
# 검사가 조용히 비었다(2026-12-12 A7-8에서 잼 — 그래서 읽지 못하면 문제로 돌려준다, 닫힌 쪽). Windows PowerShell 5.1(.NET Framework)은
# FileSystemInfo의 메서드, PowerShell 7은 FileSystemAclExtensions.
function Get-YwAcl($Item) {
    $ext = "System.IO.FileSystemAclExtensions" -as [type]
    if ($ext) { return $ext::GetAccessControl($Item) }
    return $Item.GetAccessControl()
}

# 이 사용자만: 상속을 끊고, 소유자와 규칙 하나(이 사용자의 모든 권한, 하위로 상속)만 둔다.
function Set-YwOwnerOnly([string]$Dir) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, [Security.AccessControl.FileSystemRights]::FullControl, $inherit, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
    $item = New-Object System.IO.DirectoryInfo($Dir)
    $ext = "System.IO.FileSystemAclExtensions" -as [type]
    if ($ext) { $ext::SetAccessControl($item, $acl) } else { $item.SetAccessControl($acl) }
}

# ACL이 이 사용자만인지(허용 규칙은 모두 이 사용자, 거부 규칙은 없어도 됨; 폴더는 상속도 끊었어야 한다 — 그 안의 파일은
# 그 폴더의 규칙을 물려받는다). 문제 글을 돌려준다(없으면 ""). 읽지 못하면 그것이 문제다.
function Get-YwOwnerOnlyProblem([string]$Path, [bool]$Folder) {
    try {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $item = if ($Folder) { New-Object System.IO.DirectoryInfo($Path) } else { New-Object System.IO.FileInfo($Path) }
        if (-not $item.Exists) { return "does not exist" }
        $acl = Get-YwAcl $item
        if ($null -eq $acl) { return "has no readable permissions" }
        if ($Folder -and -not $acl.AreAccessRulesProtected) { return "inherits permissions from its parent" }
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        if ($rules.Count -eq 0) { return "has no access rule" }
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.IdentityReference.Value -ne $sid.Value) {
                return "also allows another account"
            }
        }
        return ""
    } catch {
        return "has permissions that could not be read"
    }
}

# keytool·apksigner가 암호를 숨겨 묻도록: 둘 다 콘솔이어야 한다(Java는 입력이나 출력이 돌려지면 숨기지 않고 표준 입력을 읽는다).
# -Throwaway의 시험만 돌린 입력을 받는다(그 암호는 버릴 시험 키의 것이다).
function Assert-YwHiddenPrompt([bool]$Throwaway) {
    if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) {
        if (-not $Throwaway) { Stop-Yw "run this in a console window, not redirected: the password must be typed into the hidden prompt" }
        Write-Host "$($script:YwTag): note: input or output is redirected; the throwaway key's password comes from the redirected input"
    }
}

# -Throwaway의 시험만: 프로그램의 표준 입력에 줄을 직접 쓴다(Windows PowerShell의 네이티브 파이프는 Java의 두 번째 암호 읽기에
# 줄을 넘기지 못했다, 2026-12-12 A7-8). 출력은 이 콘솔 그대로. 종료 코드를 돌려준다.
function Invoke-YwFed([string]$Exe, [string[]]$ArgList, [string[]]$Lines) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($ArgList | ForEach-Object { if ($_ -match '[\s"]') { '"' + $_.Replace('"', '\"') + '"' } else { $_ } }) -join ' '
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    # The .NET Framework's writer of the child's input sends the input encoding's preamble (a UTF-8 BOM) at once: an
    # encoding without one for this start, and the bytes straight to the pipe.
    $saved = [Console]::InputEncoding
    [Console]::InputEncoding = New-Object Text.UTF8Encoding $false
    try { $process = [Diagnostics.Process]::Start($info) } finally { [Console]::InputEncoding = $saved }
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes((($Lines | ForEach-Object { "$_`n" }) -join ""))
    $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $process.StandardInput.BaseStream.Flush()
    [Array]::Clear($bytes, 0, $bytes.Length)
    $process.StandardInput.BaseStream.Close()
    $process.WaitForExit()
    return $process.ExitCode
}

# 키 폴더의 키와 고정 인증서 지문: 폴더·파일의 자리와 ACL을 보고, 지문 파일의 64자를 돌려준다.
function Get-YwKey([string]$KeyDir, [string]$RepoRoot, [string]$Tools, [bool]$Throwaway) {
    $problems = @(Get-YwKeyPlaceProblems $KeyDir $RepoRoot $Tools $Throwaway)
    if ($problems.Count -gt 0) { Stop-Yw "the key folder is not a safe place: $($problems -join '; ')" }
    $key = Join-Path $KeyDir $script:YwKeyFile
    $cert = Join-Path $KeyDir $script:YwCertFile
    if (-not (Test-Path -LiteralPath $key -PathType Leaf)) { Stop-Yw "no $($script:YwKeyFile) in the key folder (make it with scripts/make-android-key.ps1)" }
    if (-not (Test-Path -LiteralPath $cert -PathType Leaf)) { Stop-Yw "no $($script:YwCertFile) beside the key: the certificate is not pinned" }
    # 2026-12-12 A7-8 검토: 고정 인증서 파일도(전에는 폴더와 키만 — 다른 계정의 규칙이 붙은 지문 파일도 믿었다).
    foreach ($path in $KeyDir, $key, $cert) {
        $problem = Get-YwOwnerOnlyProblem $path ($path -eq $KeyDir)
        if ($problem) { Stop-Yw "the key's permissions are not owner-only: $([IO.Path]::GetFileName($path)) $problem" }
    }
    $lines = @([IO.File]::ReadAllLines($cert) | Where-Object { $_.Trim() -ne "" })
    if ($lines.Count -ne 1) { Stop-Yw "$($script:YwCertFile) must hold exactly one line" }
    return @{ Key = $key; CertSha256 = (ConvertTo-YwSha256 $lines[0] $script:YwCertFile) }
}

# apksigner verify --verbose --print-certs의 출력에서: v1 거짓, v2·v3 참, 서명자 하나, 그 인증서 SHA-256. --min-sdk-version 24:
# apksigner는 APK의 minSdk 범위에 필요한 방식만 검증해 적으므로(minSdk 28 이상이면 v3만 — v2는 '거짓'으로 찍힌다) v2가 필요한
# API 24부터의 범위를 주어 v2 블록도 검증하게 한다.
function Get-YwSignature([string]$Apksigner, [string]$Apk) {
    $out = @(& $Apksigner verify --verbose --print-certs --min-sdk-version 24 $Apk 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -ne "System.Management.Automation.RemoteException" })
    $exit = $LASTEXITCODE
    $result = @{ Ok = $false; Problems = New-Object System.Collections.Generic.List[string]; Cert = "" }
    if ($exit -ne 0) { $result.Problems.Add("apksigner verify failed (exit $exit)"); return $result }
    $want = [ordered]@{ "Verified using v1 scheme (JAR signing)" = "false"; "Verified using v2 scheme (APK Signature Scheme v2)" = "true"; "Verified using v3 scheme (APK Signature Scheme v3)" = "true"; "Number of signers" = "1" }
    foreach ($key in $want.Keys) {
        $line = @($out | Where-Object { $_.StartsWith("${key}: ") })
        if ($line.Count -ne 1 -or $line[0].Substring($key.Length + 2).Trim() -ne $want[$key]) { $result.Problems.Add("expected '${key}: $($want[$key])'") }
    }
    $certs = @($out | ForEach-Object { if ($_ -match '^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$') { $Matches[1] } })
    if ($certs.Count -ne 1) { $result.Problems.Add("expected exactly one signer certificate, found $($certs.Count)") } else { $result.Cert = $certs[0] }
    $result.Ok = ($result.Problems.Count -eq 0)
    return $result
}
