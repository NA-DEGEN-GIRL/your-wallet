// scripts/android-release.test.mjs — scripts/lib/android-release.ps1의 키 폴더 자리 검사(spec/15 §14.2, §18 128; 2026-12-12 A7-8 검토).
// make-android-key.ps1·sign-android.ps1이 쓰는 Windows PowerShell 5.1로 함수만 부른다(도구·키·암호 없음). 모든 폴더는 임시 폴더이고
// LOCALAPPDATA·APPDATA·USERPROFILE·TEMP·OneDrive 변수도 그 아래로 돌려, 실제 프로필의 폴더는 읽지 않는다.
// 막는 것: 8.3 짧은 이름(ONEDRI~1, YOURWA~1)이 동기화·지갑 폴더 검사를 지나가는 것, 풀리지 않는 '~숫자', \\?\ 경로, git 없이 놓치는
// 작업 폴더, 임시 폴더 밖의 -Throwaway, 다른 계정이 읽는 고정 인증서 파일.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const lib = path.join(repoRoot, "scripts", "lib", "android-release.ps1");
const windows = process.platform === "win32";
const systemRoot = process.env.SystemRoot ?? "C:\\Windows";
const windowsPowerShell = path.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

// The probes run in one process; each prints its problems. The last step (Get-YwKey with a cert file another account
// may read) ends the process through Stop-Yw, so it runs after the JSON line.
const HELPER = String.raw`param([string]$Lib, [string]$Repo, [string]$Scratch)
$ErrorActionPreference = "Stop"
$script:YwTag = "probe"
. $Lib
$fso = New-Object -ComObject Scripting.FileSystemObject
$tools = Join-Path $Scratch "tools"
$results = [ordered]@{}
function Probe([string]$Name, [string]$Dir, [bool]$Throwaway) { $results[$Name] = @(Get-YwKeyPlaceProblems $Dir $Repo $tools $Throwaway) }
$synced = Join-Path $Scratch "OneDrive - Contoso Corp"
$wallet = Join-Path $Scratch "Local\YourWallet"
$plain = Join-Path $Scratch "plain"
$results["syncedShortPath"] = $fso.GetFolder($synced).ShortPath
$results["walletShortPath"] = $fso.GetFolder($wallet).ShortPath
Probe "plain" (Join-Path $plain "keys") $false
Probe "syncedLong" (Join-Path $synced "keys") $false
Probe "syncedShort" (Join-Path $results["syncedShortPath"] "keys") $false
Probe "walletLong" (Join-Path $wallet "keys") $false
Probe "walletShort" (Join-Path $results["walletShortPath"] "keys") $false
Probe "unexpandable" (Join-Path $Scratch "NOSUCH~1\keys") $false
Probe "extended" ("\\?\" + (Join-Path $plain "keys")) $false
Probe "device" ("\\.\" + (Join-Path $plain "keys")) $false
Probe "throwawayOutside" (Join-Path $plain "keys") $true
Probe "throwawayInTemp" (Join-Path $Scratch "tmp\key") $true
Probe "tempWithoutThrowaway" (Join-Path $Scratch "tmp\key") $false
$savedPath = $env:Path
$env:Path = Join-Path $env:SystemRoot "System32"
Probe "gitTreeWithoutGit" (Join-Path $Scratch "tree\keys") $false
$env:Path = $savedPath
$keyDir = Join-Path $Scratch "tmp\key"
[void](New-Item -ItemType Directory -Force -Path $keyDir)
Set-YwOwnerOnly $keyDir
[IO.File]::WriteAllText((Join-Path $keyDir "release.p12"), "x")
[IO.File]::WriteAllText((Join-Path $keyDir "release.cert-sha256.txt"), ("ab" * 32) + [char]10)
$results["keyBefore"] = (Get-YwKey $keyDir $Repo $tools $true).CertSha256
Write-Output ("JSON:" + ($results | ConvertTo-Json -Depth 4 -Compress))
$cert = New-Object IO.FileInfo (Join-Path $keyDir "release.cert-sha256.txt")
$acl = Get-YwAcl $cert
$everyone = New-Object Security.Principal.SecurityIdentifier "S-1-1-0"
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($everyone, [Security.AccessControl.FileSystemRights]::Read, [Security.AccessControl.AccessControlType]::Allow)))
$cert.SetAccessControl($acl)
[void](Get-YwKey $keyDir $Repo $tools $true)
Write-Output "NOT-STOPPED"
`;

test("the key place check reads 8.3 names, \\\\?\\ paths, git trees without git, -Throwaway and the pinned cert's ACL (Windows PowerShell 5.1)", { skip: !windows, timeout: 120_000 }, async (t) => {
  const scratch = await mkdtemp(path.join(os.tmpdir(), "yw-keyplace-"));
  try {
    for (const dir of ["OneDrive - Contoso Corp", "Local\\YourWallet", "plain", "tmp", "Roaming", "profile", "tools", "tree\\.git"]) {
      await mkdir(path.join(scratch, dir), { recursive: true });
    }
    const helper = path.join(scratch, "probe.ps1");
    await writeFile(helper, `\uFEFF${HELPER.replaceAll("\n", "\r\n")}`, "utf8");
    const env = {};
    const drop = new Set(["psmodulepath", "onedrive", "onedriveconsumer", "onedrivecommercial", "temp", "tmp", "localappdata", "appdata", "userprofile"]);
    for (const [key, value] of Object.entries(process.env)) if (!drop.has(key.toLowerCase())) env[key] = value;
    Object.assign(env, {
      TEMP: path.join(scratch, "tmp"), TMP: path.join(scratch, "tmp"), LOCALAPPDATA: path.join(scratch, "Local"),
      APPDATA: path.join(scratch, "Roaming"), USERPROFILE: path.join(scratch, "profile"),
      OneDriveCommercial: path.join(scratch, "OneDrive - Contoso Corp"),
    });
    const run = spawnSync(windowsPowerShell, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", helper, "-Lib", lib, "-Repo", repoRoot, "-Scratch", scratch], {
      encoding: "utf8", env, stdio: ["ignore", "pipe", "pipe"], timeout: 100_000, windowsHide: true,
    });
    const out = `${run.stdout ?? ""}`;
    const line = out.split(/\r?\n/u).find((l) => l.startsWith("JSON:"));
    assert.ok(line, `no result line:\n${out}\n${run.stderr ?? ""}`);
    const r = JSON.parse(line.slice("JSON:".length));
    const has = (name, text) => assert.ok(r[name].some((p) => p.includes(text)), `${name}: expected '${text}' in ${JSON.stringify(r[name])}`);
    const lacks = (name, text) => assert.ok(!r[name].some((p) => p.includes(text)), `${name}: unexpected '${text}' in ${JSON.stringify(r[name])}`);

    // A folder above the temporary folder may itself be in a git tree (a profile under version control): only the
    // problems a case adds are compared.
    lacks("plain", "synced");
    has("syncedLong", "inside a synced folder");
    has("syncedLong", "a folder name of a sync service");
    has("walletLong", "inside the wallet's data");
    // The short names (8.3 names may be off on a volume: then the short path is the long one) read as the long ones:
    // the same problems as the long paths.
    if (!r.syncedShortPath.includes("~") || !r.walletShortPath.includes("~")) t.diagnostic("8.3 names are off here");
    assert.deepEqual([...r.syncedShort].sort(), [...r.syncedLong].sort());
    assert.deepEqual([...r.walletShort].sort(), [...r.walletLong].sort());
    has("unexpandable", "short (8.3) name");
    has("extended", "device or extended-length path");
    has("device", "device or extended-length path");
    has("throwawayOutside", "-Throwaway takes only a folder under the temporary folder");
    lacks("throwawayInTemp", "-Throwaway");
    lacks("throwawayInTemp", "temporary folder");
    has("tempWithoutThrowaway", "inside the temporary folder");
    has("gitTreeWithoutGit", "inside a git working tree");
    assert.equal(r.keyBefore, "ab".repeat(32));
    // Stop-Yw ended the process at the cert file another account may read.
    assert.equal(run.status, 1, out);
    assert.ok(!out.includes("NOT-STOPPED"), out);
    assert.match(run.stderr ?? "", /release\.cert-sha256\.txt also allows another account/u);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});
