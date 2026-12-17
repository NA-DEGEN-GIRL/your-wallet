# Installing Your Wallet on Android

This guide is the owner's path: build the Android app on your own PC, sign it with your own key and put it on your own
phone (`spec/15-android.md` §13, §14; 2026-12-12 A7-8). The Korean original is [android-install.ko.md](android-install.ko.md);
where the two differ, the Korean one is the reference. The checks to do before real funds are in
[android-checklist.ko.md](android-checklist.ko.md) (Korean).

## 0. Read this first

- **Only the finished app goes on a phone.** A test build (the band "This is a test build…" at the top of every screen) never goes
  on a real phone. The finished app is the A7-17 release (2026-12-13 A7-10: before, "the A7-9 release"; the A7-9 record's file is a release-shaped run, not the file to sign), and it exists only after you have signed it as below. Before
  that there is only an unsigned file.
- **Below Android 17 (API 37) the app opens no wallet.** It installs on an Android 16 (API 36) phone but shows only one
  screen ("This app runs only on Android 17 (API 37) or later…") and makes or opens no wallet file; it does not install
  on Android 15 or older (2026-12-13 A7-9).
- **What has been checked**: the features ran on an Android emulator (Android 17, API 37) against a local test server,
  mostly with test builds (debug; YubiKey with the `-DeviceTest` build that holds the mock card, WalletConnect with debug
  and `-DeviceTest` builds). With the release-shaped file, create, import, unlock, one send per chain, a dApp signature,
  lock and the update path ran through the emulator's ARM translation (`docs/acceptance/a7-20261213.md`, which also lists
  the rows that did not run). Fingerprint was not checked with the finished app (the emulator's key is a software key,
  which the finished app refuses).
  **Not checked**: real blockchains, a real YubiKey, a Samsung phone, arm64 hardware. So start with a new wallet made on
  the phone and a small amount, do the "before real funds" items of the [checklist](android-checklist.ko.md) first, and
  keep the recovery words on paper.
- **The wallet files open on that phone only.** They are wrapped once more with the phone's device key (Android
  Keystore), and there is no backup or move to another phone (§1 18). Uninstalling the app — also in order to install a
  build signed with another key — deletes the wallet files. The recovery words are then the only way back.
- **The signing key is the key to every update.** Only a newer build signed with the same key installs over the app. If
  you lose the key file or its password you cannot update (you must uninstall and install again, which deletes the
  wallet files). If the key leaks and someone also gets the phone's USB debugging, a fake update that inherits the wallet
  could steal the password. That is why USB debugging goes off after every install.
- The package name (`dev.yw.app`) is not a secret: a sideloaded app's name can leave the phone through the maker's and
  Play's services (§14.1).

## 1. What you need

- A Windows PC that builds this repository: Rust 1.95 (`rustup target add aarch64-linux-android`), Node.js 22 or newer,
  and the pinned Android tools under `%LOCALAPPDATA%\build-cache\droid` (the exact JDK, NDK, Gradle and SDK versions and
  hashes are in `android/toolchain.sha256` and `spec/15-android.md` §4.4).
- The phone and a USB cable (installing with adb is recommended, step 4).
- Paper and a pen: for the key's password (before 2026-12-15 also the certificate fingerprint and the APK's SHA-256, typed
  again into the install command; now the script compares with the certificate pinned beside the key, spec/15 §18 139).
- A USB storage device for an offline copy of the key.

Run every command from the repository folder in Windows PowerShell.

## 2. In one go: build → sign (→ install)

(2026-12-15, `spec/15-android.md` §18 139) From a repository with no changed file (everything committed), one command:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-android.ps1 -Offline
```

- **Build**: `build-android.ps1 -Release` makes `yw-<version>-<code>-<commit12>-unsigned.apk` and a `.record.txt` of the
  same name (commit, versions, size, **the unsigned SHA-256**) under `android\app\build\outputs\yw\`. With a changed
  file it stops (the file to hand over must name its commit).
- **Key (first time only)**: if the key folder `%LOCALAPPDATA%\signing-keys\android` (elsewhere with `-KeyDir <folder>`)
  is missing or empty, the script asks first: if you already have a key (the USB copy, a new PC), copy its two files
  into the key folder and run again (a new key cannot update the installed app); the first time, type `NEW` and the key
  is made. `keytool` asks for a new password **twice** and **once more** to check it
  (what you type is not shown). Use a long password and **write it on paper**; never keep it in a file, a notes app or a
  chat. The script makes the folder readable by this Windows user only and refuses the repository, the wallet's data,
  synced folders such as OneDrive, Dropbox, Google Drive or iCloud, network drives and the build cache (it recognises
  synced folders by their names only, so do not use another sync tool's folder either). The certificate SHA-256 is
  pinned in `release.cert-sha256.txt` beside the key.
- **Once, after the key is made**: copy the key folder (`release.p12` and `release.cert-sha256.txt`) to a USB storage
  device kept away from the PC, and keep the paper with the password apart from that device too. Without the key or its
  password no update can be installed (step 9).
- **Signing**: `apksigner` asks for the key's password (hidden). The script signs only when the unsigned file's SHA-256
  equals its record and the file is unsigned and 16 KB aligned; afterwards it checks the schemes (v2 and v3, no v1), one
  signer, **that the certificate is the pinned one**, and that the zip entries are unchanged, and deletes the result if
  anything differs. The result is `…-signed.apk` in the same folder.
- **Installing in the same go**: connect the phone by USB, do steps 4.1–4.3, and add `-Install`
  (`… release-android.ps1 -Offline -Install`). To install later, run the `install-android.ps1 -Apk <signed APK>` command
  printed at the end of signing.
- Run it in a console window. With its input or output redirected to a file the scripts stop (the password would not be
  hidden then).

## 3. Signing a handed-over unsigned file, and the separate steps

- **A handed-over file** (made by the agent): put it in one folder with its `.record.txt` of the same name, then

  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sign-android.ps1 -Apk <folder>\<name>-unsigned.apk
  ```

  If there is no key yet this makes it first (as in step 2). The script compares the file's SHA-256 with the record beside
  it, and that value with the handover value committed in the repository (`android/handover-unsigned.sha256`); if either
  differs it signs nothing, so a file and record swapped together on the way are caught. To sign another file, give the
  value from a source you trust with `-Sha256 <value>`. The
  file to hand over now is the one rebuilt after the USB permission fix, the visited-site suggestions and the Zcash NU8
  upgrade (2026-12-17, the day's second build; before 2026-12-13 A7-10: "by A7-9", before 2026-12-15: "by A7-17", before
  2026-12-16: "rebuilt after the second whole-repo review's fixes", before 2026-12-17: "rebuilt after the Fold8 field fixes and
  the UX rework", earlier on 2026-12-17: "rebuilt after the kept received history, the folded lists and the floating pickers"):
  record `docs/acceptance/a7-field-20261217b.md` (commit `9af62498`, versionCode 2026121702, unsigned SHA-256
  `11efe135e3cbcb8903939d5e8699a151f4b2a69faf48e3f69891371e8e57c855`). Signed with the same key it updates the owner's signed
  2026121701 in place (commit `f777418d`, `895a5872…57a2`, record `docs/acceptance/a7-field-20261217.md`; spec/15 §18 146), as
  it would the installed 2026121601 (commit `8ecadf24`, `fef4557a…a72b`, record `docs/acceptance/a7-field-20261216.md`) and
  the earlier 2026121501 (commit `589df950`, `88cd1d96…a231`, record `docs/acceptance/a7-final2-20261215.md`).
  A7-17's old file (commit
  `18d9b4b4`, SHA-256 `dc5a72e3…e4b4`) is superseded: do not sign it (spec/15 §18 138). A file you build yourself has never
  been shown to be byte-equal to that record (two builds on the same PC were equal; builds on another PC were not measured,
  §13) — if you built it yourself, sign it with your own record.
- **The separate steps** (the same checks): `build-android.ps1 -Release -Offline` → `sign-android.ps1 -Apk <unsigned APK>
  -Sha256 <the unsigned SHA-256 of the record just written>` (makes the key first, after `NEW`, if there is none;
  `make-android-key.ps1` makes only the key) → `install-android.ps1 -Apk <signed APK>`. A record taken without `-Sha256`
  matches only the committed handover value (2026-12-15 review).
- **A copy moved to another PC or device**: compare it with the two values printed at the end of signing (the signed APK's
  SHA-256 and the certificate SHA-256). On a PC without the key, give them: `install-android.ps1 -Apk <APK> -CertSha256
  <certificate SHA-256> [-Sha256 <APK SHA-256>]`.
- (Before 2026-12-15) the key was made separately with `make-android-key.ps1`, `-Sha256` was typed into `sign-android.ps1`,
  and both values were written on paper and typed again into the install command. That compared values the same PC had
  just made, so it gained little and was dropped (§18 139).

## 4. Install — recommended: adb

Installing over USB is the path this project has actually seen (P0-8: an update with the same key keeps the data, an
update with another key is refused).

1. On the phone: tap `Build number` seven times under `Settings → About phone → Software information` to turn on the
   developer options, then turn on `Settings → Developer options → USB debugging` (menu names differ between makers and
   versions).
2. Samsung's **Auto Blocker** (`Settings → Security and privacy → Auto Blocker`) blocks USB commands and sideloading.
   Turn it off for the install only and on again afterwards. Whether it really blocks, and whether these are the right
   steps, has not been checked yet (checklist AND-I3).
3. Connect the phone by USB and, in the phone's `Allow USB debugging?` prompt, check the PC's key fingerprint and allow it.
4. On the PC (with step 2's `-Install` that command does this step):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install-android.ps1 -Apk <signed APK>
   ```

   The script compares the APK's signing certificate with the one pinned beside the key (and installs nothing if it
   differs; on a PC without the key give `-CertSha256`, step 3), shows the phone's users
   (`pm list users`) and installs with `adb install -r --user 0` into the personal user only (0 unless you name
   another). It never installs into a work profile or Private Space. With more than one device, give `-Serial <device>`.
5. In the script's last step, **turn USB debugging (and Wireless debugging) off** and press Enter. The script checks that
   the phone is gone from adb's list. Turn Auto Blocker on again.

## 5. Installing from a file manager — not checked

Sending the APK file to the phone and opening it in a file manager has never been observed by this project (P0-20 saw
adb installs only; checklist AND-I1). What is known and what is not:

- **Auto Blocker**, when on, may block installing apps from unknown sources.
- Do not turn **Play Protect** off (it defends against other malware). But with the developer options `Verify apps over
  USB` or `Improve harmful app detection` on, information about a self-built APK may go to Google. Refuse "send for
  scanning" and the `code-level scanning` offer if they appear.
- **Advanced Protection** (Android 16 and newer) blocks installing and updating apps from unknown sources. Whether it
  also blocks adb installs is not checked (AND-I2).
- The phone cannot show the APK's SHA-256 and certificate directly, so this path leaves you fewer ways to compare the
  file with the one you signed. That is why adb (step 4) is recommended.

## 6. First run

- Before real funds, do AND-F1 of the [checklist](android-checklist.ko.md): import the public test recovery words (the
  KAT of `spec/09-testing.md` §3) into a throwaway wallet, check that the first address equals the KAT, and delete it
  with the wallet reset.
- Then make a new wallet on the phone, write its recovery words on paper and finish the backup check (W10).
- Check that the version and build commit under `Settings → Browser · info → About` equal the record (step 2).

## 7. Updates

- Install an APK signed with the same key and with a higher `versionCode` the same way: after pulling the new commit,
  `release-android.ps1 -Offline -Install` (the password once). The wallet files stay.
- Android refuses an APK signed with another key or with a lower `versionCode`. Never uninstall the app to update it
  (that deletes the wallet files).
- A phone that has a test build (test data only) must uninstall it before the finished app goes on: the keys differ, so
  it will not install over it.
- Run the checklist's checks again after every update (§14.1).

## 8. Uninstalling

- `Settings → Apps → Your Wallet → Uninstall` (or `adb uninstall dev.yw.app`) deletes the phone's wallet files, address
  book, connected sites and activity **for good**.
- Your assets stay on the blockchain: making the wallet again from the recovery words brings the accounts back.
  Imported private keys come back only from their own backups. YubiKey keys stay on the card.

## 9. If the key is lost or has leaked

- **Lost**: you cannot update. Make a new key (step 2 with an empty key folder makes one after you type `NEW`), check that you have the recovery words, uninstall the app, install
  the build signed with the new key and make the wallet again from the recovery words.
- **Leaked** (someone else may have the key file and its password): first check that the phone's USB debugging is off.
  Make a new key, move the assets to a new wallet (new recovery words), then uninstall the app and install the build
  signed with the new key.
