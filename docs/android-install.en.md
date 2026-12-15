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
- Paper and a pen: for the key's password, the certificate fingerprint and the APK's SHA-256.
- A USB storage device for an offline copy of the key.

Run every command from the repository folder in Windows PowerShell.

## 2. Build the unsigned APK

From a repository with no changed file (everything committed):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-android.ps1 -Release -Offline
```

- It ends with `yw-<version>-<code>-<commit12>-unsigned.apk` and a `.record.txt` of the same name under
  `android\app\build\outputs\yw\`. The record holds the commit, the versions, the size, **the unsigned SHA-256** and the
  sign command.
- If you use the unsigned file the agent made (since 2026-12-15 the one rebuilt after the second whole-repo review's fixes;
  before 2026-12-13 A7-10: "by A7-9", before 2026-12-15: "by A7-17"): step 3.2 checks that its SHA-256 equals the unsigned
  SHA-256 in its record (`docs/acceptance/a7-final2-20261215.md`: commit `589df950`, versionCode 2026121501, unsigned SHA-256
  `88cd1d96edba7217339364f6cd6db7ee30ca263a1875c438623f5ee6bac6a231`). A7-17's old file (commit `18d9b4b4`, SHA-256
  `dc5a72e3…e4b4`) is superseded: do not sign it (spec/15 §18 138). A file you build yourself has never been shown to be byte-equal
  to that record (two builds on the same PC were equal; builds on another PC were not measured, §13) — if you built it
  yourself, sign it with your own record's value.
- With a changed file the script stops: the file to hand over must name its commit.

## 3. Make the signing key (once) and sign

### 3.1 Make the key — once only

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/make-android-key.ps1
```

- The key goes to `%LOCALAPPDATA%\signing-keys\android` (elsewhere with `-KeyDir <folder>`), and the script makes that
  folder readable by this Windows user only. It refuses the repository, the wallet's data, synced folders such as
  OneDrive, Dropbox, Google Drive or iCloud, network drives and the build cache. It recognises synced folders by their
  names only, so do not use another sync tool's folder either.
- `keytool` asks for a new password **twice**, and **once more** to read the certificate. What you type is not shown.
  Use a long password and write it on paper. Never keep the password in a file, a notes app or a chat.
- At the end it prints the **certificate SHA-256** (64 characters); the same value is in `release.cert-sha256.txt` beside
  the key. Write it on paper: it is the value you compare over a second channel when you install.
- Then copy the key folder (`release.p12` and `release.cert-sha256.txt`) to the USB storage device and keep it away from
  the PC. Keep the paper with the password apart from that USB device too.
- Run the script in a console window. With its input or output redirected to a file it stops (the password would not be
  hidden then).

### 3.2 Sign

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sign-android.ps1 -Apk android\app\build\outputs\yw\<name>-unsigned.apk -Sha256 <the record's unsigned SHA-256>
```

- The script copies the APK and signs nothing if the copy's SHA-256 differs from `-Sha256`. It also checks that the file
  is unsigned and 16 KB aligned.
- `apksigner` asks for the key's password (hidden). After signing, the script checks the schemes (v2 and v3, no v1), one
  signer, **that the certificate is the one pinned in 3.1**, and that the zip entries are the same as before signing; if
  anything differs it deletes the result.
- At the end it prints the signed APK's name and size, the two values to write down (the APK's **SHA-256** and the
  certificate SHA-256) and the install command with placeholders where those values go. Write the APK's SHA-256 on paper
  too, and type both values into the command from the paper (step 4).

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
4. On the PC (type the values **from your paper**, not copied from the screen):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install-android.ps1 -Apk <signed APK> -Sha256 <APK SHA-256> -CertSha256 <certificate SHA-256>
   ```

   The script compares both values with the APK (and installs nothing if they differ), shows the phone's users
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

- Install an APK signed with the same key (3.1) and with a higher `versionCode` the same way: `build-android.ps1
  -Release` → `sign-android.ps1` → `install-android.ps1`. The wallet files stay.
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

- **Lost**: you cannot update. Make a new key (3.1), check that you have the recovery words, uninstall the app, install
  the build signed with the new key and make the wallet again from the recovery words.
- **Leaked** (someone else may have the key file and its password): first check that the phone's USB debugging is off.
  Make a new key, move the assets to a new wallet (new recovery words), then uninstall the app and install the build
  signed with the new key.
