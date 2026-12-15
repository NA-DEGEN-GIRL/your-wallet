//! Source checks of yw-android (2026-11-25 A2-4b; spec/15 §5.3, §3.2). They read this crate's
//! `src` folder, so they run on the Windows gate even for the Android-only modules.

use std::path::PathBuf;

/// Every `.rs` file of `src` and its folders with its text (comments included), named by its path
/// under `src` with `/` (`lib.rs`, `ui_host/tests.rs`). 2026-11-28 (A3-9 review): the folders
/// too; before, only the files right in `src`, so production code in `cred/`, `http_io/`,
/// `secret_host/`, `tz/` or `ui_host/` was never read.
fn sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, prefix: &str, files: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                walk(&path, &format!("{prefix}{name}/"), files);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push((
                    format!("{prefix}{name}"),
                    std::fs::read_to_string(&path).unwrap(),
                ));
            }
        }
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&dir, "", &mut files);
    files.sort();
    assert!(files.len() >= 10, "src was read");
    assert!(
        files.iter().any(|(name, _)| name == "ui_host/tests.rs"),
        "the folders were read"
    );
    files
}

/// Lines that are code, not comments.
fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
}

/// spec/15 §5.3: `M_PURGE` is the NDK r30 `malloc.h` value -101, and `purge.rs` is the only file
/// that declares or calls `mallopt`, which it calls once, with `M_PURGE` (no option argument).
#[test]
fn purge_is_the_one_mallopt() {
    let mut seen = false;
    for (name, text) in sources() {
        let calls: Vec<&str> = code_lines(&text)
            .filter(|line| line.contains("mallopt"))
            .collect();
        if name == "purge.rs" {
            seen = true;
            assert_eq!(
                calls,
                [
                    "fn mallopt(option: c_int, value: c_int) -> c_int;",
                    "let done = unsafe { mallopt(M_PURGE, 0) };",
                ],
                "purge.rs"
            );
            let consts: Vec<&str> = code_lines(&text)
                .filter(|line| line.contains("M_PURGE") && line.contains("const"))
                .collect();
            assert_eq!(consts, ["const M_PURGE: c_int = -101;"]);
        } else if name != "source_checks.rs" {
            assert!(calls.is_empty(), "{name} names mallopt");
        }
    }
    assert!(seen, "purge.rs was read");
}

/// The device round trip (a vault from the public test vector under a fixed password) is compiled
/// only with `--cfg yw_device_test` (spec/09 §2.6): `lib.rs` declares it under that cfg, and only
/// `shell.rs` (the round trip) and, since 2026-11-25 A2-5, `jni.rs` (the panic test's fault points on
/// the status request and, since the 2026-11-25 A2 device run, on the start input) name it, each
/// under the same cfg. 2026-11-27 A3-4: `shell.rs` names it once more, the forced refusal of its step between
/// two Argon2 runs (`devtest::refuse_between`), under the same cfg.
#[test]
fn the_device_test_is_cfg_gated() {
    for (name, text) in sources() {
        let lines: Vec<&str> = code_lines(&text).collect();
        for (at, line) in lines.iter().enumerate() {
            if !(line.contains("devtest") && (line.contains("mod ") || line.contains("devtest::")))
            {
                continue;
            }
            assert!(
                matches!(
                    name.as_str(),
                    "lib.rs" | "shell.rs" | "jni.rs" | "source_checks.rs"
                ),
                "{name} names devtest: {line}"
            );
            let before = at.checked_sub(1).and_then(|prev| lines.get(prev)).copied();
            match name.as_str() {
                "lib.rs" => assert_eq!(
                    (before, *line),
                    (
                        Some("#[cfg(all(target_os = \"android\", yw_device_test))]"),
                        "mod devtest;"
                    )
                ),
                "shell.rs" | "jni.rs" => {
                    assert_eq!(before, Some("#[cfg(yw_device_test)]"), "{name}: {line}");
                }
                _ => {}
            }
        }
    }
}

/// 2026-12-08 A6-3 (spec/09 §2.6, spec/15 §10): the card loopback — a mock card behind Java's
/// loopback ports — exists only in the gate's tests and a `--cfg yw_device_test` build: `lib.rs`
/// declares `card_loopback` under `#[cfg(any(test, yw_device_test))]`, and only `devtest.rs`
/// (itself cfg-gated, `the_device_test_is_cfg_gated`), `jni.rs`'s call of `devtest::card_loopback`
/// (gated by that check) and the loopback's own files name it; the
/// wait bit that asks Java for its loopback ports (`card_io::ALLOW_LOOPBACK`) is set only by
/// `devtest.rs` (and the loopback's tests), so outside a `-DeviceTest` build the shell's key worker
/// never waits on the loopback (2026-12-09 A6-4 review: a `-DeviceTest` build's `app <mode>` line
/// adds it to the app's own waits through `card_io::devtest_allow`, named only by `devtest.rs` and
/// read only under `#[cfg(yw_device_test)]` in `card_io.rs`, checked below; before, this said the
/// shell never waits on it at all); and the APDU emulator `MockCard` is named only by the loopback
/// and the tests.
#[test]
fn the_card_loopback_is_device_test_only() {
    let mut declared = false;
    for (name, text) in sources() {
        let lines: Vec<&str> = code_lines(&text).collect();
        let test_file = name.ends_with("/tests.rs") || name == "source_checks.rs";
        for (at, line) in lines.iter().enumerate() {
            if line.contains("card_loopback") {
                assert!(
                    test_file
                        || matches!(name.as_str(), "lib.rs" | "devtest.rs" | "card_loopback.rs")
                        || (name == "jni.rs" && line.contains("crate::devtest::card_loopback(")),
                    "{name} names the card loopback: {line}"
                );
                if name == "lib.rs" {
                    let before = at.checked_sub(1).and_then(|prev| lines.get(prev)).copied();
                    assert_eq!(
                        (before, *line),
                        (
                            Some("#[cfg(any(test, yw_device_test))]"),
                            "pub mod card_loopback;"
                        )
                    );
                    declared = true;
                }
            }
            if line.contains("ALLOW_LOOPBACK") {
                assert!(
                    test_file
                        || name == "devtest.rs"
                        || (name == "card_io.rs"
                            && line.starts_with("pub const ALLOW_LOOPBACK: u8 = 0x80;")),
                    "{name} names ALLOW_LOOPBACK: {line}"
                );
            }
            if line.contains("MockCard") {
                assert!(
                    test_file || name == "card_loopback.rs",
                    "{name} names MockCard: {line}"
                );
            }
            // 2026-12-09 A6-4: the app source's loopback bit is set only by `devtest` and read
            // only under `cfg(yw_device_test)` (an attribute at most three lines above).
            if line.contains("DEVTEST_ALLOW") || line.contains("devtest_allow") {
                let gated = (1..=3).any(|back| {
                    at.checked_sub(back)
                        .and_then(|prev| lines.get(prev))
                        .is_some_and(|prev| *prev == "#[cfg(yw_device_test)]")
                });
                assert!(
                    test_file || name == "devtest.rs" || (name == "card_io.rs" && gated),
                    "{name} names the devtest wait bits: {line}"
                );
            }
        }
    }
    assert!(declared, "lib.rs declares the loopback");
}
/// 2026-11-29 A3-11 (spec/09 §2.1, §2.6): the engine's fault hook is installed only by the
/// `-DeviceTest` build — in yw-android only `devtest.rs` calls `set_fault_hook` (its own module is
/// cfg-gated, `the_device_test_is_cfg_gated`), and no other crate's `src` names it but yw-engine's
/// `workers/journal.rs`, which defines it. So a release libyw and every Windows build have no hook.
#[test]
fn the_fault_hook_is_device_test_only() {
    for (name, text) in sources() {
        if code_lines(&text).any(|line| line.contains("set_fault_hook")) {
            assert!(
                matches!(name.as_str(), "devtest.rs" | "source_checks.rs"),
                "{name} names set_fault_hook"
            );
        }
    }
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut named = Vec::new();
    let mut stack: Vec<PathBuf> = std::fs::read_dir(&crates)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().is_some_and(|name| name != "yw-android"))
        .map(|path| path.join("src"))
        .filter(|path| path.is_dir())
        .collect();
    let mut read = 0_usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                read += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                if code_lines(&text).any(|line| line.contains("set_fault_hook")) {
                    named.push(path);
                }
            }
        }
    }
    assert!(read > 100, "the other crates were read: {read}");
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(
        named[0].ends_with("yw-engine/src/workers/journal.rs"),
        "{named:?}"
    );
    // 2026-11-29 A3-11 review: the hook, its setter and its call are compiled only with
    // `--cfg yw_device_test` (before, always compiled and only never installed).
    let journal = std::fs::read_to_string(&named[0])
        .unwrap()
        .replace("\r\n", "\n");
    for gated in [
        "#[cfg(yw_device_test)]\nstatic FAULT_HOOK:",
        "#[cfg(yw_device_test)]\npub fn set_fault_hook(",
        "    #[cfg(yw_device_test)]\n    if let Some(hook) = FAULT_HOOK.get() {",
    ] {
        assert!(journal.contains(gated), "not cfg-gated: {gated}");
    }
    assert_eq!(
        journal.matches("FAULT_HOOK").count(),
        3,
        "one hook, set and read once"
    );
}

/// spec/15 §5.2 (2026-11-25 A2-4b review): Java makes a device key only in the create request's
/// handler `DeviceKeys.make`; its wrap and unwrap never call `create(` (no key is `KEY_MISSING`
/// for both), and the I/O thread sends only a create frame there. 2026-11-26 A3-1b (D22): `make`
/// calls `create(alias)` right after its guard (an alias that exists, or a highest number that
/// could not be written, makes no key); before, `create()` under the one alias.
#[test]
fn only_the_create_request_makes_the_device_key() {
    let java = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../android/app/src/main/java/dev/yw/app");
    let keys = std::fs::read_to_string(java.join("DeviceKeys.java")).unwrap();
    let lines: Vec<&str> = code_lines(&keys).collect();
    let mut method = "";
    let mut makers = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if line.starts_with("static Answer ") || line.starts_with("private static ") {
            method = line;
        }
        if line.contains("create(")
            && !line.starts_with("private static void create(String alias) throws Exception {")
        {
            let guard = at
                .checked_sub(3)
                .and_then(|before| lines.get(before))
                .copied();
            makers.push((method, guard, *line));
        }
    }
    assert_eq!(
        makers,
        [(
            "static Answer make(Context context, byte[] frame) {",
            Some("if (store.containsAlias(alias) || !marks.edit().putInt(MARK, next).commit()) {"),
            "create(alias);"
        )],
        "DeviceKeys.java"
    );
    let io = std::fs::read_to_string(java.join("IoLoop.java")).unwrap();
    let calls: Vec<&str> = code_lines(&io)
        .filter(|line| line.contains("DeviceKeys.make("))
        .collect();
    assert_eq!(calls, ["answer = DeviceKeys.make(context, frame);"]);
    let guard: Vec<&str> = code_lines(&io)
        .filter(|line| line.contains("IoFrame.makesKey("))
        .collect();
    assert_eq!(guard, ["} else if (IoFrame.makesKey(frame)) {"]);
}

/// 2026-12-04 (A5-4, spec/15 §6.2): fingerprint unlock's key `yw.bio.v1` is not a device key:
/// `BioKeys` deletes and makes it (turning it on makes a new one over the old, turning it off
/// deletes it), and only it, by its own constant. Collects the lines that name a delete, a key
/// spec, a key generation or the constant; the other `refused` words and the device-key aliases
/// are refused there. 2026-12-04 (A5-5, spec/15 §6.4): and fingerprint approval's `yw.confirm.v1`,
/// by its own constant `CONFIRM_ALIAS` (made over the old one, deleted when turned off).
fn bio_key_line(line: &str, refused: &[&str], bio: &mut Vec<String>) {
    if [
        "deleteEntry",
        "KeyGenParameterSpec.Builder(",
        "generateKey(",
    ]
    .iter()
    .any(|word| line.contains(word))
        || line.contains("ALIAS =")
    {
        bio.push(line.to_owned());
    }
    for word in refused
        .iter()
        .copied()
        .chain(["\"yw.device", "ALIAS_PREFIX", "IoFrame.alias"])
    {
        assert!(!line.contains(word), "BioKeys.java: {line}");
    }
}

/// spec/15 §5.2, §18 71 (D22; 2026-11-26 A3-1b): no Java code deletes a Keystore entry, a key spec
/// is built only in `DeviceKeys.create` with the alias it is given, and that alias is a new number
/// (`IoFrame.nextNumber`); the alias names are only `IoFrame`'s. 2026-11-26 (A3-1b review): every
/// other way to write over an alias is refused too — no line of any Java file names `setEntry(`,
/// `setKeyEntry(`, `KeyProtection` or `SecretKeyEntry` (an import over an existing alias), the one
/// `generateKey(` is `DeviceKeys.create`'s, the alias prefix and `IoFrame.alias` are named only in
/// `IoFrame.java` and the pinned `DeviceKeys.java` lines, and `make` refuses a 0 right after
/// `nextNumber`; before, only `deleteEntry` and the builder line were checked.
#[test]
#[expect(clippy::too_many_lines, reason = "one pinned list per Java key")]
fn no_device_key_is_deleted_or_made_over() {
    const REFUSED: [&str; 5] = [
        "deleteEntry",
        "setEntry(",
        "setKeyEntry(",
        "KeyProtection",
        "SecretKeyEntry",
    ];
    let java = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../android/app/src/main/java/dev/yw/app");
    let mut builders = Vec::new();
    let mut generators = Vec::new();
    let mut bio = Vec::new();
    let mut read = 0;
    for entry in std::fs::read_dir(&java).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        read += 1;
        for line in code_lines(&text) {
            if line.contains("\"yw.bio") || line.contains("\"yw.confirm") {
                assert_eq!(name, "BioKeys.java", "{line}");
            }
            if name == "BioKeys.java" {
                bio_key_line(line, &REFUSED[1..], &mut bio);
                continue;
            }
            for refused in REFUSED {
                assert!(!line.contains(refused), "{name}: {line}");
            }
            if line.contains("KeyGenParameterSpec.Builder(") {
                builders.push((name.clone(), line.to_owned()));
            }
            if line.contains("generateKey(") {
                generators.push((name.clone(), line.to_owned()));
            }
            if line.contains("\"yw.device") || line.contains("ALIAS_PREFIX") {
                assert_eq!(name, "IoFrame.java", "{line}");
            }
            if line.contains("IoFrame.alias") {
                assert_eq!(name, "DeviceKeys.java", "{line}");
            }
        }
    }
    assert!(read >= 10, "the Java sources were read");
    assert_eq!(
        bio,
        [
            "static final String ALIAS = \"yw.bio.v1\";",
            "static final String CONFIRM_ALIAS = \"yw.confirm.v1\";",
            "store.deleteEntry(ALIAS);",
            "store.deleteEntry(CONFIRM_ALIAS);",
            "store.deleteEntry(CONFIRM_ALIAS);",
            "KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(CONFIRM_ALIAS, KeyProperties.PURPOSE_SIGN)",
            "return generator.generateKey();",
            "store.deleteEntry(ALIAS);",
            "KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(ALIAS,",
            "return generator.generateKey();",
        ],
        "BioKeys names only yw.bio.v1 and yw.confirm.v1"
    );
    assert_eq!(builders.len(), 1, "{builders:?}");
    assert_eq!(builders[0].0, "DeviceKeys.java");
    assert!(
        builders[0].1.starts_with(
            "generator.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT"
        ),
        "{builders:?}"
    );
    assert_eq!(
        generators,
        [(
            "DeviceKeys.java".to_owned(),
            "generator.generateKey();".to_owned()
        )]
    );
    let keys = std::fs::read_to_string(java.join("DeviceKeys.java")).unwrap();
    let lines: Vec<&str> = code_lines(&keys).collect();
    let names: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.contains("IoFrame.alias") || line.contains("IoFrame.nextNumber("))
        .collect();
    assert_eq!(
        names,
        [
            "key = store.getKey(IoFrame.alias(number), null);",
            "int next = IoFrame.nextNumber(numbers(store), marks.getInt(MARK, 0));",
            "String alias = IoFrame.alias(next);",
        ]
    );
    let next = lines
        .iter()
        .position(|line| line.contains("IoFrame.nextNumber("))
        .unwrap();
    assert_eq!(
        lines.get(next + 1..next + 5),
        Some(
            &[
                "if (next == 0) {",
                "return Answer.of(IoFrame.KEY_FAILED);",
                "}",
                "String alias = IoFrame.alias(next);",
            ][..]
        )
    );
}

/// Rust never calls Java (spec/15 §3.2): no thread attach, no global reference, no method call
/// entry of the JNI table in any code line.
#[test]
fn rust_never_calls_java() {
    for (name, text) in sources() {
        if name == "source_checks.rs" {
            continue;
        }
        for line in code_lines(&text) {
            for word in [
                "AttachCurrentThread",
                "NewGlobalRef",
                "CallVoidMethod",
                "CallObjectMethod",
                "CallStaticVoidMethod",
                "GetMethodID",
                "GetStaticMethodID",
            ] {
                assert!(!line.contains(word), "{name}: {line}");
            }
        }
    }
}

/// spec/15 §18 8 (2026-11-25 A2-6): nothing on the Android wire builds an approval window's input.
/// The shell answers an approval window's open (`ApprovalEffect`, `Cmd::ApprovalOpened`) but no
/// code of this crate names `ApprovalInput`, `ApprovalSignal` or `Cmd::Approval(`: an approval
/// input is made only by the Android mapper of touch facts (A3), never decoded from `call`.
/// 2026-11-28 A3-9 (spec/15 §8.6): that mapper is `approval_input.rs`, the one file that names
/// `ApprovalInput` or `ApprovalSignal`; `Cmd::Approval(` stays in no file until the approval host
/// (A3-8) sends what the mapper built. The yw-app source check
/// `android_approval_input_is_built_only_by_the_mapper` pins the events it builds.
/// 2026-11-28 (A3-9 review): every file of `src` and its folders is read (`sources`), the map's
/// own tests (`approval_input/`) being the map's; `InteractionEvent` is the map's too; and no
/// file, the map included, renames the three with `as` (a renamed import or alias in a folder
/// file passed both checks before).
/// 2026-11-28 A3-8 (spec/15 §8, §8.6 (i)): the approval host sends what the map built, in one
/// place — the one code line of the crate that names `Cmd::Approval` (as a call or as a value: a
/// name followed by no identifier character, so `Cmd::ApprovalOpened` is not it) is
/// `approval_host.rs`'s, inside its `pub fn fact` — and the handling uptime is read in one place,
/// `UiHost::approval_fact` (`self.uptime()`), which hands it to `fact` and sends the commands it
/// returns. Before A3-8 no line named `Cmd::Approval(`.
/// 2026-11-28 A3-8 review: the same fn reads the uptime a second time, right after the step's
/// frames were queued (`drawn_up`), and notes the arm only with it.
#[test]
fn no_approval_input_is_decoded() {
    const MAPPED: [&str; 3] = ["ApprovalInput", "ApprovalSignal", "InteractionEvent"];
    let mut mapper = false;
    let mut sends = Vec::new();
    let mut uptime_reads = Vec::new();
    for (name, text) in sources() {
        if name == "source_checks.rs" {
            continue;
        }
        let map = name == "approval_input.rs" || name.starts_with("approval_input/");
        let mut func = String::new();
        for line in code_lines(&text) {
            if let Some(rest) = line
                .strip_prefix("pub fn ")
                .or_else(|| line.strip_prefix("fn "))
                .or_else(|| line.strip_prefix("pub(crate) fn "))
                .or_else(|| line.strip_prefix("pub const fn "))
                .or_else(|| line.strip_prefix("const fn "))
            {
                func = rest
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
            }
            let names_send = line.match_indices("Cmd::Approval").any(|(at, word)| {
                !line[at + word.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            if names_send {
                sends.push((name.clone(), func.clone()));
            }
            if line.contains("self.uptime()") {
                uptime_reads.push((name.clone(), func.clone()));
            }
            for token in MAPPED {
                assert!(!line.contains(&format!("{token} as ")), "{name}: {line}");
            }
            if map {
                mapper |= line.contains("ApprovalInput {");
                continue;
            }
            for token in MAPPED {
                assert!(!line.contains(token), "{name}: {line}");
            }
        }
    }
    assert!(mapper, "the mapper was read");
    assert_eq!(
        sends,
        [("approval_host.rs".to_owned(), "fact".to_owned())],
        "the one send of the map's inputs"
    );
    // 2026-11-28 A3-8 review: and the arm's uptime, read in the same fn after the frames were
    // queued (pinned below); before, the one read served both.
    assert_eq!(
        uptime_reads,
        [
            ("ui_host.rs".to_owned(), "approval_fact".to_owned()),
            ("ui_host.rs".to_owned(), "approval_fact".to_owned())
        ],
        "the one read of the handling uptime, and the arm's"
    );
    // That fn hands the uptime to `fact` and sends what it returns, each with its drain.
    let ui = sources()
        .into_iter()
        .find(|(name, _)| name == "ui_host.rs")
        .map(|(_, text)| text)
        .unwrap();
    let mut lines = code_lines(&ui).skip_while(|line| !line.starts_with("fn approval_fact("));
    let head = lines.next();
    let body: Vec<&str> = head
        .into_iter()
        .chain(lines.take_while(|line| {
            !(line.starts_with("pub ") || line.starts_with("fn ") || line.starts_with("#["))
        }))
        .collect();
    assert_eq!(
        body.get(1..6),
        Some(
            &[
                "let now_up = self.uptime();",
                "let mut frames = Vec::new();",
                "let cmds = self.approval.fact(&self.wallet, step, now_up, &mut frames);",
                "self.frames.extend(frames);",
                "let drawn_up = self.uptime();",
            ][..]
        ),
        "{body:?}"
    );
    assert!(body.contains(&"self.wallet.on_cmd(cmd);") && body.contains(&"self.drain();"));
    // The arm is noted only with the second read.
    assert!(
        body.iter()
            .filter(|line| line.contains("observe("))
            .all(|line| *line == "self.approval.observe(&self.wallet, drawn_up);"),
        "{body:?}"
    );
}

/// The Java files of the app with their code lines (no `//`, `/*` or `*` comment lines).
fn java_sources() -> Vec<(String, Vec<String>)> {
    let java = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../android/app/src/main/java/dev/yw/app");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&java).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines = code_lines(&text)
            .filter(|line| !line.starts_with("/*") && !line.starts_with('*'))
            .map(|line| line.split(" // ").next().unwrap_or(line).to_owned())
            .collect();
        files.push((name, lines));
    }
    files.sort();
    assert!(files.len() >= 40, "the Java sources were read");
    files
}

/// 2026-12-04 A5-6 (spec/15 §8.3): no accessibility action approves, ticks, toggles or types.
/// The one `performAction` of the app is `VirtualNodes`', whose only way to act is the branch of
/// `A11yNodes.acts`, which lets through only a click on the node that acts — `A11yNodes.approval`
/// makes only the `거부` node so, and `ApprovalView` hands that click to `Sink.reject` (Back).
/// No view of a window has a click listener or its own accessibility action, and no other file
/// names `ACTION_CLICK`.
#[test]
fn only_reject_acts_by_accessibility() {
    const WINDOW_FILES: [&str; 7] = [
        "ApprovalActivity.java",
        "ApprovalView.java",
        "KeyPad.java",
        "SecretActivity.java",
        "SecretBox.java",
        "VirtualNodes.java",
        "A11yNodes.java",
    ];
    let mut perform = Vec::new();
    let mut acts_true = Vec::new();
    for (name, lines) in java_sources() {
        for line in &lines {
            if line.contains("ACTION_CLICK") {
                assert!(
                    name == "A11yNodes.java" || name == "VirtualNodes.java",
                    "{name}: {line}"
                );
            }
            if line.contains("performAction(") || line.contains("performAccessibilityAction(") {
                perform.push(format!("{name}: {line}"));
            }
            assert!(!line.contains("AccessibilityDelegate"), "{name}: {line}");
            if WINDOW_FILES.contains(&name.as_str()) {
                let listens =
                    line.contains("setOnClickListener") || line.contains("setOnLongClickListener");
                let adds = line.contains("addAction(") && name != "VirtualNodes.java";
                assert!(!listens && !adds, "{name}: {line}");
            }
            if name == "A11yNodes.java" && line.contains(", true)") {
                acts_true.push(line.clone());
            }
        }
        if name == "VirtualNodes.java" {
            let acts: Vec<&String> = lines
                .iter()
                .filter(|line| line.contains("source.act(") || line.contains("A11yNodes.acts("))
                .collect();
            assert_eq!(
                acts,
                [
                    "if (A11yNodes.acts(nodes, id, action)) {",
                    "source.act(id);"
                ],
                "the one way to act"
            );
            let adds: Vec<&String> = lines
                .iter()
                .filter(|line| line.contains("addAction("))
                .collect();
            assert_eq!(
                adds,
                [
                    "info.addAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_CLICK);",
                    "info.addAction(focused == id ? AccessibilityNodeInfo.AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS",
                ],
                "a click only on the node that acts, else focus"
            );
        }
        if name == "A11yNodes.java" {
            let acts: Vec<&String> = lines
                .iter()
                .filter(|line| line.contains("node.acts &&"))
                .collect();
            assert_eq!(
                acts,
                ["return node != null && node.acts && action == ACTION_CLICK;"]
            );
        }
        if name == "ApprovalView.java" {
            let reject: Vec<&String> = lines
                .iter()
                .filter(|line| line.contains("sink.reject()") || line.contains("A11yNodes.REJECT"))
                .collect();
            assert_eq!(
                reject,
                ["if (id == A11yNodes.REJECT) {", "sink.reject();"],
                "the reject node's click is Back"
            );
        }
    }
    assert_eq!(
        perform,
        ["VirtualNodes.java: public boolean performAction(int id, int action, Bundle arguments) {"],
        "one performAction"
    );
    assert_eq!(
        acts_true,
        [
            "nodes.add(new Node(REJECT, reject[0], reject[1], reject[2], reject[3], rejectLabel.toString(), true));"
        ],
        "only the reject node acts"
    );
}

/// 2026-12-04 A5-6 (spec/15 §9.4): the clipboard is read and emptied only in
/// `SecretActivity.paste`, which answers by `Native.ioComplete` (never `Native.call`); the main
/// screen's copy only writes non-secret text. No other file reads or clears it. 2026-12-11 A7-3
/// (spec/15 §12.2 ①): and in `Screen.pastePairing`, the `WalletConnect` panel's `붙여넣기`, which
/// answers its hand-over id the same way.
#[test]
fn the_clipboard_is_read_only_by_the_paste() {
    let mut reads = Vec::new();
    for (name, lines) in java_sources() {
        let mut in_paste = false;
        for line in &lines {
            if line.starts_with("void paste(long id) {")
                || line.starts_with("private static void pastePairing(long id) {")
            {
                in_paste = true;
            } else if in_paste && (line.starts_with("private ") || line.starts_with("static ")) {
                in_paste = false;
            }
            for word in [
                "getPrimaryClip",
                "clearPrimaryClip",
                "getText()",
                "coerceToText",
                "hasPrimaryClip",
            ] {
                if line.contains(word) && (word != "getText()" || line.contains("getItemAt(")) {
                    reads.push(format!("{name}: {in_paste}: {line}"));
                }
            }
            if line.contains("setPrimaryClip") {
                assert_eq!(name, "Screen.java", "{line}");
            }
        }
    }
    assert_eq!(
        reads,
        [
            "Screen.java: true: ClipData clip = clipboard.getPrimaryClip();",
            "Screen.java: true: CharSequence text = clip != null && clip.getItemCount() > 0 ? clip.getItemAt(0).getText() : null;",
            "Screen.java: true: clipboard.clearPrimaryClip();",
            "SecretActivity.java: true: ClipData clip = clipboard.getPrimaryClip();",
            "SecretActivity.java: true: CharSequence text = clip != null && clip.getItemCount() > 0 ? clip.getItemAt(0).getText() : null;",
            "SecretActivity.java: true: clipboard.clearPrimaryClip();",
        ]
    );
}

/// 2026-12-06 A4-10 (spec/15 §7.4, §18 109 (6)): a page's console messages never reach logcat.
/// The one `WebChromeClient` of the app is `BrowserTab`'s, and its `onConsoleMessage` only
/// consumes the message (`return true`, so the web view writes nothing under the tag `chromium`), and
/// no other Java line names `ConsoleMessage`.
/// Since the A4-10 review (2026-12-07): a web view with no chrome client logs the page console under
/// `chromium` too, so every line naming `WebChromeClient` is pinned (an anonymous
/// `new WebChromeClient() { … }` or another `setWebChromeClient` call fails), the app makes web
/// views at exactly two places, `BrowserTab`'s page view, which gets `new Chrome()` before its first
/// load, and `BrowserSiteData`'s throwaway view, which only clears the HTTP cache and is destroyed
/// (it loads nothing), and no class extends `WebView`; before, only `extends WebChromeClient` lines.
#[test]
fn the_page_console_never_reaches_logcat() {
    let mut clients = Vec::new();
    let mut consoles = Vec::new();
    let mut views = Vec::new();
    for (name, lines) in java_sources() {
        for (at, line) in lines.iter().enumerate() {
            if line.contains("WebChromeClient") && !line.starts_with("import ") {
                clients.push(format!("{name}: {line}"));
            }
            if line.contains("new WebView(")
                || line.contains("extends WebView ")
                || line.contains("extends WebView{")
            {
                // What the view's next lines do, up to and with its first load or its end.
                let mut next = Vec::new();
                for line in lines.iter().skip(at + 1).take(40) {
                    let ends = line.contains(".load") || line.contains("destroy()");
                    if ends || line.contains("WebChromeClient") || line.contains("clearCache") {
                        next.push(line.as_str());
                    }
                    if ends {
                        break;
                    }
                }
                views.push(format!("{name}: {line} {}", next.join(" ")));
            }
            if line.contains("ConsoleMessage") && !line.starts_with("import ") {
                let next: Vec<&str> = lines
                    .iter()
                    .skip(at + 1)
                    .take(2)
                    .map(String::as_str)
                    .collect();
                consoles.push(format!("{name}: {line} {}", next.join(" ")));
            }
        }
    }
    assert_eq!(
        clients,
        [
            "BrowserTab.java: view.setWebChromeClient(new Chrome());",
            "BrowserTab.java: private final class Chrome extends WebChromeClient {",
        ]
    );
    assert_eq!(
        views,
        [
            "BrowserSiteData.java: WebView view = new WebView(app); view.clearCache(true); view.destroy();",
            "BrowserTab.java: WebView view = new WebView(context); view.setWebChromeClient(new Chrome()); web.loadUrl(url);",
        ]
    );
    assert_eq!(
        consoles,
        [
            "BrowserTab.java: public boolean onConsoleMessage(ConsoleMessage message) { return true; }"
        ]
    );
}

/// 2026-12-08 A6-2 review (spec/15 §10, spec/10 §5.1): the engine refuses a write over NFC by the
/// transport's `link()`, whose default is `Contact`. A transport that wraps another one and does
/// not forward `link()` would make a tag look like a contact card and let a secret go over the
/// air. So every `impl … CardTransport for …` in the workspace's crates defines `fn link(`, but
/// for the leaf transports listed here, which talk to a card or a reader themselves and are
/// contact links (spec/10 §5.1).
#[test]
fn every_card_transport_wrapper_forwards_its_link() {
    /// (file under `crates/`, type): leaf transports, each with its reason.
    const LEAVES: [(&str, &str); 3] = [
        // The APDU emulator itself: a contact card.
        ("yw-core/src/yubikey/mock.rs", "MockCard"),
        // yw-core's APDU unit tests' scripted card.
        ("yw-core/src/yubikey/apdu.rs", "Script"),
        // Windows PC/SC: its USB and NFC readers alike are contact links (spec/10 §5.1).
        ("yw-app/src/card_pcsc.rs", "PcscTransport"),
    ];
    fn walk(dir: &std::path::Path, prefix: &str, files: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                walk(&path, &format!("{prefix}{name}/"), files);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push((
                    format!("{prefix}{name}"),
                    std::fs::read_to_string(&path).unwrap(),
                ));
            }
        }
    }
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.join("src").is_dir() {
            walk(&path.join("src"), &format!("{name}/src/"), &mut files);
        }
    }
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for (name, text) in &files {
        let lines: Vec<&str> = text.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            let code = line.trim();
            if code.starts_with("//") || !code.starts_with("impl") {
                continue;
            }
            let Some(rest) = code.split("CardTransport for ").nth(1) else {
                continue;
            };
            let ty: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            // The impl block: from its line to the brace that closes it.
            let mut depth = 0_i32;
            let mut body = String::new();
            for block_line in &lines[at..] {
                let block_code = block_line.trim();
                if !block_code.starts_with("//") {
                    body.push_str(block_code);
                    body.push('\n');
                }
                depth += i32::try_from(block_code.matches('{').count()).unwrap();
                depth -= i32::try_from(block_code.matches('}').count()).unwrap();
                if depth == 0 && block_code.contains('}') {
                    break;
                }
            }
            found.push((name.clone(), ty.clone()));
            let leaf = LEAVES.contains(&(name.as_str(), ty.as_str()));
            if !leaf && !body.contains("fn link(") {
                missing.push(format!("{name}: {ty}"));
            }
            if leaf {
                assert!(
                    !body.contains("fn link("),
                    "{name}: {ty} is listed as a leaf but answers link()"
                );
            }
        }
    }
    assert!(missing.is_empty(), "transports without link(): {missing:?}");
    for (file, ty) in LEAVES {
        assert!(
            found
                .iter()
                .any(|(name, found_ty)| name == file && found_ty == ty),
            "listed leaf {file}: {ty} not found"
        );
    }
    for wrapper in ["PinWatch", "Session", "MockJob"] {
        assert!(
            found.iter().any(|(_, ty)| ty == wrapper),
            "the scan found {wrapper}"
        );
    }
}

/// 2026-12-11 A7-1 (spec/15 §12): the relay socket checks the host name. A plain `SSLSocket`
/// checks none, so `WsWorker` turns the handshake's check on (`HTTPS` endpoint identification),
/// names the host for SNI and checks the session again with the default verifier; no Java file
/// of the app replaces a trust manager or a host name verifier, or names an insecure factory.
#[test]
fn the_relay_socket_checks_the_host_name() {
    let files = java_sources();
    let worker = files
        .iter()
        .find(|(name, _)| name == "WsWorker.java")
        .map(|(_, lines)| lines.join("\n"))
        .unwrap();
    for needed in [
        "parameters.setEndpointIdentificationAlgorithm(\"HTTPS\");",
        "parameters.setServerNames(Collections.singletonList(new SNIHostName(open.host)));",
        "tls.setSSLParameters(parameters);",
        "tls.startHandshake();",
        "if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(open.host, tls.getSession())) {",
        "SSLSocket tls = (SSLSocket) HttpWorker.Tls12.FACTORY.createSocket(socket, open.host, open.port, true);",
    ] {
        assert!(worker.contains(needed), "WsWorker.java lost: {needed}");
    }
    for (name, lines) in &files {
        for line in lines {
            for refused in [
                "X509TrustManager",
                "TrustManagerFactory",
                "setHostnameVerifier(",
                "setDefaultHostnameVerifier(",
                "implements HostnameVerifier",
                "setDefaultSSLSocketFactory(",
                "SSLContext.getInstance(",
                "getInsecure(",
                "ws://",
            ] {
                assert!(!line.contains(refused), "{name}: {line}");
            }
        }
    }
}

/// 2026-12-13 A7-15 (spec/15 §12.2 ④, §18 134): the QR scanner window hides its action bar and
/// keeps its words clear of the system bars, as the secret windows do; before, on `sp37` the
/// action bar and the status bar covered its title and all but the last line of its help.
#[test]
fn the_scanner_window_keeps_its_words_clear_of_the_bars() {
    let files = java_sources();
    for (file, root) in [
        // The preview now fits itself to this field again after each layout.
        ("QrScanActivity.java", "root = new FrameLayout(this);"),
        ("SecretActivity.java", "Root root = new Root(this);"),
    ] {
        let code = files
            .iter()
            .find(|(name, _)| name == file)
            .map(|(_, lines)| lines.join("\n"))
            .unwrap();
        assert!(
            code.contains("if (getActionBar() != null) {\ngetActionBar().hide();\n}"),
            "{file}: the action bar is hidden"
        );
        let at = code.find(root);
        assert!(at.is_some(), "{file}: {root}");
        let at = at.unwrap();
        assert!(
            code[at..].contains("root.setFitsSystemWindows(true);"),
            "{file}: the root keeps clear of the system bars"
        );
    }
}

/// 2026-12-11 A7-3 (spec/15 §12.2 ②, §18 68): the other-app `wc:` link Activity is turned on or
/// off only by `Screen.setLinks` (Rust's `wc_links` frame, the panel's switch), for that one
/// component; it reads only the intent's action and data (no extra, clip or stream), hands the link
/// only to `Screen.offerPairing` (never `Native` or `Screen.send`, so never `call`'s JSON) and
/// finishes; and no Java code sends a pairing link through `call`: `UiWire`'s pairing inputs carry
/// only a word, an id or a state.
#[test]
fn the_link_activity_only_hands_a_link_over() {
    let mut switches = Vec::new();
    let mut link_activity = Vec::new();
    for (name, lines) in java_sources() {
        for line in &lines {
            if line.contains("ComponentEnabledSetting") {
                switches.push(format!("{name}: {line}"));
            }
            if name == "LinkActivity.java" {
                link_activity.push(line.clone());
            }
        }
    }
    assert_eq!(
        switches,
        [
            "Screen.java: app.getPackageManager().setComponentEnabledSetting(new ComponentName(app, LinkActivity.class),",
            "Screen.java: on = app.getPackageManager().getComponentEnabledSetting(new ComponentName(app, LinkActivity.class))",
        ]
    );
    let code = link_activity.join("\n");
    assert_eq!(link_activity_problems(&code), Vec::<String>::new());
    assert_eq!(code.matches("Screen.offerPairing(").count(), 1);
    assert_eq!(code.matches("finish();").count(), 1);
    assert!(code.contains("Intent.ACTION_VIEW.equals(intent.getAction())"));
    assert!(code.contains("\"wc\".equals(intent.getData().getScheme())"));
}

/// What `LinkActivity`'s code reads of the intent that it may not (2026-12-11 A7-3 review: an
/// allowlist; before, a list of banned names, which `getCharSequenceExtra`, `getBundleExtra`,
/// `getSelector` or a forwarded `Intent` passed). The intent is the one local `intent`, taken once
/// from `getIntent()`; each use of it is `.getAction()`, `.getData()`, `.getDataString()` or a null
/// check, and each `.getData()` is followed only by `.getScheme()` or a null check; no
/// `Extra`/`EXTRA` name, selector, clip, stream, `Native`, `Screen.send` or other `new Intent(`
/// than the main screen's.
fn link_activity_problems(code: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for banned in [
        "Extra",
        "EXTRA",
        "getSelector",
        "getClipData",
        "getParcelable",
        "getSerializable",
        "ContentResolver",
        "openInputStream",
        "setIntent",
        "onNewIntent",
        "Native.",
        "Screen.send",
        "getIntent().",
    ] {
        if code.contains(banned) {
            problems.push(format!("names {banned}"));
        }
    }
    if code.matches("getIntent()").count() != 1 || !code.contains("Intent intent = getIntent();") {
        problems.push("takes the intent other than once as `intent`".to_owned());
    }
    for (at, _) in code.match_indices("new Intent(") {
        if !code[at..].starts_with("new Intent(this, MainActivity.class)") {
            problems.push("makes another intent".to_owned());
        }
    }
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    for (at, _) in code.match_indices("intent") {
        let before = code[..at].chars().next_back();
        let after = &code[at + "intent".len()..];
        if before.is_some_and(is_word) || after.chars().next().is_some_and(is_word) {
            continue;
        }
        let allowed = [
            ".getAction()",
            ".getData()",
            ".getDataString()",
            " != null",
            " = getIntent();",
        ];
        if !allowed.iter().any(|use_| after.starts_with(use_)) {
            problems.push(format!(
                "uses the intent as `intent{}`",
                after.chars().take(24).collect::<String>()
            ));
        }
    }
    for (at, _) in code.match_indices(".getData()") {
        let after = &code[at + ".getData()".len()..];
        if !(after.starts_with(".getScheme()") || after.starts_with(" != null")) {
            problems.push(format!(
                "uses the data as `.getData(){}`",
                after.chars().take(24).collect::<String>()
            ));
        }
    }
    problems
}

/// The allowlist above refuses what the old denylist let through (2026-12-11 A7-3 review).
#[test]
fn the_link_activity_check_refuses_other_reads() {
    let shipped = java_sources()
        .into_iter()
        .find(|(name, _)| name == "LinkActivity.java")
        .map(|(_, lines)| lines.join("\n"))
        .unwrap();
    assert!(link_activity_problems(&shipped).is_empty());
    for (from, to) in [
        (
            "intent.getDataString()",
            "String.valueOf(intent.getCharSequenceExtra(\"dev.x.link\"))",
        ),
        ("intent.getDataString()", "intent.getBundleExtra(\"x\")"),
        ("intent.getDataString()", "intent.getSelector().toUri(0)"),
        ("intent.getDataString()", "intent.toUri(0)"),
        ("intent.getDataString()", "intent.getData().getQuery()"),
        (
            "new Intent(this, MainActivity.class)",
            "new Intent(intent).setClass(this, MainActivity.class)",
        ),
        (
            "Intent intent = getIntent();",
            "Intent intent = getIntent(); Intent other = getIntent();",
        ),
    ] {
        assert!(shipped.contains(from), "{from}");
        let changed = shipped.replacen(from, to, 1);
        assert!(!link_activity_problems(&changed).is_empty(), "{to}");
    }
}

/// 2026-12-12 A7-5 (spec/06 D21, spec/15 §8.5, §18 125): the Android twin of yw-app's
/// `ai_never_touches_the_gate`, the source half (the behaviour half is
/// `approval_host::tests::ai`). The AI explanation's panel is drawn by `layout::ai_panel`, which
/// adds its box, its lines and the one zone `Hit::AiBody` and never a critical region; `AiLines`
/// holds its lines and whether `다시 요청` is offered, nothing else; the bar's AI row adds only
/// `Hit::AiRetry`; the touch map turns those two zones into `ApprovalSignal::AiExpand` and
/// `AiRetry` only and builds `AiPaint` only in `ai_paint`; and the host's AI lines (its paint
/// plan and the panel's lines) name no arm, region seen, session, gate or `can_approve`. The
/// engine's flow keeps the rest (`hold_ai_for_ack` writes the panel only, `can_approve` takes the
/// gate and the time).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the layout, the touch map and the host, read in turn"
)]
fn the_android_ai_panel_never_touches_the_gate() {
    const GATE: [&str; 7] = [
        "armed",
        "seen",
        "session",
        "gate",
        "can_approve",
        "Approve",
        "regions",
    ];
    let files = sources();
    let text_of = |name: &str| {
        files
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, text)| text.clone())
            .unwrap()
    };
    // The body of a column-0 item starting with `head`, up to its closing `}` at column 0.
    let item = |text: &str, head: &str| -> String {
        let start = text.find(&format!("\n{head}")).unwrap();
        let rest = &text[start + 1..];
        let end = rest.find("\n}\n").unwrap();
        code_lines(&rest[..end]).collect::<Vec<_>>().join("\n")
    };
    let layout = text_of("approval_host/layout.rs");
    let panel = item(&layout, "fn ai_panel(");
    assert!(
        panel.contains("builder.zone(rect, Hit::AiBody);"),
        "{panel}"
    );
    assert_eq!(
        panel.matches("builder.zone(").count(),
        1,
        "one zone: {panel}"
    );
    for banned in GATE {
        assert!(!panel.contains(banned), "{banned} in ai_panel");
    }
    let lines = item(&layout, "pub struct AiLines {");
    assert_eq!(
        lines
            .lines()
            .filter(|line| line.starts_with("pub "))
            .collect::<Vec<_>>(),
        [
            "pub struct AiLines {",
            "pub lines: Vec<PanelLine>,",
            "pub retry: bool,"
        ],
        "{lines}"
    );
    // The bar's AI row: only its retry zone.
    let ai_rows: Vec<&str> = code_lines(&layout)
        .filter(|line| line.contains("ai_retry") || line.contains("Hit::Ai"))
        .collect();
    assert_eq!(
        ai_rows,
        [
            "builder.zone(rect, Hit::AiBody);",
            "let ai_retry = input.ai.is_some_and(|ai| ai.retry);",
            "if retry || ai_retry {",
            "(ai_retry, RETRY_LABEL.get(lang), Hit::AiRetry),",
        ],
        "the AI zones of the layout"
    );
    // The touch map: the two zones' signals, and `AiPaint` only in `ai_paint`.
    let input = text_of("approval_input.rs");
    let ai_signals: Vec<&str> = code_lines(&input)
        .filter(|line| {
            line.contains("Hit::Ai")
                || line.contains("ApprovalSignal::Ai")
                || line.contains("fn ai_")
        })
        .collect();
    assert_eq!(
        ai_signals,
        [
            "Hit::AiRetry => self.signal(out, ApprovalSignal::AiRetry),",
            "Hit::AiBody => self.signal(out, ApprovalSignal::AiExpand),",
            "pub const fn ai_paint(&self) -> ApprovalInput {",
            "self.input(false, ApprovalSignal::AiPaint)",
        ],
        "the AI inputs the map builds"
    );
    // The host: every line that names the AI names nothing of the gate.
    let host = text_of("approval_host.rs");
    let ai_lines: Vec<&str> = code_lines(&host)
        .filter(|line| {
            line.contains("ai_painted")
                || line.contains("AiPaint")
                || line.contains("paint.ai")
                || line.contains("AiLines")
                || line.contains("ai_paint")
                || line.contains("body_lines")
                || line.contains("retry_offered")
        })
        .collect();
    assert!(ai_lines.len() >= 8, "{ai_lines:?}");
    for line in ai_lines {
        for banned in GATE {
            assert!(
                !line.contains(banned),
                "{banned} in the host's AI line {line}"
            );
        }
    }
}

/// 2026-12-12 A7-5 review (spec/15 §12, §18 125 (1), D8): the shell hands the wallet the screen
/// flag's `loopback_ai` (`ui_host::ANDROID_FLAGS`), never a value of its own, so the local-model
/// presets the screen hides and the endpoints the wallet refuses are one rule; and that flag is
/// off on Android (any app on a phone can listen on a loopback port).
#[test]
fn the_shell_takes_loopback_ai_from_the_screen_flags() {
    const { assert!(!crate::ui_host::ANDROID_FLAGS.loopback_ai) };
    let files = sources();
    let shell = files
        .iter()
        .find(|(file, _)| file == "shell.rs")
        .map(|(_, text)| text.clone())
        .unwrap();
    let lines: Vec<&str> = code_lines(&shell)
        .filter(|line| line.contains("loopback_ai"))
        .collect();
    assert_eq!(
        lines,
        ["loopback_ai: crate::ui_host::ANDROID_FLAGS.loopback_ai,"],
        "the shell's Services::loopback_ai"
    );
}

/// 2026-12-13 A7-9 (spec/15 §17, §18 51): the test-build constant and the status line of spec/15
/// §17 move together — exactly one line `- **시험용 빌드 띠: 켜짐**` or `… 꺼짐**`, and it says
/// what `crate::device::TEST_BUILD` is; the constant is declared once, in `device.rs`. And the
/// floor (§18 92): the APK's `minSdk` is its `targetSdk` and the shell's `MIN_SDK` is not below it.
/// 2026-12-13 A7-9 review (§18 129 (3)): before, the doc also said "nothing else in the crate names
/// a literal for it", but only declarations were read; what reads the flag is pinned by
/// [`the_bands_and_the_fingerprint_key_read_the_test_band`].
#[test]
fn the_test_build_constant_follows_the_spec_status_line() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let spec = std::fs::read_to_string(root.join("spec/15-android.md")).unwrap();
    // The line's words as escapes (scripts/i18n-scan.mjs: no Hangul literal outside a catalogue).
    let prefix = "- **\u{c2dc}\u{d5d8}\u{c6a9} \u{be4c}\u{b4dc} \u{b760}: ";
    let status: Vec<&str> = spec
        .lines()
        .filter(|line| line.starts_with(prefix))
        .collect();
    assert_eq!(status.len(), 1, "one status line: {status:?}");
    let on = status[0].starts_with(&format!("{prefix}\u{cf1c}\u{c9d0}**"));
    let off = status[0].starts_with(&format!("{prefix}\u{aebc}\u{c9d0}**"));
    assert!(on ^ off, "the status line says on or off: {}", status[0]);
    assert_eq!(crate::device::TEST_BUILD, on, "TEST_BUILD and spec/15 §17");
    let declared: Vec<(String, String)> = sources()
        .into_iter()
        .filter(|(file, _)| file != "source_checks.rs")
        .flat_map(|(file, text)| {
            code_lines(&text)
                .filter(|line| line.contains("TEST_BUILD:") || line.contains("TEST_BUILD ="))
                .map(|line| (file.clone(), line.to_owned()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        declared,
        [(
            "device.rs".to_owned(),
            format!(
                "pub const TEST_BUILD: bool = {};",
                crate::device::TEST_BUILD
            )
        )],
        "TEST_BUILD is declared once"
    );
    let gradle = std::fs::read_to_string(root.join("android/app/build.gradle")).unwrap();
    let level = |key: &str| -> u32 {
        let lines: Vec<&str> = gradle
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(&format!("{key} = ")))
            .collect();
        assert_eq!(lines.len(), 1, "{key}: {lines:?}");
        lines[0][key.len() + 3..].parse().unwrap()
    };
    let (min, target) = (level("minSdk"), level("targetSdk"));
    assert_eq!(min, target, "minSdk = targetSdk (spec/15 §18 92)");
    assert!(crate::device::MIN_SDK >= min, "the shell's floor");
}

/// 2026-12-13 A7-9 review (spec/15 §18 129 (3)): the bands and the fingerprint platform's
/// software-key flag read `TEST_BAND`, declared once as `TEST_BUILD` or a `-DeviceTest` build; the
/// one `protection::bands(` call passes it (no `use` brings `bands` in bare), and the shell's one
/// `AndroidBio::new(` passes `crate::device::TEST_BAND` (the other is in `bio.rs`'s tests). Before,
/// a literal passed to either went through every check. 2026-12-13 A7-10 (§18 129 (7)): the bands
/// call passes `test_band()`, whose rule [`the_band_rule_reads_the_build_fact`] pins: `TEST_BAND`,
/// or a build the start input did not say is a release. The fact comes from Java as
/// [`the_build_fact_comes_from_the_apk_flag`] pins. The shell's `AndroidBio::new(` passes
/// `crate::device::TEST_BAND` again since the A7-10 review the same day (A7-10 had it pass
/// `crate::device::software_keys()`, `TEST_BAND` or a build said to be debuggable): the software
/// key never reads the build fact.
#[test]
fn the_bands_and_the_fingerprint_key_read_the_test_band() {
    let named = |what: &str| -> Vec<(String, String)> {
        sources()
            .into_iter()
            .filter(|(file, _)| file != "source_checks.rs")
            .flat_map(|(file, text)| {
                code_lines(&text)
                    .filter(|line| line.contains(what))
                    .map(|line| (file.clone(), line.to_owned()))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let band: Vec<(String, String)> = named("TEST_BAND")
        .into_iter()
        .filter(|(_, line)| line.contains("TEST_BAND:") || line.contains("TEST_BAND ="))
        .collect();
    assert_eq!(
        band,
        [(
            "device.rs".to_owned(),
            "pub const TEST_BAND: bool = TEST_BUILD || cfg!(yw_device_test);".to_owned()
        )],
        "TEST_BAND is declared once"
    );
    assert_eq!(
        named("protection::bands("),
        [(
            "device.rs".to_owned(),
            "protection::bands(fresh.as_ref(), surface, test_band(), now_unix_ms)".to_owned()
        )],
        "the one bands call passes test_band()"
    );
    for (file, text) in sources() {
        if file == "source_checks.rs" {
            continue;
        }
        let mut in_use = false;
        for line in code_lines(&text) {
            let starts = ["use ", "pub use ", "pub(crate) use "]
                .iter()
                .any(|head| line.starts_with(head));
            if starts && line.contains("protection") {
                in_use = true;
            }
            if in_use {
                let bare = line
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|word| word == "bands");
                assert!(!bare, "{file} imports protection's bands: {line}");
                if line.contains(';') {
                    in_use = false;
                }
            }
        }
    }
    let mut bio_calls = 0;
    for (file, text) in sources() {
        let lines: Vec<&str> = code_lines(&text).collect();
        let tests_at = lines
            .iter()
            .position(|line| *line == "mod tests {")
            .unwrap_or(lines.len());
        for (at, line) in lines.iter().enumerate() {
            if file == "source_checks.rs" || !line.contains("AndroidBio::new(") {
                continue;
            }
            if file == "bio.rs" && at > tests_at {
                continue;
            }
            bio_calls += 1;
            assert_eq!(file, "shell.rs", "AndroidBio::new outside the shell");
            let args: Vec<&str> = lines[at + 1..]
                .iter()
                .take_while(|arg| !arg.starts_with("))"))
                .copied()
                .collect();
            assert_eq!(
                args.last().copied(),
                Some("crate::device::TEST_BAND,"),
                "the fingerprint platform's software-key flag: {args:?}"
            );
        }
    }
    assert_eq!(bio_calls, 1, "the shell's one AndroidBio::new");
}

/// 2026-12-13 A7-9 review (spec/15 §1, §18 92, 129 (1)): the floor is decided only in
/// `shell::start`, which the Windows gate never compiles, so a moved or dropped check passed every
/// test. `start` reads `crate::device::current()`, and right after it, before `start_screen`,
/// asks `crate::device::supported` and returns from that branch; nothing before the branch starts
/// the wallet (no `start_screen`, platform, worker, thread or settings read; the reset finish and
/// the log are before it on purpose, §18 129 (1)), and `start_screen` is called once, there.
/// 2026-12-13 A7-10 (§18 129 (7)): the reset finish is after the branch too, right before
/// `start_screen`, and the shell's `finish_resets` is the only caller of `reset_move`'s, so a
/// refused device moves no file (before, the finish ran first of all, on purpose).
#[test]
fn the_shell_refuses_below_the_floor_before_anything_starts() {
    let text = sources()
        .into_iter()
        .find(|(file, _)| file == "shell.rs")
        .map(|(_, text)| text)
        .unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let head = lines
        .iter()
        .position(|line| *line == "pub(crate) fn start(no_backup: &Path) -> bool {")
        .unwrap();
    let end = head + lines[head..].iter().position(|line| *line == "}").unwrap();
    let body: Vec<&str> = lines[head + 1..end]
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with("//"))
        .collect();
    let check = body
        .iter()
        .position(|line| *line == "if !crate::device::supported(facts.as_ref()) {")
        .unwrap();
    assert_eq!(
        body[check - 1],
        "let facts = crate::device::current();",
        "the facts are read right before the check"
    );
    for line in &body[..check] {
        for refused in [
            "start_screen",
            "platform(",
            "spawn",
            "thread",
            "load_settings",
            "attach_browser",
            "Wallet",
            "refuse(",
            "finish_resets",
            "reset_move",
        ] {
            assert!(!line.contains(refused), "before the floor check: {line}");
        }
    }
    let close = check
        + lines[head + 1..end]
            .iter()
            .filter(|line| !line.trim().starts_with("//"))
            .skip(check)
            .position(|line| *line == "    }")
            .unwrap();
    assert_eq!(
        body[close - 1],
        "return true;",
        "the refusal branch returns"
    );
    assert_eq!(
        &body[close + 1..],
        [
            "finish_resets(no_backup);",
            "start_screen(&folder);",
            "true"
        ],
        "the reset finish and the wallet start only after the branch"
    );
    let calls: Vec<(String, String)> = sources()
        .into_iter()
        .filter(|(file, _)| file != "source_checks.rs")
        .flat_map(|(file, text)| {
            code_lines(&text)
                .filter(|line| line.contains("start_screen("))
                .map(|line| (file.clone(), line.to_owned()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        calls,
        [
            ("shell.rs".to_owned(), "start_screen(&folder);".to_owned()),
            (
                "shell.rs".to_owned(),
                "fn start_screen(folder: &Path) {".to_owned()
            ),
        ],
        "start_screen is called once, from start"
    );
}

/// 2026-12-13 A7-10 (spec/15 §18 129 (7)): the build fact the bands and the fingerprint platform
/// read is the installed APK's `ApplicationInfo.FLAG_DEBUGGABLE`, read once in `App.onCreate` and
/// handed to `Wire.start`, which writes it as the start input's `dbg`; Rust keeps it only from the
/// parsed start input, in `jni`'s `call`, right before the shell starts (`device::note_build`,
/// called nowhere else). So a debug APK keeps the test-build band after the finished app's flip
/// and no other input can say the build is a release.
#[test]
fn the_build_fact_comes_from_the_apk_flag() {
    let java = java_sources();
    let named = |what: &str| -> Vec<(String, String)> {
        java.iter()
            .flat_map(|(file, lines)| {
                lines
                    .iter()
                    .filter(|line| line.contains(what))
                    .map(|line| (file.clone(), line.clone()))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    // Other files read the flag for their own debug-only counters and lab paths; the start's
    // is `App.java`'s one.
    let app_flag: Vec<(String, String)> = named("FLAG_DEBUGGABLE")
        .into_iter()
        .filter(|(file, _)| file == "App.java")
        .collect();
    assert_eq!(
        app_flag,
        [(
            "App.java".to_owned(),
            "boolean debuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;"
                .to_owned()
        )],
        "the start's flag is read once"
    );
    assert_eq!(
        named("Wire.start("),
        [(
            "App.java".to_owned(),
            "byte[] start = Wire.start(getNoBackupFilesDir().getAbsolutePath(), debuggable);"
                .to_owned()
        )],
        "the start input carries it"
    );
    assert_eq!(
        named("\\\"dbg\\\""),
        [(
            "Wire.java".to_owned(),
            "byte[] input = (\"{\\\"t\\\":\\\"start\\\",\\\"dir\\\":\\\"\" + dir + \"\\\",\\\"dbg\\\":\" + (debuggable ? \"true\" : \"false\") + \"}\")"
                .to_owned()
        )],
        "Wire.start writes it"
    );
    let notes: Vec<(String, String)> = sources()
        .into_iter()
        .filter(|(file, _)| file != "source_checks.rs")
        .flat_map(|(file, text)| {
            code_lines(&text)
                .filter(|line| line.contains("note_build("))
                .map(|line| (file.clone(), line.to_owned()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        notes,
        [
            (
                "device.rs".to_owned(),
                "pub fn note_build(debuggable: bool) {".to_owned()
            ),
            (
                "jni.rs".to_owned(),
                "crate::device::note_build(start.debuggable);".to_owned()
            ),
        ],
        "the build fact is kept only from the start input"
    );
    let jni = sources()
        .into_iter()
        .find(|(file, _)| file == "jni.rs")
        .map(|(_, text)| text)
        .unwrap();
    let lines: Vec<&str> = code_lines(&jni).collect();
    let at = lines
        .iter()
        .position(|line| *line == "crate::device::note_build(start.debuggable);")
        .unwrap();
    assert_eq!(
        (lines[at - 1], lines[at + 1]),
        (
            "if let Some(start) = interim::start_input(&bytes) {",
            "if crate::shell::start(&start.dir) {"
        ),
        "kept right before the shell starts"
    );
}

/// 2026-12-13 A7-10 (spec/15 §18 129 (7)): the rule behind `device::test_band` — `TEST_BAND`, or
/// a build not known to be a release. Since the A7-10 review the same day also the way the start
/// input's boolean becomes the fact (`note_build` → `keep_first(&BUILD, fact_of(debuggable))`,
/// `fact_of` true → debuggable), whole bodies line by line, and the rule takes the constant as an
/// argument so `device::tests` see it off (before, the two rules' first body lines only, so an
/// inverted `note_build` passed every test and check while `TEST_BAND` was on); the software-key
/// rule `keys_for` is gone with `software_keys` (§18 129 (7)).
#[test]
fn the_band_rule_reads_the_build_fact() {
    let rules: [(&str, &[&str]); 6] = [
        (
            "pub fn note_build(debuggable: bool) {",
            &["keep_first(&BUILD, fact_of(debuggable));", "}"],
        ),
        (
            "const fn fact_of(debuggable: bool) -> u8 {",
            &[
                "if debuggable {",
                "BUILD_DEBUGGABLE",
                "} else {",
                "BUILD_RELEASE",
                "}",
                "}",
            ],
        ),
        (
            "fn keep_first(cell: &AtomicU8, fact: u8) {",
            &[
                "let _ = cell.compare_exchange(BUILD_UNKNOWN, fact, Ordering::AcqRel, Ordering::Acquire);",
                "}",
            ],
        ),
        (
            "pub fn test_band() -> bool {",
            &["band_rule(TEST_BAND, BUILD.load(Ordering::Acquire))", "}"],
        ),
        (
            "const fn band_rule(test_band: bool, build: u8) -> bool {",
            &["test_band || build != BUILD_RELEASE", "}"],
        ),
        (
            "static BUILD: AtomicU8 = AtomicU8::new(BUILD_UNKNOWN);",
            &[],
        ),
    ];
    for (rule, body) in rules {
        let found: Vec<(String, Vec<String>)> = sources()
            .into_iter()
            .filter(|(file, _)| file != "source_checks.rs")
            .flat_map(|(file, text)| {
                let lines: Vec<String> = code_lines(&text).map(str::to_owned).collect();
                lines
                    .iter()
                    .enumerate()
                    .filter(|(_, line)| line.contains(rule.trim_end_matches(" {")))
                    .map(|(at, _)| {
                        let next = lines
                            .iter()
                            .skip(at)
                            .take(body.len() + 1)
                            .cloned()
                            .collect::<Vec<_>>();
                        (file.clone(), next)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut want = vec![rule.to_owned()];
        want.extend(body.iter().map(|line| (*line).to_owned()));
        assert_eq!(found, [("device.rs".to_owned(), want)], "the rule {rule}");
    }
    for (name, value) in [
        ("BUILD_UNKNOWN", "0"),
        ("BUILD_RELEASE", "1"),
        ("BUILD_DEBUGGABLE", "2"),
    ] {
        let declared: Vec<String> = sources()
            .into_iter()
            .filter(|(file, _)| file != "source_checks.rs")
            .flat_map(|(_, text)| {
                code_lines(&text)
                    .filter(|line| line.contains(&format!("{name}: u8")))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(declared, [format!("const {name}: u8 = {value};")], "{name}");
    }
}

/// 2026-12-13 A7-10 (spec/15 §18 129 (7)): the shell's `finish_resets` is the only caller of
/// `reset_move::finish_resets`, and `start` calls it once (after its floor check,
/// [`the_shell_refuses_below_the_floor_before_anything_starts`]), so a refused device moves no file.
#[test]
fn the_reset_finish_runs_once_after_the_floor_check() {
    let finishes: Vec<(String, String)> = sources()
        .into_iter()
        .filter(|(file, _)| file != "source_checks.rs" && !file.starts_with("reset_move"))
        .flat_map(|(file, text)| {
            code_lines(&text)
                .filter(|line| line.contains("finish_resets"))
                .map(|line| (file.clone(), line.to_owned()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        finishes,
        [
            ("shell.rs".to_owned(), "finish_resets(no_backup);".to_owned()),
            (
                "shell.rs".to_owned(),
                "fn finish_resets(no_backup: &Path) {".to_owned()
            ),
            (
                "shell.rs".to_owned(),
                "let (finished, unfinished) = crate::reset_move::finish_resets(&AndroidFiles, no_backup);"
                    .to_owned()
            ),
        ],
        "the reset finish runs once, after the floor check"
    );
}

/// 2026-12-16 (spec/15 §10, §12.2): JVM tests exercise the choices. Pin the
/// Activity wiring too, including a local redraw without a second render answer.
#[test]
fn configuration_replays_the_attached_screen_and_hid_and_focus_use_the_device_facts() {
    let files = java_sources();
    let code = |file| {
        files
            .iter()
            .find(|(name, _)| name == file)
            .unwrap()
            .1
            .join("\n")
    };
    let main = code("MainActivity.java");
    let change = main
        .split("void onConfigurationChanged(")
        .nth(1)
        .unwrap()
        .split("void showCardWait")
        .next()
        .unwrap();
    for required in [
        "super.onConfigurationChanged(config);",
        "screen.relayout(model);",
        "if (Screen.cardWaiting())",
        "CardRaise.blocksKey(device != null && device.isExternal() && !device.isVirtual()",
        "event.isFromSource(InputDevice.SOURCE_KEYBOARD)",
        "KeyEvent.KEYCODE_BACK",
    ] {
        assert!(change.contains(required), "{required}");
    }
    assert!(!change.contains("UiWire.rendered"));
    // S22: end the hold before relayout and forward ResetHold.end's frame to Rust.
    let (config, _) = change.split_once("\n}").unwrap();
    let (_, after_end) = config.split_once("screen.endHold();").unwrap();
    assert!(after_end.contains("Screen.relayout(this);"));
    let view = code("ScreenView.java");
    assert!(view.contains(concat!(
        "void endHold() {\nbyte[] input = hold.end(rev);\nholdPlace = null;\n",
        "if (input != null) {\nsink.hold(input);\n}\n}"
    )));
    assert!(main.contains("public void hold(byte[] input) {\nScreen.send(input);\n}"));
    assert!(
        code("Screen.java")
            .contains("if (shown == activity && model != null) {\nactivity.relayout(model);")
    );
    assert!(view.contains("draw(model, new HashMap<>(edits));"));
    let scanner = code("QrScanActivity.java");
    assert!(scanner.contains("QrFrame.continuousFocus(modes, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO,\nCaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)"));
    assert!(scanner.contains("request.set(CaptureRequest.CONTROL_AF_MODE, focus);"));
}
