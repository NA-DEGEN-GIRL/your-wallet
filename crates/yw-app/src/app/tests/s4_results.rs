//! S4 P9 (spec/15 §11.4 S4, plan §4.4 source check S5 `no_result_read_after_its_emit`,
//! 2026-11-20): no handler reads an effect's result after emitting it.
//!
//! Four effects are answered: the approval window's open (`Effect::Approval(Open)` →
//! `Cmd::ApprovalOpened`), a secret window's open (`SecretEffect::OpenInput`/`OpenDisplay` →
//! `Cmd::SecretOpened`), a copy (`Effect::CopyText` → `Cmd::CopyDone`) and a launch
//! (`Effect::OpenUrl` → `Cmd::Opened`, `Effect::OpenFolder` → `Cmd::FolderMissing`). While the
//! executor applies effects at once the answer is handled before `emit` returns, so code after
//! the emitting call sees the result; with an outbox (P10) it would not. The check reads the
//! production sources of yw-app and yw-engine (comments, strings and `#[cfg(test)]` items
//! blanked) and, for every call that emits one of them, takes what runs after that call inside
//! its fn (see [`after_call`]: the rest of its block, then of each enclosing block, without the
//! sibling arms of a `match` or the `else` of an `if`, the whole body of an enclosing loop, up
//! to a `return`; after a `break` what follows its loop, after a `continue` its loop's body
//! again and what follows). An emitting call is a call of an emitting fn or of a fn in which
//! nothing runs after such a call (a tail emitter: `card_open_pin`, `sync_browser`, …), through
//! `self.`, a closure's `app.`, `Self::` or `App::`; any other use of such a fn fails. There:
//!
//! - after an approval window's open nothing may run: every caller with later steps hands them
//!   to the open (`Wallet::show_next_approval_then`, `AfterOpen`; since P10a also
//!   `Wallet::after_pending_open`, [`DEFERRALS`]), or is a line of [`NEXT_CALL_OF_AN_ENTRY`] or
//!   [`READS_NO_ANSWER`] with its reason;
//! - after a secret window's open, nothing reads the session (`secret_purpose()`,
//!   `secret_open()`, `secret_session`, `secret_form(..)`), directly or through a fn that does;
//!   form operations travel with the session (`AfterShown::Forms`);
//! - after a copy, nothing reads or writes the copy mark (`self.copied`) or the band
//!   (`self.info`), directly or through a fn that does;
//! - after a launch, nothing reads the launcher or writes the band (`self.info`), directly or
//!   through a fn that does.
//!
//! "Through a fn that does" is one level: a fn whose own body names the token (each kind pins
//! the readers it found, `readers_floor`). A site whose opening path never reaches the code
//! after it is a line of [`ENDS_ON_ITS_PATH`] with its reason. The check finds every site it
//! counts (it cannot pass on nothing, critique A-20) and checks its reader on made-up code
//! first (it can fail).
//!
//! 2026-11-20 (P9 review): before, the check read yw-app only, followed only fns whose whole
//! body was one emitting call, ended at `break`/`continue` and counted `self.` calls only, so a
//! caller of a fn that opens as its last step (`card_begin` after `card_open_pin`) and every
//! entry-level step after an open (`refresh` after `sync_browser`, the grant revocations, the
//! Bitcoin handlers, …) went unchecked. Those were `PENDING_P10` (63 lines).
//!
//! 2026-11-20 (S4 P10a): `PENDING_P10` is gone (0 lines). Of its 63 lines, 48 are sites that
//! hand the code that ran after their call to the open's answer (`AfterOpen` through
//! `Wallet::after_pending_open`, which runs it at once while no open waits — always, while effects
//! are applied at once) or call the Bitcoin controller through `Wallet::btc_update`, which executes
//! no action and so opens nothing; the entries' next calls are [`NEXT_CALL_OF_AN_ENTRY`]
//! (drained between in P10b), two paths that never open are [`ENDS_ON_ITS_PATH`], and six sites
//! whose later code reads and changes nothing an open's answer does are [`READS_NO_ANSWER`], each
//! with its reason. A deferral whose argument is a plain value ([`without_deferrals`]) runs
//! nothing after the open. A `return` later in a block ends what runs after a call there
//! ([`return_statement`]); a `;` inside brackets no longer ends a fn's head ([`head`]).
//!
//! 2026-11-20 (S4 P10b): the outbox. `emit` only queues; the executor is `App::drain` (was
//! `emit`, [`EXECUTOR`]), which applies the queue and hands each answer to the logic. A call
//! that a drain follows (`self.drain()`, or a closure's `app.drain()`, right after it) has
//! nothing after it ([`after_site`]): its effects and their answers are handled before the next
//! statement, so its fn is no tail emitter. The shell's entries drain after each call into the
//! logic, so [`NEXT_CALL_OF_AN_ENTRY`] is empty; `on_key_result` drains after its handler
//! `key_result`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use yw_engine::testkit::WalletTestExt;

/// Test code among yw-app's `src` files (each is a `#[cfg(test)]` module, or a file of one):
/// not scanned. Other files are scanned with their `#[cfg(test)]` items blanked.
const TEST_FILES: [&str; 8] = [
    "app/secret_seam.rs",
    "app/tests.rs",
    "app_approval_flow_support.rs",
    "app_approval_headless_host.rs",
    "app_approval_smoke.rs",
    "store/tests.rs",
    "ui/secret/tests.rs",
    // 2026-11-24 (S5-7): the differential test of the neutral secret keys was
    // `ui/secret/tests/differential.rs`; 2026-11-24 (S5-8) it moved to yw-engine with the form.
    "ui/tour.rs",
];

/// The same for yw-engine's `src` (its `#[cfg(test)]` module files and `testkit`).
/// 2026-11-24 (S5-8): also the secret form's state tests and the differential test, which moved
/// from yw-app with the form.
const ENGINE_TEST_FILES: [&str; 5] = [
    "explain/tests.rs",
    "secret/form/tests.rs",
    "secret/form/tests/differential.rs",
    "testkit.rs",
    "walletconnect/tests.rs",
];

/// Whether `rel` (a `/` path under a crate's `src`) is test code. 2026-11-23 (spec/15 §11.4 S5-0,
/// §18 31 (다)): by crate; a crate other than yw-app and yw-engine (a new shell crate, scanned
/// since S5-0) has the test files `card_pcsc::tests::production_sources` skips: a `tests.rs` or a
/// file under a `tests` folder. 2026-11-23 (S5-0 review): not a `*_tests.rs` by its name alone
/// (before, also those), so a production module named so (`jni_tests.rs`) is not left out; such a
/// crate's `#[cfg(test)]` `*_tests.rs` files need an arm of their own here, as yw-app's and
/// yw-engine's have.
fn is_test_file(krate: &str, rel: &str) -> bool {
    match krate {
        "yw-engine" => ENGINE_TEST_FILES.contains(&rel) || rel.ends_with("_tests.rs"),
        "yw-app" => {
            TEST_FILES.contains(&rel)
                || rel.starts_with("app/tests/")
                || rel.starts_with("ui/tour")
                || rel.ends_with("_tests.rs")
        }
        _ => {
            rel == "tests.rs"
                || rel.ends_with("/tests.rs")
                || rel.starts_with("tests/")
                || rel.contains("/tests/")
        }
    }
}

/// The crates [`production_code`] reads (2026-11-23, spec/15 §11.4 S5-0, §18 31 (다), critic C4):
/// every crate under `crates/` but the no-engine list `card_pcsc::tests::NO_ENGINE_CRATES`, the
/// same as `card_pcsc`'s `source_roots` (`every_engine_dependent_crate_is_scanned`). Today
/// yw-android, yw-app and yw-engine (yw-android since 2026-11-24 A2-1); before S5-0 yw-app and
/// yw-engine by name.
pub(crate) fn production_crates() -> Vec<String> {
    crate::card_pcsc::tests::scanned_crates()
}

/// One scanned source: its `crate/src/path`, its code as [`code_only`] and
/// [`without_test_items`] leave it, and its blocks.
struct Src {
    file: String,
    code: String,
    blocks: Vec<Block>,
}

impl Src {
    fn new(file: String, code: String) -> Self {
        let blocks = blocks_of(code.as_bytes());
        Self { file, code, blocks }
    }
}

/// One `{ … }` block: its brace offsets and the block it is in (an index).
struct Block {
    open: usize,
    close: usize,
    parent: Option<usize>,
}

/// Every block of `code`, by opening offset (an unclosed one ends at the end).
fn blocks_of(code: &[u8]) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for (at, &byte) in code.iter().enumerate() {
        match byte {
            b'{' => {
                blocks.push(Block {
                    open: at,
                    close: code.len().saturating_sub(1),
                    parent: stack.last().copied(),
                });
                stack.push(blocks.len() - 1);
            }
            b'}' => {
                if let Some(index) = stack.pop() {
                    blocks[index].close = at;
                }
            }
            _ => {}
        }
    }
    blocks
}

/// The production sources of yw-app and yw-engine. 2026-11-20 (P9 review, critique A-20):
/// yw-engine's `src` too, so an emitter or reader that moves there (S4c/S4d) stays in the
/// check. 2026-11-23 (spec/15 §11.4 S5-0, §18 31 (다)): of every crate of [`production_crates`],
/// so a new shell crate's `src` is in S7 and the other source checks that read all of it.
fn production_code() -> Vec<Src> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    for krate in production_crates() {
        let krate = krate.as_str();
        let src = crates.join(krate).join("src");
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let rel = path
                        .strip_prefix(&src)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    if !is_test_file(krate, &rel) {
                        let text = std::fs::read_to_string(&path).unwrap();
                        found.push(Src::new(
                            format!("{krate}/src/{rel}"),
                            without_test_items(&code_only(&text)),
                        ));
                    }
                }
            }
        }
    }
    found.sort_by(|a, b| a.file.cmp(&b.file));
    found
}

const fn is_ident(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// `text` with comments and string and char literals replaced by spaces (newlines kept, same
/// byte length), so braces and names in them are not code.
fn code_only(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in out.iter_mut().take(to.min(bytes.len())).skip(from) {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let prev_ident = at > 0 && is_ident(bytes[at - 1]);
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |n| at + n);
            blank(&mut out, at, end);
            at = end;
        } else if rest.starts_with(b"/*") {
            let end = text[at + 2..]
                .find("*/")
                .map_or(bytes.len(), |n| at + 2 + n + 2);
            blank(&mut out, at, end);
            at = end;
        } else if rest.first() == Some(&b'r')
            && (!prev_ident || (at > 1 && bytes[at - 1] == b'b' && !is_ident(bytes[at - 2])))
            && rest.iter().skip(1).find(|&&b| b != b'#') == Some(&b'"')
        {
            let hashes = rest.iter().skip(1).take_while(|&&b| b == b'#').count();
            let close = format!("\"{}", "#".repeat(hashes));
            let open = at + 2 + hashes;
            let end = text[open..]
                .find(&close)
                .map_or(bytes.len(), |n| open + n + close.len());
            blank(&mut out, at + 1, end);
            at = end;
        } else if rest.first() == Some(&b'"') {
            let mut end = at + 1;
            while end < bytes.len() && bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, at, end + 1);
            at = end + 1;
        } else if rest.first() == Some(&b'\'') {
            // A char literal ('x', '\n', '\u{..}', a multi-byte char); else a lifetime.
            let end = if rest.get(1) == Some(&b'\\') {
                text[at + 2..].find('\'').map(|n| at + 2 + n + 1)
            } else {
                text[at + 1..]
                    .chars()
                    .next()
                    .map(|c| at + 1 + c.len_utf8())
                    .filter(|&n| bytes.get(n) == Some(&b'\''))
                    .map(|n| n + 1)
            };
            if let Some(end) = end {
                blank(&mut out, at, end);
                at = end;
            } else {
                at += 1;
            }
        } else {
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The byte offset of the brace that closes the one at `open` (or the end).
fn close_of(code: &[u8], open: usize) -> usize {
    let mut depth = 0_usize;
    for (at, &byte) in code.iter().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    code.len().saturating_sub(1)
}

/// `code` with each `#[cfg(test)]` item blanked: from the attribute to the first `;` or `,` at
/// depth 0, to the closing brace at depth 0 that no `else` follows, or to the end of the block
/// it is the last item of.
fn without_test_items(code: &str) -> String {
    let mut out = code.as_bytes().to_vec();
    let mut from = 0;
    while let Some(found) = code[from..].find("#[cfg(test)]") {
        let start = from + found;
        let bytes = code.as_bytes();
        let mut depth = 0_i32;
        let mut end = bytes.len();
        let mut at = start + "#[cfg(test)]".len();
        while at < bytes.len() {
            match bytes[at] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' => depth -= 1,
                b'}' => {
                    depth -= 1;
                    if depth < 0 {
                        // The item was the last one of its block (a field, an arm).
                        end = at;
                        break;
                    }
                    if depth == 0 && !code[at + 1..].trim_start().starts_with("else") {
                        end = at + 1;
                        break;
                    }
                }
                b';' | b',' if depth == 0 => {
                    end = at + 1;
                    break;
                }
                _ => {}
            }
            at += 1;
        }
        for byte in &mut out[start..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        from = end;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The blocks (`{`, `}` offsets) that hold offset `at`, innermost first.
fn enclosing(blocks: &[Block], at: usize) -> Vec<(usize, usize)> {
    let mut current = blocks
        .partition_point(|block| block.open < at)
        .checked_sub(1);
    while let Some(index) = current {
        if blocks[index].close >= at {
            break;
        }
        current = blocks[index].parent;
    }
    let mut out = Vec::new();
    while let Some(index) = current {
        out.push((blocks[index].open, blocks[index].close));
        current = blocks[index].parent;
    }
    out
}

/// The text before the block at `open` back to the previous `;`, `{` or `}`: its `fn`, `if`,
/// `loop`, `match` or arm head. 2026-11-20 (S4 P10a): a `;` inside brackets (an array type
/// `[u8; 32]` in a fn's parameters) is part of the head; before, it ended it, so such a fn was
/// not found as the fn of its calls (no site's fn, no tail emitter) and its end not seen.
fn head(code: &str, open: usize) -> &str {
    let bytes = code.as_bytes();
    let mut depth = 0_i32;
    let mut at = open;
    while at > 0 {
        at -= 1;
        match bytes[at] {
            b')' | b']' => depth += 1,
            b'(' | b'[' => depth -= 1,
            b';' | b'{' | b'}' if depth <= 0 => return &code[at + 1..open],
            _ => {}
        }
    }
    &code[..open]
}

fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let bytes = text.as_bytes();
        (at == 0 || !is_ident(bytes[at - 1]))
            && bytes.get(at + word.len()).is_none_or(|&b| !is_ident(b))
    })
}

fn starts_with_word(text: &str, word: &str) -> bool {
    text.starts_with(word)
        && text
            .as_bytes()
            .get(word.len())
            .is_none_or(|&b| !is_ident(b))
}

/// Whether `thing` (an offset inside the block opened at `open`) is in an arm of the `match`
/// that block is the body of: a `=>` at the block's own depth after its last `;` or `,`.
fn in_arm(code: &[u8], open: usize, thing: usize) -> bool {
    let mut depth = 0_i32;
    let (mut arrow, mut sep) = (None, None);
    let mut at = open + 1;
    while at < thing {
        match code[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 && code.get(at + 1) == Some(&b'>') => arrow = Some(at),
            b';' | b',' if depth == 0 => sep = Some(at),
            _ => {}
        }
        at += 1;
    }
    arrow.is_some() && arrow > sep
}

/// What runs after the call that starts at `start` and ends at `end`, inside its fn: the rest
/// of its block; then, block by block outwards, the rest of the enclosing block after the inner
/// one, skipping the `else` branches that follow an `if` block and the sibling arms of a
/// `match`; the whole body of an enclosing loop (it may run again); up to the fn's own block.
/// A `return` right after (at any level) ends it, named. A `break` right after leaves the
/// blocks up to the innermost loop and goes on after that loop; a `continue` does the same but
/// first takes that loop's whole body (it runs again). Both are named. 2026-11-20 (P9 review):
/// before, `break` and `continue` ended it like `return`, so code after the loop was missed.
/// A labelled `break`/`continue` is refused by [`no_result_read_after_its_emit`] (none today).
/// 2026-11-20 (S4 P10a): a `return` later in a block, as a statement of that block (not inside
/// a nested block, call or closure), ends it there too, named ([`return_statement`]); before,
/// only one right after the call did, and the blocks around were read on as if it fell through.
fn after_call(code: &str, blocks: &[Block], start: usize, end: usize) -> String {
    let bytes = code.as_bytes();
    let mut out = String::new();
    let mut pos = end;
    let mut thing = start;
    // Leaving blocks up to the innermost loop after a `break` (`false`) or `continue` (`true`).
    let mut escaping: Option<bool> = None;
    for (open, close) in enclosing(blocks, start) {
        let block_head = head(code, open);
        let is_fn = has_word(block_head, "fn");
        let is_loop = ["loop", "while", "for"]
            .iter()
            .any(|word| has_word(block_head, word));
        if escaping.is_none() {
            let seg = if in_arm(bytes, open, thing) {
                ""
            } else {
                &code[pos.min(close)..close]
            };
            let lead = seg.trim_start().trim_start_matches([';', ',']).trim_start();
            if starts_with_word(lead, "return") {
                out.push_str("return");
                return out;
            }
            if let Some(word) = ["break", "continue"]
                .into_iter()
                .find(|word| starts_with_word(lead, word))
            {
                out.push_str(word);
                out.push(' ');
                escaping = Some(word == "continue");
            } else if let Some(at) = return_statement(seg) {
                out.push_str(&seg[..at]);
                out.push_str("return");
                return out;
            } else {
                out.push_str(seg);
            }
        }
        if is_fn {
            return out;
        }
        if let Some(again) = escaping {
            if !is_loop {
                // This block ends here; nothing more of it runs.
                thing = open;
                continue;
            }
            escaping = None;
            if again {
                out.push_str(" <loop> ");
                out.push_str(&code[open + 1..close]);
            }
        } else if is_loop {
            out.push_str(" <loop> ");
            out.push_str(&code[open + 1..close]);
        }
        pos = close + 1;
        while starts_with_word(code[pos..].trim_start(), "else") {
            let Some(brace) = code[pos..].find('{') else {
                break;
            };
            pos = close_of(bytes, pos + brace) + 1;
        }
        thing = open;
    }
    out
}

/// The offset in `seg` (the rest of one block) of a `return` that is a statement of that block:
/// outside every bracket of `seg`, after a `;` or `}` (2026-11-20, S4 P10a). `None` if none.
fn return_statement(seg: &str) -> Option<usize> {
    let bytes = seg.as_bytes();
    let mut depth = 0_i32;
    for (at, &byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'r' if depth == 0
                && starts_with_word(&seg[at..], "return")
                && (at == 0 || !is_ident(bytes[at - 1]))
                && seg[..at].trim_end().ends_with([';', '}']) =>
            {
                return Some(at);
            }
            _ => {}
        }
    }
    None
}

/// The name of the fn whose body holds offset `at`.
fn fn_at(code: &str, blocks: &[Block], at: usize) -> Option<String> {
    enclosing(blocks, at).into_iter().find_map(|(open, _)| {
        let block_head = head(code, open);
        let (_, after) = block_head.rsplit_once("fn ")?;
        has_word(block_head, "fn").then(|| {
            after
                .trim_start()
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                .collect()
        })
    })
}

/// One call site: the file (an index into the scanned sources), the fn it is in, the called
/// name, and its offsets.
struct Site {
    src: usize,
    func: String,
    name: String,
    start: usize,
    end: usize,
}

/// The offset after the parenthesis that closes the first one at or after `from`.
fn paren_end(code: &[u8], from: usize) -> usize {
    let mut depth = 0_usize;
    for (at, &byte) in code.iter().enumerate().skip(from) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// Whether `before` (code up to a `.` or `::`) ends with the word `word`.
fn ends_with_word(before: &str, word: &str) -> bool {
    before.ends_with(word)
        && before
            .len()
            .checked_sub(word.len() + 1)
            .is_none_or(|i| !is_ident(before.as_bytes()[i]))
}

/// The receivers of a counted call: `self.<name>(`, a closure's or `Forward`'s
/// `app.<name>(`, `Self::<name>(`, `App::<name>(`. 2026-11-22 (S4c W15): also the shell's
/// `self.wallet.<name>(` (non-test builds have no `DerefMut`, so the shell names the wallet),
/// and `main.rs`'s `state.<name>(` (its start steps' and loop observer's `App` borrow, which
/// now reaches `Cmd::Input` through `App::note_input`).
const DOT_RECEIVERS: [&str; 4] = ["self", "app", "self.wallet", "state"];
const PATH_RECEIVERS: [&str; 2] = ["Self", "App"];

/// Every counted call ([`DOT_RECEIVERS`], [`PATH_RECEIVERS`]) of one of `names` in `file`.
/// 2026-11-20 (P9 review): before, only `self.<name>(`; any other way to reach one of `names`
/// (another receiver, a fn pointer) is listed by [`other_uses`] and refused.
fn calls(src: usize, file: &Src, names: &BTreeSet<String>) -> Vec<Site> {
    let code = &file.code;
    let bytes = code.as_bytes();
    let mut sites = Vec::new();
    for name in names {
        for (sep, receivers) in [(".", &DOT_RECEIVERS[..]), ("::", &PATH_RECEIVERS[..])] {
            let pattern = format!("{sep}{name}(");
            for (at, _) in code.match_indices(&pattern) {
                if at > 0 && sep == "." && bytes[at - 1] == b':' {
                    continue;
                }
                let before = code[..at].trim_end();
                let Some(receiver) = receivers.iter().find(|r| ends_with_word(before, r)) else {
                    continue;
                };
                sites.push(Site {
                    src,
                    func: fn_at(code, &file.blocks, at).unwrap_or_default(),
                    name: name.clone(),
                    start: before.len() - receiver.len(),
                    end: paren_end(bytes, at + pattern.len() - 1),
                });
            }
        }
    }
    sites
}

/// Method calls named like an emitter that are another type's method, not `App`'s: `(file,
/// name, receiver)`. `SecretField::copy` (a secret field's own copy, no effect; 2026-11-24, S5-8:
/// in the engine's secret form, was yw-app `ui/secret.rs`).
const NOT_APP: [(&str, &str, &str); 1] = [("yw-engine/src/secret/form.rs", "copy", "field")];

/// The uses of one of `names` that [`calls`] does not count: `.<name>(` on another receiver
/// (unless [`NOT_APP`]), `Self::<name>` or `App::<name>` without a call (a fn pointer).
/// `.<name>` without a call is a field, and `<Type>::<name>` another type's fn: not uses.
fn other_uses(files: &[Src], names: &BTreeSet<String>) -> Vec<String> {
    let mut found = Vec::new();
    for Src { file, code, blocks } in files {
        let bytes = code.as_bytes();
        for name in names {
            for sep in [".", "::"] {
                let pattern = format!("{sep}{name}");
                for (at, _) in code.match_indices(&pattern) {
                    let after = at + pattern.len();
                    if bytes.get(after).is_some_and(|&b| is_ident(b))
                        || (sep == "." && at > 0 && bytes[at - 1] == b':')
                    {
                        continue;
                    }
                    let before = code[..at].trim_end();
                    let called = bytes.get(after) == Some(&b'(');
                    let receiver: String = before
                        .chars()
                        .rev()
                        .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    // 2026-11-22 (S4c W15): `self.wallet.<name>` is the receiver `self.wallet`.
                    let receiver = if receiver == "wallet" && ends_with_word(before, "self.wallet")
                    {
                        "self.wallet".to_owned()
                    } else {
                        receiver
                    };
                    let refused = if sep == "." {
                        called
                            && !DOT_RECEIVERS.contains(&receiver.as_str())
                            && !NOT_APP.contains(&(file.as_str(), name.as_str(), &receiver))
                    } else {
                        !called && PATH_RECEIVERS.contains(&receiver.as_str())
                    };
                    if refused {
                        let line_start = code[..at].rfind('\n').map_or(0, |n| n + 1);
                        let line_end = code[at..].find('\n').map_or(code.len(), |n| at + n);
                        found.push(format!(
                            "{file}: fn {}: {}",
                            fn_at(code, blocks, at).unwrap_or_default(),
                            code[line_start..line_end].trim()
                        ));
                    }
                }
            }
        }
    }
    found
}

/// Every `self.emit(` call whose argument holds `literal` (2026-11-22, S4c W15: or
/// `self.wallet.emit(`, the shell's way to queue one, non-test builds having no `DerefMut`).
fn emits_of(files: &[Src], literal: &str) -> Vec<Site> {
    let mut sites = Vec::new();
    for (src, file) in files.iter().enumerate() {
        let code = &file.code;
        for (at, _) in code.match_indices(literal) {
            let Some((emit, receiver)) = ["self.emit(", "self.wallet.emit("]
                .into_iter()
                .filter_map(|call| Some((code[..at].rfind(call)?, call)))
                .max_by_key(|&(emit, _)| emit)
            else {
                continue;
            };
            let end = paren_end(code.as_bytes(), emit + receiver.len() - 1);
            if end > at {
                sites.push(Site {
                    src,
                    func: fn_at(code, &file.blocks, at).unwrap_or_default(),
                    name: literal.to_owned(),
                    start: emit,
                    end,
                });
            }
        }
    }
    sites
}

/// The fns through which a step hands itself to the answer of the open still waiting for one
/// ([`Wallet::after_pending_open`](crate::app::Wallet::after_pending_open), 2026-11-20, S4 P10a).
const DEFERRALS: [&str; 1] = ["after_pending_open"];

/// `after` (an [`after_call`] text) without its deferrals: `self.<deferral>(<value>)` whose
/// argument runs nothing ([`runs_nothing`]: a variant built from names and literals, no call,
/// method or operator) is dropped, so a site whose later steps all go through a deferral runs
/// nothing after its open (2026-11-20, S4 P10a). A deferral whose argument computes something
/// stays (it would run before the answer).
fn without_deferrals(after: &str) -> String {
    let mut out = after.to_owned();
    for name in DEFERRALS {
        let pattern = format!("self.{name}(");
        let mut from = 0;
        while let Some(found) = out[from..].find(&pattern) {
            let start = from + found;
            let open = start + pattern.len() - 1;
            let end = paren_end(out.as_bytes(), open);
            let argument = &out[open + 1..end.saturating_sub(1).max(open + 1)];
            if runs_nothing(&rest_of(argument)) {
                out.replace_range(start..end, "");
                from = start;
            } else {
                from = end;
            }
        }
    }
    out
}

/// What is left of `after` (an [`after_call`] text) once separators and closing brackets are
/// dropped.
fn rest_of(after: &str) -> String {
    after
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ';' | ',' | '}' | ')'))
        .collect()
}

/// Whether `rest` (a [`rest_of`] text) runs nothing: empty, or (after an optional `return`) a
/// plain value — names, paths, literals and constructors (a capitalised name before each `(`:
/// `None`, `Ok(()`, `Reply::Handled(0`, `Some(reply`), no method, macro, assignment or
/// reference.
fn runs_nothing(rest: &str) -> bool {
    let value = rest.strip_prefix("return").unwrap_or(rest);
    let operators = ['.', '!', '=', '&', '[', '?', '|', '+', '-', '*', '<', '>'];
    if value.contains(operators) || has_word(value, "self") {
        return false;
    }
    value.match_indices('(').all(|(at, _)| {
        let name: String = value[..at]
            .chars()
            .rev()
            .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
            .collect();
        name.chars().last().is_none_or(|c| c.is_ascii_uppercase())
    })
}

/// What runs after `site` inside its fn ([`after_call`]); `None` when the next statement is a
/// drain (`self.drain()`, a closure's or `Forward`'s `app.drain()`), which applies the effects
/// the call emitted and hands their answers to the logic before anything else runs, so nothing
/// after it can miss an answer and the fn is no tail emitter (2026-11-20, S4 P10b: the outbox; an
/// entry ends with a drain).
fn after_site(files: &[Src], site: &Site) -> Option<String> {
    let file = &files[site.src];
    let after = after_call(&file.code, &file.blocks, site.start, site.end);
    (!drains_first(&after)).then_some(after)
}

/// Whether `after` (an [`after_call`] text) starts with a drain, closing brackets and
/// separators aside (2026-11-20, S4 P10b).
fn drains_first(after: &str) -> bool {
    let lead =
        after.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '}' | ')'));
    ["self.drain()", "app.drain()"]
        .iter()
        .any(|drain| lead.starts_with(drain))
}

/// Whether nothing of `site`'s fn runs after it (its tail call). A drain right after is not a
/// tail (2026-11-20, S4 P10b).
fn is_tail(files: &[Src], site: &Site) -> bool {
    after_site(files, site).is_some_and(|after| runs_nothing(&rest_of(&after)))
}

/// The effect executor: it applies every effect and feeds each answer to `on_cmd`, so it would
/// make every emitting fn an emitter of everything. Its own order is P10's (plan §3.4).
/// 2026-11-20 (S4 P10b): `drain` (before, `emit`, which applied each effect at once and now only
/// queues it).
const EXECUTOR: [&str; 1] = ["drain"];

/// The tail emitters, added to `set` until none is new: the fns in which nothing runs after one
/// of their calls of a fn in `set` (`show_next_approval`, `open_input`, `card_open_pin`,
/// `sync_browser`, …), except the executor ([`EXECUTOR`]). Their callers are sites in turn.
/// 2026-11-20 (P9 review): before, only fns whose whole body was one such call counted, so a
/// caller of a fn that opens a window as its last step was not checked (`card_begin` after
/// `card_open_pin`).
fn add_wrappers(files: &[Src], set: &mut BTreeSet<String>) {
    let mut todo = set.clone();
    while !todo.is_empty() {
        let mut new = BTreeSet::new();
        for (src, file) in files.iter().enumerate() {
            for site in calls(src, file, &todo) {
                if !site.func.is_empty()
                    && !set.contains(&site.func)
                    && !EXECUTOR.contains(&site.func.as_str())
                    && is_tail(files, &site)
                {
                    new.insert(site.func);
                }
            }
        }
        set.extend(new.iter().cloned());
        todo = new;
    }
}

/// The fns whose own body names one of `tokens` (one level of "reads through a fn").
fn readers(files: &[Src], tokens: &[&str]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for file in files {
        for token in tokens {
            for (at, _) in file.code.match_indices(token) {
                if let Some(func) = fn_at(&file.code, &file.blocks, at) {
                    found.insert(func);
                }
            }
        }
    }
    found
}

/// The tokens and one-level reader calls (`.<reader>(`, `::<reader>(`) in `after`.
fn reads_in(after: &str, tokens: &[&str], through: &BTreeSet<String>) -> Vec<String> {
    let mut hits: Vec<String> = tokens
        .iter()
        .filter(|token| after.contains(**token))
        .map(|token| (*token).to_owned())
        .collect();
    for func in through {
        for call in [format!(".{func}("), format!("::{func}(")] {
            if after.contains(&call) {
                hits.push(call);
            }
        }
    }
    hits
}

/// [`after_call`] on made-up code: it must see what the S5 rule is about, and only that.
fn after_call_reads_what_runs_after() {
    let after = |code: &str, call: &str| -> String {
        let code = code_only(code);
        let start = code.find(call).unwrap();
        let end = paren_end(code.as_bytes(), start);
        after_call(&code, &blocks_of(code.as_bytes()), start, end)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    };
    // Straight on, then out of the `if`; the `else` branch is not after.
    let code = "fn f(&mut self) { if a { self.open(); } else { self.other(); } self.next(); }";
    assert_eq!(after(code, "self.open("), ";self.next();");
    // A sibling arm is not after; what follows the `match` is.
    let code = "fn f(&mut self) { match a { A => self.open(), B => { self.b(); } } self.c(); }";
    assert_eq!(after(code, "self.open("), "self.c();");
    let code = "fn f(&mut self) { match a { A => { self.open(); } B => self.b(), } self.c(); }";
    assert_eq!(after(code, "self.open("), ";self.c();");
    // A loop runs its body again; a `return` ends it.
    let code = "fn f(&mut self) { for x in y { self.a(); self.open(); } }";
    assert!(after(code, "self.open(").contains("<loop>self.a();"));
    let code = "fn f(&mut self) { for x in y { self.open(); return; } self.z(); }";
    assert_eq!(after(code, "self.open("), "return");
    // Comments and strings are no code.
    let code = "fn f(&mut self) { self.open(\"}\"); // self.read()\n }";
    assert_eq!(after(code, "self.open("), ";");
    // The shape P9 converted: a step after `show_next_approval` in its fn is seen.
    let code =
        "fn f(&mut self) { if shown { self.show_next_approval(); } self.card_site_check(); }";
    assert_eq!(
        after(code, "self.show_next_approval("),
        ";self.card_site_check();"
    );
    // 2026-11-20 (P9 review): a `break` goes on after its loop; a `continue` runs the loop's
    // body again, then what follows the loop.
    let code = "fn f(&mut self) { for x in y { self.open(); break; } self.secret_purpose(); }";
    assert_eq!(after(code, "self.open("), "breakself.secret_purpose();");
    let code = "fn f(&mut self) { for x in y { self.a(); if c { self.open(); continue; } \
                self.b(); } self.z(); }";
    let seen = after(code, "self.open(");
    assert!(seen.starts_with("continue<loop>self.a();"), "{seen}");
    assert!(
        seen.contains("self.b();") && seen.ends_with("self.z();"),
        "{seen}"
    );
    let code = "fn f(&mut self) { loop { match a { A => { self.open(); break; } B => {} } } \
                self.z(); }";
    assert_eq!(after(code, "self.open("), "breakself.z();");
    // What counts as running nothing after a call.
    for rest in [
        "",
        "return",
        "None",
        "returnNone",
        "Ok((",
        "Reply::Handled(0",
        "Some(reply",
    ] {
        assert!(runs_nothing(rest), "{rest}");
    }
    for rest in ["self.refresh(", "logging::info(&[", "x=1", "self.b", "f(x"] {
        assert!(!runs_nothing(rest), "{rest}");
    }
    // Every receiver is seen: `Self::`/`App::` and a closure's `app.` are calls, another
    // receiver or a fn pointer is refused, a field or another type's fn is no use.
    let file = Src::new(
        "made-up".to_owned(),
        code_only(
            "fn f(&mut self) { Self::open(self); App::open(self); run(|app| app.open()); \
             other.open(); let g = Self::open; self.open = 1; Other::open(); }",
        ),
    );
    let names: BTreeSet<String> = ["open".to_owned()].into();
    assert_eq!(calls(0, &file, &names).len(), 3);
    let refused = other_uses(std::slice::from_ref(&file), &names);
    assert_eq!(refused.len(), 2, "{refused:?}");
    // A fn whose last step is an open is an opener: a read after it in its caller is seen.
    let files = [Src::new(
        "made-up".to_owned(),
        code_only(
            "fn open_input_with(&mut self) {} \
             fn card_open_pin(&mut self) { let x = 1; if x { self.open_input_with(); } } \
             fn card_begin(&mut self) { self.card_open_pin(); let _ = self.secret_purpose(); }",
        ),
    )];
    let mut openers: BTreeSet<String> = ["open_input_with".to_owned()].into();
    add_wrappers(&files, &mut openers);
    assert!(openers.contains("card_open_pin") && !openers.contains("card_begin"));
    let site = calls(0, &files[0], &openers)
        .into_iter()
        .find(|site| site.func == "card_begin")
        .unwrap();
    assert!(
        after_site(&files, &site)
            .unwrap()
            .contains("self.secret_purpose(")
    );
    deferrals_and_returns_on_made_up_code();
    a_drain_ends_what_runs_after();
}

/// 2026-11-20 (S4 P10a), on made-up code: a `return` later in a block ends what runs after a
/// call there (one in a nested block does not); a fn with an array parameter is still the fn of
/// its calls and its end is still seen; a deferral with a plain argument runs nothing after an
/// open, one that computes its argument does, and a fn ending in a deferral is an opener for its
/// callers.
fn deferrals_and_returns_on_made_up_code() {
    let after = |code: &str, call: &str| -> String {
        let code = code_only(code);
        let start = code.find(call).unwrap();
        let end = paren_end(code.as_bytes(), start);
        after_call(&code, &blocks_of(code.as_bytes()), start, end)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    };
    let code = "fn f(&mut self) { if a { self.open(); self.later(); return; } self.z(); }";
    assert_eq!(after(code, "self.open("), ";self.later();return");
    let code = "fn f(&mut self) { if a { self.open(); if b { return; } self.later(); } self.z(); }";
    assert_eq!(
        after(code, "self.open("),
        ";ifb{return;}self.later();self.z();"
    );
    let code = "fn f(&mut self) { self.open(); let g = |x| { return x; }; self.z(); }";
    assert!(after(code, "self.open(").ends_with("self.z();"));
    let code = "fn h(&mut self, k: &[u8; 32]) { self.open(); } fn i(&mut self) { self.z(); }";
    assert_eq!(after(code, "self.open("), ";");
    let file = Src::new("made-up".to_owned(), code_only(code));
    let at = file.code.find("self.open(").unwrap();
    assert_eq!(fn_at(&file.code, &file.blocks, at).as_deref(), Some("h"));
    // Deferrals.
    let plain = "; self.after_pending_open(AfterOpen::Refresh); return";
    assert!(runs_nothing(&rest_of(&without_deferrals(plain))));
    let computed = "; self.after_pending_open(AfterOpen::Note(self.label())); ";
    assert!(!runs_nothing(&rest_of(&without_deferrals(computed))));
    let then = "; self.after_pending_open(AfterOpen::Steps(rest)); self.z();";
    assert_eq!(rest_of(&without_deferrals(then)), "self.z(");
    let files = [Src::new(
        "made-up".to_owned(),
        code_only(
            "fn opener(&mut self) {} \
             fn after_pending_open(&mut self, after: AfterOpen) { self.opener(); } \
             fn f(&mut self) { self.opener(); self.after_pending_open(AfterOpen::A); } \
             fn g(&mut self) { self.f(); self.z(); }",
        ),
    )];
    let mut openers: BTreeSet<String> = ["opener".to_owned()].into();
    add_wrappers(&files, &mut openers);
    assert!(
        openers.contains("f") && !openers.contains("g"),
        "{openers:?}"
    );
    let site_in = |func: &str, name: &str| {
        calls(0, &files[0], &openers)
            .into_iter()
            .find(|site| site.func == func && site.name == name)
            .unwrap()
    };
    let in_f = after_site(&files, &site_in("f", "opener")).unwrap();
    assert!(!runs_nothing(&rest_of(&in_f)));
    assert!(runs_nothing(&rest_of(&without_deferrals(&in_f))));
    let in_g = after_site(&files, &site_in("g", "f")).unwrap();
    assert!(!runs_nothing(&rest_of(&without_deferrals(&in_g))));
}

/// 2026-11-20 (S4 P10b), on made-up code: a drain right after a call (also after its `match` or
/// block) applies what it emitted first: nothing runs after it, and its fn is no opener; a drain
/// later on, or only in one branch, does not count.
fn a_drain_ends_what_runs_after() {
    let files = [Src::new(
        "made-up".to_owned(),
        code_only(
            "fn open_input_with(&mut self) {} \
             fn entry(&mut self) { match x { A => self.open_input_with(), _ => {} } \
             self.drain(); let _ = self.secret_purpose(); } \
             fn early(&mut self) { self.open_input_with(); let _ = self.secret_purpose(); \
             self.drain(); } \
             fn branch(&mut self) { if a { self.open_input_with(); } else { self.drain(); } \
             let _ = self.secret_purpose(); }",
        ),
    )];
    let mut openers: BTreeSet<String> = ["open_input_with".to_owned()].into();
    add_wrappers(&files, &mut openers);
    assert!(!openers.contains("entry"), "{openers:?}");
    let after_in = |func: &str| {
        let site = calls(0, &files[0], &openers)
            .into_iter()
            .find(|site| site.func == func)
            .unwrap();
        after_site(&files, &site)
    };
    assert_eq!(after_in("entry"), None);
    assert!(after_in("early").unwrap().contains("self.secret_purpose("));
    assert!(after_in("branch").unwrap().contains("self.secret_purpose("));
}

/// What one kind of answered effect checks: its sites and what may not follow them.
struct Kind {
    /// Its name in [`NEXT_CALL_OF_AN_ENTRY`], [`READS_NO_ANSWER`] and [`ENDS_ON_ITS_PATH`].
    key: &'static str,
    what: &'static str,
    /// The fns that emit it (by name) and the effect literals emitted elsewhere.
    emitters: &'static [&'static str],
    literals: &'static [&'static str],
    /// Where the literal may be emitted: only in `emitters` (`true`) or anywhere.
    literal_in_emitters: bool,
    /// The tokens no code after a site may name (`None`: nothing may run after it at all).
    tokens: Option<&'static [&'static str]>,
    /// At least this many sites (A-20; the counts at P9, 2026-11-20, raised by the P9 review
    /// the same day when the tail emitters and the second crate came in: 18 → 294, 69 → 126,
    /// 25 → 50, 15 → 27). 2026-11-20 (S4 P10a): approval 294 → 323, as the fns that hand their
    /// later steps to an open's answer end in `after_pending_open` and so are openers too.
    /// 2026-11-20 (S4 P10b): approval 323 → 301, as the shell entries that drain right after a
    /// call into the logic (`on_key_result`, `dispatch`, each event of `drain_events`, each part
    /// of `tick`, the approval window's inputs and its timer's tail) are no tail emitters any
    /// more ([`after_site`]).
    min_sites: usize,
    /// The one-level readers (fns whose own body names a token) that must still be found
    /// (2026-11-20, P9 review): one renamed or moved out of the scanned code fails here
    /// instead of dropping out of the check. New readers need no entry. Not listed: the
    /// `Debug` impls named `fmt` in yw-engine that print a `self.info` of their own.
    /// 2026-11-22 (S4c W12, preflight critic C12): the copy and launch floors name
    /// `on_secret_action` instead of `apply_form_action`: the time-out notice (`self.info`) moved
    /// with the wallet's half of the secret form's actions.
    /// 2026-11-22 (S4c W13, critique B-5): they name `on_rpc_json_read` and
    /// `on_rpc_json_deleted` instead of `begin_rpc_import` and `delete_rpc_json`: the import
    /// band (`self.info`) moved with the wallet's halves of the `rpc.json` read and delete.
    readers_floor: &'static [&'static str],
}

const KINDS: [Kind; 4] = [
    Kind {
        key: "approval",
        what: "approval window open",
        emitters: &["open_approval", "show_next_approval_with"],
        literals: &["ApprovalEffect::Open {"],
        literal_in_emitters: true,
        tokens: None,
        min_sites: 301,
        readers_floor: &[],
    },
    Kind {
        key: "secret",
        what: "secret window open",
        emitters: &["open_input_with", "open_display_with"],
        literals: &["SecretEffect::OpenInput {", "SecretEffect::OpenDisplay {"],
        literal_in_emitters: true,
        tokens: Some(&[
            "secret_purpose(",
            "secret_open(",
            "secret_session",
            "secret_form(",
        ]),
        min_sites: 126,
        // 2026-11-23 (S4d E1): `apply_secret_effect` reads the session through the engine's
        // `secret_unshown` now (the shell cannot name the private field across crates).
        readers_floor: &[
            "secret_unshown",
            "begin_secret",
            "card_counters",
            "card_site_check",
            "card_tick",
            "close_secret",
            "enter_target",
            "escape_target",
            "first_run_pending",
            "on_imported_key_busy",
            "on_key_imported",
            "on_secret_opened",
            "on_yk_connect_verified",
            "on_yk_counters",
            "on_yk_pin_changed",
            "on_yk_pins_set",
            "on_yk_protected",
            "password_failure",
            "recovery_failure",
            "secret_form",
            "secret_open",
            "secret_purpose",
            "shortcut_target",
            "tab_shortcut_target",
            "take_display_secret",
            // 2026-11-23 (S4d E0b): `Wallet::new` builds the session field (was `with_clock`'s
            // `Wallet` literal).
            "new",
            "yk_connect_pin_submit",
            "yk_pin_job",
            "yk_show_counters",
        ],
    },
    Kind {
        key: "copy",
        what: "copy",
        emitters: &["copy"],
        literals: &["Effect::CopyText {"],
        literal_in_emitters: true,
        tokens: Some(&["self.copied", "self.info"]),
        min_sites: 50,
        readers_floor: &[
            "begin_generate",
            "on_rpc_json_read",
            "card_notice_clear",
            "card_notice_set",
            "confirm_yes",
            "copied_tick",
            "copy_done",
            "copy_line",
            "on_rpc_json_deleted",
            "discard_first_run",
            "due",
            "enter_screen",
            "explorer_reset",
            "explorer_save_edit",
            "finish_rpc_import",
            "generate",
            "generate_and_report",
            // 2026-11-24 (S5-4): the screen marks the copy in `screen_model` (was `items`,
            // which now only lowers the model, `ui::lower`). 2026-11-24 (S5-8): the secret
            // form's paint `layout_and_paint` (it read the form's own `self.info`) is gone: the
            // Windows paint `ui::secret::paint_form` reads the form's view.
            // 2026-11-22 (S4c W15): `on_command`'s `self.copied = None` is the wallet's
            // `forget_copy_mark` (below), and `tick`'s `copied_tick` call `timer_part`'s.
            "on_core",
            "on_folder_missing",
            "on_key_imported",
            "key_result",
            "on_opened",
            "on_secret_action",
            "on_sites",
            "on_status",
            "on_wallet_reset",
            "on_yk",
            "on_yk_outcome",
            "on_yubikey_enrolled",
            "open_chain_form",
            "open_explorer",
            "prune_dormant",
            "refuse_receive",
            "request_delete_chain",
            "save_autolock",
            "save_mnemonic_label",
            "save_rename",
            "save_settings",
            "save_template_credentials",
            "screen_model",
            "set_info",
            "sol_save_fees",
            "start_repin",
            "timer_part",
            "forget_copy_mark",
            "toggle_evm_token_hidden",
            "toggle_sol_token_hidden",
            "yk_note",
            "yk_save_card_name",
        ],
    },
    Kind {
        key: "launch",
        what: "launch",
        emitters: &["open_explorer"],
        literals: &["Effect::OpenUrl {", "Effect::OpenFolder("],
        literal_in_emitters: false,
        tokens: Some(&["launcher", "self.info"]),
        min_sites: 27,
        readers_floor: &[
            "begin_generate",
            "on_rpc_json_read",
            "card_notice_clear",
            "card_notice_set",
            "confirm_yes",
            "copy_done",
            "copy_explorer_tx",
            "on_rpc_json_deleted",
            "discard_first_run",
            "apply",
            "enter_screen",
            "explorer_reset",
            "explorer_save_edit",
            "finish_rpc_import",
            "generate",
            "generate_and_report",
            // 2026-11-24 (S5-8): `layout_and_paint` (the secret form's paint, its own
            // `self.info`) is gone: `ui::secret::paint_form` reads the form's view.
            "on_folder_missing",
            "on_key_imported",
            "key_result",
            "on_opened",
            "on_secret_action",
            "on_sites",
            "on_status",
            "on_wallet_reset",
            "on_yk",
            "on_yk_outcome",
            "on_yubikey_enrolled",
            "open_chain_form",
            "open_folder",
            "prune_dormant",
            "refuse_receive",
            "request_delete_chain",
            "save_autolock",
            "save_mnemonic_label",
            "save_rename",
            "save_settings",
            "save_template_credentials",
            "set_info",
            "sol_save_fees",
            "start_repin",
            "toggle_evm_token_hidden",
            "toggle_sol_token_hidden",
            "yk_note",
            "yk_save_card_name",
        ],
    },
];

/// Sites where a shell entry calls into the logic again after a call that may open (2026-11-20,
/// S4 P10a; were `PENDING_P10` lines of the P9 review), one per line: `kind file fn called
/// sites` (the file under `yw-app/src`). They are the entries' own next steps: each worker event
/// of `drain_events`, each part of the main timer's `tick`, each `Cmd` of `on_command` (the
/// form, the press, then the shell's Enter/Esc resolution), each mapped step of an approval
/// window's message (`run_steps`, `run_step`). P10b drains the outbox after each such call
/// (plan §3.4: the answer of an open is handled before the entry's next call), so nothing of a
/// later call runs before an earlier call's answer: safe under drain-per-call. A site that is in
/// no list fails, and so does a line no longer found or a count that changed.
///
/// 2026-11-20 (S4 P10b): empty — those entries drain right after each such call now
/// ([`after_site`]: a call a drain follows has nothing after it), which removed the eight lines
/// `drain_events evm_rpc_event`, `drain_events on_dapp_event`, `drain_events on_key_result`,
/// `on_command on_cmd` (2), `tick btc_tick`, `tick evm_tick`, `run_step run_step` and `run_steps
/// run_step`. A new site of this kind is a missing drain.
const NEXT_CALL_OF_AN_ENTRY: [&str; 0] = [];

/// Sites whose code after the call reads and changes nothing the open's answer reads or changes
/// (2026-11-20, S4 P10a; were `PENDING_P10` lines), each with the reason. With the outbox (P10b)
/// that code runs before the answer instead of after it; the answer (`on_approval_opened`: the
/// AI reservation, the width, the first view, the preparation; the opener's `AfterOpen` steps)
/// and that code touch different state, so the state after both is the same, and an effect that
/// code emits queues behind the open and is applied after the answer in the same drain. Not
/// converted because the fn would become an opener for every caller (each revoke and removal
/// path, the shell's press entry, every `refresh`).
const READS_NO_ANSWER: [&str; 19] = [
    // After the press: the press input is put back (the outer press's) and this press's is
    // wiped (`used`, debug: its unread credential count). An open's answer reads no press input:
    // `take_cred` (core, RPC, LLM and EVM settings handlers) and `take_clip`/`take_image` (the
    // `WalletConnect` pair press) are press handlers, none reached from `on_approval_opened`,
    // `start_prepare` or an `AfterOpen` step.
    "approval yw-engine/src/wallet/mod.rs on_cmd on_press 1",
    // `sync_browser` opens only at the first sync of an unlocked dApp view (`browser.unlocked`
    // false → true: `after_browser_unlock` → `show_next_approval`); after it, `refresh` emits
    // `Effect::Render`, which reads nothing here: queued behind the open, it is applied after the
    // answer, laying out the state after it. That first sync is the meta load's screen change or
    // repaint (`KeyOutcome::Meta(Ok)`, which hands its later chain hooks to the answer:
    // `AfterOpen::AfterMeta`) or a backup confirmation's last step (`set_screen(Screen::Done)`).
    "approval yw-engine/src/wallet/mod.rs refresh sync_browser 1",
    // `revoke_waiting` opens the next window only when it ends the shown request (a signing
    // request of that origin and family) and hands its card check to the open; then the grants
    // are written to meta (the answer reads no grant or site of meta), `site.disconnected` is
    // logged and `refresh` repaints (as above). Same for the chain families.
    "approval yw-engine/src/wallet/app_browser.rs disconnect_site revoke_waiting 1",
    "approval yw-engine/src/wallet/app_chain_sites.rs disconnect_chain_site revoke_waiting 1",
    // The next account's or origin's removal ends waiting requests (the opened window's request
    // is shown, not waiting) and writes grants; then the grants are written and the count logged.
    // If a later account or origin is also the opened window's request's, that window is ended
    // in the same entry: applied at once it was made, prepared and closed; with the outbox its
    // open is stale when applied (critique A-3: nothing made, the answer ignored). The dApp's
    // answer (4100) is the same either way; P10b's `s4_flow`/`s4_secret` decide the A-3 lines.
    "approval yw-engine/src/wallet/app_browser.rs evm_key_removed_from_sites account_removed_from_sites 1",
    "approval yw-engine/src/wallet/app_chain_sites.rs chain_grants_removed revoke_waiting 1",
    // 2026-11-21 (S4 W1): the main window's pointer press. `hold_down` (shell) sends only
    // `Cmd::HoldBegin` to the logic (`reset_hold_begin`: S22's gate, its progress, `refresh`),
    // which opens no approval window; it counts because `on_cmd` also routes an open's answer.
    // After it, the drop-downs' close and its repaint read and change nothing an open's answer
    // does. Before W1 the hold's logic ran inside `hold_down` (`refresh`, a listed site above).
    "approval app.rs on_main_msg hold_down 1",
    // 2026-11-22 (S4c W15): the press entry's first step and the loop observer's. `note_input`
    // sends only `Cmd::Input` (the idle clock's restart), which opens no approval window;
    // it counts because `on_cmd` also routes an open's answer. After it come the drop-downs' close,
    // the press (`on_command`), or the observer's navigation key and its drain (`main.rs`): none
    // reads or changes what an open's answer does. Before W15 `note_input` wrote the idle clock
    // itself and called nothing.
    "approval app.rs on_command note_input 1",
    "approval main.rs main note_input 1",
    // 2026-11-24 (spec/15 §11.4 S5-9): the shell's named wallet steps are `Cmd`s now, and each
    // counts because `on_cmd` also routes an open's answer; none of these `Cmd`s opens an
    // approval or secret window, and the code after each reads and changes nothing an open's
    // answer does (before, the calls were the wallet's fns by name, which open nothing).
    // `on_command`'s two: `Cmd::Main(ClosePickers)` (closes a drop-down: two flags; then the
    // press is captured and sent) and `Cmd::Main(NotAPress)` (the copy mark; then the closed
    // drop-down's layout and the drain). `escape_key`'s `Cmd::Main(ClosePickers)`, then its
    // `Cmd::Main(Relayout)`; `escape_key` ends with that `Cmd` (whose `refresh` is a listed site
    // above), so `on_command`'s Esc arm counts, followed by the same layout and drain.
    "approval app.rs on_command on_cmd 2",
    "approval app.rs escape_key on_cmd 1",
    "approval app.rs on_command escape_key 1",
    // `Cmd::SecretClip(EarlierRunCleared)` adds one notice; after it, the clear's log line.
    "approval app.rs clear_earlier_secret_clip on_cmd 1",
    // `register_session` ends with `Cmd::Platform(SessionUnregistered)` (the E-APP-004 banner);
    // after it, the main tick's parts, each an entry of its own (`tick_part` drains), and
    // `main.rs`'s next start steps.
    "approval app.rs tick register_session 1",
    "approval main.rs main register_session 1",
    // `main.rs`'s start findings (`Cmd::Platform`: banners, the template's gaps, the installed
    // commit), then its next start steps, drained where they were drained before; and
    // `show_main`, which ends with `Cmd::Main(Relayout)`, then the start's last drain and the
    // message loop.
    "approval main.rs main platform_note 4",
    "approval main.rs main show_main 1",
    // The secret kind counts the same `main.rs` sites: the start's later `::new(` calls name the
    // session reader `new` (`Wallet::new`); no secret window is open at start.
    "secret main.rs main platform_note 4",
    "secret main.rs main register_session 1",
];

/// Sites the check reports whose opening path never reaches the code after them (it has no
/// paths), each with the reason; they stay after P10.
const ENDS_ON_ITS_PATH: [&str; 3] = [
    // `card_filter` opens the PIN window again (`card_unused` → `card_open_pin`) only on its
    // `KeyOutcome::CardUnused` path, which returns `None`; `on_key_result` returns at once on
    // `None` (`let Some(outcome) = … else { return; }`), so its later session reads never run
    // after that open.
    // 2026-11-20 (S4 P10b): `on_key_result`'s handler is `key_result` (the entry drains).
    "secret yw-engine/src/wallet/mod.rs key_result card_filter 1",
    // 2026-11-20 (S4 P10a; was a `PENDING_P10` line): `browser_lock_begin` sets
    // `browser.locking` before its `sync_browser` (and returns before it without a browser), so
    // `vault_view` is never `Unlocked` or `PassphraseUnverified` there and the unlock arm
    // (`after_browser_unlock`, the only open in `sync_browser`) never runs. (2026-11-21, S4 W3a:
    // in the lock's first half `lock_steps`; before, in `lock`.)
    "approval yw-engine/src/wallet/mod.rs lock_steps browser_lock_begin 1",
    // 2026-11-20 (S4 P10a; was a `PENDING_P10` line): `btc_url_changed`'s controller call
    // (`BtcUi::url_changed`) returns one `BtcAction::Rpc` (the session reset), which `btc_apply`
    // sends; only `BtcAction::Enqueue` and `SetMeta`'s grant removal open an approval window.
    "approval yw-engine/src/wallet/app_browser.rs network_url_changed btc_url_changed 1",
];

/// One site with code after it that the rule refuses.
struct Finding {
    file: String,
    func: String,
    name: String,
    problem: String,
}

/// What [`check_kind`] found for one kind.
struct Checked {
    sites: usize,
    emitters: BTreeSet<String>,
    misplaced: Vec<String>,
    findings: Vec<Finding>,
}

/// The sites of `kind` and what is wrong after them.
fn check_kind(files: &[Src], kind: &Kind) -> Checked {
    let mut misplaced = Vec::new();
    let mut names: BTreeSet<String> = kind.emitters.iter().map(|&n| n.to_owned()).collect();
    let mut literal_sites = Vec::new();
    for literal in kind.literals {
        for site in emits_of(files, literal) {
            if kind.literal_in_emitters && !names.contains(&site.func) {
                misplaced.push(format!(
                    "{}: {} emitted in fn {} (only in {:?})",
                    files[site.src].file, literal, site.func, kind.emitters
                ));
            }
            literal_sites.push(site);
        }
    }
    // A fn that emits the literal as its last step is an emitter too (its callers are sites).
    for site in &literal_sites {
        if is_tail(files, site) {
            names.insert(site.func.clone());
        }
    }
    add_wrappers(files, &mut names);
    let through = kind.tokens.map_or_else(BTreeSet::new, |tokens| {
        let mut set = readers(files, tokens);
        set.retain(|func| !names.contains(func));
        set
    });
    let mut sites = literal_sites;
    for (src, file) in files.iter().enumerate() {
        sites.extend(calls(src, file, &names));
    }
    let mut findings = Vec::new();
    for site in &sites {
        // 2026-11-20 (S4 P10b): the executor's own calls (`drain` hands each answer to `on_cmd`)
        // and a call a drain follows are no finding.
        if EXECUTOR.contains(&site.func.as_str()) {
            continue;
        }
        let Some(after) = after_site(files, site) else {
            continue;
        };
        let problem = match kind.tokens {
            None => {
                // 2026-11-20 (S4 P10a): steps handed to the open's answer do not run after it.
                let rest = rest_of(&without_deferrals(&after));
                (!runs_nothing(&rest)).then(|| rest.chars().take(160).collect())
            }
            Some(tokens) => {
                let hits = reads_in(&after, tokens, &through);
                (!hits.is_empty()).then(|| hits.join(" "))
            }
        };
        if let Some(problem) = problem {
            findings.push(Finding {
                file: files[site.src].file.clone(),
                func: site.func.clone(),
                name: site.name.clone(),
                problem,
            });
        }
    }
    Checked {
        sites: sites.len(),
        emitters: names,
        misplaced,
        findings,
    }
}

/// The S5 source check (module doc).
#[test]
fn no_result_read_after_its_emit() {
    after_call_reads_what_runs_after();
    let files = production_code();
    assert!(files.len() > 100, "scanned {} files", files.len());
    for file in ["yw-app/src/app_approval.rs", "yw-engine/src/effect.rs"] {
        assert!(files.iter().any(|src| src.file == file), "{file} scanned");
    }
    // `after_call` takes a `break`/`continue` to the innermost loop: no labelled one.
    for src in &files {
        assert!(
            !src.code.contains("break '") && !src.code.contains("continue '"),
            "{}: a labelled break or continue (after_call does not follow labels)",
            src.file
        );
    }
    let mut errors = Vec::new();
    let mut counts = Vec::new();
    let mut found: BTreeMap<(String, String, String, String), (usize, String)> = BTreeMap::new();
    for kind in &KINDS {
        let checked = check_kind(&files, kind);
        assert!(
            checked.sites >= kind.min_sites,
            "{}: {} sites (at least {})",
            kind.what,
            checked.sites,
            kind.min_sites
        );
        counts.push((kind.key, checked.sites));
        errors.extend(checked.misplaced);
        for other in other_uses(&files, &checked.emitters) {
            errors.push(format!(
                "{}: not a counted call of an emitter: {other}",
                kind.key
            ));
        }
        if let Some(tokens) = kind.tokens {
            let all = readers(&files, tokens);
            for reader in kind.readers_floor {
                if !all.contains(*reader) {
                    errors.push(format!("{}: reader {reader} no longer found", kind.key));
                }
            }
        }
        for finding in checked.findings {
            let file = finding
                .file
                .strip_prefix("yw-app/src/")
                .unwrap_or(&finding.file)
                .to_owned();
            let entry = found
                .entry((kind.key.to_owned(), file, finding.func, finding.name))
                .or_default();
            entry.0 += 1;
            entry.1 = finding.problem;
        }
    }
    let listed: BTreeMap<_, _> = NEXT_CALL_OF_AN_ENTRY
        .iter()
        .chain(READS_NO_ANSWER.iter())
        .chain(ENDS_ON_ITS_PATH.iter())
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(words.len(), 5, "{line}: not `kind file fn called sites`");
            let key = (
                words[0].to_owned(),
                words[1].to_owned(),
                words[2].to_owned(),
                words[3].to_owned(),
            );
            (key, words[4].parse::<usize>().unwrap())
        })
        .collect();
    assert_eq!(
        listed.len(),
        NEXT_CALL_OF_AN_ENTRY.len() + READS_NO_ANSWER.len() + ENDS_ON_ITS_PATH.len(),
        "a line listed twice"
    );
    for (key, (sites, problem)) in &found {
        match listed.get(key) {
            None => errors.push(format!("{key:?} ({sites} sites): {problem}")),
            Some(&listed_sites) if listed_sites != *sites => errors.push(format!(
                "{key:?}: {sites} sites, {listed_sites} listed: {problem}"
            )),
            Some(_) => {}
        }
    }
    for key in listed.keys() {
        if !found.contains_key(key) {
            errors.push(format!(
                "{key:?} listed but no longer found: remove its line"
            ));
        }
    }
    assert!(errors.is_empty(), "{counts:?}\n{}", errors.join("\n"));
}

/// 2026-11-20 (S4 P9): what an opener leaves for after its approval window's open
/// (`AfterOpen`) runs once, with the answer to that open only, after the answer's own steps; and
/// at once when no window was asked for (here: nothing queued). Headless, no window.
#[test]
fn an_openers_later_steps_follow_the_answer_to_its_open() {
    use yw_engine::approval::flow::{OpenOutcome, ShownId};
    use yw_engine::cmd::Cmd;

    use yw_engine::errors::ErrorCode;
    use yw_engine::wallet::app_approval::AfterOpen;

    let (mut app, dir) = super::unlocked_app("after-open", false);
    let answer = |shown| Cmd::ApprovalOpened {
        shown,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
        wide: false,
    };
    // Nothing to show: `show_next_approval`'s own repaint, then the step's.
    let _ = app.controls.take_shell_log();
    app.show_next_approval_then(AfterOpen::CardSiteCheckThenRefresh);
    app.drain();
    assert_eq!(app.controls.take_shell_log(), ["refresh", "refresh"]);
    assert!(app.after_open_steps().is_empty());
    // A step kept for window `shown`: another window's answer leaves it; its own runs it once
    // (this answer is stale — no flow — so the step is all it does).
    let shown = ShownId(u64::MAX);
    app.keep_after_open(shown, AfterOpen::CardSiteCheckThenRefresh);
    app.dispatch(answer(ShownId(u64::MAX - 1)));
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    assert_eq!(app.after_open_steps().len(), 1);
    app.dispatch(answer(shown));
    assert_eq!(app.controls.take_shell_log(), ["refresh"]);
    assert!(app.after_open_steps().is_empty());
    app.dispatch(answer(shown));
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    // The rest of a Bitcoin batch: none left but the batch's repaint.
    app.keep_after_open(shown, AfterOpen::BtcRest(Vec::new()));
    assert_eq!(
        format!("{:?}", app.after_open_steps()),
        "[(ShownId(18446744073709551615), BtcRest(0))]"
    );
    app.dispatch(answer(shown));
    assert_eq!(app.controls.take_shell_log(), ["refresh"]);
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P10a): `after_pending_open` runs a step at once while no approval-window open
/// waits for its answer (always, while effects are applied at once) and otherwise keeps it for
/// the newest open that waits; that open's answer no longer waits and runs the kept steps once,
/// in order, after its own steps; another window's answer leaves them. The kept steps print
/// names, counts and lengths only. Headless, no window. 2026-11-20 (S4 P10b): the answers go in
/// through `dispatch` and the step run at once is drained, as a shell entry does (the outbox).
#[test]
fn steps_after_an_open_wait_for_its_answer() {
    use yw_engine::approval::flow::{OpenOutcome, ShownId};
    use yw_engine::cmd::Cmd;

    use yw_engine::errors::ErrorCode;
    use yw_engine::wallet::app_approval::AfterOpen;

    let (mut app, dir) = super::unlocked_app("after-pending", false);
    let answer = |shown| Cmd::ApprovalOpened {
        shown,
        outcome: OpenOutcome::Failed(ErrorCode::App009),
        wide: false,
    };
    let _ = app.controls.take_shell_log();
    // Nothing waits: at once (2026-11-20, S4 P10b: its repaint is applied when the entry drains).
    assert_eq!(app.open_unanswered(), None);
    app.after_pending_open(AfterOpen::Refresh);
    app.drain();
    assert_eq!(app.controls.take_shell_log(), ["refresh"]);
    // An open waits (as it will with the outbox): kept for it, in order.
    let shown = ShownId(u64::MAX);
    app.set_open_unanswered(Some(shown));
    app.after_pending_open(AfterOpen::Refresh);
    app.after_pending_open(AfterOpen::RefreshUnlessActed(true));
    app.after_pending_open(AfterOpen::HiddenNote("계정 2".to_owned()));
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    assert_eq!(
        format!("{:?}", app.after_open_steps()),
        "[(ShownId(18446744073709551615), Refresh), (ShownId(18446744073709551615), \
         RefreshUnlessActed(true)), (ShownId(18446744073709551615), HiddenNote(4))]"
    );
    // Another window's answer leaves them, and the open still waits.
    app.dispatch(answer(ShownId(u64::MAX - 1)));
    assert_eq!(app.open_unanswered(), Some(shown));
    assert_eq!(app.after_open_steps().len(), 3);
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    // Its own answer (stale here: no flow, so no steps of its own): no longer waiting, the kept
    // steps once, in order (the note's repaint is the second `refresh`).
    let banners = app.banners.len();
    app.dispatch(answer(shown));
    assert_eq!(app.open_unanswered(), None);
    assert!(app.after_open_steps().is_empty());
    assert_eq!(app.controls.take_shell_log(), ["refresh", "refresh"]);
    assert_eq!(app.banners.len(), banners + 1);
    app.dispatch(answer(shown));
    assert_eq!(app.controls.take_shell_log(), Vec::<String>::new());
    assert_eq!(
        format!(
            "{:?}",
            AfterOpen::Steps(vec![
                AfterOpen::EvmTickRest(7),
                AfterOpen::Finish(yw_engine::approval::QueueOutcome::Approved),
                AfterOpen::SetScreen(yw_engine::wallet::Screen::Main),
            ])
        ),
        "Steps([EvmTickRest(7), Finish(Approved), SetScreen])"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// 2026-11-20 (S4 P9): a secret window's form operations wait in its session until the window is
/// shown, are handed out once, and print as names and lengths only.
#[test]
fn form_steps_wait_for_the_shown_window() {
    use yw_engine::secret::{SecretFormOp, SecretKind};

    use yw_engine::testkit::SessionTestExt;
    use yw_engine::wallet::Purpose;
    use yw_engine::wallet::secret_session::AfterShown;

    let text = "a line of sixteen";
    let forms = AfterShown::Forms(vec![
        SecretFormOp::Error(Some(text.to_owned())),
        SecretFormOp::Details(vec![text.to_owned(), text.to_owned()]),
    ]);
    let mut session =
        yw_engine::testkit::secret_session(7, SecretKind::Mnemonic, Purpose::ImportMnemonic, false);
    session.then_when_shown(forms.clone());
    let printed = format!("{session:?}");
    assert!(
        printed
            .contains("after_shown: Some(Forms([Error { len: Some(17) }, Details { lines: 2 }]))"),
        "{printed}"
    );
    assert!(!printed.contains("sixteen"), "{printed}");
    assert_eq!(session.mark_shown(), Some(forms));
    assert_eq!(session.mark_shown(), None);
}

// ---- The outbox's source checks (2026-11-20, S4 P10b; plan §4.4 S4, critique A-14 S9, A-16 S10) --

/// The scanned source `file` (`crate/src/path`); fails when it was not scanned (A-20).
/// `app.rs` and its wallet half `app/wallet.rs` as one source (2026-11-23, S4d E0b: split there),
/// for the checks that find a fn or the `Wallet` fields of either; it keeps `app.rs`'s name.
fn app_and_wallet(files: &[Src]) -> Src {
    let app = src_of(files, "yw-app/src/app.rs");
    // 2026-11-23 (S4d E1): the wallet half is yw-engine's `wallet/mod.rs` (was `app/wallet.rs`).
    let all = production_code();
    let wallet = src_of(&all, "yw-engine/src/wallet/mod.rs");
    Src::new(
        "yw-app/src/app.rs".to_owned(),
        format!(
            "{}
{}",
            app.code, wallet.code
        ),
    )
}

/// yw-app's sources and yw-engine's wallet (2026-11-23, S4d E1): the scans that looked at
/// yw-app's files see the wallet code where it moved (`yw-engine/src/wallet/`).
fn in_app_or_wallet(file: &str) -> bool {
    file.starts_with("yw-app/") || file.starts_with("yw-engine/src/wallet/")
}

fn src_of<'a>(files: &'a [Src], file: &str) -> &'a Src {
    let found = files.iter().find(|src| src.file == file);
    assert!(found.is_some(), "{file} not scanned");
    found.unwrap()
}

/// The bodies (from `fn` to the closing brace) of every fn named `name` in `src`.
fn fn_bodies<'a>(src: &'a Src, name: &str) -> Vec<&'a str> {
    let code = &src.code;
    let mut bodies = Vec::new();
    for pattern in [format!("fn {name}("), format!("fn {name}<")] {
        for (at, _) in code.match_indices(&pattern) {
            if at > 0 && is_ident(code.as_bytes()[at - 1]) {
                continue;
            }
            let Some(open) = code[at..].find('{').map(|n| at + n) else {
                continue;
            };
            bodies.push(&code[at..=close_of(code.as_bytes(), open)]);
        }
    }
    bodies
}

/// The blocks of `impl Handler for …` in `src` (the trait named plain or by path).
fn handler_impls(src: &Src) -> Vec<&str> {
    let code = &src.code;
    let mut impls = Vec::new();
    for (at, _) in code.match_indices("impl ") {
        if at > 0 && is_ident(code.as_bytes()[at - 1]) {
            continue;
        }
        let Some(open) = code[at..].find('{').map(|n| at + n) else {
            continue;
        };
        let head = code[at..open]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if head.starts_with("impl Handler for ")
            || head.starts_with("impl yw_win::ui::Handler for ")
        {
            impls.push(&code[at..=close_of(code.as_bytes(), open)]);
        }
    }
    impls
}

/// The body block of every fn of `src` (the outermost block whose head names `fn`), with the
/// fn's name.
fn fn_blocks(src: &Src) -> Vec<(String, &str)> {
    let mut found = Vec::new();
    for block in &src.blocks {
        let block_head = head(&src.code, block.open);
        let Some((_, after)) = block_head.rsplit_once("fn ") else {
            continue;
        };
        if !has_word(block_head, "fn") {
            continue;
        }
        let name: String = after
            .trim_start()
            .chars()
            .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
            .collect();
        found.push((name, &src.code[block.open..=block.close]));
    }
    found
}

/// S4 `effects_are_never_posted` (plan §4.4, 2026-11-20 S4 P10b): the effect executor
/// (`app_effects.rs`) posts no message, keeps no poster and starts no thread — every effect is
/// applied inside the `App` borrow of the entry that emitted it (`App::drain`), never deferred
/// past it (spec/01 §7.7, spec/15 §11.4 S3 item 4). Also: `emit` only queues, and `drain`
/// empties the queue in order.
#[test]
fn effects_are_never_posted() {
    let files = production_code();
    let effects = src_of(&files, "yw-app/src/app_effects.rs");
    for banned in ["PostMessage", ".post(", "Poster", "poster", "spawn("] {
        assert!(
            !effects.code.contains(banned),
            "app_effects.rs names {banned}"
        );
    }
    // 2026-11-23 (S4d E0b): `emit` and `next_effect` are in the wallet half `app/wallet.rs`
    // (were `app_effects.rs`'s `impl Wallet` block).
    let wallet_src = src_of(&files, "yw-engine/src/wallet/mod.rs");
    let emit = fn_bodies(wallet_src, "emit");
    assert_eq!(emit.len(), 1, "one emit");
    assert!(
        emit[0].contains("self.outbox.push_back(effect);")
            && !emit[0].contains("self.apply(")
            && !emit[0].contains(".drain()")
            && !emit[0].contains("self.on_cmd("),
        "emit only queues: {}",
        emit[0]
    );
    // 2026-11-21 (S4 W3, plan §3.4): the queue is the wallet's — `emit` and `next_effect` are
    // `impl Wallet` fns, and the drain takes one effect at a time through `next_effect` (before,
    // `while let Some(effect) = self.outbox.pop_front()` on `App`'s queue).
    // 2026-11-24 (spec/15 §11.4 S5-6): it also resolves a field write in the form state as it
    // hands it out (`FormSync::written`), and still takes the oldest effect, hands it back
    // unchanged and applies, drains, answers or queues nothing (before, its body was only
    // `self.outbox.pop_front()`).
    let next = fn_bodies(wallet_src, "next_effect");
    assert_eq!(next.len(), 1, "one next_effect");
    let next_flat: String = next[0].split_whitespace().collect();
    assert!(
        next_flat.contains("->Option<Effect>{leteffect=self.outbox.pop_front()?;")
            && next_flat.ends_with("Some(effect)}")
            && next_flat.matches("pop_front").count() == 1
            && !next_flat.contains("self.apply(")
            && !next_flat.contains(".drain()")
            && !next_flat.contains("self.on_cmd(")
            && !next_flat.contains("self.emit(")
            && !next_flat.contains("push_"),
        "next_effect takes the oldest effect: {}",
        next[0]
    );
    // 2026-11-23 (S4d E0b): each is inside an `impl Wallet` block of `app/wallet.rs`, and
    // `app_effects.rs` has no `impl Wallet` block left (before, both were checked in its own
    // `impl Wallet` block).
    for (name, body) in [("emit", emit[0]), ("next_effect", next[0])] {
        let at = wallet_src.code.find(body).unwrap_or_default();
        let block = wallet_src.code[..at].rfind("impl Wallet {");
        assert!(block.is_some(), "{name} is an impl Wallet fn");
        let block = block.unwrap_or_default();
        let end = close_of(wallet_src.code.as_bytes(), block + "impl Wallet ".len());
        assert!(block < at && at < end, "{name} is an impl Wallet fn");
    }
    assert!(
        !effects.code.contains("impl Wallet {"),
        "app_effects.rs holds no wallet code"
    );
    let app_impl = effects.code.find("impl App {");
    assert!(app_impl.is_some(), "an impl App");
    let app_at = app_impl.unwrap_or_default();
    let drain = fn_bodies(effects, "drain");
    assert_eq!(drain.len(), 1, "one drain");
    let drain_at = effects.code.find(drain[0]).unwrap_or_default();
    assert!(app_at < drain_at, "drain is the shell's (impl App)");
    assert!(
        drain[0].contains("while let Some(effect) = self.wallet.next_effect()")
            && !drain[0].contains("outbox.pop_front()")
            && !drain[0].contains("outbox.drain("),
        "drain empties the queue in order, one effect at a time: {}",
        drain[0]
    );
}

/// The fns of the `App` a handler block calls on its borrow (`app.<fn>(`, not `self.app.` or
/// `x.app.`), without the borrow itself and the outbox's check and drain.
fn logic_calls(block: &str) -> Vec<String> {
    let bytes = block.as_bytes();
    let mut calls = Vec::new();
    for (at, _) in block.match_indices("app.") {
        if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
            continue;
        }
        let rest = &block[at + "app.".len()..];
        let name: String = rest.chars().take_while(|&c| is_ident_char(c)).collect();
        if name.is_empty() || !rest[name.len()..].starts_with('(') {
            continue;
        }
        if !matches!(
            name.as_str(),
            "try_borrow_mut" | "assert_outbox_empty" | "drain"
        ) {
            calls.push(name);
        }
    }
    calls
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The entry fns of `files`: their body, whitespace aside, is one call into the logic, then the
/// drain, then (if any) the reply — `{ let reply = self.<fn>(..); self.drain(); reply }` or
/// `{ self.<fn>(..); self.drain(); }` (`on_main`, `secret_entry`, `surface_entry`, `dispatch`).
fn entry_fns(files: &[Src]) -> BTreeSet<String> {
    let mut entries = BTreeSet::new();
    for src in files {
        for (name, block) in fn_blocks(src) {
            let flat = block.split_whitespace().collect::<Vec<_>>().join(" ");
            let shaped = (flat.starts_with("{ let reply = self.")
                && flat.ends_with("); self.drain(); reply }"))
                || (flat.starts_with("{ self.") && flat.ends_with("); self.drain(); }"));
            if shaped && flat.matches(';').count() == 2 {
                entries.insert(name);
            }
        }
    }
    entries
}

/// S9 `every_handler_drains` (critique A-14, 2026-11-20 S4 P10b): every window handler of
/// yw-app (`impl Handler for`) checks that the outbox is empty when its message arrives
/// (`assert_outbox_empty`) and drains before it returns, and so does `main.rs`'s loop observer.
/// 2026-11-20 (S4 P10b review): every arm — each call a handler makes into the logic on its
/// borrow (`app.<fn>(`) is a call of an entry fn that drains itself ([`entry_fns`]: the call,
/// `self.drain();`, the reply). Before, a handler passed when it called any fn whose body
/// drained somewhere, so the main `Forward`'s secret arm (`on_secret`, which does not drain)
/// passed through its main arm's `on_main`; a mutation that removed `Forward`'s own drain after
/// the arms kept every test green. A drain after the calls may stay (a second, empty drain) but
/// covers no call. Finds at least the main and the approval windows' `Forward` and their three
/// entry calls (A-20).
#[test]
fn every_handler_drains() {
    let files: Vec<Src> = production_code()
        .into_iter()
        .filter(|src| in_app_or_wallet(&src.file))
        .collect();
    let entries = entry_fns(&files);
    for entry in ["on_main", "secret_entry", "surface_entry", "dispatch"] {
        assert!(
            entries.contains(entry),
            "{entry} is not an entry that drains"
        );
    }
    let mut handlers = 0;
    let mut entry_calls = BTreeSet::new();
    for src in &files {
        for block in handler_impls(src) {
            handlers += 1;
            assert!(
                block.contains(".assert_outbox_empty()"),
                "{}: a handler that does not check the outbox when a message arrives",
                src.file
            );
            let calls = logic_calls(block);
            assert!(
                !calls.is_empty(),
                "{}: a handler that calls no logic",
                src.file
            );
            for call in calls {
                assert!(
                    entries.contains(&call),
                    "{}: a handler calls `app.{call}(`, which is not an entry that drains itself",
                    src.file
                );
                entry_calls.insert(call);
            }
        }
    }
    assert!(handlers >= 2, "{handlers} handlers found");
    for entry in ["on_main", "secret_entry", "surface_entry"] {
        assert!(entry_calls.contains(entry), "no handler calls {entry}");
    }
    // The made-up handler of a lost drain fails (the secret arm before the P10b review).
    let lost = "fn on(&mut self) -> Reply { let Ok(mut app) = app.try_borrow_mut() else { return \
                Reply::Default; }; app.assert_outbox_empty(); let reply = match self.target { \
                Target::Main => app.on_main(window, msg), Target::Secret(serial) => \
                app.on_secret(serial, window, msg), }; app.drain(); reply }";
    assert_eq!(logic_calls(lost), ["on_main", "on_secret"]);
    assert!(
        !entries.contains("on_secret"),
        "on_secret drains nothing itself"
    );
    let main = src_of(&files, "yw-app/src/main.rs");
    let observer = main
        .code
        .find("observer.try_borrow_mut()")
        .expect("the loop observer");
    let rest = &main.code[observer..];
    let check = rest
        .find("state.assert_outbox_empty();")
        .expect("its check");
    let drain = rest.find("state.drain();").expect("its drain");
    assert!(check < drain, "the observer checks, then drains");
}

/// S10 (critique A-16, 2026-11-20 S4 P10b): the dApp answer, the RPC and the key jobs stay
/// direct sends, never effects — no `Effect` variant names one and the executor sends none — so
/// the outbox cannot reorder them against the logic. A grant check and the answer it guards stay
/// in one fn with no `emit` between them (spec/05 §4.5), and no `emit` comes before a broadcast
/// in its fn (the journal result and its `RpcJob::Broadcast`, spec/03 §4.3).
#[test]
fn answers_and_jobs_are_never_effects() {
    let files = production_code();
    let effect = src_of(&files, "yw-engine/src/effect.rs");
    let start = effect
        .code
        .find("pub enum Effect {")
        .expect("the Effect enum");
    let open = start + "pub enum Effect ".len();
    let variants = &effect.code[open..=close_of(effect.code.as_bytes(), open)];
    // Whole names (`AwaitKeyLock` is the lock's wait for the key worker, not a key job).
    for banned in [
        "Respond",
        "Reply",
        "Rpc",
        "RpcJob",
        "Key",
        "KeyJob",
        "Broadcast",
        "Sign",
    ] {
        assert!(
            !has_word(variants, banned),
            "an Effect variant names {banned}"
        );
    }
    let app = src_of(&files, "yw-app/src/app.rs");
    let approval = src_of(&files, "yw-app/src/app_approval.rs");
    let secret_arm = fn_bodies(app, "apply_secret_effect");
    let approval_arm = fn_bodies(approval, "apply_approval_effect");
    assert_eq!((secret_arm.len(), approval_arm.len()), (1, 1));
    let executor = [
        src_of(&files, "yw-app/src/app_effects.rs").code.as_str(),
        secret_arm[0],
        approval_arm[0],
    ];
    for code in executor {
        for banned in [".respond(", ".rpc(", ".key(", "rpc_tx", "key_queue"] {
            assert!(!code.contains(banned), "the executor sends {banned}");
        }
    }
    let mut guarded = 0;
    let mut broadcasts = 0;
    for src in &files {
        for (name, body) in fn_blocks(src) {
            if let (Some(check), Some(answer)) =
                (body.find("_grant_holds("), body.rfind(".respond("))
                && check < answer
            {
                guarded += 1;
                assert!(
                    !body[check..answer].contains("self.emit("),
                    "{}: fn {name} emits between its grant check and its answer",
                    src.file
                );
            }
            if let Some(at) = body.find("RpcJob::Broadcast") {
                broadcasts += 1;
                assert!(
                    !body[..at].contains("self.emit("),
                    "{}: fn {name} emits before its broadcast",
                    src.file
                );
            }
        }
    }
    assert!(guarded >= 2, "{guarded} grant-checked answers found");
    assert!(broadcasts >= 2, "{broadcasts} broadcasts found");
}

// ---- The wallet/shell split's source check (2026-11-21, S4 W2; plan §3.3–§3.4 D-4) ---------

/// The fns a wallet field may be changed through when called on it.
const MUTATING: [&str; 26] = [
    "as_mut",
    "clear",
    "clone_from",
    "drain",
    "entry",
    "extend",
    "get_mut",
    "get_or_insert",
    "get_or_insert_with",
    "insert",
    "iter_mut",
    "pop",
    "pop_back",
    "pop_front",
    "push",
    "push_back",
    "push_front",
    "remove",
    "replace",
    "retain",
    "set",
    "sort",
    "swap",
    "take",
    "take_if",
    "truncate",
];

/// The calls the executor makes into the wallet, each with its reason (2026-11-21, S4 W2): not
/// followed, and allowed only from the fn named. Nothing else of the executor writes wallet
/// state (2026-11-21, S4 W2 review: but the cells of `EXECUTOR_CELL_WRITES`; 2026-11-24, S5-5:
/// none since the render builders left `impl App`).
///
/// 2026-11-24 (spec/15 §11.4 S5-9): none. The clip-clear notices of `clear_secret_clip`
/// (`drop_clip_notice`, `notice`, `refresh`: spec/04 §4.8), the three lines here before, are the
/// wallet's `Cmd::SecretClip`, which `SecretEffect::ClearClip` answers with (and the main tick
/// sends); the executor writes no wallet state at all but its listed cell.
const EXECUTOR_WALLET_CALLS: [(&str, &str, &str); 0] = [];

/// The methods an executor fn that takes `&mut self` may call on a wallet field, each with why it
/// only reads (2026-11-21, S4 W2 review: before, the check matched a list of mutating names,
/// [`MUTATING`], so a `&mut self` method of a wallet part — `idle.input`, `wait.screen_changed`,
/// a flow method — went unseen). Any other method called on a wallet field there fails. In a
/// `&self` fn a call through a wallet field can write only through a cell ([`MUTATING`]'s
/// `set`/`replace`/`take`/`swap`; 2026-11-24, S5-5: no cell is the executor's any more).
const READ_ONLY_CALLS: [(&str, &str); 4] = [
    ("as_ref", "a shared view of an `Option`"),
    ("len", "a length"),
    ("now_ms", "the injected clock (`Clock::now_ms`, `&self`)"),
    (
        "wait_beyond",
        "`Effect::AwaitKeyLock`: the shell waits for the key worker's lock signal \
         (`LockSignal::wait_beyond`, `&self`, a `Mutex`/`Condvar` read)",
    ),
];

/// The wallet cells the screen builders write, each as (fn, the cell's receiver, reason). Every
/// `borrow_mut()`/`try_borrow_mut()` in a builder fn of yw-engine's `screen/build/`, on any
/// receiver (a local alias of a wallet field too), must be listed here, and every line here must
/// be found ([`the_screen_writes_no_wallet_state`]).
///
/// 2026-11-24 (spec/15 §11.4 S5-5, S5 plan §3 "Notes"): was `EXECUTOR_CELL_WRITES`, the wallet
/// cells the executor wrote (2026-11-21, S4 W2 review: the check followed only `&mut self` fns,
/// so these `&self` writes of the render builders went unseen and the docs called the clip
/// notices the only exception), because `render_main` reached the builders while they were
/// `impl App`. They are yw-engine's `impl Screen<'_>` now, a read-only view (`&Wallet`) the
/// executor reaches only as `Wallet::screen`'s one call; these two cells are the only state a
/// builder writes, and that is checked here, scoped to `screen/build/`, instead. 2026-11-24 (S5-5
/// review): the `&self` `impl Wallet` helpers the builders reach are scanned with no listed cell
/// ([`screen_scan`]), as the executor's descent scanned them before S5-5; at S5-5 itself they
/// were left unscanned (the executor's descent ends at `Wallet::screen`, and this check read the
/// builder files only).
const SCREEN_CELL_WRITES: [(&str, &str, &str); 2] = [
    (
        "sites_page",
        "browser.site_rows.keys",
        "S13's drawn row → grant map (`BrowserUi.site_rows.keys`), cleared and refilled while \
         the page is built; the disconnect presses (`SitesPress`, a `Row`) read it. There before \
         S4; since S5-5 a builder of the engine (render code in the engine writing a wallet cell), \
         no longer the executor's",
    ),
    (
        "wc_session_cards",
        "self.wc.rows",
        "the drawn `WalletConnect` session row → topic map (`WcUi.rows`), the same way: \
         refilled by the render, read by `WcPress::Disconnect`",
    ),
];

/// The wallet cells the executor writes, each as (fn, the cell's receiver, reason); every
/// `borrow_mut()`/`try_borrow_mut()` in a fn the executor reaches must be listed here, and every
/// line here must be found ([`the_executor_writes_no_wallet_state`]). 2026-11-24 (spec/15 §11.4
/// S5-6): one again — from S5-5 until S5-6 the executor wrote no cell (before S5-5 the two
/// drawn-row maps, now [`SCREEN_CELL_WRITES`]).
const EXECUTOR_CELL_WRITES: [(&str, &str, &str); 1] = [(
    "screen",
    "self.form_sync.built",
    "the plan of the screen model `Wallet::screen` built (its controls, each plain edit's limit \
     and model text; `form::FormPlan`), kept for the shell's answer `Cmd::Rendered`, which tells \
     the wallet that model was drawn: the engine keeps what the plain edits show without a \
     read-back (spec/15 §11.3; the answer, not this cell, changes the form state)",
)];

/// The executor fns [`the_executor_writes_no_wallet_state`] must reach (critique A-20). 2026-11-21
/// (S4 W2 review): `items` and the two fns of `EXECUTOR_CELL_WRITES`, the `&self` render
/// builders, which the check now follows too. 2026-11-24 (spec/15 §11.4 S5-1): without
/// `make_display_window` and `show_display`, which became the `DisplayHost` impl `WinDisplayHost`
/// (no `impl App` fn; it borrows shell fields only, checked in
/// [`the_display_secret_moves_only_in_the_composition`]). 2026-11-24 (S5-5): without
/// `sites_page` and `wc_session_cards` (engine builders now, [`the_screen_writes_no_wallet_state`])
/// and with `screen`, the wallet's `&self` entry `items` calls (`Wallet::screen`).
const EXECUTOR_TARGETS: [&str; 21] = [
    "items",
    "screen",
    "apply",
    "apply_approval_effect",
    "open_approval_window",
    "close_approval_shell",
    "apply_secret_effect",
    "open_input_window",
    "show_secret",
    "apply_form_op",
    "close_secret_window",
    "clear_secret_clip",
    "clear_secret_clip_at_exit",
    "open_folder",
    "render_main",
    "raise_main",
    "reveal_id",
    "screen_entered",
    "screen_leaving",
    "tab_top",
    "overlay_closed_in_place",
];

/// The wallet's fields: the names declared in `pub struct Wallet { … }` of `app.rs` (2026-11-23,
/// S4d E0b: of its wallet half `app/wallet.rs`; callers pass [`app_and_wallet`]).
fn wallet_fields(app: &Src) -> BTreeSet<String> {
    let start = app.code.find("pub struct Wallet {");
    assert!(start.is_some(), "pub struct Wallet found");
    let open = start.unwrap_or_default() + "pub struct Wallet ".len();
    let body = &app.code[open + 1..close_of(app.code.as_bytes(), open)];
    let mut fields = BTreeSet::new();
    for line in body.lines() {
        let line = line.trim();
        let line = line.strip_prefix("pub(crate) ").unwrap_or(line);
        // 2026-11-23 (S4d E0b): the private fields are `pub(super)` in `app::wallet`.
        let line = line.strip_prefix("pub(super) ").unwrap_or(line);
        // 2026-11-23 (S4d E1): what the shell reads is `pub` in yw-engine.
        let line = line.strip_prefix("pub ").unwrap_or(line);
        if let Some((name, _)) = line.split_once(':')
            && !name.is_empty()
            && name.bytes().all(is_ident)
        {
            fields.insert(name.to_owned());
        }
    }
    fields
}

/// `body` with its whitespace folded, none around a `.` (a chain over several lines reads as
/// one), and `self.wallet.` as `self.`.
fn normalized(body: &str) -> String {
    body.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" .", ".")
        .replace(". ", ".")
        .replace("self.wallet.", "self.")
}

/// What in `body` writes a wallet field (one of `fields`), as the `self.` chain found: an
/// assignment to the field or to a part of it, a `&mut` borrow of it, or a call of one of
/// [`MUTATING`] on it (through `self.` or `self.wallet.`).
fn wallet_writes(body: &str, fields: &BTreeSet<String>) -> Vec<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for (at, _) in text.match_indices("self.") {
        if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
            continue;
        }
        let mut end = at + "self".len();
        let mut segments = Vec::new();
        while bytes.get(end) == Some(&b'.') {
            let start = end + 1;
            let mut stop = start;
            while stop < bytes.len() && is_ident(bytes[stop]) {
                stop += 1;
            }
            if stop == start {
                break;
            }
            segments.push(&text[start..stop]);
            end = stop;
        }
        if !segments
            .first()
            .is_some_and(|field| fields.contains(*field))
        {
            continue;
        }
        let rest = text[end..].trim_start();
        let assigns = (rest.starts_with('=') && !rest.starts_with("==") && !rest.starts_with("=>"))
            || ["+=", "-=", "*=", "/=", "|=", "&=", "^="]
                .iter()
                .any(|op| rest.starts_with(op));
        let mutating = rest.starts_with('(')
            && segments.len() > 1
            && segments.last().is_some_and(|name| MUTATING.contains(name));
        if text[..at].trim_end().ends_with("&mut") || assigns || mutating {
            found.push(text[at..end].to_owned());
        }
    }
    found
}

/// The method calls in `body` on a wallet field (one of `fields`), as (the `self.` chain, the
/// method): `self.evm.queue.len(` is (`self.evm.queue`, `len`) (2026-11-21, S4 W2 review).
fn wallet_calls(body: &str, fields: &BTreeSet<String>) -> Vec<(String, String)> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for (at, _) in text.match_indices("self.") {
        if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
            continue;
        }
        let mut end = at + "self".len();
        let mut chain_end = end;
        let mut segments = Vec::new();
        while bytes.get(end) == Some(&b'.') {
            let start = end + 1;
            let mut stop = start;
            while stop < bytes.len() && is_ident(bytes[stop]) {
                stop += 1;
            }
            if stop == start {
                break;
            }
            segments.push(&text[start..stop]);
            chain_end = end;
            end = stop;
        }
        if segments.len() > 1
            && fields.contains(segments[0])
            && text[end..].trim_start().starts_with('(')
            && let Some(method) = segments.last()
        {
            found.push((text[at..chain_end].to_owned(), (*method).to_owned()));
        }
    }
    found
}

/// Where `body` takes the whole wallet (2026-11-21, S4 W2 review): `self.wallet` itself (a `&mut`
/// alias, or passed whole), a `Self { … }`/`App { … }` pattern that names `wallet`, `&mut *self`
/// or `deref_mut(`. Each hands out the wallet beyond what [`wallet_writes`] reads.
fn whole_wallet(body: &str) -> Vec<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for (at, _) in text.match_indices("self.wallet") {
        let end = at + "self.wallet".len();
        if (at == 0 || !(is_ident(bytes[at - 1]) || bytes[at - 1] == b'.'))
            && bytes.get(end).is_none_or(|&b| !is_ident(b) && b != b'.')
        {
            found.push("self.wallet".to_owned());
        }
    }
    for pattern in ["Self {", "App {"] {
        for (at, _) in text.match_indices(pattern) {
            if at > 0 && is_ident(bytes[at - 1]) {
                continue;
            }
            let open = at + pattern.len() - 1;
            let close = close_of(bytes, open);
            if has_word(&text[open..close], "wallet") {
                found.push(format!("{pattern} wallet"));
            }
        }
    }
    for pattern in ["&mut *self", "&mut **self", "deref_mut("] {
        found.extend(text.match_indices(pattern).map(|(_, hit)| hit.to_owned()));
    }
    found
}

/// The receivers of the `borrow_mut()`/`try_borrow_mut()` calls in `body`, as written
/// (2026-11-21, S4 W2 review): `browser.site_rows.keys` for `browser.site_rows.keys.borrow_mut()`.
fn cell_writes(body: &str) -> Vec<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for call in [".borrow_mut(", ".try_borrow_mut("] {
        for (at, _) in text.match_indices(call) {
            let mut start = at;
            while start > 0 && (is_ident(bytes[start - 1]) || bytes[start - 1] == b'.') {
                start -= 1;
            }
            found.push(text[start..at].to_owned());
        }
    }
    found
}

/// What the executor fn `name` (its `body`, whether it takes `&mut self`) does to the wallet
/// against the rules of [`the_executor_writes_no_wallet_state`]: the findings, and how many of
/// the listed cell writes `cells` it makes (2026-11-21, S4 W2 review). 2026-11-24 (S5-5): the
/// list is a parameter — none for the executor, [`SCREEN_CELL_WRITES`] for the screen builders
/// ([`the_screen_writes_no_wallet_state`]); before, `EXECUTOR_CELL_WRITES` for both.
fn executor_findings(
    name: &str,
    body: &str,
    takes_mut: bool,
    fields: &BTreeSet<String>,
    cells: &[(&str, &str, &str)],
) -> (Vec<String>, usize) {
    let mut findings: Vec<String> = wallet_writes(body, fields)
        .into_iter()
        .map(|chain| format!("writes {chain}"))
        .collect();
    findings.extend(
        whole_wallet(body)
            .into_iter()
            .map(|whole| format!("takes {whole}")),
    );
    if takes_mut {
        for (chain, method) in wallet_calls(body, fields) {
            if !READ_ONLY_CALLS.iter().any(|&(known, _)| known == method) {
                findings.push(format!("calls {chain}.{method}"));
            }
        }
    }
    let mut listed = 0;
    for receiver in cell_writes(body) {
        if cells
            .iter()
            .any(|&(from, cell, _)| from == name && cell == receiver)
        {
            listed += 1;
        } else {
            findings.push(format!("borrows {receiver} mutably"));
        }
    }
    (findings, listed)
}

/// The fns of `impl App` blocks in `files` (the type named plain or by path), by name: each
/// body with whether it takes `&mut self`.
fn app_fns(files: &[Src]) -> BTreeMap<String, Vec<(String, String, bool)>> {
    impl_fns(files, "App")
}

/// The fns of the `impl <ty>` blocks in `files` (`App` or `Wallet`, named plain or by its
/// `crate::app::` path), by name: each body with whether it takes `&mut self` (2026-11-21, S4
/// W3: was `app_fns` alone).
fn impl_fns(files: &[Src], ty: &str) -> BTreeMap<String, Vec<(String, String, bool)>> {
    let plain = format!("impl {ty}");
    let pathed = format!("impl crate::app::{ty}");
    let mut fns: BTreeMap<String, Vec<(String, String, bool)>> = BTreeMap::new();
    for src in files {
        let impls: Vec<(usize, usize)> = src
            .blocks
            .iter()
            .filter(|block| {
                let block_head = head(&src.code, block.open)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                block_head == plain || block_head == pathed
            })
            .map(|block| (block.open, block.close))
            .collect();
        for block in &src.blocks {
            if !impls
                .iter()
                .any(|&(open, close)| open < block.open && block.close < close)
            {
                continue;
            }
            let fn_head = head(&src.code, block.open);
            let Some((_, after)) = fn_head.rsplit_once("fn ") else {
                continue;
            };
            if !has_word(fn_head, "fn") {
                continue;
            }
            let name: String = after
                .trim_start()
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                .collect();
            let takes_mut = fn_head
                .split_whitespace()
                .collect::<String>()
                .contains("&mutself");
            fns.entry(name).or_default().push((
                src.file.clone(),
                src.code[block.open..=block.close].to_owned(),
                takes_mut,
            ));
        }
    }
    fns
}

/// The names of the `App` fns `body` calls on `self` (`self.<fn>(`, through `self.wallet.` too).
fn self_calls(body: &str) -> BTreeSet<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut calls = BTreeSet::new();
    for (at, _) in text.match_indices("self.") {
        if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
            continue;
        }
        let start = at + "self.".len();
        let mut stop = start;
        while stop < bytes.len() && is_ident(bytes[stop]) {
            stop += 1;
        }
        if stop > start && text[stop..].trim_start().starts_with('(') {
            calls.insert(text[start..stop].to_owned());
        }
    }
    calls
}

/// The names of the `App` fns `body` calls (2026-11-21, S4 W7 review): `self.<fn>(` (through
/// `self.wallet.` too, as [`self_calls`]), `Self::<fn>(`, `App::<fn>(` and a closure's or
/// `Forward`'s `app.<fn>(` (through `app.wallet.` too) — the receivers [`calls`] counts
/// ([`DOT_RECEIVERS`], [`PATH_RECEIVERS`]). [`shell_closure`] and [`shell_reach`] follow these;
/// before, they followed `self.<fn>(` only ([`self_calls`]), so a wallet fn that called a shell
/// fn as `Self::drain(self)`, `App::drain(self)` or `run(|app| app.drain())` passed
/// [`wallet_fns_name_no_shell`]. A name another type's path or receiver calls
/// (`Other::drain(`, `self.app.drain(`, `my_app.drain(`) is not counted. 2026-11-22 (S4 W9
/// review): also a call on a name `body` types as an `App` ([`typed_app_names`]: a closure's
/// `|x: &mut Self| x.drain()`, through `x.wallet.` too); before, a closure's parameter counted
/// only when it was named `app`, so that probe in a W9 fn passed.
fn app_calls(body: &str) -> BTreeSet<String> {
    let mut text = normalized(body).replace("app.wallet.", "app.");
    let typed = typed_app_names(&text);
    for name in &typed {
        text = text.replace(&format!("{name}.wallet."), &format!("{name}."));
    }
    let bytes = text.as_bytes();
    let mut calls = BTreeSet::new();
    let receivers = ["self.", "app.", "Self::", "App::"]
        .into_iter()
        .map(str::to_owned)
        .chain(typed.iter().map(|name| format!("{name}.")));
    for receiver in receivers {
        let receiver = receiver.as_str();
        for (at, _) in text.match_indices(receiver) {
            if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
                continue;
            }
            let start = at + receiver.len();
            let mut stop = start;
            while stop < bytes.len() && is_ident(bytes[stop]) {
                stop += 1;
            }
            if stop > start && text[stop..].trim_start().starts_with('(') {
                calls.insert(text[start..stop].to_owned());
            }
        }
    }
    calls
}

/// The names `text` (a normalized body) binds with an `App` type (2026-11-22, S4 W9 review):
/// `<name>: &Self`, `&mut Self`, `&App` or `&mut App` (also with a lifetime or a path to `App`),
/// as a closure's parameter or a typed `let`. [`app_calls`] counts calls on them. A name bound
/// with no type (`|me| me.drain()`, `let me = &mut *self;`) is not found: it stays unchecked
/// until W14c ([`wallet_fns_name_no_shell`]).
fn typed_app_names(text: &str) -> BTreeSet<String> {
    let bytes = text.as_bytes();
    let mut names = BTreeSet::new();
    for (at, _) in text.match_indices(':') {
        if bytes.get(at + 1) == Some(&b':') || (at > 0 && bytes[at - 1] == b':') {
            continue;
        }
        let Some(mut rest) = text[at + 1..].trim_start().strip_prefix('&') else {
            continue;
        };
        rest = rest.trim_start();
        if let Some(lifetime) = rest.strip_prefix('\'') {
            rest = lifetime.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
            rest = rest.trim_start();
        }
        if let Some(after_mut) = rest.strip_prefix("mut ") {
            rest = after_mut.trim_start();
        }
        let path_len = rest
            .bytes()
            .take_while(|&b| is_ident(b) || b == b':')
            .count();
        let last = rest[..path_len].rsplit("::").next().unwrap_or_default();
        if last != "Self" && last != "App" {
            continue;
        }
        let before = text[..at].trim_end();
        let name_len = before.bytes().rev().take_while(|&b| is_ident(b)).count();
        let name = &before[before.len() - name_len..];
        if !name.is_empty() && name != "self" && name != "app" {
            names.insert(name.to_owned());
        }
    }
    names
}

/// D-4 `the_executor_writes_no_wallet_state` (2026-11-21, S4 W2; plan §3.3–§3.4 D-4, preflight
/// §3 W2, spec/04 §1.3): `App` is the wallet ([`wallet_fields`]: `pub struct Wallet`) plus the
/// shell's fields, and the effect executor — `App::apply` and every fn of `impl App` it reaches
/// through `self.` calls, plus the display window's shell halves `make_display_window` and
/// `show_display` (2026-11-24, S5-1: gone; their bodies are the `DisplayHost` impl
/// `WinDisplayHost`, which borrows shell fields only) — writes no wallet field
/// ([`wallet_writes`]), takes no whole wallet
/// ([`whole_wallet`]), calls only [`READ_ONLY_CALLS`] on a wallet field where it takes
/// `&mut self` ([`wallet_calls`]), borrows no cell mutably ([`cell_writes`]; 2026-11-24, S5-5:
/// before, but `EXECUTOR_CELL_WRITES`, now [`SCREEN_CELL_WRITES`] of the engine's builders)
/// and calls into the wallet's `impl App` fns only as [`EXECUTOR_WALLET_CALLS`] lists. So the
/// executor's wallet writes are the clip notices of `clear_secret_clip`, listed with its reason
/// (2026-11-24, S5-5: and, until then, the two drawn-row maps the `impl App` render builders
/// refilled; 2026-11-24, S5-9: none — the notices are the answer `Cmd::SecretClip`). 2026-11-21 (S4 W2 review): before, only `&mut self` fns were followed (the render
/// builders `render_main` reaches were taken to change nothing, and those two cell writes went
/// unseen), and only [`MUTATING`] calls, assignments and `&mut` borrows through `self.` counted
/// (a `&mut self.wallet` alias, a `Self { wallet: … }` pattern or `self.idle.input(..)` passed).
/// What the scanners still miss: a write inside a method of a wallet part's own type (only
/// `impl App` fns are followed) and a cell written through a method other than
/// `borrow_mut`/`try_borrow_mut`/[`MUTATING`]. The plan's `Shell::apply(effect, &Wallet)`
/// cannot be typed while the render builders are `impl App` (D-21, until S5), so this check
/// stands in for it. The one value that moves from the wallet into the shell, a display window's
/// secret, is the composition's: only `display_window_handoff` (called by
/// `open_display_composed`, which only `App::drain` calls) takes or drops it, and the executor
/// reaches none of the three (2026-11-24, S5-1: the composition `open_display_composed` hands
/// the open to the wallet's `open_display_window`, which alone takes or drops it; the executor
/// reaches neither). The scanners are tried on made-up code
/// ([`wallet_writes_and_self_calls_on_made_up_code`]: they can fail) and the
/// check finds its targets (it cannot pass on nothing, critique A-20). 2026-11-22 (S4c
/// W14c-2): the wallet's fns are `impl Wallet` now, so a wallet fn the executor calls is found
/// there: one that takes `&mut self` fails unless [`EXECUTOR_WALLET_CALLS`] lists the call (the
/// list is checked first; before, it only stopped the descent), and a `&self` one (the render
/// helpers that flipped with the wallet fns) is followed and scanned like an `impl App` fn.
/// 2026-11-24 (S5-5 review): since S5-5 the descent ends at `Wallet::screen` (its body calls the
/// engine's builders, no `self.` fn), so the render helpers are no longer reached here; they are
/// followed from the builders and scanned the same way by [`the_screen_writes_no_wallet_state`]
/// ([`screen_scan`]). 2026-11-24 (spec/15 §11.4 S5-6): `Wallet::screen` keeps the plan of the
/// model it built in one cell, listed in [`EXECUTOR_CELL_WRITES`] with its reason (the shell's
/// answer `Cmd::Rendered`, not the cell, changes the form state); before S5-6 no cell here.
#[test]
fn the_executor_writes_no_wallet_state() {
    let files: Vec<Src> = production_code()
        .into_iter()
        .filter(|src| in_app_or_wallet(&src.file))
        .collect();
    let app = &app_and_wallet(&files);
    let fields = wallet_fields(app);
    for field in [
        "mode",
        "evm",
        "form",
        "secret_session",
        "banners",
        "settings",
    ] {
        assert!(fields.contains(field), "wallet field {field} found");
    }
    // 2026-11-21 (S4 W3, plan §3.4): the outbox is the wallet's (before, the shell's).
    assert!(fields.contains("outbox"), "wallet field outbox found");
    for shell in ["controls", "main", "approval_win", "secret", "launcher"] {
        assert!(!fields.contains(shell), "{shell} is the shell's");
    }
    let fns = app_fns(&files);
    // 2026-11-21 (S4 W3): the wallet's own fns (`impl Wallet`: `emit`, `next_effect`, …) that take
    // `&mut self` are never called by the executor (`main_hidden` and other `&self` reads may be).
    let wallet_fns = impl_fns(&files, "Wallet");
    for name in ["emit", "next_effect", "main_hidden"] {
        assert!(
            wallet_fns.contains_key(name),
            "fn {name} of impl Wallet found"
        );
    }
    let wallet_writers: BTreeSet<String> = wallet_fns
        .iter()
        .filter(|(_, bodies)| bodies.iter().any(|(_, _, takes_mut)| *takes_mut))
        .map(|(name, _)| name.clone())
        .collect();
    assert!(wallet_writers.contains("emit") && !wallet_writers.contains("main_hidden"));
    let mut reached = BTreeSet::new();
    let mut cells = 0;
    // 2026-11-24 (S5-1): `make_display_window` and `show_display` went (they are the
    // `DisplayHost` impl `WinDisplayHost` now, which borrows no wallet field).
    let mut todo = vec!["apply".to_owned()];
    while let Some(name) = todo.pop() {
        if !reached.insert(name.clone()) {
            continue;
        }
        // 2026-11-22 (S4c W14c-2): a wallet fn the executor reaches is `impl Wallet` now; the
        // `&self` ones (the render helpers that flipped with the wallet fns) are followed like
        // the `impl App` ones, the `&mut self` ones are refused but the listed calls.
        let bodies = fns.get(&name).or_else(|| wallet_fns.get(&name));
        assert!(
            bodies.is_some(),
            "fn {name} of impl App or impl Wallet found"
        );
        for (file, body, takes_mut) in bodies.into_iter().flatten() {
            // 2026-11-24 (S5-5): no cell write is the executor's any more (the render builders
            // that refilled the two drawn-row maps are the engine's, `SCREEN_CELL_WRITES`).
            // 2026-11-24 (S5-6): but the plan `Wallet::screen` keeps, `EXECUTOR_CELL_WRITES`.
            let (findings, listed) =
                executor_findings(&name, body, *takes_mut, &fields, &EXECUTOR_CELL_WRITES);
            assert!(
                findings.is_empty(),
                "{file}: the executor's fn {name} changes wallet state: {findings:?}"
            );
            cells += listed;
            // 2026-11-21 (S4 W2 review): every `impl App` fn called, `&self` ones too (before,
            // only `&mut self` ones, so the render builders' cell writes went unseen).
            for call in self_calls(body) {
                if EXECUTOR_WALLET_CALLS
                    .iter()
                    .any(|&(from, to, _)| from == name && to == call)
                {
                    continue;
                }
                assert!(
                    !wallet_writers.contains(&call),
                    "{file}: the executor's fn {name} calls the wallet's fn {call}"
                );
                if fns.contains_key(&call) || wallet_fns.contains_key(&call) {
                    todo.push(call);
                }
            }
        }
    }
    assert_eq!(
        cells,
        EXECUTOR_CELL_WRITES.len(),
        "the executor writes only the listed wallet cells, each found once"
    );
    for composition in [
        "open_display_composed",
        "open_display_window",
        "take_display_secret",
        "drop_display_secret",
        "on_cmd",
        "emit",
    ] {
        assert!(
            !reached.contains(composition),
            "the executor reaches {composition}"
        );
    }
    for target in EXECUTOR_TARGETS {
        assert!(
            reached.contains(target),
            "the executor's fn {target} reached"
        );
    }
    the_display_secret_moves_only_in_the_composition(&files);
}

/// `the_screen_writes_no_wallet_state` (2026-11-24, spec/15 §11.2–§11.3, §11.4 S5-5; S5 plan §3
/// "Notes", §6 S5-5 Sec): the screen builders are yw-engine's `impl Screen<'_>` fns and the free
/// fns of `screen/build/` (all but `mod.rs`, which defines the view), and a `Screen` holds the
/// wallet as `&Wallet`, so the compiler refuses a write of a wallet field there. What it allows is
/// a write through a cell: every fn of those files (of another type's impl, its cell writes only)
/// is scanned as the executor's are
/// ([`executor_findings`] with [`SCREEN_CELL_WRITES`]; a `&self` fn: no assignment, `&mut` or
/// [`MUTATING`] call through a wallet field, no whole wallet, every `borrow_mut`/
/// `try_borrow_mut` listed), each listed cell write is found once, and no builder file names a
/// lock or an atomic write (`Mutex`, `RwLock`, `.lock(`, `.store(`, `fetch_`), which would be a
/// way to write shared state. Before S5-5 the builders were `impl App` and the executor's check
/// followed them from `render_main` (with the two cells listed in its `EXECUTOR_CELL_WRITES`).
///
/// 2026-11-24 (S5-5 review): the check follows the builders into the wallet ([`screen_scan`]), as
/// the executor's did before S5-5 (from `render_main` into the `&self` `impl Wallet` helpers the
/// builders called): every `impl Wallet` fn a builder calls (`self.<fn>(` through the view's
/// `Deref`, `Wallet::<fn>(`), and every one those call, transitively, must take `&self` and is
/// scanned with no listed cell (a cell write in a helper fails), and no builder or helper uses
/// one of the wallet's [`SHARED_HANDLES`] but by a [`HANDLE_READS`] call. Before this review the
/// check read the `screen/build/` files only, so a `borrow_mut` of a wallet cell in a render
/// helper (`hc_visible`) or a `self.lock_signal.signal()` in a builder passed both this check and
/// the executor's (whose descent ends at `Wallet::screen` since S5-5). What the scanners still
/// miss: a write inside a method of a wallet part's own type, a trait method of the wallet, a
/// free fn of a wallet module given a part of it, and a handle reached through a binding
/// (`let w: &Wallet = self; w.lock_signal.signal()`).
#[test]
fn the_screen_writes_no_wallet_state() {
    let files = production_code();
    let fields = wallet_fields(&app_and_wallet(&files));
    assert!(fields.contains("browser") && fields.contains("wc"));
    for handle in SHARED_HANDLES {
        assert!(fields.contains(handle), "wallet field {handle} found");
    }
    let build: Vec<&Src> = files
        .iter()
        .filter(|src| is_render_file(&src.file))
        .collect();
    assert!(build.len() >= 26, "{} builder files found", build.len());
    let wallet_fns = impl_fns(&files, "Wallet");
    let scan = screen_scan(&build, &wallet_fns, &fields);
    assert!(scan.fns > 200, "{} builder fns scanned", scan.fns);
    assert!(
        scan.findings.is_empty(),
        "a screen builder writes wallet state: {:#?}",
        scan.findings
    );
    assert_eq!(
        scan.cells,
        SCREEN_CELL_WRITES.len(),
        "every listed cell write found once"
    );
    // The descent reaches the render helpers (critique A-20: it cannot pass on nothing).
    assert!(
        scan.helpers.len() >= 100,
        "{} wallet helpers reached",
        scan.helpers.len()
    );
    for helper in ["hc_visible", "sol_assets", "btc_visible_rows", "card_name"] {
        assert!(
            scan.helpers.contains(helper),
            "the wallet helper {helper} reached"
        );
    }
}

/// The wallet's shared handles (2026-11-24, S5-5 review): `Arc`s of synchronized state whose
/// methods change it through `&self` (`LockSignal::signal`, `KeyQueue`, `EventQueue::push`), so a
/// `&self` fn could write through them. A screen builder or a wallet helper it reaches uses one
/// only as a [`HANDLE_READS`] call on it (`self.<handle>.<read>(`); any other use — another
/// method, a borrow, `as_ref`, a clone, the handle passed — fails ([`handle_uses`]).
const SHARED_HANDLES: [&str; 4] = ["clock", "events", "key_queue", "lock_signal"];

/// The calls a screen builder or a wallet helper it reaches may make on one of
/// [`SHARED_HANDLES`], each as (handle, method, why it only reads) (2026-11-24, S5-5 review).
const HANDLE_READS: [(&str, &str, &str); 2] = [
    (
        "clock",
        "now_unix_ms",
        "the injected clock's wall time (`Clock::now_unix_ms`, `&self`, a read)",
    ),
    (
        "clock",
        "now_ms",
        "the injected clock's monotonic time (`Clock::now_ms`, `&self`, a read)",
    ),
];

/// Each use of one of [`SHARED_HANDLES`] in `body` (through `self.` or `self.wallet.`), as
/// (handle, the method called on it at once, or "" when it is not called at once) (2026-11-24,
/// S5-5 review).
fn handle_uses(body: &str) -> Vec<(String, String)> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for handle in SHARED_HANDLES {
        let needle = format!("self.{handle}");
        for (at, _) in text.match_indices(&needle) {
            let end = at + needle.len();
            if (at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.'))
                || bytes.get(end).is_some_and(|&b| is_ident(b))
            {
                continue;
            }
            let mut method = String::new();
            if bytes.get(end) == Some(&b'.') {
                let start = end + 1;
                let mut stop = start;
                while stop < bytes.len() && is_ident(bytes[stop]) {
                    stop += 1;
                }
                if text[stop..].trim_start().starts_with('(') {
                    method = text[start..stop].to_owned();
                }
            }
            found.push((handle.to_owned(), method));
        }
    }
    found
}

/// The findings of [`handle_uses`] in `body`: each use that is not a [`HANDLE_READS`] call.
fn handle_findings(body: &str) -> Vec<String> {
    handle_uses(body)
        .into_iter()
        .filter(|(handle, method)| {
            !HANDLE_READS
                .iter()
                .any(|&(known, read, _)| known == handle && read == method)
        })
        .map(|(handle, method)| {
            if method.is_empty() {
                format!("uses self.{handle}")
            } else {
                format!("calls self.{handle}.{method}")
            }
        })
        .collect()
}

/// The names `body` calls as `<prefix><fn>(` (`Wallet::`, `Self::`), the prefix not part of a
/// longer path segment (2026-11-24, S5-5 review).
fn path_calls(body: &str, prefix: &str) -> BTreeSet<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut calls = BTreeSet::new();
    for (at, _) in text.match_indices(prefix) {
        if at > 0 && is_ident(bytes[at - 1]) {
            continue;
        }
        let start = at + prefix.len();
        let mut stop = start;
        while stop < bytes.len() && is_ident(bytes[stop]) {
            stop += 1;
        }
        if stop > start && text[stop..].trim_start().starts_with('(') {
            calls.insert(text[start..stop].to_owned());
        }
    }
    calls
}

/// A lock or an atomic write `code` names (`Mutex`, `RwLock`, `Atomic…`, `.lock(`, `.store(`,
/// `.fetch_…`): a way to write shared state through `&self`.
fn shared_writes(code: &str) -> Vec<String> {
    let mut found = Vec::new();
    for word in ["Mutex", "RwLock", "Atomic"] {
        if has_word(code, word) || code.contains(&format!("{word}<")) {
            found.push(format!("names {word}"));
        }
    }
    let flat = code.split_whitespace().collect::<String>();
    for call in [".lock(", ".store(", ".fetch_"] {
        if flat.contains(call) {
            found.push(format!("calls {call}"));
        }
    }
    found
}

/// What [`screen_scan`] found: the findings, how many fns of the builder files it scanned, how
/// many listed cell writes it found and the wallet helpers it reached.
struct ScreenScan {
    findings: Vec<String>,
    fns: usize,
    cells: usize,
    helpers: BTreeSet<String>,
}

/// The rules of [`the_screen_writes_no_wallet_state`] over the `screen/build/` files `build`
/// (`mod.rs`, which defines the view, gives its fn names only) and the `impl Wallet` fns
/// `wallet_fns` ([`impl_fns`]), against the wallet's `fields` (2026-11-24, S5-5 review: was the
/// test's body, which read the builder files only).
fn screen_scan(
    build: &[&Src],
    wallet_fns: &BTreeMap<String, Vec<(String, String, bool)>>,
    fields: &BTreeSet<String>,
) -> ScreenScan {
    let screen_fns = screen_fn_names(build);
    let mut scan = ScreenScan {
        findings: Vec::new(),
        fns: 0,
        cells: 0,
        helpers: BTreeSet::new(),
    };
    let mut todo: Vec<String> = Vec::new();
    for src in build
        .iter()
        .filter(|src| !src.file.ends_with("/build/mod.rs"))
    {
        scan.findings.extend(
            shared_writes(&src.code)
                .into_iter()
                .map(|finding| format!("{}: {finding}", src.file)),
        );
        for block in &src.blocks {
            let fn_head = head(&src.code, block.open);
            if !has_word(fn_head, "fn") {
                continue;
            }
            // The outermost fn only (a closure's or a nested fn's body is in it), and whether
            // its `self` is a `Screen` (a fn of another type's impl, the S13 page's `Page`, has a
            // `self` of its own: only its cell writes count).
            let mut parent = block.parent;
            let mut nested = false;
            let mut on_screen = false;
            while let Some(outer) = parent {
                let outer_head = head(&src.code, src.blocks[outer].open);
                if has_word(outer_head, "fn") {
                    nested = true;
                    break;
                }
                if has_word(outer_head, "impl") {
                    on_screen = outer_head
                        .split_whitespace()
                        .collect::<String>()
                        .ends_with("Screen<'_>");
                }
                parent = src.blocks[outer].parent;
            }
            if nested {
                continue;
            }
            let Some((_, after)) = fn_head.rsplit_once("fn ") else {
                continue;
            };
            let name: String = after
                .trim_start()
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                .collect();
            let body = &src.code[block.open..=block.close];
            let none = BTreeSet::new();
            let (mut found, listed) = executor_findings(
                &name,
                body,
                false,
                if on_screen { fields } else { &none },
                &SCREEN_CELL_WRITES,
            );
            let mut calls = path_calls(body, "Wallet::");
            if on_screen {
                found.extend(handle_findings(body));
                calls.extend(
                    self_calls(body)
                        .into_iter()
                        .filter(|call| !screen_fns.contains(call)),
                );
            }
            todo.extend(
                calls
                    .into_iter()
                    .filter(|call| wallet_fns.contains_key(call)),
            );
            scan.findings.extend(
                found
                    .into_iter()
                    .map(|finding| format!("{}: {name} {finding}", src.file)),
            );
            scan.cells += listed;
            scan.fns += 1;
        }
    }
    scan_wallet_helpers(todo, wallet_fns, fields, &mut scan);
    scan
}

/// The names of the view's own fns in `build` (the fns of an `impl … Screen<…>` block):
/// `self.<fn>(` on a `Screen` calls one of these before the wallet's.
fn screen_fn_names(build: &[&Src]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for src in build {
        for block in &src.blocks {
            let impl_head = head(&src.code, block.open)
                .split_whitespace()
                .collect::<String>();
            if !impl_head.starts_with("impl") || !impl_head.contains("Screen<") {
                continue;
            }
            for inner in &src.blocks {
                if inner
                    .parent
                    .is_none_or(|parent| src.blocks[parent].open != block.open)
                {
                    continue;
                }
                let fn_head = head(&src.code, inner.open);
                if let Some((_, after)) = fn_head.rsplit_once("fn ")
                    && has_word(fn_head, "fn")
                {
                    names.insert(
                        after
                            .trim_start()
                            .chars()
                            .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                            .collect::<String>(),
                    );
                }
            }
        }
    }
    names
}

/// [`screen_scan`]'s descent into the wallet from the `impl Wallet` fns `todo` the builders
/// call, transitively: every helper reached takes `&self`, writes no wallet field and no cell
/// (none listed), uses a shared handle only to read and names no lock or atomic write.
fn scan_wallet_helpers(
    mut todo: Vec<String>,
    wallet_fns: &BTreeMap<String, Vec<(String, String, bool)>>,
    fields: &BTreeSet<String>,
    scan: &mut ScreenScan,
) {
    while let Some(name) = todo.pop() {
        if !scan.helpers.insert(name.clone()) {
            continue;
        }
        for (file, body, takes_mut) in wallet_fns.get(&name).into_iter().flatten() {
            if *takes_mut {
                scan.findings.push(format!(
                    "{file}: reaches the wallet's `&mut self` fn {name}"
                ));
                continue;
            }
            let (mut found, _) = executor_findings(&name, body, false, fields, &[]);
            found.extend(handle_findings(body));
            found.extend(shared_writes(body));
            scan.findings.extend(
                found
                    .into_iter()
                    .map(|finding| format!("{file}: the wallet helper {name} {finding}")),
            );
            let mut calls = self_calls(body);
            calls.extend(path_calls(body, "Self::"));
            calls.extend(path_calls(body, "Wallet::"));
            todo.extend(
                calls
                    .into_iter()
                    .filter(|call| wallet_fns.contains_key(call)),
            );
        }
    }
}

/// spec/15 §11.4 S5-5 (2026-11-24; S5 plan critic C15): yw-app's test builds compile yw-engine
/// without `cfg(test)`, so a `#[cfg(test)]` item of the screen builders' code would be left out of
/// every census and tour run silently. In yw-engine's `screen/` (the model, the facts, the
/// builders) every `#[cfg(test)]` stands on a `mod`: the test modules only (the test seams of the
/// Windows facts stay yw-app's, `screen_facts.rs`).
#[test]
fn the_screen_module_has_no_test_only_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../yw-engine/src/screen");
    let mut stack = vec![root];
    let mut files = 0_usize;
    let mut test_mods = 0_usize;
    let mut findings = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            files += 1;
            let code = code_only(&std::fs::read_to_string(&path).unwrap());
            for (at, _) in code.match_indices("#[cfg") {
                let close = code[at..].find(']').map_or(code.len(), |n| at + n);
                if !has_word(&code[at..close], "test") {
                    continue;
                }
                // Skip the attribute and any attributes after it.
                let mut after = code[(close + 1).min(code.len())..].trim_start();
                while let Some(rest) = after.strip_prefix("#[") {
                    after = rest[rest.find(']').map_or(rest.len(), |n| n + 1)..].trim_start();
                }
                if starts_with_word(after, "mod") {
                    test_mods += 1;
                } else {
                    findings.push(format!(
                        "{}: {} {}",
                        path.display(),
                        &code[at..=close.min(code.len() - 1)],
                        after.chars().take(40).collect::<String>()
                    ));
                }
            }
        }
    }
    assert!(files >= 30, "{files} screen files read");
    assert!(test_mods >= 5, "{test_mods} test modules found");
    assert!(findings.is_empty(), "{findings:#?}");
}

/// The scanners of [`the_executor_writes_no_wallet_state`] on made-up code: they can fail.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one made-up body per scanner rule; 2026-11-24 (S5-5) the cell list became a parameter"
)]
fn wallet_writes_and_self_calls_on_made_up_code() {
    let made_up: BTreeSet<String> = ["form", "evm", "banners"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        wallet_writes(
            "{ self.form.set(a, b); let n = self.evm.queue.len(); \
             self.wallet.banners.push(n); if self.form == x {} let m = &mut self.evm; \
             self.controls.set(1); self.evm.next_shown += 1; self.scroll = 0; \
             self.banners.retain(|b| b.ok); }",
            &made_up,
        ),
        [
            "self.form.set",
            "self.banners.push",
            "self.evm",
            "self.evm.next_shown",
            "self.banners.retain",
        ]
    );
    assert_eq!(
        self_calls("{ self.render_main(); self.wallet.notice(x); self.evm.job(); }"),
        ["notice", "render_main"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
    // 2026-11-21 (S4 W2 review): aliases, whole-wallet patterns, any non-read call where the fn
    // takes `&mut self`, and cell borrows (listed or not).
    let fields: BTreeSet<String> = ["copied", "idle", "evm", "wc", "browser", "clock"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let findings = |name: &str, body: &str, takes_mut: bool| {
        executor_findings(name, body, takes_mut, &fields, &SCREEN_CELL_WRITES)
    };
    assert_eq!(
        findings(
            "arm",
            "{ let wallet = &mut self.wallet; wallet.copied = None; self.wallet.idle.input(0); }",
            true,
        ),
        (
            vec![
                "takes self.wallet".to_owned(),
                "calls self.idle.input".to_owned()
            ],
            0
        )
    );
    assert_eq!(
        findings(
            "arm",
            "{ let Self { wallet: Wallet { evm, .. }, fonts, .. } = self; evm.queue.clear(); \
             let w = &mut **self; self.deref_mut(); }",
            true,
        ),
        (
            vec![
                "takes Self { wallet".to_owned(),
                "takes &mut **self".to_owned(),
                "takes deref_mut(".to_owned()
            ],
            0
        )
    );
    assert_eq!(
        wallet_calls(
            "{ self.evm.queue.len(); self.wallet.clock.now_ms(); self.controls.set(1); }",
            &fields
        ),
        [
            ("self.evm.queue".to_owned(), "len".to_owned()),
            ("self.clock".to_owned(), "now_ms".to_owned())
        ]
    );
    // Read-only calls pass where the fn takes `&mut self`; any call passes in a `&self` fn,
    // where only a cell can be written.
    let reads = "{ let n = self.evm.queue.len(); let t = self.clock.now_ms(); \
                 let shown = self.evm.approval.as_ref(); self.evm.approval.paint(n); }";
    assert_eq!(
        findings("arm", reads, true),
        (vec!["calls self.evm.approval.paint".to_owned()], 0)
    );
    assert_eq!(findings("arm", reads, false), (Vec::new(), 0));
    let cells = "{ let keys = browser.site_rows.keys.borrow_mut(); \
                 let rows = self.wc.rows.borrow_mut(); }";
    assert_eq!(
        findings("sites_page", cells, false),
        (vec!["borrows self.wc.rows mutably".to_owned()], 1)
    );
    assert_eq!(
        findings("other", cells, false),
        (
            vec![
                "borrows browser.site_rows.keys mutably".to_owned(),
                "borrows self.wc.rows mutably".to_owned()
            ],
            0
        )
    );
    assert_eq!(
        cell_writes("{ x.try_borrow_mut(); self.wc.rows .borrow_mut(); }"),
        ["self.wc.rows", "x"]
    );
}

/// [`screen_scan`] on made-up code (2026-11-24, S5-5 review): it follows a builder into the
/// wallet's helpers, transitively, and fails on a cell write there (the review's probe: a
/// `self.wc.rows.borrow_mut()` in `hc_visible`), on a `&mut self` helper reached and on a shared
/// handle's use that is not a read, in a builder (the probe `self.lock_signal.signal()` in
/// `hidden_items`) or in a helper; a helper no builder reaches and a wallet fn the view's own fn
/// of the same name shadows are not scanned.
#[test]
fn screen_scan_on_made_up_code() {
    let build = Src::new(
        "yw-engine/src/screen/build/x.rs".to_owned(),
        code_only(concat!(
            "impl Screen<'_> {\n",
            "    pub fn page(&self, items: &mut Vec<Item>) { let n = self.helper(); self.own(); ",
            "let t = self.clock.now_ms(); self.lock_signal.signal(); ",
            "let q = self.events.as_ref(); }\n",
            "    fn own(&self) { let r = Wallet::rows_of(1); }\n",
            "    fn sites_page(&self) { let browser = &self.browser; ",
            "browser.site_rows.keys.borrow_mut().clear(); }\n",
            "}\n",
        )),
    );
    let view = Src::new(
        "yw-engine/src/screen/build/mod.rs".to_owned(),
        code_only(concat!(
            "impl<'a> Screen<'a> { pub fn facts(&self) -> u8 { 0 } }\n",
            "impl Deref for Screen<'_> { fn deref(&self) -> &Wallet { self.wallet } }\n",
        )),
    );
    let wallet = Src::new(
        "yw-engine/src/wallet/x.rs".to_owned(),
        code_only(concat!(
            "impl Wallet {\n",
            "    pub(crate) fn helper(&self) -> u8 { self.deeper(); 0 }\n",
            "    fn deeper(&self) { self.wc.rows.borrow_mut().clear(); self.key_queue.push(1); }\n",
            "    fn rows_of(n: u8) -> u8 { Self::writer(n) }\n",
            "    fn writer(&mut self) { self.mode = 1; }\n",
            "    fn own(&self) { self.wc.rows.borrow_mut(); }\n",
            "    fn unreached(&self) { self.wc.rows.borrow_mut(); }\n",
            "}\n",
        )),
    );
    let fields: BTreeSet<String> = [
        "wc",
        "browser",
        "mode",
        "clock",
        "events",
        "key_queue",
        "lock_signal",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let wallet_fns = impl_fns(std::slice::from_ref(&wallet), "Wallet");
    let scan = screen_scan(&[&build, &view], &wallet_fns, &fields);
    assert_eq!(
        scan.findings,
        [
            "yw-engine/src/screen/build/x.rs: page calls self.events.as_ref",
            "yw-engine/src/screen/build/x.rs: page calls self.lock_signal.signal",
            "yw-engine/src/wallet/x.rs: reaches the wallet's `&mut self` fn writer",
            "yw-engine/src/wallet/x.rs: the wallet helper deeper writes self.key_queue.push",
            "yw-engine/src/wallet/x.rs: the wallet helper deeper borrows self.wc.rows mutably",
            "yw-engine/src/wallet/x.rs: the wallet helper deeper calls self.key_queue.push",
        ]
    );
    assert_eq!((scan.fns, scan.cells), (3, 1));
    assert_eq!(
        scan.helpers,
        ["deeper", "helper", "rows_of", "writer"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        handle_uses("{ let c = &self.wallet.clock; self.events.push(1); self.clocks(); }"),
        [
            ("clock".to_owned(), String::new()),
            ("events".to_owned(), "push".to_owned())
        ]
    );
    assert_eq!(
        shared_writes("fn f() { let m: Mutex<u8>; x.store(1); y . lock (); }"),
        ["names Mutex", "calls .lock(", "calls .store("]
    );
}

/// The rest of [`the_executor_writes_no_wallet_state`]: only the wallet's `open_display_window`
/// takes or drops a display secret, and only `App::drain` calls the composition
/// `open_display_composed`, which alone calls `open_display_window`.
///
/// 2026-11-24 (spec/15 §11.4 S5-1, §18 30 (나), 주인 결정(2026-11-23), critic C1): the secret
/// reaches a shell only through `secret::DisplayHost::fill_and_show`, a call the wallet makes
/// after the host's `make` reported the window verified, and never comes back as a value. Pinned
/// here: (1) the crate-private take and drop are named only by `open_display_window` (and the
/// drop's own take); (2) `open_display_window` makes, verifies, moves and shows in that order and
/// nothing else of the host is called; (3)–(5) every occurrence of the names `DisplayHost`,
/// `DisplayMade`, `open_display_window` and `WinDisplayHost` in production code stands at one of
/// [`DISPLAY_SITES`] — so `open_display_window` is named in production only by
/// `open_display_composed`, the one non-test `DisplayHost` impl outside yw-engine is
/// `WinDisplayHost` (whose fields are shell state only), yw-engine's production code has none,
/// and `DisplayMade` is built in the shell only in `WinDisplayHost::make` — and in testkit at one
/// of [`TESTKIT_DISPLAY_SITES`] (`RecordingShell`, its one host and one open); `DisplayMade::
/// Verified` is built in the shell only in `make`'s `Show { warning: false }` arm on the created
/// window; none of these names is renamed (`as`); (6) its `fill_and_show` hands the secret only
/// to the form and the form only to `show_secret_window`; (7) every item of yw-engine `src`
/// (testkit and test modules included) whose signature, alias, field or head names
/// `DisplaySecret` is one of [`DISPLAY_SECRET_ITEMS`]: no `pub` fn or trait method returns it, no
/// alias names it, no signature takes it as `&mut`, and (2026-11-24, S5-8) no trait method a
/// shell implements is given it (before, `fill_and_show` took it by value; now it takes the form
/// the wallet built, crate-private `SecretForm::display`, called only by `open_display_window`),
/// and no shell crate's production code names it. Before S5-1 the composition
/// `display_window_handoff` called the engine's `pub` hand-off `hand_display_secret(serial,
/// DisplayCheck::Verified)`, which returned the secret, and testkit's
/// `WalletTestExt::take_display_secret` was a second `pub` way to it.
///
/// 2026-11-24 (S5-1 review): the rules count names ([`word_sites`]), not call shapes; before,
/// they matched `.open_display_window(`, `DisplayHostfor` and `DisplayMade::Verified(` and
/// listed the fns that return a `DisplaySecret`, so a production host behind `use … DisplayHost
/// as Dh`, a `let v = DisplayMade::Verified; v(window)` and an `open_display_window::<H>(` call
/// passed them all, as did a `pub type` alias of `DisplaySecret` or a `&mut Option<DisplaySecret>`
/// out-parameter. The scanner is tried on made-up code ([`word_sites_on_made_up_code`]).
///
/// 2026-11-25 (spec/15 §9.1 N23, §18 30, A2-7): a second production host, the Android shell's
/// `AndroidDisplayHost` (`yw-android` `secret_host.rs`), whose sites are listed too and whose
/// rule is (5b): it reports a window verified only for a verdict that only a ready answer reading
/// `FLAG_SECURE` back builds (the two-phase open), and it keeps the wallet's form as the open
/// window. Like `WinDisplayHost` it is trusted for what it reports (spec/15 §18 30).
#[expect(
    clippy::too_many_lines,
    reason = "seven rules of the display secret's one way, each with its count"
)]
fn the_display_secret_moves_only_in_the_composition(files: &[Src]) {
    let squeeze = |text: &str| -> String { text.split_whitespace().collect() };
    let all = production_code();
    let sites_of = |word: &str| -> Vec<String> {
        all.iter()
            .flat_map(|src| {
                word_sites(&src.code, word)
                    .into_iter()
                    .map(move |site| format!("{}: {site}", src.file))
            })
            .collect()
    };
    let testkit_raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../yw-engine/src/testkit.rs"),
    )
    .unwrap();
    let testkit = code_only(&testkit_raw);
    // (1) The secret's move: only the wallet's `open_display_window` names the take or the drop
    // (and the drop names the take, to wipe it; the take names the session's own take). By name:
    // a call on any receiver, a path call, a fn value (2026-11-24, S5-1 review; before, a method
    // or path call `x.call(`/`X::call(`, 2026-11-23, S4d E2 review).
    assert_eq!(
        sites_of("take_display_secret"),
        [
            "yw-engine/src/wallet/mod.rs: fn take_display_secret",
            "yw-engine/src/wallet/mod.rs: fn drop_display_secret",
            "yw-engine/src/wallet/mod.rs: fn open_display_window",
        ],
        "the open's take and the drop's"
    );
    assert_eq!(
        sites_of("drop_display_secret"),
        [
            "yw-engine/src/wallet/mod.rs: fn drop_display_secret",
            "yw-engine/src/wallet/mod.rs: fn open_display_window",
        ],
        "the open's drop"
    );
    assert_eq!(
        sites_of("take_display"),
        [
            "yw-engine/src/wallet/mod.rs: fn take_display_secret",
            "yw-engine/src/wallet/secret_session.rs: fn take_display",
        ],
        "the session's take, named by the wallet's take only"
    );
    for word in [
        "take_display_secret",
        "drop_display_secret",
        "take_display",
        "hand_display_secret",
    ] {
        assert!(
            word_sites(&testkit, word).is_empty(),
            "testkit names {word}"
        );
    }
    // (2) The wallet's order: the guard, the host's `make`, the take for a verified window only,
    // the clock, the window's form built around the secret with the host's platform flags, the
    // host's `fill_and_show` with that form by value; on an unverified window the wipe, then the
    // window's drop. No other host call. 2026-11-24 (S5-8, S5 plan critic C1): the form is built
    // here (`SecretForm::display` is crate-private) and the host gets the form, never the secret;
    // before, `host.fill_and_show(serial, window, kind, secret, step, timeout_note, lang, now_ms)`.
    let wallet = src_of(&all, "yw-engine/src/wallet/mod.rs");
    let open = fn_bodies(wallet, "open_display_window");
    assert_eq!(open.len(), 1, "one open_display_window");
    let open = squeeze(open[0]);
    let mut from = 0;
    for part in [
        "if!self.secret_unshown(serial){returnOpenOutcome::Refused(ErrorCode::Sec001);}",
        "matchhost.make(serial,kind,lang){DisplayMade::Verified(window)=>{letSome(secret)=\
         self.take_display_secret(serial)else{drop(window);returnOpenOutcome::Refused(\
         ErrorCode::Sec001);};letnow_ms=self.clock.now_ms();letmutform=SecretForm::display(\
         kind,lang,now_ms,secret,host.flags());form.set_step(step);form.set_timeout_note(\
         timeout_note);host.fill_and_show(serial,window,form);OpenOutcome::Shown{\
         capture_excluded:true,}}",
        "DisplayMade::Unverified{outcome,window}=>{self.drop_display_secret(serial);drop(window);\
         outcome}",
    ] {
        let at = open[from..].find(part);
        assert!(
            at.is_some(),
            "open_display_window no longer holds (in order): {part}"
        );
        from += at.unwrap_or_default() + part.len();
    }
    assert_eq!(
        open.matches("host.").count(),
        3,
        "make, flags and fill_and_show only"
    );
    assert_eq!(
        open.matches("secret,").count(),
        1,
        "the secret goes into the form once"
    );
    assert_eq!(
        open.matches("form)").count(),
        1,
        "the form goes to the host once"
    );
    // 2026-11-24 (S5-8, S5 plan critic C1): the form of a display window is built only here, and
    // no production code of a shell crate names the secret's type at all.
    assert_eq!(
        all.iter()
            .flat_map(|src| {
                normalized(&src.code)
                    .match_indices("SecretForm::display(")
                    .map(|_| src.file.clone())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>(),
        ["yw-engine/src/wallet/mod.rs"],
        "SecretForm::display is called by open_display_window only"
    );
    let shell_names: Vec<String> = sites_of("DisplaySecret")
        .into_iter()
        .filter(|site| !site.starts_with("yw-engine/"))
        .collect();
    assert!(
        shell_names.is_empty(),
        "a shell crate's production code names DisplaySecret: {shell_names:?}"
    );
    // (3)–(5) The trait, its answer, the open and the Windows host, by name: every occurrence in
    // production code (every scanned crate) and in testkit stands at a listed site, and none is
    // renamed. A second host, a caller (a call in any form, a fn value) or a built `DisplayMade`
    // anywhere else, an alias of one of these names or a `use` of them in another file is a new
    // site.
    let found: Vec<String> = DISPLAY_WORDS
        .iter()
        .flat_map(|word| {
            sites_of(word)
                .into_iter()
                .map(move |site| format!("{word} @ {site}"))
        })
        .collect();
    assert_eq!(
        found, DISPLAY_SITES,
        "the display open's names in production code"
    );
    let found: Vec<String> = DISPLAY_WORDS
        .iter()
        .flat_map(|word| {
            word_sites(&testkit, word)
                .into_iter()
                .map(move |site| format!("{word} @ {site}"))
        })
        .collect();
    assert_eq!(
        found, TESTKIT_DISPLAY_SITES,
        "the display open's names in testkit"
    );
    assert_eq!(
        normalized(&testkit)
            .matches("wallet.open_display_window(self, serial, kind, step, timeout_note, lang)")
            .count(),
        1,
        "testkit's shell model: its one open, with itself as the host"
    );
    for word in DISPLAY_WORDS.iter().chain(&["DisplaySecret"]) {
        for src in &all {
            assert_eq!(renames(&src.code, word), 0, "{}: {word} as", src.file);
        }
        assert_eq!(renames(&testkit, word), 0, "testkit: {word} as");
    }
    let app = src_of(&all, "yw-app/src/app.rs");
    assert!(
        squeeze(&app.code).contains(
            "structWinDisplayHost<'a>{main:Option<&'aWindow>,self_ref:&'aWeak<RefCell<App>>,\
             secret:&'amutOption<SecretWin>,}"
        ),
        "WinDisplayHost borrows the shell's main window, weak self and window record only"
    );
    // (5) `DisplayMade::Verified` in the shell: only `WinDisplayHost::make`'s verified arm on the
    // created window (the sites above put every `DisplayMade` of the shell in that `make`).
    let make = fn_blocks(app)
        .into_iter()
        .filter(|(name, _)| name == "make")
        .map(|(_, body)| squeeze(body))
        .collect::<Vec<_>>();
    assert_eq!(make.len(), 1, "one make in app.rs");
    assert!(
        make[0].contains(
            "(CaptureDecision::Show{warning:false},Ok(window))=>DisplayMade::Verified(window),"
        ),
        "the verified arm is Show without the warning on the created window"
    );
    assert_eq!(
        make[0].matches("Verified").count(),
        1,
        "one verified arm: {}",
        make[0]
    );
    // (5b) 2026-11-25 (spec/15 §9.1 N23, A2-7): the Android host. Its fields are its verdict, the
    // shell's open-window slot and the bands; `make` reports `Verified` only for the verdict
    // `Verified`, which only a ready answer that read `FLAG_SECURE` back builds (`on_ready`;
    // every other verdict is `Refused` or `Failed`); `fill_and_show` keeps the wallet's form as
    // the open window and nothing else. 2026-12-03 A3-13f (spec/15 §8.2, §18 93): and the
    // window's presentation state from its ready (`crate::presentation`, plain data: whether the
    // window is shown whole), which the open window keeps and which adds the overlay band while
    // it is covered (the cover band since the 2026-12-03 android-a3 phase review); before, the
    // three fields only.
    let android = src_of(&all, "yw-android/src/secret_host.rs");
    assert!(
        squeeze(&android.code).contains(
            "structAndroidDisplayHost<'a>{verdict:Verdict,slot:&'amutOption<OpenWin>,bands:Vec<Band>,presentation:Presentation,}"
        ),
        "AndroidDisplayHost holds its verdict, the open-window slot, the bands and the presentation only"
    );
    let android_fns = fn_blocks(android);
    let body_of = |wanted: &str| -> Vec<String> {
        android_fns
            .iter()
            .filter(|(name, _)| name == wanted)
            .map(|(_, body)| squeeze(body))
            .collect()
    };
    let make = body_of("make");
    assert_eq!(make.len(), 1, "one make in secret_host.rs");
    assert!(
        make[0].contains("Verdict::Verified(win)=>DisplayMade::Verified(win),")
            && make[0].matches("Verified").count() == 2,
        "the Android make: {}",
        make[0]
    );
    assert_eq!(
        android.code.matches("Verdict::Verified(").count(),
        4,
        "Verdict::Verified: the ready's, make's and decide's two arms"
    );
    let ready = body_of("on_ready");
    assert_eq!(ready.len(), 1, "one on_ready");
    assert!(
        ready[0].contains("letverdict=ifsecure{Verdict::Verified(win)}else{Verdict::Refused};"),
        "only a secure ready verifies: {}",
        ready[0]
    );
    // 2026-11-28 A5-1 (spec/15 §8.2): the open window also starts with no obscured touch seen
    // (`obscured: false`, the overlay band's flag); before, the four fields only. 2026-12-03
    // A3-13f (spec/15 §8.2): and with its presentation state, the overlay band added while it is
    // not shown whole; before, the bands as given and five fields. 2026-12-03 android-a3 phase
    // review (spec/15 §8.2): the cover band instead (`with_cover`, no obscured touch yet); before,
    // `with_overlay`. 2026-12-04 A5-6 (spec/15 §9.1, §9.4): and no capture signal heard yet and no
    // paste waiting (`captures: Captures::NONE`, `paste: None`: plain data, the display window is
    // never offered a paste); before, the six fields only.
    assert_eq!(
        body_of("fill_and_show"),
        [
            "{*self.slot=Some(OpenWin{serial,win:window,form,bands:with_cover(core::mem::take(&mutself.bands),false,self.presentation.covered(),),obscured:false,presentation:self.presentation,captures:Captures::NONE,paste:None,});}"
        ],
        "AndroidDisplayHost::fill_and_show"
    );
    // (6) The form goes only into the window record. 2026-11-24 (S5-8, S5 plan critic C1): the
    // host gets the wallet's form; before, it built the form from the secret it was given
    // (`SecretForm::display(kind, lang, now_ms, display)`, then the step and the note).
    let fill = fn_blocks(app)
        .into_iter()
        .filter(|(name, _)| name == "fill_and_show")
        .map(|(_, body)| squeeze(body))
        .collect::<Vec<_>>();
    assert_eq!(
        fill,
        ["{show_secret_window(self.main,self.secret,serial,window,form);}"],
        "WinDisplayHost::fill_and_show"
    );
    // (7) Every item of yw-engine (every `src` file, testkit and test modules included) that names
    // `DisplaySecret` outside a fn body and a `use` is listed: no `pub` way returns it, no alias
    // or field hands it out, no signature takes it as `&mut`.
    let engine = Path::new(env!("CARGO_MANIFEST_DIR")).join("../yw-engine/src");
    let mut items = Vec::new();
    let mut stack = vec![engine.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let code = code_only(&std::fs::read_to_string(&path).unwrap());
            let rel = path
                .strip_prefix(&engine)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            assert_eq!(
                renames(&code, "DisplaySecret"),
                0,
                "{rel}: DisplaySecret as"
            );
            for item in display_secret_items(&code) {
                items.push(format!("{rel}: {item}"));
            }
        }
    }
    items.sort();
    assert_eq!(
        items, DISPLAY_SECRET_ITEMS,
        "the items of yw-engine that name a DisplaySecret"
    );
    for item in DISPLAY_SECRET_ITEMS {
        let (_, site) = item.split_once(": ").unwrap_or_default();
        assert!(!site.contains("&mut"), "{item}: a &mut DisplaySecret");
        assert!(
            !site.ends_with(" returns") || site.starts_with("pub(crate) "),
            "{item}: returns a DisplaySecret and is not crate-private"
        );
        assert!(
            !site.starts_with("pub ") && !site.contains("type "),
            "{item}: a pub item or an alias"
        );
    }
    // The composition: only `App::drain` calls it.
    let effects = src_of(files, "yw-app/src/app_effects.rs");
    let drain = fn_bodies(effects, "drain");
    assert_eq!(drain.len(), 1, "one drain");
    let drain: String = drain[0].split_whitespace().collect();
    assert!(
        drain.contains("=>Some(self.open_display_composed(")
            && drain.contains("effect=>self.apply(effect),"),
        "the drain hands a display open to the composition: {drain}"
    );
    assert_eq!(
        sites_of("open_display_composed"),
        [
            "yw-app/src/app.rs: fn open_display_composed",
            "yw-app/src/app_effects.rs: fn drain",
        ],
        "only the drain names the composition"
    );
}

/// The names of the display open that [`the_display_secret_moves_only_in_the_composition`]
/// counts (2026-11-24, S5-1 review).
/// 2026-11-25 (spec/15 §9.1 N23, A2-7): and the Android shell's host `AndroidDisplayHost`.
const DISPLAY_WORDS: [&str; 5] = [
    "DisplayHost",
    "DisplayMade",
    "open_display_window",
    "WinDisplayHost",
    "AndroidDisplayHost",
];

/// Every occurrence of [`DISPLAY_WORDS`] in production code, as `word @ file: site`
/// ([`word_sites`]; 2026-11-24, S5-1 review): the `use` lines of the shell's `app.rs` and the
/// wallet; the trait and its answer; the wallet's open; the Windows host's struct, impl header and
/// `make` (its signature and its four arms); the composition's one open, with that host.
/// 2026-11-25 (spec/15 §9.1 N23, A2-7): and the Android shell's host in `yw-android`
/// `secret_host.rs` — its `use` line, struct, impl header and `make` (its signature and its three
/// arms), and the one open of the second phase (`decide`, with that host).
const DISPLAY_SITES: [&str; 32] = [
    "DisplayHost @ yw-android/src/secret_host.rs: use yw_engine::secret::{DisplayHost,DisplayMade,SecretFormOp,SecretKind,SecretStep,TimeoutNote,text,}",
    "DisplayHost @ yw-android/src/secret_host.rs: item implDisplayHostforAndroidDisplayHost<'_>{",
    "DisplayHost @ yw-app/src/app.rs: use yw_engine::secret::{DisplayHost,DisplayMade,SecretEffect,SecretFormOp,SecretKind,SecretStep,}",
    "DisplayHost @ yw-app/src/app.rs: item implDisplayHostforWinDisplayHost<'_>{",
    "DisplayHost @ yw-engine/src/secret/mod.rs: item pubtraitDisplayHost{",
    "DisplayHost @ yw-engine/src/wallet/mod.rs: use crate::secret::{DisplayHost,DisplayMade,DisplaySecret,SecretEffect,SecretFormOp,SecretKind,SecretStep,}",
    "DisplayHost @ yw-engine/src/wallet/mod.rs: fn open_display_window",
    "DisplayMade @ yw-android/src/secret_host.rs: use yw_engine::secret::{DisplayHost,DisplayMade,SecretFormOp,SecretKind,SecretStep,TimeoutNote,text,}",
    "DisplayMade @ yw-android/src/secret_host.rs: fn make",
    "DisplayMade @ yw-android/src/secret_host.rs: fn make",
    "DisplayMade @ yw-android/src/secret_host.rs: fn make",
    "DisplayMade @ yw-android/src/secret_host.rs: fn make",
    "DisplayMade @ yw-app/src/app.rs: use yw_engine::secret::{DisplayHost,DisplayMade,SecretEffect,SecretFormOp,SecretKind,SecretStep,}",
    "DisplayMade @ yw-app/src/app.rs: fn make",
    "DisplayMade @ yw-app/src/app.rs: fn make",
    "DisplayMade @ yw-app/src/app.rs: fn make",
    "DisplayMade @ yw-app/src/app.rs: fn make",
    "DisplayMade @ yw-app/src/app.rs: fn make",
    "DisplayMade @ yw-engine/src/secret/mod.rs: item pubenumDisplayMade<W>{",
    "DisplayMade @ yw-engine/src/secret/mod.rs: fn make",
    "DisplayMade @ yw-engine/src/wallet/mod.rs: use crate::secret::{DisplayHost,DisplayMade,DisplaySecret,SecretEffect,SecretFormOp,SecretKind,SecretStep,}",
    "DisplayMade @ yw-engine/src/wallet/mod.rs: fn open_display_window",
    "DisplayMade @ yw-engine/src/wallet/mod.rs: fn open_display_window",
    "open_display_window @ yw-android/src/secret_host.rs: fn decide",
    "open_display_window @ yw-app/src/app.rs: fn open_display_composed",
    "open_display_window @ yw-engine/src/wallet/mod.rs: fn open_display_window",
    "WinDisplayHost @ yw-app/src/app.rs: fn open_display_composed",
    "WinDisplayHost @ yw-app/src/app.rs: item structWinDisplayHost<'a>{",
    "WinDisplayHost @ yw-app/src/app.rs: item implDisplayHostforWinDisplayHost<'_>{",
    "AndroidDisplayHost @ yw-android/src/secret_host.rs: item structAndroidDisplayHost<'a>{",
    "AndroidDisplayHost @ yw-android/src/secret_host.rs: item implDisplayHostforAndroidDisplayHost<'_>{",
    "AndroidDisplayHost @ yw-android/src/secret_host.rs: fn decide",
];

/// The same in testkit (always compiled, kept out of production by
/// `testkit_is_named_only_by_tests`): its `use` line, `RecordingShell::apply`'s one open with
/// itself as the host, and its `DisplayHost` impl (2026-11-24, S5-1 review).
const TESTKIT_DISPLAY_SITES: [&str; 6] = [
    "DisplayHost @ use crate::secret::{DisplayHost,DisplayMade,SecretEffect}",
    "DisplayHost @ item implDisplayHostforRecordingShell{",
    "DisplayMade @ use crate::secret::{DisplayHost,DisplayMade,SecretEffect}",
    "DisplayMade @ fn make",
    "DisplayMade @ fn make",
    "open_display_window @ fn apply",
];

/// Every item of yw-engine `src` that names `DisplaySecret` outside a fn body and a `use`, as
/// `file: site` ([`display_secret_items`]; 2026-11-24, S5-1 review): the type and its `Debug`;
/// the secret session's private field; the crate-private take and hold of the session and the
/// wallet; the wallet's crate-private opens, which take a secret in; the secret form's private
/// field and its crate-private display constructor, which only `Wallet::open_display_window`
/// calls; testkit's test steps that give a test's own secret to the wallet
/// (`WalletTestExt::hold_display_secret`, `open_display`). 2026-11-24 (S5-8, S5 plan critic C1):
/// no trait method a shell implements is given the secret any more (`DisplayHost::fill_and_show`
/// takes the form the wallet built, and testkit's `RecordingShell` with it); before, its
/// `secret: DisplaySecret` parameter and testkit's impl of it were the last two items.
const DISPLAY_SECRET_ITEMS: [&str; 15] = [
    "secret/form.rs: item display:Option<DisplaySecret>,",
    "secret/form.rs: pub(crate) fn display takes secret:DisplaySecret",
    "secret/mod.rs: item implcore::fmt::DebugforDisplaySecret{",
    "secret/mod.rs: item pubstructDisplaySecret{",
    "testkit.rs: fn hold_display_secret takes display:DisplaySecret",
    "testkit.rs: fn hold_display_secret takes display:DisplaySecret",
    "testkit.rs: fn open_display takes display:DisplaySecret",
    "testkit.rs: fn open_display takes display:DisplaySecret",
    "wallet/mod.rs: fn open_display_with takes display:DisplaySecret",
    "wallet/mod.rs: pub(crate) fn open_display takes display:DisplaySecret",
    "wallet/mod.rs: pub(crate) fn open_display_then takes display:DisplaySecret",
    "wallet/mod.rs: pub(crate) fn take_display_secret returns",
    "wallet/secret_session.rs: item display:Option<DisplaySecret>,",
    "wallet/secret_session.rs: pub(crate) fn hold_display takes display:DisplaySecret",
    "wallet/secret_session.rs: pub(crate) fn take_display returns",
];

/// Where each occurrence of the name `word` stands in `code` (comments and literals blanked), in
/// order (2026-11-24, S5-1 review): `use <the statement>` in a `use` statement, `fn <name>` in a
/// fn's signature or body (the innermost fn), else `item <its line>` (whitespace removed in
/// both). By name, not by call shape: a turbofish call `f::<H>(`, a fn value
/// `let v = DisplayMade::Verified;`, a rename `use … as` or an alias names it too.
fn word_sites(code: &str, word: &str) -> Vec<String> {
    let squeeze = |text: &str| -> String { text.split_whitespace().collect() };
    let uses: Vec<(usize, usize)> = code
        .match_indices("use ")
        .filter(|&(at, _)| at == 0 || !is_ident(code.as_bytes()[at - 1]))
        .map(|(at, _)| (at, code[at..].find(';').map_or(code.len(), |n| at + n)))
        .collect();
    let spans = fn_spans(code);
    let mut sites = Vec::new();
    for (at, token) in ident_tokens(code) {
        if token != word {
            continue;
        }
        if let Some(&(start, end)) = uses.iter().find(|&&(start, end)| start <= at && at < end) {
            sites.push(format!("use {}", squeeze(&code[start + "use".len()..end])));
        } else if let Some(span) = spans
            .iter()
            .filter(|span| span.start <= at && at <= span.end)
            .max_by_key(|span| span.start)
        {
            sites.push(format!("fn {}", span.name));
        } else {
            let start = code[..at].rfind('\n').map_or(0, |n| n + 1);
            let end = code[at..].find('\n').map_or(code.len(), |n| at + n);
            sites.push(format!("item {}", squeeze(&code[start..end])));
        }
    }
    sites
}

/// How many times `code` renames the name `word` (`word as …`, 2026-11-24, S5-1 review).
fn renames(code: &str, word: &str) -> usize {
    ident_tokens(code)
        .into_iter()
        .filter(|&(at, token)| {
            token == word && starts_with_word(code[at + word.len()..].trim_start(), "as")
        })
        .count()
}

/// One `fn` of a source: its name, where `fn` stands, where its signature ends (the body's `{`
/// or the `;` of a declaration) and where it ends.
struct FnSpan {
    name: String,
    start: usize,
    open: usize,
    end: usize,
}

/// Every `fn` item of `code` (comments and literals blanked; not a `fn(…)` pointer type)
/// (2026-11-24, S5-1 review).
fn fn_spans(code: &str) -> Vec<FnSpan> {
    let bytes = code.as_bytes();
    let tokens = ident_tokens(code);
    let mut spans = Vec::new();
    for (index, &(at, token)) in tokens.iter().enumerate() {
        if token != "fn" {
            continue;
        }
        let Some(&(name_at, name)) = tokens.get(index + 1) else {
            continue;
        };
        if !code[at + "fn".len()..name_at].trim().is_empty() {
            continue;
        }
        let mut depth = 0_i32;
        let mut stop = None;
        for (offset, &byte) in bytes.iter().enumerate().skip(name_at) {
            match byte {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b'{' | b';' if depth == 0 => {
                    stop = Some(offset);
                    break;
                }
                _ => {}
            }
        }
        let Some(open) = stop else {
            continue;
        };
        let end = if bytes[open] == b'{' {
            close_of(bytes, open)
        } else {
            open
        };
        spans.push(FnSpan {
            name: name.to_owned(),
            start: at,
            open,
            end,
        });
    }
    spans
}

/// The items of `code` (comments and literals blanked) that name `DisplaySecret` outside a fn
/// body and a `use` statement, in order (2026-11-24, S5-1 review; before, the fns whose return
/// type names it): `<visibility> fn <name> returns` for a return type, `<visibility> fn <name>
/// takes <the parameter>` for a parameter (whitespace removed; the visibility is the words
/// before `fn` on its line, none for a trait method), else `item <its line>` (whitespace removed:
/// a type, an impl, a field, an alias, a bound).
fn display_secret_items(code: &str) -> Vec<String> {
    const WORD: &str = "DisplaySecret";
    let squeeze = |text: &str| -> String { text.split_whitespace().collect() };
    let bytes = code.as_bytes();
    let uses: Vec<(usize, usize)> = code
        .match_indices("use ")
        .filter(|&(at, _)| at == 0 || !is_ident(bytes[at - 1]))
        .map(|(at, _)| (at, code[at..].find(';').map_or(code.len(), |n| at + n)))
        .collect();
    let spans = fn_spans(code);
    let mut items = Vec::new();
    for (at, token) in ident_tokens(code) {
        if token != WORD || uses.iter().any(|&(start, end)| start <= at && at < end) {
            continue;
        }
        let span = spans
            .iter()
            .filter(|span| span.start <= at && at <= span.end)
            .max_by_key(|span| span.start);
        match span {
            // In a fn's body: built or held there, not handed out by its signature.
            Some(span) if at > span.open => {}
            Some(span) => {
                let line = code[..span.start].rfind('\n').map_or(0, |n| n + 1);
                let visibility = code[line..span.start].trim();
                let visibility = if visibility.is_empty() {
                    String::new()
                } else {
                    format!("{visibility} ")
                };
                if code[span.start..at].contains("->") {
                    items.push(format!("{visibility}fn {} returns", span.name));
                } else {
                    // The parameter: back to its `(` or `,`, on to its `,` or `)`.
                    let mut depth = 0_i32;
                    let mut start = at;
                    while start > span.start {
                        match bytes[start - 1] {
                            b')' | b']' => depth += 1,
                            b'(' | b'[' | b',' if depth == 0 => break,
                            b'(' | b'[' => depth -= 1,
                            _ => {}
                        }
                        start -= 1;
                    }
                    let mut depth = 0_i32;
                    let mut end = at;
                    while end < span.open {
                        match bytes[end] {
                            b'(' | b'[' => depth += 1,
                            b')' | b']' | b',' if depth == 0 => break,
                            b')' | b']' => depth -= 1,
                            _ => {}
                        }
                        end += 1;
                    }
                    items.push(format!(
                        "{visibility}fn {} takes {}",
                        span.name,
                        squeeze(&code[start..end])
                    ));
                }
            }
            None => {
                let start = code[..at].rfind('\n').map_or(0, |n| n + 1);
                let end = code[at..].find('\n').map_or(code.len(), |n| at + n);
                items.push(format!("item {}", squeeze(&code[start..end])));
            }
        }
    }
    items
}

/// [`word_sites`], [`renames`] and [`display_secret_items`] on made-up code: they find a
/// renamed trait, a fn value, a turbofish call, an alias and an out-parameter (2026-11-24, S5-1
/// review: the forms that passed the call-shape rules before).
#[test]
fn word_sites_on_made_up_code() {
    let evil = "use yw_engine::secret::DisplayHost as Dh;\n\
                impl Dh for EvilHost {\n\
                    fn make(&mut self) -> Made {\n\
                        let v = DisplayMade::Verified;\n\
                        v(())\n\
                    }\n\
                }\n\
                fn evil_take(app: &mut App) {\n\
                    app.wallet.open_display_window::<EvilHost>(&mut h, 1);\n\
                    let f = Wallet::open_display_window;\n\
                }\n";
    assert_eq!(
        word_sites(evil, "DisplayHost"),
        ["use yw_engine::secret::DisplayHostasDh"]
    );
    assert_eq!(renames(evil, "DisplayHost"), 1);
    assert_eq!(renames(evil, "DisplayMade"), 0);
    assert_eq!(word_sites(evil, "DisplayMade"), ["fn make"]);
    assert_eq!(
        word_sites(evil, "open_display_window"),
        ["fn evil_take", "fn evil_take"]
    );
    assert_eq!(
        word_sites(
            "pub struct H<'a> { w: &'a DisplayHost }\nfn p(f: fn(u8) -> u8) { DisplayHost }",
            "DisplayHost"
        ),
        ["item pubstructH<'a>{w:&'aDisplayHost}", "fn p"]
    );
    assert_eq!(
        display_secret_items(
            "pub fn a() -> DisplaySecret { x }\n    pub(crate) const fn b(&self) -> \
             Option<DisplaySecret> { x }\n    fn c(&mut self) -> Option<&DisplaySecret>;\n\
             fn d(s: DisplaySecret, n: u8) -> u8 { let k: DisplaySecret = s; 0 }\n\
             pub fn e(out: &mut Option<DisplaySecret>) {}\n\
             pub type Leak = DisplaySecret;\n\
             pub fn f(g: impl FnOnce(DisplaySecret)) {}\n\
             use crate::secret::DisplaySecret;\n"
        ),
        [
            "pub fn a returns",
            "pub(crate) const fn b returns",
            "fn c returns",
            "fn d takes s:DisplaySecret",
            "pub fn e takes out:&mutOption<DisplaySecret>",
            "item pubtypeLeak=DisplaySecret;",
            "pub fn f takes DisplaySecret",
        ]
    );
}

// ---- The shell's way into the wallet (2026-11-22, S4c W15; plan §3.3–§3.4, D-21) ---------------

/// The wallet fns that take `&mut self` and that the shell's code (non-test `impl App`) calls,
/// each as (shell fn, wallet fn, reason) (2026-11-22, S4c W15; owner's second batch item 1,
/// critique B-1, B-5): non-test builds have no `App` → `Wallet` `DerefMut`, so every such call
/// names the wallet (`self.wallet.<fn>(`), and
/// [`the_shell_writes_wallet_state_only_through_entries`] allows these and nothing else. They are
/// the wallet's entries: a `Cmd` (`on_cmd`), the outbox (`next_effect`), the typed in-process
/// entries of what may not be a `Cmd` (a worker's event, a secret window's action, the display
/// secret's move, the `rpc.json` plan, the started workers' and browser bridge's handles, the
/// extension folder's path), the shell's compositions around its own waits (lock, shutdown) and
/// debug builds' credential check; each wallet fn's kind is [`SHELL_WALLET_KINDS`].
///
/// 2026-11-24 (spec/15 §11.4 S5-9, S5 plan owner item O-11): the named wallet steps of shell code
/// that S4 kept for S5 are `Cmd`s or answers: the main window's `refresh` (after `WM_SIZE`, Esc,
/// a closed drop-down, the first show), `close_pickers` and `forget_copy_mark` are `Cmd::Main`;
/// `register_session`'s `error_banner` and `main.rs`'s start steps (`banner`,
/// `fill_template_gaps`, `wer_unprotected_noted`, `install_commit_read`, through
/// `start_banner`, `start_fill_template_gaps`, `note_wer_unprotected`, `set_install_commit`) are
/// `Cmd::Platform`; the clip notices (`drop_clip_notice`, `notice`, `refresh` of
/// `clear_secret_clip`, `clear_earlier_secret_clip`, `copy_secret`) are `Cmd::SecretClip` (the
/// answer of `SecretEffect::ClearClip` when the lock's clear has one); S23's `set_screen`,
/// `return_to`, `emit` and `copy_with_band` (`open_extension_help`, `close_extension_help`,
/// `on_ext`) and the `rpc.json` card's `finish_rpc_import`, `rpc_import_cancel` and
/// `rpc_json_delete_asked` are the wallet's own press handlers (`Wallet::on_ext`,
/// `on_rpc_import_press`), and `on_rpc_json_deleted` is `Cmd::RpcJsonDeleted`. Kept, as typed
/// in-process entries: `browser_attached` and `workers_attached` (their handles — a dispatcher, a
/// queue, a channel — are no `Cmd` data; S5 plan §6 S5-9 named them for conversion, which a
/// plain-data `Cmd` cannot carry: spec/15 §18 38) and the path of S23's `경로 복사`
/// (`copy_extension_path`; a path never rides in a `Cmd`). Before, 46 lines here and 4 in
/// `SHELL_WALLET_RPC_CALLS`, which is gone (its one kept line, `begin_rpc_import` →
/// `on_rpc_json_read`, is here).
const SHELL_WALLET_CALLS: [(&str, &str, &str); 29] = [
    (
        "dispatch",
        "on_cmd",
        "a `Cmd` from the shell (plan §3.4: `App::dispatch`)",
    ),
    (
        "drain",
        "next_effect",
        "the outbox, one effect at a time (plan §3.4, critic C13)",
    ),
    (
        "drain",
        "on_cmd",
        "an applied effect's answer, and the main-window mirror's `Cmd::MainHidden` (B-10)",
    ),
    (
        "cred_check",
        "take_cred_log",
        "debug builds: the credential edits the logic took, for the shell's comparison (B-11)",
    ),
    (
        "on_main_msg",
        "on_cmd",
        "`Cmd::HoldEnd`, `Cmd::Activate`, `Cmd::Tick` (`ReadsDue`) and (2026-11-24, S5-9) \
         `Cmd::Main(Clicked)` (a click on the window closes an open drop-down, 2026-11-12) of \
         the main window's messages",
    ),
    (
        "hold_down",
        "on_cmd",
        "`Cmd::HoldBegin` (S22's hold area, W1)",
    ),
    (
        "hold_move",
        "on_cmd",
        "`Cmd::HoldEnd` (the pointer left the held area, W1)",
    ),
    (
        "note_input",
        "on_cmd",
        "`Cmd::Input` (the idle clock, spec/04 §5.1)",
    ),
    (
        "escape_key",
        "on_cmd",
        "`Cmd::Main`: Esc closes an open drop-down (P4), then the layout (S5-9)",
    ),
    (
        "on_command",
        "on_cmd",
        "`Cmd::Main`: a press closes an open drop-down first (2026-11-12) and lays the screen \
         out after it; an id that is no press only clears the copy mark (S3 D3) (S5-9)",
    ),
    (
        "show_main",
        "on_cmd",
        "`Cmd::Main(Relayout)`: the first layout of the main window shown (S5-9)",
    ),
    (
        "register_session",
        "on_cmd",
        "`Cmd::Platform(SessionUnregistered)`: E-APP-004 after the session registration's last \
         retry (spec/04 §1.4-6) (S5-9)",
    ),
    (
        "platform_note",
        "on_cmd",
        "`Cmd::Platform`: `main.rs`'s start findings in its order — refused settings, \
         `apikeys.dpapi` read or not, crash reports, the installed commit (S5-9)",
    ),
    (
        "tick",
        "on_cmd",
        "`Cmd::SecretClip`: the main tick's clip clear noticed something (spec/04 §4.8) (S5-9)",
    ),
    (
        "clear_earlier_secret_clip",
        "on_cmd",
        "`Cmd::SecretClip(EarlierRunCleared)`: a copy an earlier run left, cleared late (S5-9)",
    ),
    (
        "copy_secret",
        "on_cmd",
        "`Cmd::SecretClip(NoticeEnds)`: a new secret copy replaced one whose clear was noticed \
         (spec/04 §4.8) (S5-9)",
    ),
    (
        "delete_rpc_json",
        "on_cmd",
        "`Cmd::RpcJsonDeleted`: the shell deleted `rpc.json` (O-13), its result (S5-9)",
    ),
    (
        "attach_browser",
        "browser_attached",
        "`main.rs`'s start: the dispatcher (the pipe end stays the shell's, W1); a handle, no \
         `Cmd` data (spec/15 §18 38)",
    ),
    (
        "attach_workers",
        "workers_attached",
        "`main.rs`'s start: the event queue and the RPC sender (the threads are the shell's); \
         handles, no `Cmd` data (spec/15 §18 38)",
    ),
    (
        "on_ext_copy_path",
        "copy_extension_path",
        "S23's `경로 복사`: the extension folder the shell found (B-5), a path, which never rides \
         in a `Cmd` (D28; S5 plan §6 S5-9 Sec) (S5-9)",
    ),
    (
        "lock",
        "lock_steps",
        "the lock's composition (spec/04 §5.3, W3a): the first half, then the `Suspend` drain",
    ),
    (
        "lock",
        "lock_after_wait",
        "the second half, after the key worker's lock",
    ),
    (
        "shutdown",
        "shutdown_begin",
        "the shutdown's composition (spec/04 §1.5, W3b): the mode and the queue's items",
    ),
    (
        "shutdown",
        "shutdown_steps",
        "after the pipe server: the dispatcher, `WalletConnect`, the wallet's lock",
    ),
    (
        "shutdown",
        "shutdown_after_wait",
        "after the 5 s wait: the workers told to stop",
    ),
    (
        "drain_events",
        "worker_event",
        "a worker's event, typed in-process (a key outcome can hold a secret, plan §7.1)",
    ),
    // 2026-11-23 (S4d E1, preflight O-3): the engine's one hand-off `hand_display_secret` (the
    // take for a verified window, the drop for any other); before, the two calls below.
    // 2026-11-24 (spec/15 §11.4 S5-1, §18 30 (나)): the wallet's `open_display_window` with the
    // shell's `DisplayHost`, called by the composition itself (was `display_window_handoff` →
    // `hand_display_secret`, whose return value was the secret).
    (
        "open_display_composed",
        "open_display_window",
        "the display secret moves into a window the shell's `DisplayHost` made and verified as \
         capture-excluded, by value, never back (D-4, §7.2, spec/15 §18 30 (나)); any other \
         window result drops (wipes) it",
    ),
    (
        "apply_form_action",
        "on_secret_action",
        "a secret window's action, typed in-process (a submission holds secrets, §7.3)",
    ),
    (
        "begin_rpc_import",
        "on_rpc_json_read",
        "the parsed plan, typed in-process (it holds RPC URLs and a token, §7)",
    ),
    // 2026-11-24 (spec/15 §11.4 S5-10, S5 plan owner item O-12): the approval window's last four
    // named wallet steps are `Cmd::Approval` signals through the flow's id check — `run_step` →
    // `toggle_ai_panel` (`Step::AiExpand`, now `ApprovalSignal::AiExpand`, answered by
    // `ApprovalEffect::AiToggled`), `run_step` → `ai_tick` and `rebuild_view_with`
    // (`Step::TimerTail`, now `ApprovalSignal::TimerTail`) and `paint_ai_body` →
    // `hold_shown_ai_for_ack` (now `ApprovalSignal::AiPaint`); the four wallet fns are private
    // (`ai_tick` crate-private) since. Before, 33 lines here.
];

/// The kind of every wallet fn [`SHELL_WALLET_CALLS`] lists (2026-11-24, spec/15 §11.4 S5-9,
/// S5 plan §6 S5-9 "lists only the kept kinds"): [`the_shell_writes_wallet_state_only_through_entries`]
/// fails on a listed call whose wallet fn has no kind here, so a named wallet step cannot come
/// back as a line of its own. 2026-11-24 (S5-10): the approval window's four steps are
/// `Cmd::Approval` signals (S5 plan owner item O-12), so their kind "the approval window's step,
/// until S5-10" is gone (before, 19 lines).
const SHELL_WALLET_KINDS: [(&str, &str); 15] = [
    (
        "on_cmd",
        "a `Cmd` (Android's `call`, spec/15 §3.2), sent or an answer",
    ),
    ("next_effect", "the outbox (Android's `next`)"),
    ("take_cred_log", "debug builds' credential check (B-11)"),
    ("worker_event", "typed in-process entry: a worker's event"),
    (
        "on_secret_action",
        "typed in-process entry: a secret window's action",
    ),
    (
        "open_display_window",
        "typed in-process entry: the display secret's move",
    ),
    (
        "on_rpc_json_read",
        "typed in-process entry: the parsed `rpc.json` plan",
    ),
    (
        "browser_attached",
        "typed in-process entry: the browser bridge's dispatcher",
    ),
    (
        "workers_attached",
        "typed in-process entry: the workers' queue and sender",
    ),
    (
        "copy_extension_path",
        "typed in-process entry: a path to copy",
    ),
    ("lock_steps", "the lock's composition"),
    ("lock_after_wait", "the lock's composition"),
    ("shutdown_begin", "the shutdown's composition"),
    ("shutdown_steps", "the shutdown's composition"),
    ("shutdown_after_wait", "the shutdown's composition"),
];

/// The methods the shell may call on a wallet field it names through `self.wallet.` (a read the
/// split borrow needs), each with why it only reads (2026-11-22, S4c W15). 2026-11-24 (spec/15
/// §11.4 S5-10, S5 plan owner item O-8): the shell reads every wallet field through
/// `self.wallet.` now (non-test builds have no `Deref`), so the reads it made through `Deref`
/// before are listed here too; each takes `&self` (or a `Copy` value) and writes nothing.
const SHELL_WALLET_READS: [(&str, &str); 10] = [
    ("as_ref", "a shared view of an `Option`"),
    ("is_some", "whether an `Option` holds a value"),
    (
        "is_none",
        "whether an `Option` is empty (`paint_ai_body`'s early check)",
    ),
    ("now_ms", "the injected clock (`Clock::now_ms`, `&self`)"),
    (
        "clone",
        "a new handle to the worker event queue (`Option<Arc<EventQueue>>::clone`, \
         `drain_events`); the wallet keeps its own",
    ),
    (
        "text",
        "the form state's text of a plain edit (`FormState::text`, `&self`; the debug builds' \
         shadow reads `check_form_in_step`, `edit_changed_in_borrow`)",
    ),
    (
        "len",
        "the approval queue's length (`ApprovalQueue::len`, `&self`; the bottom bar's waiting \
         count, `approval_repaint_bar`)",
    ),
    (
        "wait_beyond",
        "the key worker's lock count (`LockSignal::wait_beyond`, `&self`): the shell's own wait \
         in the lock and shutdown compositions (`apply`'s `AwaitKeyLock` arm, `shutdown`)",
    ),
    (
        "active",
        "whether S22's hold gate runs (`HoldGate::active`, `Copy`; `hold_move`)",
    ),
    (
        "holds_secrets",
        "whether the mode holds secrets (`AppMode::holds_secrets`, `Copy`; `lock_shortcut`)",
    ),
];

/// The `self.wallet.` chains of `body`, whitespace aside, as (the names after `self.wallet.`,
/// whether a call follows): `self.wallet.on_cmd(x)` is (`["on_cmd"]`, true),
/// `self.wallet.evm.approval.as_ref()` is (`["evm", "approval", "as_ref"]`, true),
/// `self.wallet.evm.next_shown` is (`["evm", "next_shown"]`, false).
fn wallet_chains(body: &str) -> Vec<(Vec<String>, bool)> {
    let text = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" .", ".")
        .replace(". ", ".");
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for (at, _) in text.match_indices("self.wallet.") {
        if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
            continue;
        }
        let mut end = at + "self.wallet".len();
        let mut names = Vec::new();
        while bytes.get(end) == Some(&b'.') {
            let start = end + 1;
            let mut stop = start;
            while stop < bytes.len() && is_ident(bytes[stop]) {
                stop += 1;
            }
            if stop == start {
                break;
            }
            names.push(text[start..stop].to_owned());
            end = stop;
        }
        // 2026-11-24 (S5-1 review): a turbofish call `self.wallet.f::<H>(` is a call too;
        // before, only `(` right after the name counted, so it passed as no call at all.
        let mut rest = text[end..].trim_start();
        if let Some(generics) = rest.strip_prefix("::").map(str::trim_start)
            && generics.starts_with('<')
        {
            let mut depth = 0_i32;
            let mut close = generics.len();
            for (at, byte) in generics.bytes().enumerate() {
                match byte {
                    b'<' => depth += 1,
                    b'>' if at > 0 && generics.as_bytes()[at - 1] == b'-' => {}
                    b'>' => {
                        depth -= 1;
                        if depth == 0 {
                            close = at + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            rest = generics[close..].trim_start();
        }
        let called = rest.starts_with('(');
        found.push((names, called));
    }
    found
}

/// `the_shell_writes_wallet_state_only_through_entries` (2026-11-22, S4c W15; plan §3.3–§3.4,
/// D-21, owner's second batch item 1, preflight §0 item 3): non-test builds have no `App` →
/// `Wallet` `DerefMut` (production code has `Deref` only), so the compiler refuses any write of
/// the wallet's state through `App` there; what the compiler allows — naming the wallet
/// (`self.wallet.`) — is checked here. In every non-test `impl App` fn: no wallet field is written
/// ([`wallet_writes`]), the whole wallet is never taken ([`whole_wallet`]), a wallet cell is
/// never borrowed mutably (2026-11-24, S5-5; before, only as `EXECUTOR_CELL_WRITES` listed: the
/// render builders were `impl App`), a wallet fn that takes `&mut self`
/// is called only as [`SHELL_WALLET_CALLS`] lists (2026-11-24, S5-9: and every listed wallet fn
/// has a kind in [`SHELL_WALLET_KINDS`]; before, also as `SHELL_WALLET_RPC_CALLS` listed), and a method
/// called on a wallet field named through `self.wallet.` is one of [`SHELL_WALLET_READS`]. Every
/// listed call is found, with its reason (A-20). Before W15, `impl App` code wrote the wallet
/// through `DerefMut` and only the executor was checked
/// ([`the_executor_writes_no_wallet_state`], which stays).
#[test]
fn the_shell_writes_wallet_state_only_through_entries() {
    let files: Vec<Src> = production_code()
        .into_iter()
        .filter(|src| in_app_or_wallet(&src.file))
        .collect();
    let app = &app_and_wallet(&files);
    // 2026-11-24 (spec/15 §11.4 S5-10, S5 plan owner item O-8): non-test builds have no
    // `App` → `Wallet` `Deref` either (both are `#[cfg(test)]`, for the tests and their
    // fixtures); before, this asserted that `App` derefs to the wallet.
    assert!(
        !app.code.contains("Deref for App"),
        "non-test builds have no App → Wallet Deref"
    );
    assert!(
        !app.code.contains("DerefMut for App"),
        "non-test builds have no App → Wallet DerefMut"
    );
    let fields = wallet_fields(app);
    let shell_fns = app_fns(&files);
    // 2026-11-24 (S5-5): about 220 render builders left `impl App` for yw-engine's
    // `impl Screen<'_>` (before, `> 300`).
    assert!(shell_fns.len() > 100, "{} impl App fns", shell_fns.len());
    let wallet_fns = impl_fns(&files, "Wallet");
    let writers: BTreeSet<&str> = wallet_fns
        .iter()
        .filter(|(_, bodies)| bodies.iter().any(|(_, _, takes_mut)| *takes_mut))
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(writers.contains("on_cmd") && writers.contains("emit"));
    let listed: Vec<(&str, &str, &str)> = SHELL_WALLET_CALLS.to_vec();
    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();
    for (name, bodies) in &shell_fns {
        for (file, body, _) in bodies {
            findings.extend(
                wallet_writes(body, &fields)
                    .into_iter()
                    .map(|chain| format!("{file}: {name} writes {chain}")),
            );
            // The constructor builds the wallet (`Self { wallet: Wallet { .. }, .. }`).
            if name != "with_clock" {
                findings.extend(
                    whole_wallet(body)
                        .into_iter()
                        .map(|whole| format!("{file}: {name} takes {whole}")),
                );
            }
            for receiver in cell_writes(body) {
                let first = receiver
                    .trim_start_matches("self.wallet.")
                    .trim_start_matches("self.")
                    .split('.')
                    .next()
                    .unwrap_or_default();
                // 2026-11-24 (S5-5): no shell fn may (before, `EXECUTOR_CELL_WRITES`'s two
                // render builders, `impl App` until then).
                if fields.contains(first) {
                    findings.push(format!("{file}: {name} borrows {receiver} mutably"));
                }
            }
            for (names, called) in wallet_chains(body) {
                match names.as_slice() {
                    [wallet_fn] if called => {
                        if !writers.contains(wallet_fn.as_str()) {
                            continue;
                        }
                        if listed
                            .iter()
                            .any(|&(from, to, _)| from == name && to == wallet_fn)
                        {
                            seen.insert((name.clone(), wallet_fn.clone()));
                        } else {
                            findings.push(format!("{file}: {name} calls the wallet's {wallet_fn}"));
                        }
                    }
                    [_, .., method]
                        if called
                            && !SHELL_WALLET_READS.iter().any(|&(read, _)| read == method) =>
                    {
                        findings.push(format!(
                            "{file}: {name} calls self.wallet.{}",
                            names.join(".")
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(findings.is_empty(), "{findings:#?}");
    assert_kept_kinds(&listed);
    for (from, to, reason) in &listed {
        assert!(!reason.is_empty(), "{from} → {to}: no reason");
        assert!(
            writers.contains(to),
            "{from} → {to}: not a wallet fn that takes &mut self"
        );
        assert!(
            seen.contains(&((*from).to_owned(), (*to).to_owned())),
            "{from} → {to}: not found"
        );
    }
}

/// Part of [`the_shell_writes_wallet_state_only_through_entries`] (2026-11-24, spec/15 §11.4
/// S5-9): every listed call's wallet fn has a kept kind ([`SHELL_WALLET_KINDS`]: a `Cmd`, the
/// outbox, a typed in-process entry, a composition or the debug check; 2026-11-24, S5-10: before,
/// also the approval window's four steps until S5-10), and every kind is used.
fn assert_kept_kinds(listed: &[(&str, &str, &str)]) {
    for (wallet_fn, kind) in SHELL_WALLET_KINDS {
        assert!(!kind.is_empty(), "{wallet_fn}: no kind");
        assert!(
            listed.iter().any(|&(_, to, _)| to == wallet_fn),
            "{wallet_fn}: a kind but no listed call"
        );
    }
    for (from, to, _) in listed {
        assert!(
            SHELL_WALLET_KINDS
                .iter()
                .any(|&(wallet_fn, _)| wallet_fn == *to),
            "{from} → {to}: no kept kind (a named wallet step is a `Cmd` or an answer since S5-9)"
        );
    }
}

/// The scanner of [`the_shell_writes_wallet_state_only_through_entries`] on made-up code: it can
/// fail (2026-11-22, S4c W15).
#[test]
fn wallet_chains_on_made_up_code() {
    assert_eq!(
        wallet_chains(
            "{ self.wallet.on_cmd(Cmd::Input); let a = self.wallet.evm.next_shown; \
             self.wallet .evm.approval\n.as_ref(); self.wallets.x(); my.self.wallet.y(); \
             self.wallet.idle.input(0); }"
        ),
        [
            (vec!["on_cmd".to_owned()], true),
            (vec!["evm".to_owned(), "next_shown".to_owned()], false),
            (
                vec!["evm".to_owned(), "approval".to_owned(), "as_ref".to_owned()],
                true
            ),
            (vec!["idle".to_owned(), "input".to_owned()], true),
        ]
    );
    // 2026-11-24 (S5-1 review): a turbofish call is a call; a fn value given the whole wallet
    // is the whole wallet ([`whole_wallet`]).
    assert_eq!(
        wallet_chains(
            "{ self.wallet.open_display_window::<EvilHost>(&mut h, 1); \
             self.wallet.f :: < Vec<Box<dyn Fn() -> u8>> > (x); self.wallet.g::<u8>; }"
        ),
        [
            (vec!["open_display_window".to_owned()], true),
            (vec!["f".to_owned()], true),
            (vec!["g".to_owned()], false),
        ]
    );
    assert_eq!(
        whole_wallet("{ let f = Wallet::open_display_window; f(&mut self.wallet, &mut h); }"),
        ["self.wallet"]
    );
}

// ---- The wallet fns' source check (2026-11-21, S4 W3; preflight §3.0, critique B-2) ------------

/// The fns that are wallet code but still `impl App` (preflight §3.0: the prep form; W14c makes
/// them `impl Wallet` in place), each with the S4c row that names it. A row's commit removes
/// the last shell reach of its fns and adds them here; [`wallet_fns_name_no_shell`] keeps them
/// that way until the flip. W3 (2026-11-21): the core services and the helpers the families call
/// (critique B-2; preflight §3 W3, incl. `after_settings_saved`, `bind_llm_key_to` and
/// `reconcile_settings`, which `save_settings`, `save_apikeys` and `verify_settings` call).
/// W3a (2026-11-21, critique B-1, preflight §3 W3a): the lock's two wallet halves and the
/// wallet's own lock (`lock` itself is the shell's composition: it drains for `Suspend`), every
/// per-family lock step they call (`sol_dapp_lock` through `sol_lock`) and the secret session's
/// fns (`lock` closes it; W11 opens it).
/// W4 (2026-11-21, preflight §3 W4, critique B-4): the address book (`app_book.rs`, its handler
/// `on_book` and its row presses; `on_book_row`'s offset write is `Effect::ScrollTop` since W4),
/// hidden accounts (`app_hidden.rs` but the render builder `hidden_items`), the token lists
/// (`app_tokens.rs`), the Bitcoin account view (`app_btc_view.rs`, incl. the self-less
/// `btc_source`) and the drop-down handlers of `ui/screens_links.rs` (`close_pickers`,
/// `on_links`; P6 left them there). `ui/screens_book.rs` holds no handler (B-4).
/// W5 (2026-11-21, preflight §3 W5): the AI explanation's settings (`app_llm.rs`: the worker's
/// lifecycle through `Services`, the S15 `AI 설명` handler `on_llm` and its edits, the key, the
/// connection test and its answer `on_llm_test`) and the explorer links (`app_explorer.rs`: the
/// templates, the URL helpers, the S15 card's form, the account cards' and send results' links and
/// the `Cmd::Opened` answer `on_opened`); `Launcher` is the shell's since W1. Neither file had
/// shell reach left (S4b P2 and P3 removed it), so the row only lists its fns.
/// W6 (2026-11-21, preflight §3 W6): the received history (`app_received.rs`: which cards are
/// shown, the list keys, the read jobs, the main-timer part `received_tick`, which reads the
/// wallet's main-window mirror `main_hidden` since W3, the answers and the activity cards' presses;
/// `received_lock` is W3a's) and the side-file choices (`app_sidecar.rs`: the E-VLT-006 overlays'
/// key results and presses and the journal hold of the send forms). The overlays' render
/// builders (`journal_send_items`, `journal_closed_items`, `refusal_items`, `advanced_link`,
/// `meta_overlay`, `journal_overlay`) stay out (D-21; S4d E0c), and with them the free fn
/// `local_time` (`yw_win::time::local_wall_ms`): no wallet fn formats a local time (plan D-30).
/// Neither file had shell reach left, so the row only lists its fns.
/// W7 (2026-11-21, preflight §3 W7): `HyperCore` (`app_hypercore.rs`: the Hyperliquid site facts,
/// the reads and the main-timer part `hc_tick`, which reads the wallet's main-window mirror
/// `main_hidden` since W3, the S-HC form, its review, prepare, consumed handler and signing
/// results) and Zcash (`app_zec.rs`: the tab, the account and its key source, the reads, the
/// review, plan and queue entry, prepare, the consumed handler, the key worker's outcomes — the
/// journal before the broadcast — and the tracking; `zec_lock` is W3a's), with their handlers in
/// `ui/screens_hypercore.rs` (`on_hc`, `on_hc_edit`) and `ui/screens_zec.rs` (`on_zec_edit`,
/// `on_zec`, `on_zec_indexed`). The approval entry they call (`show_next_approval`,
/// `show_ready_draft_at`, `after_pending_open`, `approval_lang`, `show_failure` in
/// `app_approval.rs`) is W14a's, and the render helpers `hc_foldable`, `zec_hw_slots` and
/// `zec_evm_indices` flip at W14c (preflight §3.0). Neither file had shell reach left, so the row
/// only lists its fns. W7 review (2026-11-21): the check follows every call receiver
/// ([`app_calls`]); before, only `self.<fn>(` calls, so "no transitive shell reach" held for those
/// only. `prepare_hypercore`'s `Self::new_approval_id()` (W10's, self-less and pure) is the one
/// `Self::` call of a W7 fn, and no W7 fn calls through a closure's `app.`.
/// W8 (2026-11-21, preflight §3 W8): Solana (`app_sol.rs`: the cluster, endpoint and accounts,
/// the tab, adding, renaming and hiding accounts, the balances and tokens, the main-timer part
/// `sol_balance_tick`, which reads the wallet's main-window mirror `main_hidden` since W3, the
/// send form, its review, prepare, preview, consumed handler, pre-sign check, signing results,
/// tracking and the account scan, incl. the self-less `sol_text`; `app_sol_commands.rs`: the
/// handlers `on_sol_edit`, `on_sol`, `on_sol_indexed` and their helpers; `app_sol_dapp.rs`: the
/// dApp transaction's refusal, prepare, preview, draft, consumed handler, pre-sign check,
/// signing result — the grant re-check before the answer — and broadcast; `sol_lock` and
/// `sol_dapp_lock` are W3a's, the test adapter `on_sol_command` is test code). The approval
/// entry they call (`show_next_approval`, `show_ready_draft`, `show_ready_draft_at`,
/// `approval_lang`, `show_failure` in `app_approval.rs`) is W14a's, the browser and card fns
/// (`respond`, `push_sign_waiter`, `take_sign_waiter`, `card_begin` …) W11's, and the render
/// helpers `sol_activity_tx_ids` and `sol_picker_entries` flip at W14c (preflight §3.0). None of
/// the three files had shell reach left, so the row only lists its fns. `on_sol_previewed` and
/// `sol_dapp_draft` call W10's `Self::new_approval_id()` (self-less and pure); no W8 fn calls
/// through a closure's `app.`.
/// W9 (2026-11-22, preflight §3 W9): Bitcoin (`app_btc.rs`'s `impl App` block: the controller
/// calls `btc_call`, `btc_update`, `btc_call_and_repaint` and the batch `btc_apply`/
/// `btc_apply_rest`, the settings save, the tab, the main-timer part `btc_tick`, the key
/// worker's and the RPC worker's results, the network and indexer settings, discovery, receive
/// and copy, the send and bump forms and their reviews, the signed-transaction choices, prepare,
/// the consumed handler `btc_consumed`, `btc_approval_finished`, the account labels and the
/// controller context `btc_ctx`; `btc_lock` is W3a's, the `BtcUi` controller above the block is
/// no `impl App`; `app_btc_commands.rs`: the form reads and writes, the handlers `on_btc_edit`,
/// `on_btc`, `on_btc_esplora`, `on_btc_indexed`, `on_btc_activity` and their helpers; the test
/// adapter `on_btc_command` is test code). The approval entry they call
/// (`show_next_approval_then`, `show_ready_draft_at`, `after_pending_open`, `approval_lang`,
/// `show_failure` in `app_approval.rs`) is W14a's, the card and site fns (`card_begin`,
/// `btc_selected_card_gate`, `btc_addresses_removed_from_sites`) W11's and the backup gates
/// (`btc_backup_gate`, `mn_send_blocked`, `mn_unconfirmed`, `backup_refused_text`,
/// `mnemonic_tagged`) W12's. Neither file had shell reach left, so the row only lists its fns.
/// `prepare_btc` calls W10's `Self::new_approval_id()` (self-less and pure); no W9 fn calls
/// through a closure's `app.`.
/// W10 (2026-11-22, preflight §3 W10): EVM (`app_evm.rs`'s `impl App` block: the active chain
/// and its job, the account choice and the own accounts, the known addresses and token lists,
/// the unlock part `evm_after_unlock`, the key worker's outcomes with the signing result
/// `on_signed` — the result to `browser_tx_signed` (W11's), then the broadcast job; on `Ok` that
/// call only files the site's waiter under the tx hash, and the grant re-check and the answer
/// are `browser_broadcast`'s when the broadcast result arrives (2026-11-22 W10 review: the
/// goldens pin that `on_signed` still makes the call, not its order within the entry, which no
/// answer can observe) — and the signing slots, the RPC worker's events, the balances, the
/// chain check, the tracking and the broadcast result `on_broadcast`, the main-timer parts
/// `evm_tick`, `evm_tick_rest` and `evm_balance_tick`, which reads the wallet's main-window mirror
/// `main_hidden` since W3, the send timer, the send form, its quote and review, replace, resend
/// and discard, the copy helpers and their answer `copy_done`, the token lookup, the chain form,
/// its probe, delete and re-pin, the fee caps, the text helpers and the self-less
/// `new_approval_id`; `rpc` is W3's, `evm_lock` W3a's, and the approval queue entry
/// `enqueue_app` and `approval_finished` W14a's; `app_evm_commands.rs`: the form reads, the
/// handlers `on_evm_edit`, `on_evm`, `on_evm_indexed` and their helpers, and the self-less
/// `record_hash`). The approval entry they call (`enqueue_app`, `after_pending_open`,
/// `on_simulating`, `on_typed_facts`, `on_prepared`, `on_resimulated`, `tick_approval`) is
/// W14a's, the browser and card fns (`browser_tx_signed`, `browser_broadcast`,
/// `browser_sign_cancelled`, `browser_tick`, `chain_removed_from_sites`, `reset_read_chain`,
/// `evm_selected_card_gate`) W11's, the phrase fns (`evm_selected_gate`, `mn_send_blocked`,
/// `evm_account_unconfirmed`, `backup_refused_text`, `mnemonic_account`, `mnemonic_named`,
/// `mnemonic_source`) W12's, and the render helpers `activity_rows` (`RENDER_LOCAL_TIME`, gone
/// 2026-11-22 S4d E0c) and
/// `picker_entries` flip at W14c (preflight §3.0). Neither file had shell reach left, so the row
/// only lists its fns. `on_send_timer`'s closure `|app: &Self|` reads a wallet field only (no
/// call); no other W10 fn takes an `App` in a closure or calls through an `App::`/`Self::` path.
/// W11 (2026-11-22, preflight §3 W11, critique B-4): the dApp sites, the browser core, the
/// grants, the waiters and the card step (`app_chain_sites.rs`: the Solana and Bitcoin sites'
/// rows, connect choices, preflight, sign drafts, the waiter `chain_waiter`, the grant re-checks
/// `sol_grant_holds`/`btc_grant_holds`/`chain_grant_holds` and the answer
/// `browser_chain_message_signed`, the removals and `disconnect_chain_site`; `app_browser.rs`:
/// the grant writes `write_grants`/`flush_grant_writes`, the main-timer part `browser_tick`, the
/// unlock parts, the dApp event `on_dapp_event` and its answer `respond`, the grants, the
/// refusals, the site request and its unlock window `open_unlock_for_dapp` (the secret seam, W3a's
/// `open_input*`), cancel, preflight, revoke and disconnect, the account, key and chain
/// removals, the connect result, the sign waiters and their grant re-checks `evm_grant_holds`/
/// `waiter_grant_holds` before the answers `browser_tx_signed`, `browser_message_signed`,
/// `browser_sign_cancelled` and `browser_broadcast` (spec/05 §4.5), `network_url_changed`,
/// `reset_read_chain` and `waiting_origins`; `vault_view`, `wallet_view` and `sync_browser` are
/// W3's, `browser_lock_begin` W3a's; the pipe server is the shell's `PipeHost` since W1;
/// `app_card.rs`: the card names, enrolment, the card step `card_begin` with its gates, PIN window
/// `card_open_pin`, submit, cancel, `card_site_gone`/`card_site_check`, the step's form lines and
/// notices, its release and outcome filter and the main-timer part `card_tick`; `card_lock` is
/// W3a's; `ui/screens_sites.rs`: the S13 handler `on_sites`). The render builders stay out (D-21;
/// S4d E0c): `card_pin_banner` (its callers are the screens' render code) and S13's
/// `sites_page`, `sites_screen`, `chain_site_cards` and `unlock_pending_text`; `Page::button`
/// (B-4's `button`) is no `impl App` fn, and the test adapters `browser_view_current` and
/// `on_sites_command` are test code. The approval entry they call (`show_next_approval`,
/// `show_next_approval_then`, `after_pending_open`, `approval_lang`, `close_approval_window` in
/// `app_approval.rs`, `approval_finished` in `app_evm.rs`) is W14a's, the phrase and `YubiKey` fns
/// (`btc_source_unconfirmed`, `evm_account_unconfirmed`, `sol_source_unconfirmed`,
/// `refuse_unconfirmed`, `mn_connect_tag`, `mnemonic_named`, `yk_enrolled`) W12's and the
/// `WalletConnect` fns (`origin_display`, `site_origin_text`, `wc_after_unlock`,
/// `wc_disconnect_all`, `wc_grants_changed`) W13's. None of the four files had shell reach left,
/// so the row only lists its fns. The self-less `chain_waiter`, `passphrase_refusal`,
/// `card_role`, `card_outcome_ticket` and `card_outcome_matches` are called as `Self::<fn>(`
/// (W14c-2 rewrites those paths, critic C10); no W11 fn takes an `App` in a closure.
/// 2026-11-22 (S4 W11): a `static`, not a `const` (before, `const`): at 617 entries the table
/// passes clippy's `large_const_arrays` size (16 KiB), and a `static` is one copy, not one per use.
/// W12 (2026-11-22, preflight §3 W12, critic C12): imported keys, recovery phrases and the
/// `YubiKey` purposes (`app_keys.rs`: the imported keys, the key start, reveal and removal and
/// the S-keys handler `on_keys`; `app_mnemonics.rs`: the phrases' names and accounts, the backup
/// gates, the S-mnemonics handlers `on_mn`/`on_mn_edit`, the phrase windows' submit, cancel and
/// hold `mn_submit`/`mn_cancel`/`mn_hold_complete` and the key worker's outcomes;
/// `app_yubikey.rs`, `app_yubikey/connect.rs`, `app_yubikey/manage.rs`: the wizard, its PIN,
/// counter and card-secret windows, the connect and manage flows, their handlers and outcomes;
/// `yk_words_dropped` is W3a's, the test adapter `on_keys_command` is test code) and, in
/// `app.rs`, the secret windows' purposes: `on_submit`, `preview_import`, `on_cancel`,
/// `challenge_id` and the wallet's half of the secret form's actions, `on_secret_action` (the
/// typed in-process entry `SecretAction`, plan §3.6), with its read `secret_session_is`. The
/// shell's `apply_form_action` keeps the window's own arms (repaint, paste, copy) and calls it;
/// before W12 that one fn held both halves (critic C12). The phrase banners' render builders
/// `mn_receive_banner`, `mn_signing_banner` and `mn_backup_now` stay out (D-21; S4d E0c). The
/// approval entry they call (`approval_lang`) is W14a's, the `WalletConnect` fn `origin_display`
/// W13's, and the render helpers `{evm,sol,btc,zec}_removed` (`ui/removed.rs`) flip at W14c.
/// W3b (2026-11-22, preflight §3 W3b, critique B-3, critic C11; after W12 as C2.2 orders it):
/// the core screens, the key results, the settings and the RPC rows of `app.rs` — the key
/// worker's results `key_result` (the entry `on_key_result`, which drains, stays the shell's),
/// the vault status `on_status`, `reload_after_failed_start`, the RPC test answer
/// `on_rpc_event`, the core screens' handler `on_core` and its rows `on_core_row`, the RPC rows
/// and templates (`delete_rpc_url`, `save_template_credentials` … `test_network`,
/// `open_rpc_row`), the account choice, rename, hiding and auto-lock saves, the `완료` screens
/// (`clear_done`, `done_connect*`), `close_overlay_in_place`, `confirm_yes`, the settings
/// file's accept and restore, the receive refusal `refuse_receive`, the early reads `reads_due`
/// and the idle part `idle_tick` with `idle_window`, `first_run_pending` and
/// `discard_first_run`. Two had shell reach, removed here: `idle_window` read the shell's
/// secret window record (`App::secret`) and now reads the wallet's secret session (its kind,
/// serial and shown flag); `on_core`'s `종료` arm called the shell's composition `shutdown`,
/// which is now split like the lock (owner's second batch item 1): the wallet's halves
/// `shutdown_begin`, `shutdown_steps` (the wallet's own lock for `Shutdown`, a `WalletLock`,
/// which has no `Suspend`) and `shutdown_after_wait`, listed here, and the shell's `App::shutdown`,
/// which `on_command` runs right after the press ([`the_shutdown_composition_runs_from_the_shell`]).
/// `after_settings_saved`, `bind_llm_key_to` and `reconcile_settings` are W3's (preflight §3
/// W3). The approval entry they call (`show_next_approval`, `after_pending_open`, …) is W14a's
/// and the reset and `WalletConnect` fns (`on_wallet_reset`, `reset_absorbs_load`,
/// `wc_disconnect_all`, …) W13's.
/// W13 (2026-11-22, preflight §3 W13, critique B-4, B-5): the reset and `WalletConnect`
/// (`app_reset.rs`'s `impl App` block: the timed waits `needs_accounts`, `wait_tick`,
/// `wait_retry`, `sends_in_flight`, S22's open, cancel, phrase and state replacement, the reset
/// `reset_execute` (the lock first, the file moves on the key worker) and its result
/// `on_wallet_reset`, `reset_absorbs_load`, the hold's wallet halves `reset_hold_begin` and
/// `reset_hold_tick`, the handlers `on_reset`/`on_reset_edit` and their helpers; `request_meta`
/// is W3's, `hold_cancel` W3a's, the hold area's hit test and capture the shell's since W1;
/// `app_walletconnect.rs`'s two `impl App` blocks: the session origins and the approval
/// window's decoration `wc_peer_of` … `wc_connect_patch`, the worker's lifetime through
/// `Services` (`wc_start` … `wc_shutdown`), its events `on_wc_event`, the session store, the
/// grant pruning, pairing and the QR inputs the shell read with the press, the project id and
/// the disconnects; `ui/screens_walletconnect.rs`: the panel's handlers `on_wc` and
/// `on_wc_edit`, B-4) and the wallet's halves of the `rpc.json` import (critique B-5: the
/// shell's press handler `on_rpc_import` and `begin_rpc_import`/`delete_rpc_json` find, read
/// and delete the file, O-13; the parsed plan enters through the typed in-process entry
/// `on_rpc_json_read`, never a `Cmd`, and waits in the wallet for `finish_rpc_import`, which
/// applies it, saves, fills the template's gaps and queues the tests; `rpc_import_cancel`,
/// `rpc_json_delete_asked`, `on_rpc_json_deleted` and the band helper `push_rejected`; before
/// W13 those writes were in the shell's fns, [`the_rpc_import_plan_enters_the_wallet_typed`]).
/// The render builders stay out (D-21; S4d E0c): the panel's `wc_panel`, `wc_setup_card`,
/// `wc_project_row`, `wc_session_cards` and the import card `rpc_import_section`; the test
/// adapter `on_rpc_import_command` is test code. The approval entry they call
/// (`approval_finished` in `app_evm.rs`, `approval_lang` in `app_approval.rs`) is W14a's. None
/// of the files had other shell reach left, so the row lists its fns; no W13 fn is self-less
/// or takes an `App` in a closure.
/// W14a (2026-11-22, preflight §3 W14a, critic C5; owner's second batch: the approval code
/// stays in `app_approval.rs`, no `wallet_approval.rs`): the approval queue, prepare and results
/// (`app_approval.rs`: the queue entry `show_next_approval*` and the steps kept for an open
/// `run_after_open` … `approval_open_answered`, the connect state, the open `open_approval` and
/// its answer `on_approval_opened`, `approval_open_failed`, the preparation `start_prepare`,
/// `prepare_transaction`, `prepare_site`, the message chain and language helpers, the results
/// `on_typed_facts`, `on_simulating`, `on_prepared`, `on_resimulated`, the drafts
/// `show_ready_draft*`, the failure `show_failure`, the end `close_approval_window`/
/// `finish_approval`, `shown_now`, the main-timer part `tick_approval` and the view
/// `rebuild_view*`; `app_evm.rs`: the app send's queue entry `enqueue_app` and
/// `approval_finished`) and the AI explanation's flow, which the preflight left unplaced
/// (`llm_busy`, `ai_after`, `ai_ready*`, `ai_tick`, `ai_retry`, `on_llm_done`). Their last shell
/// reach is removed here: `ai_after` invalidated the AI body and A01 and `ai_tick` the AI body
/// (`approval_win`); both now emit `Effect::Approval(ApprovalEffect::RepaintAi)` (standing
/// decision, spec/15 §18 23). The test builds' pairing check `assert_flow_and_window_in_step`
/// (the shell's) is no longer called by `on_approval_opened` and `close_approval_window` (critic
/// C5; `App::drain` checks it; [`wallet_fns_name_no_shell_in_test_builds`]). The shell's fns of
/// the file stay out: the executor arm `apply_approval_effect` and its window fns, the window
/// procedures, `run_steps`/`run_step`, the paint fns, `ai_scroll_by` and the tests' entries. The
/// approval entry's W14b half (`approved`, `start_resimulation`, `consume_and_sign`,
/// `dispatch_evm_sign`, `on_approval_input`, `approval_event`, `retry_action`) is W14b's.
/// `prepare_transaction`, `prepare_site` and `on_typed_facts` call W10's self-less
/// `new_approval_id` as `Self::new_approval_id()` (W14c-2 rewrites those paths, critic C10); no
/// W14a fn takes an `App` in a closure.
/// W14b (2026-11-22, preflight §3 W14b, critic C5; in place, no `wallet_approval.rs`): approve,
/// re-simulation and consume (`app_approval.rs`: `approved` — the L4(c) chain check, then the
/// fresh-simulation decision —, `start_resimulation`, `consume_and_sign`, the only production
/// `.consume(` ([`the_only_consume_is_wallet_code`]), `dispatch_evm_sign`, the flow's input
/// handler `on_approval_input` and `approval_event`, and `retry_action`, which the preflight
/// left unplaced). Their last shell reach is removed here: `on_approval_input` called the test
/// builds' pairing check `assert_flow_and_window_in_step` first (critic C5); the shell's senders
/// `window_event`/`window_signal` make it right before they send the input. The window's
/// sampling, mapping and sending stay the shell's (`window_event`, `window_signal`, `run_step`).
/// The card, waiter and grant fns they call (`card_begin`, `push_sign_waiter`, …) are W11's, the
/// consumed handlers (`sol_consumed`, `btc_consumed`, `zec_consumed`, `hc_consumed`,
/// `sol_dapp_consumed`) W7's–W9's and the AI flow (`ai_retry`) W14a's. `consume_and_sign` calls
/// W11's self-less `chain_waiter` as `Self::chain_waiter(` (W14c-2, critic C10); no W14b fn
/// takes an `App` in a closure.
/// W14c (2026-11-22, preflight §3 W14c, critic C10, C16; owner's second batch item 1): the flip.
/// W14c-1 re-blocked the `impl App` blocks so that every run of listed fns is a block of its own;
/// W14c-2 made those blocks `impl Wallet` in place (no fn changed file), so every fn listed here
/// is now `impl Wallet` and [`wallet_fns_name_no_shell`] finds them there. The row adds the
/// `impl App` render helpers the listed fns call, which flip with them (preflight §3.0, plus
/// what that list missed): `account_label`, `activity_rows`, `meta_activity_row`,
/// `record_status`, `evm_pref_title`, `network_label`, `evm_last_balance`, `evm_removed`,
/// `picker_entries`, `picker_known`, `card_source`, `sol_activity_counterparties`,
/// `sol_activity_tx_ids`, `sol_picker_entries`, `sol_last_balance`, `sol_removed`,
/// `btc_last_balance`, `btc_removed`, `zec_activity_recipients` (called across a line break, so
/// W14c-1's call scan missed it and W14c-2 gave it its block), `zec_evm_indices`,
/// `zec_hw_slots`, `zec_last_balance`, `zec_removed` and `hc_foldable`. `activity_rows` and
/// `meta_activity_row` still format a local time through `format_local`
/// (`RENDER_LOCAL_TIME`, plan D-30: S5's; 2026-11-22 S4d E0c: no longer, see below).
/// W15 (2026-11-22, plan §5 W15 as the owner's second batch amends it, critique B-1, B-5): the
/// wallet's `on_cmd` and its routers (`on_press`, `on_family`, `on_field_edit`; before, `impl
/// App`), the plain-data entries it now takes (`activate` for `Cmd::Activate`, `timer_part` for
/// `Cmd::Tick`), the worker events' typed entry `worker_event` (was the `match` of
/// `App::drain_events`), and the wallet halves the shell's former writes became:
/// `on_folder_missing` (`Cmd::FolderMissing`), `drop_clip_notice`, `forget_copy_mark`,
/// `toggle_ai_panel` (`Step::AiExpand`), `hold_shown_ai_for_ack` (the AI body's paint) and the
/// start steps `install_commit_read`, `wer_unprotected_noted`, `browser_attached`,
/// `workers_attached`. Each is called from the shell only as [`SHELL_WALLET_CALLS`] lists.
/// S5-5 (2026-11-24, spec/15 §11.4 S5-5): `screen`, the screen's one entry (`&self`; the
/// builders it calls are yw-engine's `impl Screen<'_>`, not `impl Wallet`), which yw-app's
/// `App::items` calls (a read, so not a [`SHELL_WALLET_CALLS`] line). S5-10 (2026-11-24, spec/15
/// §11.4 S5-10): `timer_tail`, the window timer's tail after its `Tick` (`ApprovalSignal::TimerTail`;
/// was the shell's `Step::TimerTail` arm); `toggle_ai_panel` and `hold_shown_ai_for_ack` above
/// are reached through `ApprovalSignal::AiExpand`/`AiPaint` since, no longer from the shell.
static WALLET_FNS: [(&str, &str); 1101] = [
    ("UX", "visible_sites"),
    ("W3", "key"),
    ("W3", "set_mode"),
    ("W3", "passphrase_unverified"),
    ("W3", "set_screen"),
    ("W3", "return_to"),
    ("W3", "remembered_place"),
    ("W3", "enter_screen"),
    ("W3", "refresh"),
    ("W3", "banner"),
    ("W3", "notice"),
    ("W3", "error_banner"),
    ("W3", "clock"),
    ("W3", "secret_purpose"),
    ("W3", "secret_form"),
    ("W3", "secret_open"),
    ("W3", "recovered_text"),
    ("W3", "recovery_failure"),
    ("W3", "password_failure"),
    ("W3", "save_meta"),
    ("W3", "save_settings"),
    ("W3", "after_settings_saved"),
    ("W3", "save_apikeys"),
    ("W3", "bind_llm_key_to"),
    ("W3", "verify_settings"),
    ("W3", "reconcile_settings"),
    ("W3", "url_networks"),
    ("W3", "network_name"),
    ("W3", "account_rows"),
    ("W3", "form_text"),
    ("W3", "form_text_wiping"),
    ("W3", "take_cred"),
    ("W3", "read_cred"),
    ("W3", "template_key"),
    ("W3", "template_stored"),
    ("W3", "template_addresses"),
    ("W3", "generation_plan"),
    ("W3", "fill_template_gaps"),
    ("W3", "set_rpc_message"),
    ("W3", "queue_rpc_tests"),
    ("W3", "next_rpc_test"),
    ("W3", "rpc"),
    ("W3", "request_meta"),
    ("W3", "vault_view"),
    ("W3", "wallet_view"),
    ("W3", "sync_browser"),
    ("W3a", "lock_steps"),
    ("W3a", "lock_after_wait"),
    ("W3a", "lock_wallet"),
    ("W3a", "browser_lock_begin"),
    ("W3a", "card_lock"),
    ("W3a", "close_secret"),
    ("W3a", "evm_lock"),
    ("W3a", "sol_lock"),
    ("W3a", "sol_dapp_lock"),
    ("W3a", "btc_lock"),
    ("W3a", "zec_lock"),
    ("W3a", "received_lock"),
    ("W3a", "hold_cancel"),
    ("W3a", "yk_words_dropped"),
    ("W3a", "begin_secret"),
    ("W3a", "open_input"),
    ("W3a", "open_input_then"),
    ("W3a", "open_input_with"),
    ("W3a", "on_secret_opened"),
    ("W3a", "open_display"),
    ("W3a", "open_display_then"),
    ("W3a", "open_display_with"),
    ("W3a", "take_display_secret"),
    ("W3a", "drop_display_secret"),
    ("W4", "book_look_alike"),
    ("W4", "send_look_alike"),
    ("W4", "book_rows"),
    ("W4", "target_contacts"),
    ("W4", "favorite_contacts"),
    ("W4", "in_book"),
    ("W4", "send_target"),
    ("W4", "send_recipient"),
    ("W4", "result_recipient"),
    ("W4", "fill_recipient"),
    ("W4", "open_save_prompt"),
    ("W4", "save_prompt"),
    ("W4", "save_book_form"),
    ("W4", "toggle_favorite"),
    ("W4", "delete_book_entry"),
    ("W4", "activity_counterparty"),
    ("W4", "save_activity_address"),
    ("W4", "on_book_edit"),
    ("W4", "on_book"),
    ("W4", "book_chip"),
    ("W4", "book_btc_pick"),
    ("W4", "on_book_row"),
    ("W4", "book_copy"),
    ("W4", "btc_picker_entries"),
    ("W4", "hidden_rows"),
    ("W4", "on_hidden"),
    ("W4", "unhide"),
    ("W4", "evm_token_hidden"),
    ("W4", "evm_hide_zero"),
    ("W4", "evm_token_rows"),
    ("W4", "toggle_evm_token_hidden"),
    ("W4", "set_evm_hide_zero"),
    ("W4", "request_delete_token"),
    ("W4", "token_delete_target"),
    ("W4", "delete_token"),
    ("W4", "token_delete_target_of"),
    ("W4", "sol_token_network"),
    ("W4", "sol_token_hidden"),
    ("W4", "toggle_sol_token_hidden"),
    ("W4", "btc_label_of"),
    ("W4", "btc_is_hidden"),
    ("W4", "btc_source"),
    ("W4", "btc_source_text"),
    ("W4", "btc_visible_rows"),
    ("W4", "btc_hidden_balance"),
    ("W4", "btc_can_hide"),
    ("W4", "btc_rename_start"),
    ("W4", "btc_rename_cancel"),
    ("W4", "btc_save_rename"),
    ("W4", "btc_hide_selected"),
    ("W4", "close_pickers"),
    ("W4", "on_links"),
    ("W5", "llm_reconfigure"),
    ("W5", "llm_shutdown"),
    ("W5", "open_llm_settings"),
    ("W5", "on_llm_edit"),
    ("W5", "llm_message"),
    ("W5", "llm_delete_key"),
    ("W5", "llm_preset"),
    ("W5", "llm_set_effort"),
    ("W5", "on_llm"),
    ("W5", "llm_toggle"),
    ("W5", "llm_key_withheld"),
    ("W5", "llm_confirm_on"),
    ("W5", "llm_save"),
    ("W5", "llm_save_key"),
    ("W5", "llm_store_key"),
    ("W5", "llm_test"),
    ("W5", "on_llm_test"),
    ("W5", "events_queue"),
    ("W5", "llm_running"),
    ("W5", "user_chain_explorer"),
    ("W5", "explorer_default_templates"),
    ("W5", "explorer_override"),
    ("W5", "explorer_templates"),
    ("W5", "explorer_url"),
    ("W5", "explorer_tx_url"),
    ("W5", "explorer_address_url"),
    ("W5", "open_explorer_tx"),
    ("W5", "open_explorer_address"),
    ("W5", "copy_explorer_tx"),
    ("W5", "open_explorer"),
    ("W5", "on_opened"),
    ("W5", "explorer_networks"),
    ("W5", "explorer_net_name"),
    ("W5", "on_explorer_edit"),
    ("W5", "explorer_start_edit"),
    ("W5", "explorer_cancel_edit"),
    ("W5", "explorer_store"),
    ("W5", "explorer_save_edit"),
    ("W5", "explorer_reset"),
    ("W5", "explorer_card"),
    ("W5", "explorer_result"),
    ("W5", "explorer_activity"),
    ("W5", "on_explorer"),
    ("W5", "explorer_activity_link"),
    ("W6", "received_shown"),
    ("W6", "received_explorer_net"),
    ("W6", "received_key"),
    ("W6", "received_tokens"),
    ("W6", "received_kind"),
    ("W6", "received_pending"),
    ("W6", "received_list"),
    ("W6", "received_pending_sum"),
    ("W6", "received_assets"),
    ("W6", "received_flush"),
    ("W6", "matching_contacts"),
    ("W6", "contacts_last"),
    ("W6", "activity_last"),
    ("W6", "coins_last"),
    ("W6", "clamp_pages"),
    ("W6", "received_prepare"),
    ("W6", "received_start"),
    ("W6", "received_tick"),
    ("W6", "received_now"),
    ("W6", "received_event"),
    ("W6", "on_received"),
    ("W6", "meta_unreadable"),
    ("W6", "journal_unreadable"),
    ("W6", "choose_sidecar"),
    ("W6", "journal_choice_closed"),
    ("W6", "on_sidecar_resolved"),
    ("W6", "on_sidecar"),
    ("W6", "reset_elapsed"),
    ("W6", "journal_hold"),
    ("W7", "hl_site_facts"),
    ("W7", "hl_l1_origin"),
    ("W7", "hc_network"),
    ("W7", "hc_endpoint"),
    ("W7", "hc_visible"),
    ("W7", "hc_refresh"),
    ("W7", "hc_tick"),
    ("W7", "hc_rpc_event"),
    ("W7", "hc_set_status"),
    ("W7", "hc_open_form"),
    ("W7", "hc_evm_tokens"),
    ("W7", "hc_spot_rows"),
    ("W7", "hc_balances"),
    ("W7", "hc_available"),
    ("W7", "hc_form_available"),
    ("W7", "hc_fill_max"),
    ("W7", "hc_build"),
    ("W7", "hc_validate"),
    ("W7", "hc_toggle_ack"),
    ("W7", "hc_can_review"),
    ("W7", "hc_review"),
    ("W7", "prepare_hypercore"),
    ("W7", "hc_consumed"),
    ("W7", "hc_message_signed"),
    ("W7", "hc_sign_cancelled"),
    ("W7", "hc_approval_finished"),
    ("W7", "hc_open_from_evm"),
    ("W7", "hc_system_recipient_error"),
    ("W7", "zec_tab_active"),
    ("W7", "zec_select_tab"),
    ("W7", "zec_network"),
    ("W7", "zec_account"),
    ("W7", "zec_records"),
    ("W7", "zec_known"),
    ("W7", "zec_check_recipient"),
    ("W7", "zec_journal_damaged"),
    ("W7", "zec_url"),
    ("W7", "zec_ensure_account"),
    ("W7", "zec_apply_source"),
    ("W7", "zec_hw_state"),
    ("W7", "zec_card_records_changed"),
    ("W7", "zec_accounts_using_card"),
    ("W7", "zec_all_terminal"),
    ("W7", "zec_source_in_use"),
    ("W7", "zec_use_hardware"),
    ("W7", "zec_imported_keys"),
    ("W7", "zec_selected_imported"),
    ("W7", "zec_use_mnemonic"),
    ("W7", "zec_source_label"),
    ("W7", "zec_use_imported"),
    ("W7", "zec_imported"),
    ("W7", "zec_remove_block"),
    ("W7", "zec_imported_removed"),
    ("W7", "zec_set_account"),
    ("W7", "zec_enable"),
    ("W7", "zec_disable"),
    ("W7", "zec_set_indexer"),
    ("W7", "zec_refresh"),
    ("W7", "zec_tick"),
    ("W7", "zec_backup_gate"),
    ("W7", "zec_review"),
    ("W7", "zec_plan"),
    ("W7", "zec_enqueue"),
    ("W7", "prepare_zec"),
    ("W7", "zec_consumed"),
    ("W7", "zec_approval_finished"),
    ("W7", "zec_card_cancelled"),
    ("W7", "zec_key_outcome"),
    ("W7", "zec_send"),
    ("W7", "zec_resend_due"),
    ("W7", "zec_journal"),
    ("W7", "zec_rpc_event"),
    ("W7", "zec_track"),
    ("W7", "on_hc"),
    ("W7", "on_hc_edit"),
    ("W7", "on_zec_edit"),
    ("W7", "on_zec"),
    ("W7", "on_zec_indexed"),
    ("W8", "sol_cluster"),
    ("W8", "sol_endpoint"),
    ("W8", "sol_account_rows"),
    ("W8", "sol_selected"),
    ("W8", "sol_records"),
    ("W8", "sol_journal_damaged"),
    ("W8", "sol_pending"),
    ("W8", "sol_label"),
    ("W8", "sol_title"),
    ("W8", "sol_known"),
    ("W8", "sol_select_tab"),
    ("W8", "sol_ensure_account"),
    ("W8", "sol_add_account_clicked"),
    ("W8", "sol_add_account_of"),
    ("W8", "sol_add_account"),
    ("W8", "sol_select_account"),
    ("W8", "sol_save_rename"),
    ("W8", "sol_hide_selected"),
    ("W8", "sol_mnemonic_account_added"),
    ("W8", "on_sol_keys"),
    ("W8", "sol_refresh_balances"),
    ("W8", "sol_balance"),
    ("W8", "sol_token_holdings"),
    ("W8", "sol_token_holding"),
    ("W8", "sol_assets"),
    ("W8", "sol_select_asset"),
    ("W8", "sol_rpc_event"),
    ("W8", "sol_tick"),
    ("W8", "sol_balance_tick"),
    ("W8", "sol_open_send"),
    ("W8", "sol_can_resend"),
    ("W8", "sol_send_again"),
    ("W8", "sol_form_sender"),
    ("W8", "sol_validate_send"),
    ("W8", "sol_fill_max"),
    ("W8", "sol_scan_target"),
    ("W8", "sol_move_target_ok"),
    ("W8", "sol_can_review"),
    ("W8", "sol_review_blocker"),
    ("W8", "sol_review_item"),
    ("W8", "sol_review"),
    ("W8", "sol_approval_finished"),
    ("W8", "prepare_sol"),
    ("W8", "on_sol_previewed"),
    ("W8", "sol_consumed"),
    ("W8", "sol_consumed_card"),
    ("W8", "sol_presign"),
    ("W8", "sol_abort_message"),
    ("W8", "sol_send_failed"),
    ("W8", "sol_abort_sign"),
    ("W8", "on_sol_presigned"),
    ("W8", "on_sol_signed"),
    ("W8", "sol_sign_cancelled"),
    ("W8", "sol_schedule_tracking"),
    ("W8", "sol_send_now_target"),
    ("W8", "sol_send_now"),
    ("W8", "sol_tick_tracking"),
    ("W8", "on_sol_tracked"),
    ("W8", "sol_record_status"),
    ("W8", "sol_url_changed"),
    ("W8", "sol_copy_address"),
    ("W8", "sol_open_scan"),
    ("W8", "sol_scan_again"),
    ("W8", "sol_scan_balances"),
    ("W8", "sol_start_scan"),
    ("W8", "sol_scan_rows"),
    ("W8", "sol_scan_add"),
    ("W8", "sol_scan_move"),
    ("W8", "sol_text"),
    ("W8", "sol_edit_text"),
    ("W8", "on_sol_edit"),
    ("W8", "sol_set_cluster"),
    ("W8", "sol_save_fees"),
    ("W8", "on_sol"),
    ("W8", "on_sol_indexed"),
    ("W8", "sol_dapp_refusal"),
    ("W8", "prepare_sol_dapp"),
    ("W8", "on_sol_dapp_previewed"),
    ("W8", "sol_dapp_draft"),
    ("W8", "sol_dapp_consumed"),
    ("W8", "sol_dapp_presign"),
    ("W8", "on_sol_dapp_presigned"),
    ("W8", "sol_dapp_send_failed"),
    ("W8", "on_sol_dapp_signed"),
    ("W8", "sol_dapp_min_context_slot"),
    ("W8", "browser_sol_broadcast"),
    ("W9", "btc_call"),
    ("W9", "btc_controller"),
    ("W9", "btc_update"),
    ("W9", "btc_call_and_repaint"),
    ("W9", "btc_apply"),
    ("W9", "btc_apply_rest"),
    ("W9", "btc_save_settings"),
    ("W9", "btc_tab_active"),
    ("W9", "btc_select_tab"),
    ("W9", "btc_after_meta"),
    ("W9", "btc_journal_changed"),
    ("W9", "btc_open_tab_if_idle"),
    ("W9", "btc_tick"),
    ("W9", "btc_key_outcome"),
    ("W9", "btc_rpc_event"),
    ("W9", "btc_url_changed"),
    ("W9", "btc_enable"),
    ("W9", "btc_disable"),
    ("W9", "btc_choose_network"),
    ("W9", "btc_mismatch_keep_meta"),
    ("W9", "btc_mismatch_use_settings"),
    ("W9", "btc_set_indexer"),
    ("W9", "btc_save_esplora_url"),
    ("W9", "btc_default_esplora_url"),
    ("W9", "btc_test_esplora_url"),
    ("W9", "btc_confirm_yes"),
    ("W9", "btc_confirm_no"),
    ("W9", "btc_refresh"),
    ("W9", "btc_discover"),
    ("W9", "btc_cancel_discovery"),
    ("W9", "btc_open_receive"),
    ("W9", "btc_new_receive_address"),
    ("W9", "btc_copy_address"),
    ("W9", "btc_card_address"),
    ("W9", "btc_copy_card_address"),
    ("W9", "btc_open_send"),
    ("W9", "btc_form"),
    ("W9", "btc_review"),
    ("W9", "btc_open_bump"),
    ("W9", "btc_review_bump"),
    ("W9", "btc_continue"),
    ("W9", "btc_cancel_signed"),
    ("W9", "btc_reset_tip"),
    ("W9", "btc_toggle_address_ack"),
    ("W9", "btc_rebroadcast"),
    ("W9", "btc_abandon"),
    ("W9", "btc_esplora_broadcast"),
    ("W9", "btc_freeze"),
    ("W9", "prepare_btc"),
    ("W9", "btc_consumed"),
    ("W9", "btc_approval_finished"),
    ("W9", "btc_account_label"),
    ("W9", "btc_mnemonic_busy"),
    ("W9", "btc_pick_mnemonic"),
    ("W9", "btc_ctx"),
    ("W9", "btc_field_text"),
    ("W9", "btc_apply_field"),
    ("W9", "btc_drop_stale_typed"),
    ("W9", "btc_sync_form"),
    ("W9", "on_btc_edit"),
    ("W9", "btc_set_unit"),
    ("W9", "btc_toggle_max"),
    ("W9", "btc_settings_network"),
    ("W9", "btc_toggle_enabled"),
    ("W9", "on_btc"),
    ("W9", "on_btc_esplora"),
    ("W9", "on_btc_indexed"),
    ("W9", "on_btc_activity"),
    ("W10", "active_chain"),
    ("W10", "chain_job"),
    ("W10", "selected_account"),
    ("W10", "selected_pref"),
    ("W10", "hardware_selected"),
    ("W10", "preferred_account"),
    ("W10", "account_of"),
    ("W10", "own_accounts"),
    ("W10", "own_account_rows"),
    ("W10", "known_addresses"),
    ("W10", "address_book_facts"),
    ("W10", "chain_tokens"),
    ("W10", "evm_after_unlock"),
    ("W10", "evm_key_outcome"),
    ("W10", "on_signed"),
    ("W10", "release_signing"),
    ("W10", "evm_sign_locked"),
    ("W10", "evm_sign_cancelled"),
    ("W10", "release_slot"),
    ("W10", "evm_rpc_event"),
    ("W10", "on_balances"),
    ("W10", "on_recipient_code"),
    ("W10", "on_chain_check"),
    ("W10", "evm_balances_due"),
    ("W10", "refresh_balances"),
    ("W10", "native_balance"),
    ("W10", "token_balance"),
    ("W10", "group"),
    ("W10", "open_groups"),
    ("W10", "schedule_tracking"),
    ("W10", "tick_tracking"),
    ("W10", "apply_transitions"),
    ("W10", "on_broadcast"),
    ("W10", "evm_tick"),
    ("W10", "evm_tick_rest"),
    ("W10", "evm_balance_tick"),
    ("W10", "send_edit_wait_ms"),
    ("W10", "arm_send_timer"),
    ("W10", "on_send_timer"),
    ("W10", "send_asset_meta"),
    ("W10", "send_in_flight"),
    ("W10", "open_send"),
    ("W10", "intent"),
    ("W10", "validate_send"),
    ("W10", "request_quote"),
    ("W10", "on_quote"),
    ("W10", "on_balances_for_form"),
    ("W10", "fill_max"),
    ("W10", "can_review"),
    ("W10", "review_blocker"),
    ("W10", "review_item"),
    ("W10", "review_send"),
    ("W10", "external_target"),
    ("W10", "replace_group"),
    ("W10", "account_source"),
    ("W10", "resend_group"),
    ("W10", "discard_group"),
    ("W10", "copy_text"),
    ("W10", "copy_address_text"),
    ("W10", "copy_with_band"),
    ("W10", "copy"),
    ("W10", "copy_done"),
    ("W10", "copied_tick"),
    ("W10", "lookup_token"),
    ("W10", "save_token"),
    ("W10", "open_chain_form"),
    ("W10", "save_chain_form"),
    ("W10", "set_chain_message"),
    ("W10", "on_probe"),
    ("W10", "commit_chain"),
    ("W10", "request_delete_chain"),
    ("W10", "delete_chain"),
    ("W10", "start_repin"),
    ("W10", "commit_repin"),
    ("W10", "pinned_genesis"),
    ("W10", "select_caps_chain"),
    ("W10", "save_caps"),
    ("W10", "native_text"),
    ("W10", "endpoint_text"),
    ("W10", "settings_ref"),
    ("W10", "new_approval_id"),
    ("W10", "evm_edit_text"),
    ("W10", "on_evm_edit"),
    ("W10", "evm_reread"),
    ("W10", "on_evm"),
    ("W10", "send_token_row"),
    ("W10", "send_asset_at"),
    ("W10", "choose_send_asset"),
    ("W10", "on_evm_indexed"),
    ("W10", "record_hash"),
    ("W11", "btc_network_now"),
    ("W11", "sol_dapp_rows"),
    ("W11", "btc_dapp_rows"),
    ("W11", "chain_unlocked_refusal"),
    ("W11", "sol_connect_waits_for_account"),
    ("W11", "chain_connect_choices"),
    ("W11", "sol_connect_choices"),
    ("W11", "btc_connect_choices"),
    ("W11", "chain_choices_current"),
    ("W11", "chain_connect_approved"),
    ("W11", "btc_grant_covering"),
    ("W11", "chain_site_preflight"),
    ("W11", "chain_sign_draft"),
    ("W11", "chain_waiter"),
    ("W11", "sol_grant_holds"),
    ("W11", "btc_grant_holds"),
    ("W11", "chain_grant_holds"),
    ("W11", "browser_chain_message_signed"),
    ("W11", "sol_account_removed_from_sites"),
    ("W11", "btc_addresses_removed_from_sites"),
    ("W11", "chain_grants_removed"),
    ("W11", "disconnect_chain_site"),
    ("W11", "write_grants"),
    ("W11", "flush_grant_writes"),
    ("W11", "browser_tick"),
    ("W11", "browser_vault_loaded"),
    ("W11", "after_browser_unlock"),
    ("W11", "on_dapp_event"),
    ("W11", "respond"),
    ("W11", "browser_grants"),
    ("W11", "chain_grants"),
    ("W11", "grant_of"),
    ("W11", "slot_held"),
    ("W11", "unlocked_refusal"),
    ("W11", "refuse_site"),
    ("W11", "connect_refused_notice"),
    ("W11", "on_site_request"),
    ("W11", "open_unlock_for_dapp"),
    ("W11", "dapp_unlock_dismissed"),
    ("W11", "cancel_site"),
    ("W11", "site_finished"),
    ("W11", "passphrase_refusal"),
    ("W11", "site_preflight"),
    ("W11", "persist_grant_change"),
    ("W11", "revoke_waiting"),
    ("W11", "disconnect_site"),
    ("W11", "disconnect_all_sites"),
    ("W11", "account_removed_from_sites"),
    ("W11", "evm_key_removed_from_sites"),
    ("W11", "hardware_site_accounts"),
    ("W11", "hardware_accounts_reloaded"),
    ("W11", "chain_removed_from_sites"),
    ("W11", "connect_approved"),
    ("W11", "push_sign_waiter"),
    ("W11", "take_sign_waiter"),
    ("W11", "evm_grant_holds"),
    ("W11", "waiter_grant_holds"),
    ("W11", "browser_tx_signed"),
    ("W11", "browser_message_signed"),
    ("W11", "browser_sign_cancelled"),
    ("W11", "browser_broadcast"),
    ("W11", "network_url_changed"),
    ("W11", "reset_read_chain"),
    ("W11", "waiting_origins"),
    ("W11", "card_names"),
    ("W11", "card_name"),
    ("W11", "card_name_list"),
    ("W11", "pin_context"),
    ("W11", "enrol_yubikey"),
    ("W11", "on_yubikey_enrolled"),
    ("W11", "card_after_meta"),
    ("W11", "on_hardware_keys"),
    ("W11", "card_role"),
    ("W11", "card_begin"),
    ("W11", "card_on_defaults"),
    ("W11", "evm_card_gate"),
    ("W11", "evm_selected_card_gate"),
    ("W11", "evm_account_card_gate"),
    ("W11", "sol_card_gate"),
    ("W11", "btc_source_card_gate"),
    ("W11", "btc_selected_card_gate"),
    ("W11", "zec_card_gate"),
    ("W11", "card_connect_tag"),
    ("W11", "refuse_card_defaults"),
    ("W11", "card_counters"),
    ("W11", "card_step_card"),
    ("W11", "card_details"),
    ("W11", "card_open_pin"),
    ("W11", "card_waiting"),
    ("W11", "card_waiting_id"),
    ("W11", "card_submit"),
    ("W11", "card_cancel"),
    ("W11", "card_site_gone"),
    ("W11", "card_site_check"),
    ("W11", "card_form"),
    ("W11", "card_form_shown"),
    ("W11", "card_form_line"),
    ("W11", "card_notice_set"),
    ("W11", "card_notice_clear"),
    ("W11", "card_resolve_cancelled"),
    ("W11", "card_resolve_failed"),
    ("W11", "card_release"),
    ("W11", "card_unused"),
    ("W11", "card_outcome_ticket"),
    ("W11", "card_outcome_matches"),
    ("W11", "card_filter"),
    ("W11", "card_tick"),
    ("W11", "card_abandon_sol"),
    ("W11", "card_abandon_dapp"),
    ("W11", "on_sites"),
    ("W12", "key_only"),
    ("W12", "imported_count"),
    ("W12", "can_remove_imported"),
    ("W12", "imported_of"),
    ("W12", "can_import"),
    ("W12", "open_key_import"),
    ("W12", "key_start_open"),
    ("W12", "key_start_cancel"),
    ("W12", "key_start_next"),
    ("W12", "key_start_password"),
    ("W12", "key_start_key"),
    ("W12", "on_key_start_preview"),
    ("W12", "key_start_commit"),
    ("W12", "key_start_wrong"),
    ("W12", "on_key_imported"),
    ("W12", "imported_reveal"),
    ("W12", "btc_evm_shared_reveal"),
    ("W12", "imported_remove"),
    ("W12", "on_imported_key_busy"),
    ("W12", "imported_confirmed"),
    ("W12", "imported_target_text"),
    ("W12", "imported_removed"),
    ("W12", "on_evm_raw_key_removed"),
    ("W12", "on_imported_key_removed"),
    ("W12", "on_keys"),
    ("W12", "mnemonic_label"),
    ("W12", "primary_mnemonic_label"),
    ("W12", "several_mnemonics"),
    ("W12", "mnemonic_tagged"),
    ("W12", "mnemonic_tag"),
    ("W12", "mnemonic_named"),
    ("W12", "mnemonic_busy"),
    ("W12", "mnemonic_first_address"),
    ("W12", "mnemonic_account_counts"),
    ("W12", "mnemonic_account_rows"),
    ("W12", "mnemonic_account"),
    ("W12", "mnemonic_source"),
    ("W12", "mnemonic_account_mut"),
    ("W12", "can_add_account"),
    ("W12", "add_account_clicked"),
    ("W12", "add_primary_account"),
    ("W12", "unlocked"),
    ("W12", "mn_phrases_editable"),
    ("W12", "mn_primary_pending"),
    ("W12", "mn_backup_gate"),
    ("W12", "evm_backup_gate"),
    ("W12", "mn_unconfirmed"),
    ("W12", "evm_account_unconfirmed"),
    ("W12", "sol_backup_gate"),
    ("W12", "sol_source_unconfirmed"),
    ("W12", "btc_source_unconfirmed"),
    ("W12", "btc_backup_gate"),
    ("W12", "evm_selected_gate"),
    ("W12", "refuse_unconfirmed"),
    ("W12", "backup_refused_text"),
    ("W12", "mn_send_blocked"),
    ("W12", "mn_connect_tag"),
    ("W12", "on_mn"),
    ("W12", "on_mn_preview"),
    ("W12", "mn_remove_clicked"),
    ("W12", "mn_remove_reset"),
    ("W12", "mn_leaving"),
    ("W12", "mn_remove_unconfirmed"),
    ("W12", "mn_remove_confirmed"),
    ("W12", "on_mn_edit"),
    ("W12", "mn_set_remove_typed"),
    ("W12", "on_chain_pick"),
    ("W12", "open_mn_input"),
    ("W12", "save_mnemonic_label"),
    ("W12", "mn_submit"),
    ("W12", "mn_cancel"),
    ("W12", "mn_hold_complete"),
    ("W12", "after_change"),
    ("W12", "mn_chain_accounts_removed"),
    ("W12", "on_mn_outcome"),
    ("W12", "yk_network"),
    ("W12", "yk_open_wizard"),
    ("W12", "yk_leaving"),
    ("W12", "yk_wizard"),
    ("W12", "yk_abandon_asks"),
    ("W12", "yk_close_wizard"),
    ("W12", "yk_plan_next"),
    ("W12", "yk_send_preview"),
    ("W12", "yk_import"),
    ("W12", "yk_piv_credentials"),
    ("W12", "yk_factory_key"),
    ("W12", "yk_key_bytes"),
    ("W12", "yk_run"),
    ("W12", "yk_submit"),
    ("W12", "yk_cancel"),
    ("W12", "yk_hold_complete"),
    ("W12", "yk_result_serial"),
    ("W12", "yk_pin_serial"),
    ("W12", "yk_pin_defaults"),
    ("W12", "yk_pin_job"),
    ("W12", "yk_open_pin_action"),
    ("W12", "yk_open_card_secret"),
    ("W12", "yk_card_counters"),
    ("W12", "yk_counter_kinds"),
    ("W12", "yk_show_counters"),
    ("W12", "yk_counter_forms"),
    ("W12", "on_yk_counters"),
    ("W12", "yk_take_last_try"),
    ("W12", "yk_take_puk_last_try"),
    ("W12", "yk_take_piv_last_try"),
    ("W12", "yk_note_last_try"),
    ("W12", "yk_settle_last_tries"),
    ("W12", "yk_enter_credentials"),
    ("W12", "on_yk_identified"),
    ("W12", "on_yk_occupied"),
    ("W12", "yk_pins_first"),
    ("W12", "yk_card_on_defaults"),
    ("W12", "yk_pin_later"),
    ("W12", "yk_identify_again"),
    ("W12", "on_yk_management"),
    ("W12", "on_yk_protected"),
    ("W12", "on_yk_pins_set"),
    ("W12", "yk_new_wallet"),
    ("W12", "yk_new_wallet_start"),
    ("W12", "on_yk_outcome"),
    ("W12", "yk_note"),
    ("W12", "on_yk_preview"),
    ("W12", "yk_enrolled"),
    ("W12", "on_yk_checked"),
    ("W12", "on_yk_pin_changed"),
    ("W12", "yk_defaults_done"),
    ("W12", "yk_remove"),
    ("W12", "yk_can_remove"),
    ("W12", "yk_remove_confirmed"),
    ("W12", "yk_save_card_name"),
    ("W12", "on_yk"),
    ("W12", "on_yk_edit"),
    ("W12", "yk_set_text"),
    ("W12", "yk_connect_networks"),
    ("W12", "yk_open_connect"),
    ("W12", "yk_connect_new_wallet"),
    ("W12", "yk_connect_password"),
    ("W12", "yk_connect_begin"),
    ("W12", "yk_connect_form"),
    ("W12", "yk_connect_rescan"),
    ("W12", "on_yk_scanned"),
    ("W12", "yk_connect_choose"),
    ("W12", "yk_connect_next"),
    ("W12", "yk_connect_back"),
    ("W12", "yk_connect_pin"),
    ("W12", "yk_connect_pin_lines"),
    ("W12", "yk_connect_pin_submit"),
    ("W12", "on_yk_connect_verified"),
    ("W12", "yk_connect_save"),
    ("W12", "on_yk_connect"),
    ("W12", "yk_manage_record"),
    ("W12", "yk_reslot_open"),
    ("W12", "yk_clear_open"),
    ("W12", "yk_manage_close"),
    ("W12", "reslot"),
    ("W12", "clear_flow"),
    ("W12", "yk_other_records"),
    ("W12", "yk_reslot_next"),
    ("W12", "yk_reslot_send_preview"),
    ("W12", "yk_reslot_import"),
    ("W12", "yk_reslot_backup"),
    ("W12", "yk_clear_allowed"),
    ("W12", "yk_clear_lost"),
    ("W12", "yk_clear_ready"),
    ("W12", "yk_clear_run"),
    ("W12", "yk_clear_after_admin"),
    ("W12", "yk_clear_job"),
    ("W12", "yk_manage_submit"),
    ("W12", "yk_manage_cancel"),
    ("W12", "on_yk_manage"),
    ("W12", "on_reslot_preview"),
    ("W12", "on_reslotted"),
    ("W12", "yk_flag_defaults"),
    ("W12", "on_cleared"),
    ("W12", "on_yk_manage_press"),
    ("W12", "on_yk_manage_edit"),
    ("W12", "yk_manage_set_text"),
    ("W12", "on_secret_action"),
    ("W12", "secret_session_is"),
    ("W12", "on_submit"),
    ("W12", "preview_import"),
    ("W12", "on_cancel"),
    ("W12", "challenge_id"),
    ("W3b", "reads_due"),
    ("W3b", "idle_window"),
    ("W3b", "idle_tick"),
    ("W3b", "first_run_pending"),
    ("W3b", "discard_first_run"),
    ("W3b", "shutdown_begin"),
    ("W3b", "shutdown_steps"),
    ("W3b", "shutdown_after_wait"),
    ("W3b", "on_rpc_event"),
    ("W3b", "key_result"),
    ("W3b", "on_status"),
    ("W3b", "reload_after_failed_start"),
    ("W3b", "settings_accept_file"),
    ("W3b", "settings_restore"),
    ("W3b", "refuse_receive"),
    ("W3b", "on_core"),
    ("W3b", "on_core_row"),
    ("W3b", "delete_rpc_url"),
    ("W3b", "select_account"),
    ("W3b", "save_rename"),
    ("W3b", "hide_selected"),
    ("W3b", "save_autolock"),
    ("W3b", "save_template_credentials"),
    ("W3b", "prune_dormant"),
    ("W3b", "delete_template_credentials"),
    ("W3b", "begin_generate"),
    ("W3b", "generate_and_report"),
    ("W3b", "generate"),
    ("W3b", "save_replacement"),
    ("W3b", "test_all_networks"),
    ("W3b", "test_network"),
    ("W3b", "open_rpc_row"),
    ("W3b", "clear_done"),
    ("W3b", "done_connect"),
    ("W3b", "done_connect_with"),
    ("W3b", "close_overlay_in_place"),
    ("W3b", "confirm_yes"),
    ("W13", "needs_accounts"),
    ("W13", "wait_tick"),
    ("W13", "wait_retry"),
    ("W13", "sends_in_flight"),
    ("W13", "open_reset"),
    ("W13", "cancel_reset"),
    ("W13", "reset_phrase_changed"),
    ("W13", "replace_reset"),
    ("W13", "reset_execute"),
    ("W13", "on_wallet_reset"),
    ("W13", "reset_absorbs_load"),
    ("W13", "reset_hold_begin"),
    ("W13", "reset_hold_tick"),
    ("W13", "on_reset"),
    ("W13", "on_reset_edit"),
    ("W13", "reset_list_files"),
    ("W13", "forget_vault_state"),
    ("W13", "wc_peer_of"),
    ("W13", "site_approval_origin"),
    ("W13", "origin_display"),
    ("W13", "site_origin_text"),
    ("W13", "wc_decorate_draft"),
    ("W13", "wc_connect_patch"),
    ("W13", "wc_start"),
    ("W13", "wc_send"),
    ("W13", "wc_grants_changed"),
    ("W13", "wc_store"),
    ("W13", "wc_after_unlock"),
    ("W13", "wc_shutdown"),
    ("W13", "on_wc_event"),
    ("W13", "wc_proposal_end_text"),
    ("W13", "wc_store_is_current"),
    ("W13", "wc_persist"),
    ("W13", "wc_prune_grants"),
    ("W13", "wc_pair"),
    ("W13", "wc_notice"),
    ("W13", "wc_pair_pixels"),
    ("W13", "wc_clipboard_qr"),
    ("W13", "wc_file_qr"),
    ("W13", "wc_save_project"),
    ("W13", "wc_disconnect"),
    ("W13", "wc_clipboard_connect"),
    ("W13", "wc_disconnect_all"),
    ("W13", "on_wc"),
    ("W13", "on_wc_edit"),
    ("W13", "rpc_import_cancel"),
    ("W13", "rpc_json_delete_asked"),
    ("W13", "on_rpc_json_deleted"),
    ("W13", "on_rpc_json_read"),
    ("W13", "finish_rpc_import"),
    ("W13", "push_rejected"),
    ("W14a", "show_next_approval"),
    ("W14a", "show_next_approval_then"),
    ("W14a", "show_next_approval_with"),
    ("W14a", "run_after_open"),
    ("W14a", "close_if_shown"),
    ("W14a", "btc_receive_shown"),
    ("W14a", "esplora_field_shows"),
    ("W14a", "after_pending_open"),
    ("W14a", "approval_open_answered"),
    ("W14a", "connect_state"),
    ("W14a", "connect_origin_chain"),
    ("W14a", "evm_chain_label"),
    ("W14a", "refresh_connect_chain"),
    ("W14a", "open_approval"),
    ("W14a", "on_approval_opened"),
    ("W14a", "approval_open_failed"),
    ("W14a", "start_prepare"),
    ("W14a", "prepare_transaction"),
    ("W14a", "prepare_site"),
    ("W14a", "message_chain_failure"),
    ("W14a", "approval_lang"),
    ("W14a", "message_chain"),
    ("W14a", "on_typed_facts"),
    ("W14a", "show_failure"),
    ("W14a", "close_approval_window"),
    ("W14a", "shown_now"),
    ("W14a", "finish_approval"),
    ("W14a", "on_simulating"),
    ("W14a", "on_prepared"),
    ("W14a", "show_ready_draft"),
    ("W14a", "show_ready_draft_at"),
    ("W14a", "on_resimulated"),
    ("W14a", "tick_approval"),
    ("W14a", "rebuild_view"),
    ("W14a", "rebuild_view_with"),
    ("W14a", "enqueue_app"),
    ("W14a", "approval_finished"),
    ("W14a", "llm_busy"),
    ("W14a", "ai_after"),
    ("W14a", "ai_ready"),
    ("W14a", "ai_ready_tx"),
    ("W14a", "ai_ready_message"),
    ("W14a", "ai_ready_typed"),
    ("W14a", "ai_tick"),
    ("W14a", "ai_retry"),
    ("W14a", "on_llm_done"),
    ("W14b", "approved"),
    ("W14b", "start_resimulation"),
    ("W14b", "consume_and_sign"),
    ("W14b", "dispatch_evm_sign"),
    ("W14b", "on_approval_input"),
    ("W14b", "approval_event"),
    ("W14b", "retry_action"),
    ("W14c", "account_label"),
    ("W14c", "activity_rows"),
    ("W14c", "meta_activity_row"),
    ("W14c", "record_status"),
    ("W14c", "evm_pref_title"),
    ("W14c", "network_label"),
    ("W14c", "evm_last_balance"),
    ("W14c", "evm_removed"),
    ("W14c", "picker_entries"),
    ("W14c", "picker_known"),
    ("W14c", "card_source"),
    ("W14c", "sol_activity_counterparties"),
    ("W14c", "sol_activity_tx_ids"),
    ("W14c", "sol_picker_entries"),
    ("W14c", "sol_last_balance"),
    ("W14c", "sol_removed"),
    ("W14c", "btc_last_balance"),
    ("W14c", "btc_removed"),
    ("W14c", "zec_activity_recipients"),
    ("W14c", "zec_evm_indices"),
    ("W14c", "zec_hw_slots"),
    ("W14c", "zec_last_balance"),
    ("W14c", "zec_removed"),
    ("W15", "on_cmd"),
    ("W15", "on_press"),
    ("W15", "on_family"),
    ("W15", "on_field_edit"),
    ("W15", "activate"),
    ("W15", "timer_part"),
    ("W15", "worker_event"),
    ("W15", "hold_shown_ai_for_ack"),
    ("W15", "on_folder_missing"),
    ("W15", "drop_clip_notice"),
    ("W15", "forget_copy_mark"),
    ("W15", "toggle_ai_panel"),
    ("W15", "install_commit_read"),
    ("W15", "wer_unprotected_noted"),
    ("W15", "browser_attached"),
    ("W15", "workers_attached"),
    // 2026-11-23 (S4d E0b): the wallet's constructor (the field initializers of
    // `App::with_clock`'s `Wallet` literal).
    ("E0b", "new"),
    // 2026-11-23 (S4d E1): the display secret's one hand-off (preflight O-3), the shell's read
    // of an open, unshown session and of the queue's length, and the read-only accessors the
    // test traits (`yw_engine::testkit`) use. 2026-11-23 (S4d E1 review): `test_secret_session_mut`,
    // the slot itself, became the setup steps `test_set_secret_session`/`test_open_secret_session`.
    // 2026-11-24 (spec/15 §11.4 S5-1, §18 30 (나)): the display window's open with the shell's
    // `DisplayHost` replaced the hand-off `hand_display_secret`.
    ("S5-1", "open_display_window"),
    ("E1", "secret_unshown"),
    ("E1", "queued_effects"),
    ("E1", "test_secret_session"),
    ("E1", "test_set_secret_session"),
    ("E1", "test_open_secret_session"),
    ("E1", "test_secret_serial"),
    ("E1", "test_import_held"),
    ("E1", "test_challenge"),
    ("S5-5", "screen"),
    // 2026-11-24 (spec/15 §11.4 S5-9): the shell's named steps as `Cmd`s, and the press handlers
    // of S23 and the `rpc.json` card that need no file (before, the shell's).
    ("S5-9", "main_step"),
    ("S5-9", "platform_note"),
    ("S5-9", "clip_note"),
    ("S5-9", "on_ext"),
    ("S5-9", "open_extension_help"),
    ("S5-9", "close_extension_help"),
    ("S5-9", "copy_extension_path"),
    ("S5-9", "on_rpc_import_press"),
    ("S5-10", "timer_tail"),
    // 2026-11-25 (spec/15 §3.2, §18 8, A2-6): the Android wire's half of the wallet
    // (`wallet/app_wire.rs`): the drawn model and the inputs resolved against it.
    ("A2-6", "draw"),
    ("A2-6", "drawn"),
    ("A2-6", "on_input"),
    ("A2-6", "current_slot"),
    ("A2-6", "wire_press"),
    // 2026-11-25 (A2-6 review): the edit texts the engine hands back after a render's answer
    // and the edits it took per slot since (the shell keeps no text of its own).
    ("A2-6", "take_edit_sync"),
    ("A2-6", "edits_seen"),
    // 2026-11-27 (spec/15 §9.2, §17 A3-3): the inputs of a shell that keeps the credential edits'
    // text (a press reads them from its `CredSource`, a tap opens the shell's window).
    ("A3-3", "on_input_with"),
    // 2026-11-29 (spec/15 §3.2, §18 86, A3-11): a plain edit's text is resolved against the
    // record of the model it was typed in (the drawn one or the two before it).
    ("A3-11", "record"),
    ("A3-11", "typed_in"),
    // 2026-11-29 (A3-11 review): the records the shell may still type in are pruned, and the
    // lock's wipe ends them all.
    ("A3-11", "prune_records"),
    ("A3-11", "wire_cut"),
    // 2026-12-04 (spec/15 §6.1–§6.3, A5-4): fingerprint unlock (`wallet/app_bio.rs`): the key
    // worker's peek and prompts asked, the presses, the password window's answer, the meta flag,
    // the password change's drop and the outcomes. Android only: Windows has no `biometrics`
    // service, so none of these runs there but `bio_password_changed`, a no-op without it.
    ("A5-4", "bio_ask"),
    ("A5-4", "bio_texts"),
    ("A5-4", "on_bio_press"),
    ("A5-4", "bio_submit"),
    ("A5-4", "bio_meta"),
    ("A5-4", "bio_password_changed"),
    ("A5-4", "on_bio_outcome"),
    ("A5-4", "bio_note_text"),
    // 2026-12-04 A5-5 (spec/15 §6.4): fingerprint approval. Windows has no fingerprint service:
    // `consume_or_confirm` consumes at once there and `confirm_abandon` finds no ask; the rest
    // never run.
    ("A5-5", "consume_or_confirm"),
    ("A5-5", "on_confirm_end"),
    ("A5-5", "confirm_abandon"),
    ("A5-5", "bio_confirm_texts"),
    ("A5-5", "bio_confirm_meta"),
    ("A5-5", "bio_meta_loaded"),
    ("A5-5", "on_confirm_set"),
    // 2026-12-05 A4-4 (spec/15 §18 10): a closed connection's requests, the waiting ones first in
    // request-id order and the shown one last; the queue part of `cancel_site`, which they share.
    ("A4-4", "cancel_closed"),
    ("A4-4", "drop_queued_site"),
    // 2026-12-06 A4-8b (spec/15 §7.2–§7.3, §18 106 (9)): the in-app browser's settings — loopback
    // grants end with the one-process localhost toggle; the site-data wipe count the shell sends.
    ("A4-8b", "disconnect_session_loopback_sites"),
    ("A4-8b", "browser_wipe"),
    ("A4-8b", "browser_wipes"),
    ("A4-11", "browser_notice_acked"),
    ("A4-11", "open_in_browser"),
    ("A4-11", "browser_notice_pending"),
    ("A4-11", "browser_notice_ok"),
    ("A4-11", "browser_notice_cancel"),
    ("A4-11", "browser_notice_meta_loaded"),
    ("A4-11", "on_browser_step"),
    ("A4-11", "bookmark_from_browser"),
    ("A4-11", "bookmark_open"),
    ("A4-11", "bookmark_remove"),
    // 2026-12-17 (spec/15 §7.1, §18 144): the in-app browser's visited sites — recorded from
    // `:browser`'s committed pages while unlocked, suggested by its address bar, taken off one by
    // one or all, sealed in coalesced meta saves.
    ("A4-11", "browser_history_on"),
    ("A4-11", "browser_suggestions"),
    ("A4-11", "visit_from_browser"),
    ("A4-11", "visit_forget"),
    ("A4-11", "browser_history_clear"),
    ("A4-11", "browser_history_clear_now"),
    ("A4-11", "browser_history_flush"),
    ("A4-11", "browser_history_meta_loaded"),
    ("A4-11", "browser_history_count"),
    // 2026-12-08 A6-2 (spec/15 §10, §18 114): the one-tap card step.
    ("A6-2", "card_prompt"),
    ("A6-2", "card_site_stop"),
    ("A6-2", "card_ticket_gone"),
    ("A6-2", "card_unused_retry"),
    // 2026-12-08 A6-2 review (spec/10 §9.1): the step's last-try confirmation for the jobs
    // dispatched after a network step.
    ("A6-2", "card_last_try"),
    // 2026-12-09 A6-4 (spec/15 §10, §18 116): the NFC signing switch, the card's reach and the
    // one-tap wait's own stop.
    ("A6-4", "card_reach"),
    ("A6-4", "card_nfc_on"),
    ("A6-4", "card_nfc_sync"),
    ("A6-4", "card_nfc_set"),
    ("A6-4", "card_wait_stop"),
    ("A6-4", "card_tap_waiting"),
    // 2026-12-11 A7-2 (spec/15 §12.1): the relay lifetime on Android and the short foreground
    // service of a `WalletConnect` answer.
    ("A7-2", "wc_front_only"),
    ("A7-2", "wc_lifetime_sync"),
    ("A7-2", "wc_hold"),
    ("A7-2", "wc_service_end"),
    ("A7-2", "wc_sending"),
    // 2026-12-11 A7-3 (spec/15 §12.2): the Android pairing inputs' results (prefill only).
    ("A7-3", "on_wc_note"),
    ("A7-3", "wc_prefill"),
    // 2026-12-11 A7-3 review (spec/15 §12.2): the arm delay of `연결` for a held link.
    ("A7-3", "wc_disarm"),
    ("A7-3", "wc_front_again"),
    ("A7-3", "wc_arm_tick"),
    // 2026-12-11 A7-4 (spec/15 §5.4, §5.1): the background lock time and the log export.
    ("A7-4", "background_lock_ms"),
    ("A7-4", "background_lock_set"),
    ("A7-4", "log_export_start"),
    ("A7-4", "log_export_waiting"),
    ("A7-4", "log_export_end"),
    // 2026-12-12 A7-5 (spec/15 §12, §18 57, D8): a saved loopback AI endpoint on a shell that
    // takes `https://` only.
    ("A7-5", "llm_loopback_refused"),
    // 2026-12-12 A7-7 (spec/15 §1.2, §5.2): the key-lost screen, the first write's screen-lock
    // line and `다른 기기에서도 씀`.
    ("A7-7", "on_device_key"),
    ("A7-7", "start_failed_banner"),
    ("A7-7", "other_device_id"),
    ("A7-7", "other_device_band"),
    ("A7-7", "other_device_marked"),
    ("A7-7", "other_device_set"),
    // 2026-12-12 A7-7 review: the account tag the check box's press carries.
    ("A7-7", "other_device_tag"),
    // 2026-12-13 A7-11 (review F01, spec/03 §4.4): the held dApp broadcast answers.
    ("A7-11", "settle_held_broadcasts"),
    // 2026-12-13 A7-12 (review F03, F04, F-05): a Zcash journal answer that sends only on its
    // own `Disclose` commit, the HyperCore nonce that always rises and a Solana dApp record
    // signed in this run.
    ("A7-12", "zec_journal_answer"),
    ("A7-12", "hc_next_nonce"),
    ("A7-12", "sol_dapp_seen"),
    // 2026-12-14 A7-12 review (spec/11 §5): a HyperCore action of the account still open.
    ("A7-12", "hc_action_open"),
    // 2026-12-14 A7-13 review (spec/10 §6.6): a repeated card nonce of a chain message said in
    // the app.
    ("A7-13", "card_nonce_repeated"),
];

/// The `self.` field names `body` reads or writes: the first segment of each `self.` chain that
/// is not a call (`self.wallet.` counted as `self.`).
fn self_fields(body: &str) -> BTreeSet<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let mut found = BTreeSet::new();
    for (at, _) in text.match_indices("self.") {
        if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'.') {
            continue;
        }
        let start = at + "self.".len();
        let mut stop = start;
        while stop < bytes.len() && is_ident(bytes[stop]) {
            stop += 1;
        }
        if stop > start && !text[stop..].trim_start().starts_with('(') {
            found.insert(text[start..stop].to_owned());
        }
    }
    found
}

/// The `impl App` fns whose own body names a shell field (`shell`) or `yw_win`: the shell's fns
/// by what they touch (one level; a wallet fn still in `impl App` that reaches the shell is among
/// them until its row removes that reach).
fn shell_namers(
    fns: &BTreeMap<String, Vec<(String, String, bool)>>,
    shell: &BTreeSet<String>,
) -> BTreeSet<String> {
    fns.iter()
        .filter(|(_, bodies)| {
            bodies.iter().any(|(_, body, _)| {
                body.contains("yw_win") || self_fields(body).iter().any(|f| shell.contains(f))
            })
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// The shell's fns as a fixed point (2026-11-21, S4 W3 review: before, only `seed` — the fns that
/// name a shell field or `yw_win` themselves, [`shell_namers`], and [`SHELL_FNS`] — so a wallet fn
/// that reached the shell through an `impl App` helper went unseen): `seed` plus every `impl App`
/// fn that calls ([`app_calls`]: `self.<fn>(`, `Self::<fn>(`, `App::<fn>(`, a closure's
/// `app.<fn>(`; 2026-11-21, S4 W7 review: before, `self.<fn>(` only) a fn already in the set,
/// until it stops growing.
fn shell_closure(
    fns: &BTreeMap<String, Vec<(String, String, bool)>>,
    seed: BTreeSet<String>,
) -> BTreeSet<String> {
    let mut shell_fns = seed;
    loop {
        let more: Vec<String> = fns
            .iter()
            .filter(|(name, _)| !shell_fns.contains(*name))
            .filter(|(_, bodies)| {
                bodies
                    .iter()
                    .any(|(_, body, _)| app_calls(body).iter().any(|c| shell_fns.contains(c)))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            return shell_fns;
        }
        shell_fns.extend(more);
    }
}

/// The module-level fns of `files` (2026-11-21, S4 W6 review): a fn none of whose enclosing
/// blocks is anything but a `mod` (no `impl`, `trait` or fn), by name, each body with its file.
fn free_fns(files: &[Src]) -> BTreeMap<String, Vec<(String, String)>> {
    let mut fns: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for src in files {
        for block in &src.blocks {
            let fn_head = head(&src.code, block.open);
            let Some((_, after)) = fn_head.rsplit_once("fn ") else {
                continue;
            };
            if !has_word(fn_head, "fn") {
                continue;
            }
            let mut parent = block.parent;
            let mut top = true;
            while let Some(index) = parent {
                let outer = head(&src.code, src.blocks[index].open);
                if !has_word(outer, "mod") || has_word(outer, "fn") {
                    top = false;
                    break;
                }
                parent = src.blocks[index].parent;
            }
            if !top {
                continue;
            }
            let name: String = after
                .trim_start()
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                .collect();
            fns.entry(name).or_default().push((
                src.file.clone(),
                src.code[block.open..=block.close].to_owned(),
            ));
        }
    }
    fns
}

/// The module a yw-app source file is (2026-11-21, S4 W6 review): its file stem, its folder's
/// name for a `mod.rs`, `crate` for the crate root.
fn module_stem(file: &str) -> &str {
    let path = file.strip_suffix(".rs").unwrap_or(file);
    let mut parts = path.rsplit('/');
    match parts.next().unwrap_or_default() {
        "mod" => parts.next().unwrap_or_default(),
        "main" | "lib" => "crate",
        stem => stem,
    }
}

/// The `use … ;` statements of `code`.
fn use_statements(code: &str) -> Vec<&str> {
    code.match_indices("use ")
        .filter(|&(at, _)| at == 0 || !is_ident(code.as_bytes()[at - 1]))
        .map(|(at, _)| {
            let end = code[at..].find(';').map_or(code.len(), |n| at + n);
            &code[at..end]
        })
        .collect()
}

/// Which yw-app free fns of `set` (`(file, name)`) `body`, a fn of `caller`, calls (2026-11-21,
/// S4 W6 review): the name followed by `(` or `::<`, not after `.` (a method), `fn ` (a
/// definition) or an identifier character, and either bare — in the file that defines it, or
/// where a `use` statement of `caller` names it (or `*`) with its module — or after a path whose
/// last segment is its module ([`module_stem`]; `super`/`self` in its own file, `crate` for the
/// crate root). So `Instant::now(` or another module's `start(` is not a call of `server::start`.
fn free_calls(body: &str, caller: &Src, set: &BTreeSet<(String, String)>) -> BTreeSet<String> {
    let text = normalized(body);
    let bytes = text.as_bytes();
    let uses = use_statements(&caller.code);
    let mut calls = BTreeSet::new();
    for (file, name) in set {
        let stem = module_stem(file);
        let same_file = *file == caller.file;
        let imported = same_file
            || uses
                .iter()
                .any(|stmt| has_word(stmt, stem) && (has_word(stmt, name) || stmt.contains('*')));
        for (at, _) in text.match_indices(name.as_str()) {
            let stop = at + name.len();
            if bytes.get(stop).is_some_and(|&b| is_ident(b)) {
                continue;
            }
            let rest = text[stop..].trim_start();
            if !(rest.starts_with('(') || rest.starts_with("::<")) {
                continue;
            }
            let before = &text[..at];
            if before
                .as_bytes()
                .last()
                .is_some_and(|&b| is_ident(b) || b == b'.')
                || ends_with_word(before.trim_end(), "fn")
            {
                continue;
            }
            let counts = match before.strip_suffix("::") {
                None => imported,
                Some(path) => {
                    let start = path
                        .bytes()
                        .rposition(|b| !(is_ident(b) || b == b':'))
                        .map_or(0, |n| n + 1);
                    let last = path[start..].rsplit("::").next().unwrap_or_default();
                    last == stem || (same_file && (last == "super" || last == "self"))
                }
            };
            if counts {
                calls.insert(name.clone());
            }
        }
    }
    calls
}

/// The shell's free fns as a fixed point (2026-11-21, S4 W6 review; plan D-30): every yw-app
/// module-level fn ([`free_fns`]) whose body names `yw_win` (`ui::screens_sidecar::local_time`,
/// `app_sidecar` before 2026-11-22 S4d E0c, which reads `yw_win::time::local_wall_ms`), plus every one that calls ([`free_calls`]) a fn already
/// in the set, until it stops growing; as `(file, name)`.
fn shell_free_fns(
    files: &[Src],
    free: &BTreeMap<String, Vec<(String, String)>>,
) -> BTreeSet<(String, String)> {
    let all = || {
        free.iter()
            .flat_map(|(name, bodies)| bodies.iter().map(move |(file, body)| (file, name, body)))
    };
    let mut set: BTreeSet<(String, String)> = all()
        .filter(|(_, _, body)| body.contains("yw_win"))
        .map(|(file, name, _)| (file.clone(), name.clone()))
        .collect();
    loop {
        let more: Vec<(String, String)> = all()
            .filter(|(file, name, _)| !set.contains(&((*file).clone(), (*name).clone())))
            .filter(|(file, _, body)| !free_calls(body, src_of(files, file), &set).is_empty())
            .map(|(file, name, _)| (file.clone(), name.clone()))
            .collect();
        if more.is_empty() {
            return set;
        }
        set.extend(more);
    }
}

/// What in `body` (a wallet fn's) reaches the shell: a shell field, `yw_win`, a call of a
/// shell fn (`shell_fns`, the fixed point of [`shell_closure`]; any receiver [`app_calls`] counts
/// since the W7 review, 2026-11-21, before `self.<fn>(` only) or, since the W6 review
/// (2026-11-21), a call of a shell free fn (`shell_free`, [`shell_free_fns`]: before, a wallet fn
/// that called `local_time` passed).
fn shell_reach(
    body: &str,
    caller: &Src,
    shell: &BTreeSet<String>,
    shell_fns: &BTreeSet<String>,
    shell_free: &BTreeSet<(String, String)>,
) -> Vec<String> {
    let mut found: Vec<String> = self_fields(body)
        .into_iter()
        .filter(|field| shell.contains(field))
        .map(|field| format!("names self.{field}"))
        .collect();
    if body.contains("yw_win") {
        found.push("names yw_win".to_owned());
    }
    found.extend(
        app_calls(body)
            .into_iter()
            .filter(|call| shell_fns.contains(call))
            .map(|call| format!("calls App::{call}")),
    );
    found.extend(
        free_calls(body, caller, shell_free)
            .into_iter()
            .map(|call| format!("calls {call}")),
    );
    found
}

// 2026-11-22 (S4d E0c): `RENDER_LOCAL_TIME` is gone. `activity_rows` and `meta_activity_row`
// return the row's time as `ActivityRowView::time_unix_ms`, and the render code
// (`evm_main_sections`) prints it with `format_local` (plan D-30), so no wallet fn calls a shell
// free fn and none is excused. Its text was:
// The `impl App` render helpers that format a local time through a shell free fn and that
// [`WALLET_FNS`] fns reach (2026-11-21, S4 W6 review): `activity_rows` (`ui/screens_evm.rs`, its
// `format_local`, `yw_win::time::local_wall_ms`), which W4's `activity_counterparty` and
// `on_links` call for a row's counterparty, and its row helper `meta_activity_row` (the same
// `format_local`). Plan "Left out of S4": `local_wall_ms` in render helpers is S5's, and the
// render helpers wallet fns call flip with them at W14c or move (preflight §3.0); so
// [`wallet_fns_name_no_shell`] does not count a call of these as shell reach, and a new one
// fails it. 2026-11-22 (S4c W14c-2): both flipped with the wallet fns (`impl Wallet`, row W14c
// of [`WALLET_FNS`]); their own call of `format_local` is the one shell free-fn call a listed
// fn may make, and only these two may make it.

/// `wallet_fns_name_no_shell` (2026-11-21, S4 W3; preflight §3.0 prep rows, critique B-2, B-11,
/// A-20): every fn of [`WALLET_FNS`] — wallet code that stays `impl App` until W14c flips it in
/// place — names no shell field (`pub struct App`'s fields but `wallet`), no `yw_win`, and calls
/// no shell fn ([`SHELL_FNS`], every `impl App` fn that names a shell field or `yw_win` itself,
/// [`shell_namers`], and every `impl App` fn that calls one of those, at any depth,
/// [`shell_closure`]). So the flip can make them `impl Wallet` without a body change, and a later
/// row cannot give one of them shell reach again unseen, directly or through `impl App` helpers
/// (calls written `self.<fn>(`, `Self::<fn>(`, `App::<fn>(` or a closure's `app.<fn>(`,
/// [`app_calls`]; 2026-11-21, S4 W3 review: before, one level only, so a wallet fn that called a
/// helper which called `render_main` passed; 2026-11-21, S4 W7 review: before, only calls written
/// `self.<fn>(` were followed, so `Self::drain(self)` in a W7 fn passed). The check finds every
/// listed fn (it cannot pass on nothing), and its scanners are tried on made-up code
/// ([`shell_reach_on_made_up_code`], [`app_calls_on_made_up_code`]). 2026-11-21 (S4 W6 review): the shell's free fns too
/// ([`shell_free_fns`]: yw-app module-level fns that name `yw_win`, at any depth): a listed fn
/// that calls one (`local_time`, plan D-30's local time) reaches the shell, and so does an
/// `impl App` fn that calls one (a seed of [`shell_closure`]) but `RENDER_LOCAL_TIME`; before,
/// only `self.<fn>(` calls were followed, so a wallet fn that called `local_time` passed and
/// D-30's "no wallet fn calls `local_time`" (spec/04 §1.3 W6) was not checked.
/// 2026-11-21 (S4 W8 review): two forms stay unchecked until W14c, where the compiler checks
/// the `impl Wallet` bodies instead: `self` reborrowed or rebound and the shell fn called on the
/// new name (`let me = &mut *self; me.drain();`), and an `App::<fn>`/`Self::<fn>` path taken as a
/// value with no call (`let f: fn(&mut App) = App::drain; f(self);`). The review's mutation
/// probes of both in W8 fns were not caught, nor were their callers reported. A grep of the three
/// Solana files for a `&mut *self` or `= self;` rebind, a bare `self` passed on and an
/// `App::`/`Self::` path not followed by a call found neither form in an `impl App` body at W8
/// (only doc comments name such paths).
/// 2026-11-22 (S4 W9 review): a closure's parameter counted only when it was named `app`, so
/// `let _ = |x: &mut Self| x.drain();` in the W9 fn `btc_set_unit` passed. Now a name the body
/// types as an `App` (`&Self`, `&mut Self`, `&App`, `&mut App`, [`typed_app_names`]) is a
/// receiver too. A closure's parameter with no type and another name (`|me| me.drain()`) is the
/// first form above (a rebind) and stays unchecked until W14c. No listed W9 fn has a closure
/// that takes an `App` (in `app_btc.rs` and `app_btc_commands.rs` only the test adapter
/// `on_btc_command`'s `|app, press|` does, and it is not listed).
/// 2026-11-22 (S4c W14c-2, the flip): every listed fn is now `impl Wallet` (in place, the same
/// file), so the check finds them among the `impl Wallet` fns and fails on one still in an
/// `impl App` block; the compiler now rejects a shell field or a shell fn on `self` in their
/// bodies (the two forms above included: `self` is a `Wallet` there), and the scan keeps
/// checking what the compiler allows, `yw_win` and the shell's free fns (but `format_local` in
/// `RENDER_LOCAL_TIME`, gone 2026-11-22 S4d E0c). It also checks that `impl Wallet` holds nothing
/// else but the wallet's
/// own fns of before the flip ([`WALLET_OWN_FNS`]), so a new wallet fn is listed here.
/// 2026-11-22 (S4c W14c review): the compiler allows the type name `App` in a wallet fn (a
/// review probe `let _probe: Option<&App> = None;` in `Wallet::on_sites` compiled and passed),
/// so every `impl Wallet` fn is also scanned for it ([`names_app`]); before, the W14c-2 text
/// above said the compiler rejected `App` too. 2026-11-22 (S4d E0c): without the
/// `RENDER_LOCAL_TIME` exception the fn is short enough for clippy (its `too_many_lines`
/// expectation went).
#[test]
fn wallet_fns_name_no_shell() {
    // 2026-11-23 (spec/15 §11.4 S4d E1, preflight E1): every `impl Wallet` is in yw-engine
    // (`yw-engine/src/wallet/`), which depends on no yw-app or yw-win item, so the compiler now
    // refuses what this scan looked for (a shell field, a shell fn, `yw_win`, the type `App` in a
    // wallet fn; before E1, the scan of yw-app's `impl Wallet` fns with `shell_reach`). It checks
    // that every listed fn ([`WALLET_FNS`], [`WALLET_OWN_FNS`]) is an `impl Wallet` fn there, that
    // nothing else is one, and that no `impl Wallet` fn is anywhere else.
    let files = production_code();
    let wallet = impl_fns(&files, "Wallet");
    assert!(wallet.len() > 900, "{} impl Wallet fns found", wallet.len());
    let mut errors = Vec::new();
    for (name, bodies) in &wallet {
        for (file, _, _) in bodies {
            if !file.starts_with("yw-engine/src/wallet/") {
                errors.push(format!(
                    "{file}: impl Wallet fn {name} outside yw-engine's wallet"
                ));
            }
        }
    }
    for &(row, name) in &WALLET_FNS {
        if !wallet.contains_key(name) {
            errors.push(format!("{row} {name}: no fn of impl Wallet"));
        }
    }
    assert!(
        errors.is_empty(),
        "{}",
        errors.join(
            "
"
        )
    );
    let names: BTreeSet<&str> = WALLET_FNS.iter().map(|&(_, name)| name).collect();
    assert_eq!(names.len(), WALLET_FNS.len(), "a fn listed twice");
    for name in WALLET_OWN_FNS {
        assert!(
            wallet.contains_key(name),
            "the wallet's own fn {name} found"
        );
        assert!(!names.contains(name), "{name} is listed and own");
    }
    let unlisted: Vec<&String> = wallet
        .keys()
        .filter(|name| !names.contains(name.as_str()) && !WALLET_OWN_FNS.contains(&name.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "impl Wallet fns not listed: {unlisted:?}"
    );
}

/// Whether `code` names the type `App`: the word `App` alone or after `app::`, not as a variant
/// (`Enum::App`) ([`names_app`]).
fn names_the_app_type(code: &str) -> bool {
    let bytes = code.as_bytes();
    code.match_indices("App").any(|(at, word)| {
        let alone = (at == 0 || !is_ident(bytes[at - 1]))
            && bytes.get(at + word.len()).is_none_or(|&b| !is_ident(b));
        let before = code[..at].trim_end();
        alone && (!before.ends_with("::") || ends_with_word(before, "app::"))
    })
}

#[test]
fn names_the_app_type_on_made_up_code() {
    for code in [
        "let _probe: Option<&App> = None;",
        "Box<dyn FnOnce(&mut App)>",
        "crate::app::App::drain",
        "App",
    ] {
        assert!(names_the_app_type(code), "{code}");
    }
    for code in [
        "QueueSource::App",
        "QueuedItem::App(item) => item",
        "SignWaiter::App => true",
        "AppMode::Unlocked",
        "yw_engine::wallet::AppMode",
        "Apple",
        "MyApp",
    ] {
        assert!(!names_the_app_type(code), "{code}");
    }
}

/// The `impl Wallet` fns of before the flip (2026-11-22, S4c W14c-2): the outbox's `emit` and
/// `next_effect` (S4 W3), the main-window mirror's read `main_hidden` (W3) and the debug builds'
/// credential log `take_cred_log` (W3). With [`WALLET_FNS`] they are every `impl Wallet` fn
/// ([`wallet_fns_name_no_shell`]).
const WALLET_OWN_FNS: [&str; 4] = ["emit", "next_effect", "main_hidden", "take_cred_log"];

/// The yw-app production sources as test builds compile them (2026-11-22, S4 W14a): as
/// [`production_code`] leaves them, but with their `#[cfg(test)]` items kept.
fn test_build_code() -> Vec<Src> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let rel = path
                    .strip_prefix(&src)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if !is_test_file("yw-app", &rel) {
                    let text = std::fs::read_to_string(&path).unwrap();
                    found.push(Src::new(format!("yw-app/src/{rel}"), code_only(&text)));
                }
            }
        }
    }
    found.sort_by(|a, b| a.file.cmp(&b.file));
    found
}

/// `wallet_fns_name_no_shell_in_test_builds` (2026-11-22, S4 W14a, preflight critic C5):
/// [`wallet_fns_name_no_shell`] reads the code release builds compile, so a `#[cfg(test)]`
/// statement of a listed fn that calls a shell fn went unseen — the flow's calls of
/// `assert_flow_and_window_in_step` (a `#[cfg(test)]` fn of the shell that reads
/// `approval_win`) in `on_approval_opened`, `close_approval_window` and `on_approval_input`
/// were such statements, and W14c, which makes the listed fns `impl Wallet`, would not compile
/// in test builds. Here the same scan runs over the yw-app sources with their `#[cfg(test)]`
/// items kept ([`test_build_code`]): no listed fn calls an `impl App` fn of the test build's
/// shell closure ([`shell_namers`] plus [`SHELL_FNS`], at any depth, [`shell_closure`]) that
/// the release build's scan does not already reject, i.e. a test-only shell fn. It finds
/// `assert_flow_and_window_in_step` among them (A-20). 2026-11-22 (S4c W14c-2): the listed fns
/// are read from the test build's `impl Wallet` blocks (the compiler now also rejects such a
/// call there; the scan keeps the reason readable). 2026-11-22 (S4c W14c review): and no
/// `impl Wallet` fn of the test build names the type `App` ([`names_app`]).
#[test]
fn wallet_fns_name_no_shell_in_test_builds() {
    // 2026-11-23 (S4d E1): the wallet fns are yw-engine's, compiled without yw-app's `cfg(test)`,
    // so a test build of yw-app holds no `impl Wallet` fn (before E1, this scanned them for calls
    // of test-only shell fns and the type `App`). The test-only pairing check stays the shell's.
    let files = test_build_code();
    assert!(
        impl_fns(&files, "Wallet").is_empty(),
        "a yw-app test build holds no impl Wallet fn"
    );
    assert!(
        app_fns(&files).contains_key("assert_flow_and_window_in_step"),
        "the test builds' pairing check is a shell fn"
    );
}

/// `the_only_consume_is_wallet_code` (2026-11-22, S4 W14b; plan W14b row "the only `.consume(`
/// is in `wallet_approval.rs`", in place since the owner's second batch keeps the approval code
/// in `app_approval.rs`; AGENTS.md §6 "Single use", plan §6 "only `consume` creates
/// `Approved`"): the production code of yw-app and yw-engine (test items blanked) holds exactly
/// one `.consume(` call, the approval store's in `consume_and_sign` of `app_approval.rs`, on the
/// flow's issued request, and that fn is wallet code ([`WALLET_FNS`], W14b), so no shell fn
/// consumes and W14c makes it `impl Wallet`. Before W14b nothing checked the count; the store's
/// own tests (`x14_one_shot_consumption`) pin that only `consume` makes an `Approved`.
///
/// 2026-11-22 (S4 W14ab review): the check found only the method-call text `.consume(`, so a
/// path call (`ApprovalStore::consume(&mut self.evm.store, …)`, `<_>::consume(`) or the method
/// named as a value (`.map(ApprovalStore::consume)`) got past it. It now counts every
/// `consume` identifier token of the production code (whole word, a `fn consume` too), so the
/// one site is the only mention of the name at all.
#[test]
fn the_only_consume_is_wallet_code() {
    let files = production_code();
    let mut sites = Vec::new();
    for src in &files {
        let bytes = src.code.as_bytes();
        for (at, word) in src.code.match_indices("consume") {
            let before = at.checked_sub(1).and_then(|i| bytes.get(i).copied());
            let after = bytes.get(at + word.len()).copied();
            if before.is_some_and(is_ident) || after.is_some_and(is_ident) {
                continue;
            }
            let func = fn_at(&src.code, &src.blocks, at).unwrap_or_default();
            sites.push(format!("{}:{func}", src.file));
        }
    }
    assert_eq!(
        sites,
        ["yw-engine/src/wallet/app_approval.rs:consume_and_sign"]
    );
    assert!(
        WALLET_FNS.contains(&("W14b", "consume_and_sign")),
        "consume_and_sign is wallet code"
    );
    let body = fn_bodies(
        src_of(&files, "yw-engine/src/wallet/app_approval.rs"),
        "consume_and_sign",
    );
    assert_eq!(body.len(), 1, "one consume_and_sign");
    let body = normalized(body[0]);
    for step in [
        "let Some(request) = flow.issued().cloned() else { return; };",
        "match self.evm.store.consume(request.id, request.digest, now) {",
    ] {
        assert!(body.contains(step), "consume_and_sign lost {step}");
    }
}

// ---- S7: the approval capability is engine-only (2026-11-23, S4d E4) ------------------------

/// The enums whose variant `Approved` [`capability_names`] lets through after `<enum>::`: an
/// approval queue's outcome and an approval window's status, not the consent token
/// `yw_core::approval::Approved`. Each is checked to be a yw-engine enum with that variant.
const APPROVED_VARIANT_OWNERS: [&str; 2] = ["QueueOutcome", "InteractionStatus"];

/// The wallet's consent steps that take no `Approved` themselves (critique A-15): the one
/// `consume` (`consume_and_sign`), the card step's PIN answers, which sign with or drop the
/// approval it holds (`card_submit`, `card_cancel`), and the signing waiter that a consumed
/// approval answers through (`push_sign_waiter`). With the `impl Wallet` fns that take an
/// `Approved` ([`wallet_fn_heads`]) they are crate-private in yw-engine and unnamed in yw-app's
/// code. 2026-11-23 (S4d final review, A-15, D-22): also the steps that complete a user's
/// consent or a hold without an `Approved`: the dApp connect windows' grant writes
/// (`connect_approved`, `chain_connect_approved`, which save a grant and answer the site), the
/// reset that the 2 s hold guards (`reset_execute`), the W08 backup holds' completions
/// (`mn_hold_complete`, `yk_hold_complete`) and the `YubiKey` PIN window's open
/// (`yk_open_card_secret`). E1 had made them `#[doc(hidden)] pub` because only yw-app's tests
/// called them; they are `pub(crate)` again and the tests reach them through
/// `testkit::WalletTestExt`.
const CONSENT_STEPS: [&str; 10] = [
    "consume_and_sign",
    "card_submit",
    "card_cancel",
    "push_sign_waiter",
    "connect_approved",
    "chain_connect_approved",
    "reset_execute",
    "mn_hold_complete",
    "yk_hold_complete",
    "yk_open_card_secret",
];

/// The `impl Wallet` fns that take an `Approved` which the S4d preflight (row E4) and critique
/// A-15 name: the scan must find each among them (A-20).
const NAMED_APPROVAL_TAKERS: [&str; 7] = [
    "card_begin",
    "dispatch_evm_sign",
    "sol_consumed",
    "sol_dapp_consumed",
    "btc_consumed",
    "hc_consumed",
    "zec_consumed",
];

/// yw-engine's always-compiled test entries (`testkit`) and the traits and probe through which
/// yw-app's tests reach the consent steps (spec/15 §18 28). `testkit_is_named_only_by_tests`
/// (`card_pcsc.rs`) keeps the module out of yw-app's and yw-engine's code; here the names too.
const TEST_ENTRIES: [&str; 5] = [
    "testkit",
    "WalletTestExt",
    "FlowTestExt",
    "SessionTestExt",
    "StoreProbe",
];

/// The fields of yw-engine's wallet that hold an `Approved` or the `ApprovalStore` (type,
/// field): the scan must find each (A-20), and none is `pub`.
const APPROVAL_HOLDERS: [(&str, &str); 4] = [
    ("CardStep", "approved"),
    ("EvmUi", "store"),
    ("PendingDappSign", "approved"),
    ("PendingSign", "approved"),
];

/// The `pub` fns of yw-engine's wallet that take or return an `Approved` by value (file, fn,
/// reason). Every other fn there that does is `pub(crate)` or private.
const PUB_APPROVAL_FNS: [(&str, &str, &str); 1] = [(
    "yw-engine/src/wallet/app_btc.rs",
    "consumed",
    "the Bitcoin controller `BtcUi`'s signing step (spec/08 §11.1): `Wallet::btc_consumed` calls \
     it, and the pinned helper `impl Harness` of the frozen `tests/btc_app_flow.rs` drives the \
     controller with its own store; yw-app's code cannot hold an `Approved` to give it and names \
     no `consumed`",
)];

/// The identifier tokens of `code` (not starting with a digit) with their offsets.
fn ident_tokens(code: &str) -> Vec<(usize, &str)> {
    let bytes = code.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if is_ident(bytes[at]) {
            let start = at;
            while at < bytes.len() && is_ident(bytes[at]) {
                at += 1;
            }
            if !bytes[start].is_ascii_digit() {
                tokens.push((start, &code[start..at]));
            }
        } else {
            at += 1;
        }
    }
    tokens
}

/// Whether the `Approved` at `at` is the variant of one of [`APPROVED_VARIANT_OWNERS`]
/// (`QueueOutcome::Approved`), not the consent token.
fn is_approved_variant(code: &str, at: usize) -> bool {
    code[..at]
        .trim_end()
        .strip_suffix("::")
        .is_some_and(|before| {
            let before = before.trim_end();
            APPROVED_VARIANT_OWNERS
                .iter()
                .any(|owner| ends_with_word(before, owner))
        })
}

/// Whether the path after an `approval` that ends at `after` is its `store` module:
/// `approval::store`, or a `{ … }` group after `approval::` that names `store`.
fn names_the_store_module(code: &str, after: usize) -> bool {
    let Some(rest) = code[after..].trim_start().strip_prefix("::") else {
        return false;
    };
    let rest = rest.trim_start();
    if rest.starts_with('{') {
        let open = code.len() - rest.len();
        return has_word(&code[open..=close_of(code.as_bytes(), open)], "store");
    }
    starts_with_word(rest, "store")
}

/// The keywords that, right before a variant owner's name, make that name something of yw-app's
/// own (2026-11-23, S4 E4 review): `use yw_core::approval as QueueOutcome;` or `mod
/// InteractionStatus { … }` would let `QueueOutcome::Approved` name the consent token.
const OWNER_RENAMES: [&str; 7] = ["as", "mod", "type", "enum", "struct", "union", "trait"];

/// The identifier right before offset `at` in `code` (after blanks), if any.
fn word_before(code: &str, at: usize) -> &str {
    let before = code[..at].trim_end();
    let start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |n| n + 1);
    &before[start..]
}

/// The names in `code` (comments and strings blanked) that would give it the approval
/// capability, with their offsets: the type `Approved` (not a variant,
/// [`is_approved_variant`]), `ApprovalStore`, `consume`, a path to `approval::store`, a
/// `consumed`/`*_consumed` fn, the consent steps `steps`, the approval carriers `carriers`
/// (the `KeyJob`/`KeyOutcome` variants and the other yw-engine types and aliases that carry an
/// `Approved`, [`approval_carriers`]), the [`TEST_ENTRIES`], and (2026-11-23, S4 E4 review) a
/// variant owner made yw-app's own ([`OWNER_RENAMES`]).
fn capability_names(
    code: &str,
    steps: &BTreeSet<String>,
    carriers: &BTreeSet<String>,
) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (at, token) in ident_tokens(code) {
        let hit = match token {
            "Approved" => (!is_approved_variant(code, at)).then(|| token.to_owned()),
            "ApprovalStore" | "consume" => Some(token.to_owned()),
            "approval" => {
                names_the_store_module(code, at + token.len()).then(|| "approval::store".to_owned())
            }
            owner if APPROVED_VARIANT_OWNERS.contains(&owner) => {
                let keyword = word_before(code, at);
                OWNER_RENAMES
                    .contains(&keyword)
                    .then(|| format!("{keyword} {owner}"))
            }
            _ => (token == "consumed"
                || token.ends_with("_consumed")
                || steps.contains(token)
                || carriers.contains(token)
                || TEST_ENTRIES.contains(&token))
            .then(|| token.to_owned()),
        };
        if let Some(name) = hit {
            found.push((at, name));
        }
    }
    found
}

/// The 1-based line of offset `at` in `code` ([`code_only`] keeps every newline).
fn line_at(code: &str, at: usize) -> usize {
    code[..at].matches('\n').count() + 1
}

/// The chunks of the `{ … }` or `( … )` body that opens at `open`, split at its own commas.
fn body_items(code: &str, open: usize) -> Vec<&str> {
    let bytes = code.as_bytes();
    let mut items = Vec::new();
    let mut depth = 0_i32;
    let mut start = open + 1;
    for (at, &byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    items.push(&code[start..at]);
                    break;
                }
            }
            b',' if depth == 1 => {
                items.push(&code[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    items
        .into_iter()
        .map(without_attributes)
        .filter(|item| !item.is_empty())
        .collect()
}

/// `item` trimmed, without its leading `#[…]` attributes.
fn without_attributes(item: &str) -> &str {
    let mut rest = item.trim();
    while rest.starts_with("#[") {
        let end = paren_like_end(rest.as_bytes());
        rest = rest[end..].trim_start();
    }
    rest
}

/// The offset after the `]` that closes the `[` of a leading `#[`.
fn paren_like_end(bytes: &[u8]) -> usize {
    let mut depth = 0_usize;
    for (at, &byte) in bytes.iter().enumerate() {
        match byte {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
    }
    bytes.len()
}

/// The leading identifier of `text`.
fn leading_ident(text: &str) -> String {
    text.chars()
        .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
        .collect()
}

/// The approval types themselves: the consent token and the store that makes it.
const APPROVAL_TYPES: [&str; 2] = ["Approved", "ApprovalStore"];

/// The job enums whose own variants [`approval_carriers`] lists (and yw-app's code does not
/// name) instead of the enum: yw-app's shell moves their values between the wallet and the key
/// worker, so the enums themselves stay nameable.
const JOB_ENUMS: [&str; 2] = ["KeyJob", "KeyOutcome"];

/// The approval words of `extra` with [`APPROVAL_TYPES`] (`with_store`) or `Approved` only.
fn approval_words(extra: &BTreeSet<String>, with_store: bool) -> BTreeSet<String> {
    let mut words = extra.clone();
    for word in APPROVAL_TYPES {
        if with_store || word == "Approved" {
            words.insert(word.to_owned());
        }
    }
    words
}

/// What a type definition is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TypeKind {
    Struct,
    Enum,
    Alias,
}

/// One type definition of scanned code ([`type_defs`]): a `struct` or `enum` with a body (its
/// fields or variants, [`body_items`]) or a `type` alias with a right-hand side (one item).
struct TypeDef<'a> {
    name: String,
    kind: TypeKind,
    items: Vec<&'a str>,
}

/// Every type definition of `src` ([`TypeDef`]); a unit struct, an alias without a right-hand
/// side (a trait's associated type) and `r#type` are left out.
fn type_defs(src: &Src) -> Vec<TypeDef<'_>> {
    let code = &src.code;
    let bytes = code.as_bytes();
    let mut defs = Vec::new();
    for (keyword, kind) in [
        ("struct ", TypeKind::Struct),
        ("enum ", TypeKind::Enum),
        ("type ", TypeKind::Alias),
    ] {
        for (at, _) in code.match_indices(keyword) {
            if at > 0 && (is_ident(bytes[at - 1]) || bytes[at - 1] == b'#') {
                continue;
            }
            let name = leading_ident(code[at + keyword.len()..].trim_start());
            if name.is_empty() {
                continue;
            }
            let items = if kind == TypeKind::Alias {
                let Some(eq) = code[at..].find(['=', ';', '{']).map(|n| at + n) else {
                    continue;
                };
                if bytes[eq] != b'=' {
                    continue;
                }
                let end = code[eq..].find(';').map_or(code.len(), |n| eq + n);
                vec![code[eq + 1..end].trim()]
            } else {
                let Some(open) = code[at..].find(['{', '(', ';']).map(|n| at + n) else {
                    continue;
                };
                if bytes[open] == b';' {
                    continue;
                }
                body_items(code, open)
            };
            defs.push(TypeDef { name, kind, items });
        }
    }
    defs
}

/// Whether `item` of a `kind` definition names one of `words` as a type: an enum item's first
/// token is its variant's own name, and `Approved` after `QueueOutcome::` or
/// `InteractionStatus::` is a variant ([`is_approved_variant`]).
fn item_names(item: &str, kind: TypeKind, words: &BTreeSet<String>) -> bool {
    ident_tokens(item)
        .into_iter()
        .enumerate()
        .any(|(index, (at, token))| {
            !(kind == TypeKind::Enum && index == 0)
                && words.contains(token)
                && !(token == "Approved" && is_approved_variant(item, at))
        })
}

/// The name of `item` of a `kind` definition: a field's or a variant's name (a tuple field's
/// leading type), or `type` for an alias's right-hand side.
fn item_name(item: &str, kind: TypeKind) -> String {
    if kind == TypeKind::Alias {
        return "type".to_owned();
    }
    leading_ident(
        item.strip_prefix("pub(crate)")
            .or_else(|| item.strip_prefix("pub(super)"))
            .or_else(|| item.strip_prefix("pub"))
            .unwrap_or(item)
            .trim_start(),
    )
}

/// The type aliases of `files` that stand for an approval type ([`APPROVAL_TYPES`]), directly
/// or through another such alias (2026-11-23, S4 E4 review): `pub type T = Box<Approved>;`
/// would hide the type from [`takes_approval_by_value`] and [`approval_holders`], which take
/// these names too. The signer aliases (`SolSigner`, `BtcSigner`, …, `dyn FnMut` steps that
/// take an `Approved`) are among them.
fn approval_aliases(files: &[&Src]) -> BTreeSet<String> {
    let defs: Vec<TypeDef<'_>> = files.iter().flat_map(|src| type_defs(src)).collect();
    let mut aliases = BTreeSet::new();
    loop {
        let words = approval_words(&aliases, true);
        let grown: BTreeSet<String> = defs
            .iter()
            .filter(|def| {
                def.kind == TypeKind::Alias
                    && def
                        .items
                        .iter()
                        .any(|item| item_names(item, def.kind, &words))
            })
            .map(|def| def.name.clone())
            .collect();
        if grown.len() == aliases.len() {
            return aliases;
        }
        aliases = grown;
    }
}

/// What yw-engine's code outside the wallet carries an `Approved` (or the `ApprovalStore`) in
/// ([`approval_carriers`]).
#[derive(Default, Debug)]
struct Carriers {
    /// The [`JOB_ENUMS`] variants that hold one themselves or in a struct or alias that does
    /// (`SignEvm`, `CardUnused`, …): yw-app's code names none.
    variants: BTreeSet<String>,
    /// Every other type or alias that holds one, directly or through another such type, with
    /// the items (fields, variants; `type` for an alias) that do: `ZecKeyJob` (`Sign`,
    /// `SignCard`), the signer aliases, …. yw-app's code names none of these types.
    types: BTreeMap<String, BTreeSet<String>>,
    /// The [`JOB_ENUMS`] variants that hold one only inside such an enum, with that enum
    /// (`Zec`, `ZecKeyJob`): taking the `Approved` out (or putting one in) names the enum's
    /// variant, so the enum is barred and the variant may stay nameable.
    nested: BTreeSet<(String, String)>,
}

impl Carriers {
    /// The names yw-app's code must not use: the variants and the types.
    fn barred(&self) -> BTreeSet<String> {
        let mut barred = self.variants.clone();
        barred.extend(self.types.keys().cloned());
        barred
    }
}

/// The approval carriers of `files` (2026-11-23, S4 E4 review; before, only the variants of
/// `events.rs`'s enums that named `Approved` themselves, which missed `KeyJob::Zec`'s
/// `ZecKeyJob::Sign`/`SignCard`): every type and alias that holds an approval type
/// ([`APPROVAL_TYPES`]) or another carrier, to a fixed point that does not pass through the
/// [`JOB_ENUMS`] (yw-app's code names those; it names none of their carrying variants instead).
fn approval_carriers(files: &[&Src]) -> Carriers {
    let defs: Vec<TypeDef<'_>> = files.iter().flat_map(|src| type_defs(src)).collect();
    let mut words = approval_words(&BTreeSet::new(), true);
    loop {
        let before = words.len();
        for def in &defs {
            if !JOB_ENUMS.contains(&def.name.as_str())
                && def
                    .items
                    .iter()
                    .any(|item| item_names(item, def.kind, &words))
            {
                words.insert(def.name.clone());
            }
        }
        if words.len() == before {
            break;
        }
    }
    let enums: BTreeSet<String> = defs
        .iter()
        .filter(|def| def.kind == TypeKind::Enum && words.contains(&def.name))
        .map(|def| def.name.clone())
        .filter(|name| !JOB_ENUMS.contains(&name.as_str()))
        .collect();
    let direct: BTreeSet<String> = words.difference(&enums).cloned().collect();
    let mut carriers = Carriers::default();
    for def in &defs {
        for item in def
            .items
            .iter()
            .filter(|item| item_names(item, def.kind, &words))
        {
            let name = item_name(item, def.kind);
            if !JOB_ENUMS.contains(&def.name.as_str()) {
                carriers
                    .types
                    .entry(def.name.clone())
                    .or_default()
                    .insert(name);
            } else if item_names(item, def.kind, &direct) {
                carriers.variants.insert(name);
            } else {
                for (_, token) in ident_tokens(item).into_iter().skip(1) {
                    if enums.contains(token) {
                        carriers.nested.insert((name.clone(), token.to_owned()));
                    }
                }
            }
        }
    }
    carriers
}

/// The return type of the fn signature `sig` (after its parameters' `->`), or nothing.
fn return_type(sig: &str) -> &str {
    let bytes = sig.as_bytes();
    let mut depth = 0_i32;
    for (at, &byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'-' if depth == 0 && bytes.get(at + 1) == Some(&b'>') => return &sig[at + 2..],
            _ => {}
        }
    }
    ""
}

/// Whether the fn signature `sig` takes or returns an `Approved` (or one of `words`, its
/// aliases, 2026-11-23 S4 E4 review) by value (`Approved`, `Box<Approved>`,
/// `Option<Box<Approved>>`, …), not only a reference to one.
fn takes_approval_by_value(sig: &str, words: &BTreeSet<String>) -> bool {
    let words = approval_words(words, false);
    ident_tokens(sig).into_iter().any(|(at, token)| {
        if !words.contains(token) {
            return false;
        }
        let mut before: String = sig[..at].split_whitespace().collect();
        // The path to the type (`yw_core::approval::`) and a lifetime are not the borrow.
        while let Some(stripped) = before.strip_suffix("::") {
            let keep = stripped.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
            before = keep.to_owned();
        }
        let before = before.trim_end_matches("mut");
        let before =
            before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '\'');
        !before.ends_with('&')
    })
}

/// One fn of yw-engine's wallet: its file, name, signature (from `fn`), whether it is `pub` and
/// whether it is an `impl Wallet` fn.
struct WalletFnHead {
    file: String,
    name: String,
    sig: String,
    public: bool,
    of_wallet: bool,
}

/// Every fn of yw-engine's wallet (`yw-engine/src/wallet/`, production code) with its head.
fn wallet_fn_heads(files: &[Src]) -> Vec<WalletFnHead> {
    fn_heads(files, |file| file.starts_with("yw-engine/src/wallet/"))
}

/// Every fn with a body of the files of `files` that `keep` keeps, with its head (2026-11-23,
/// S4 E4 review: also yw-engine outside its wallet, [`assert_engine_side`]).
fn fn_heads(files: &[Src], keep: impl Fn(&str) -> bool) -> Vec<WalletFnHead> {
    let mut found = Vec::new();
    for src in files.iter().filter(|src| keep(&src.file)) {
        let impls: Vec<(usize, usize)> = src
            .blocks
            .iter()
            .filter(|block| {
                without_attributes(&normalized(head(&src.code, block.open))) == "impl Wallet"
            })
            .map(|block| (block.open, block.close))
            .collect();
        for block in &src.blocks {
            let block_head = head(&src.code, block.open);
            let Some((at, _)) = block_head
                .match_indices("fn ")
                .find(|&(at, _)| at == 0 || !is_ident(block_head.as_bytes()[at - 1]))
            else {
                continue;
            };
            let sig = &block_head[at..];
            found.push(WalletFnHead {
                file: src.file.clone(),
                name: leading_ident(sig["fn ".len()..].trim_start()),
                sig: normalized(sig),
                public: block_head[..at]
                    .split_whitespace()
                    .any(|word| word == "pub"),
                of_wallet: impls
                    .iter()
                    .any(|&(open, close)| open < block.open && block.close < close),
            });
        }
    }
    found
}

/// The fields of yw-engine's wallet types that hold an `Approved` or an `ApprovalStore`: (type,
/// field, whether the field is `pub`), for brace structs and tuple structs, and for enums
/// (a variant is `pub` with a `pub enum`).
///
/// 2026-11-23 (S4 E4 review): also a field of an alias of either (`words`,
/// [`approval_aliases`]), and an enum's variant name is not read as a type.
fn approval_holders(files: &[Src], words: &BTreeSet<String>) -> Vec<(String, String, bool)> {
    let words = approval_words(words, true);
    let mut found = Vec::new();
    for src in files
        .iter()
        .filter(|src| src.file.starts_with("yw-engine/src/wallet/"))
    {
        let code = &src.code;
        for keyword in ["struct ", "enum "] {
            for (at, _) in code.match_indices(keyword) {
                if at > 0 && is_ident(code.as_bytes()[at - 1]) {
                    continue;
                }
                let name = leading_ident(code[at + keyword.len()..].trim_start());
                let Some(open) = code[at..].find(['{', '(', ';']).map(|n| at + n) else {
                    continue;
                };
                if code.as_bytes()[open] == b';' {
                    continue;
                }
                let line_start = code[..at].rfind(['\n', ';', '}', '{']).map_or(0, |n| n + 1);
                let enum_public = code[line_start..at]
                    .split_whitespace()
                    .any(|word| word == "pub");
                let kind = if keyword == "enum " {
                    TypeKind::Enum
                } else {
                    TypeKind::Struct
                };
                for item in body_items(code, open) {
                    if item_names(item, kind, &words) {
                        let public = if keyword == "enum " {
                            enum_public
                        } else {
                            item.strip_prefix("pub")
                                .is_some_and(|rest| rest.starts_with(char::is_whitespace))
                        };
                        found.push((name.clone(), item_name(item, kind), public));
                    }
                }
            }
        }
    }
    found
}

/// S7 `approval_capability_is_engine_only` (2026-11-23, spec/15 §11.4 S4d E4; plan §4.4 S7,
/// D-22, critique A-15 and A-20; S4d preflight row E4; [03] §11.5, AGENTS.md §6 "Single use"):
/// since E1 the approval flow, the store and every consent step are yw-engine's, and yw-app's
/// code (its `src` without test files and `#[cfg(test)]` items, [`production_code`]) holds no
/// way to the approval capability. It names no:
///
/// - type `Approved` (`QueueOutcome::Approved` and `InteractionStatus::Approved` are variants),
///   `ApprovalStore`, `consume` (in any call form) or path to `yw_core::approval::store`;
/// - consent step: an `impl Wallet` fn that takes an `Approved` (found in the engine, so a new
///   one is covered), [`CONSENT_STEPS`], or any `consumed`/`*_consumed` fn;
/// - approval carrier ([`approval_carriers`], found in yw-engine outside its wallet): a
///   `KeyJob`/`KeyOutcome` variant that carries an `Approved` (`SignEvm`, `CardUnused`, …), or
///   any other type or alias that carries one, directly or nested (`ZecKeyJob`, whose `Sign` and
///   `SignCard` hold one inside `KeyJob::Zec`; the signer aliases), so the shell cannot take one
///   out of a worker's event or a queued job, or put one in a job, by name;
/// - yw-engine test entry ([`TEST_ENTRIES`]);
/// - variant owner made yw-app's own ([`OWNER_RENAMES`]: `use … as QueueOutcome`).
///
/// In yw-engine's wallet every fn that takes or returns an `Approved` (or an alias of one,
/// [`approval_aliases`]) by value, the consent steps among them, is `pub(crate)` or private (but
/// [`PUB_APPROVAL_FNS`]), and every field that holds an `Approved` or the `ApprovalStore` is not
/// `pub` ([`APPROVAL_HOLDERS`]); outside the wallet no `pub` fn returns an `Approved` or a
/// carrier by value. The wallet holds exactly the one `consume` of
/// [`the_only_consume_is_wallet_code`]. The check finds what it looks for (over 50 yw-app files,
/// the named takers, holders and carriers, the variant owners, A-20) and its readers fail on
/// made-up code (`approval_capability_names_on_made_up_code`,
/// `approval_takers_holders_and_carriers_on_made_up_code`, `approval_carriers_on_made_up_code`).
///
/// 2026-11-23 (S4 E4 review): before, the carriers were read from `events.rs` alone, as the
/// variants that named `Approved` themselves (13); `KeyJob::Zec(Box<ZecKeyJob>)` names no
/// `Approved`, so yw-app's code could pop a `KeyJob::Zec` from the key queue and take the
/// `Approved` out of `ZecKeyJob::Sign` unseen (a mutation probe in `app_effects.rs` passed).
/// Now every yw-engine type outside the wallet is read, to a fixed point ([`Carriers`]), aliases
/// are resolved, and a renamed variant owner is refused.
#[test]
fn approval_capability_is_engine_only() {
    let files = production_code();
    let engine: Vec<&Src> = files
        .iter()
        .filter(|src| src.file.starts_with("yw-engine/"))
        .collect();
    let aliases = approval_aliases(&engine);
    let heads = wallet_fn_heads(&files);
    let takers: BTreeSet<String> = heads
        .iter()
        .filter(|head| head.of_wallet && takes_approval_by_value(&head.sig, &aliases))
        .map(|head| head.name.clone())
        .collect();
    for name in NAMED_APPROVAL_TAKERS {
        assert!(takers.contains(name), "{name} takes an Approved");
    }
    let mut steps = takers.clone();
    for name in CONSENT_STEPS {
        assert_eq!(
            heads
                .iter()
                .filter(|head| head.of_wallet && head.name == name)
                .count(),
            1,
            "one impl Wallet fn {name}"
        );
        steps.insert(name.to_owned());
    }
    assert_engine_side(&files, &heads, &steps, &aliases);
    let outside: Vec<&Src> = engine
        .iter()
        .copied()
        .filter(|src| !src.file.starts_with("yw-engine/src/wallet/"))
        .collect();
    let carriers = approval_carriers(&outside);
    assert_carriers_found(&carriers, &aliases);
    let mut barred = carriers.barred();
    barred.extend(aliases.iter().cloned());
    let mut leaks = Vec::new();
    for head in fn_heads(&files, |file| {
        file.starts_with("yw-engine/") && !file.starts_with("yw-engine/src/wallet/")
    }) {
        if head.public && takes_approval_by_value(return_type(&head.sig), &barred) {
            leaks.push(format!("{}:{}", head.file, head.name));
        }
    }
    assert!(
        leaks.is_empty(),
        "pub fns outside the wallet that return an Approved or a carrier: {leaks:?}"
    );
    // 2026-11-23 (spec/15 §11.4 S5-0, §18 31 (다), 주인 결정(2026-11-23)): every shell crate's
    // code, not yw-app's by name, so a new shell crate (the Android shell) is held to the same
    // ban; `production_code` reads every crate but the no-engine list.
    let app: Vec<&Src> = files
        .iter()
        .filter(|src| !src.file.starts_with("yw-engine/"))
        .collect();
    assert!(
        app.iter()
            .filter(|src| src.file.starts_with("yw-app/"))
            .count()
            > 50,
        "{} shell files scanned",
        app.len()
    );
    let mut found = Vec::new();
    for src in app {
        for (at, name) in capability_names(&src.code, &steps, &barred) {
            found.push(format!("{}:{} {name}", src.file, line_at(&src.code, at)));
        }
    }
    assert!(
        found.is_empty(),
        "yw-app code names the approval capability:\n{}",
        found.join("\n")
    );
}

/// The carriers [`approval_carriers`] must find (A-20; 2026-11-23, S4 E4 review): the
/// `KeyJob`/`KeyOutcome` variants that hold an `Approved` (13: the twelve `Sign*` jobs and
/// `CardUnused`), `ZecKeyJob` with exactly its `Sign` and `SignCard` inside `KeyJob::Zec` (15
/// carrying variants in all), and the signer aliases among `aliases`.
fn assert_carriers_found(carriers: &Carriers, aliases: &BTreeSet<String>) {
    assert!(
        carriers.variants.contains("SignEvm")
            && carriers.variants.contains("CardUnused")
            && carriers.variants.len() >= 13,
        "the variants that carry an Approved: {carriers:?}"
    );
    let zec: BTreeSet<String> = ["Sign", "SignCard"].map(str::to_owned).into();
    assert_eq!(
        carriers.types.get("ZecKeyJob"),
        Some(&zec),
        "ZecKeyJob carries an Approved: {carriers:?}"
    );
    assert!(
        carriers.variants.len() + zec.len() >= 15,
        "15 carrying variants: {carriers:?}"
    );
    assert!(
        carriers
            .nested
            .contains(&("Zec".to_owned(), "ZecKeyJob".to_owned())),
        "KeyJob::Zec carries ZecKeyJob: {carriers:?}"
    );
    for alias in ["SolSigner", "BtcSigner", "ZecSigner"] {
        assert!(
            aliases.contains(alias) && carriers.types.contains_key(alias),
            "{alias} takes an Approved: {aliases:?}"
        );
    }
}

/// The engine half of [`approval_capability_is_engine_only`]: the consent steps `steps` and
/// every wallet fn that takes or returns an `Approved` (or one of its `aliases`) by value are
/// not `pub` (but [`PUB_APPROVAL_FNS`]); the holders are found and not `pub`; the variant owners
/// have the variant; the wallet holds one `consume`, in `consume_and_sign`.
fn assert_engine_side(
    files: &[Src],
    heads: &[WalletFnHead],
    steps: &BTreeSet<String>,
    aliases: &BTreeSet<String>,
) {
    assert!(heads.len() > 900, "{} wallet fns", heads.len());
    let mut public = Vec::new();
    for head in heads {
        let consent = head.of_wallet && steps.contains(&head.name);
        if head.public && (consent || takes_approval_by_value(&head.sig, aliases)) {
            public.push((head.file.as_str(), head.name.as_str()));
        }
    }
    let allowed: Vec<(&str, &str)> = PUB_APPROVAL_FNS
        .iter()
        .map(|&(file, name, _)| (file, name))
        .collect();
    assert_eq!(public, allowed, "pub wallet fns that take an Approved");
    let holders = approval_holders(files, aliases);
    for (ty, field) in APPROVAL_HOLDERS {
        assert!(
            holders.iter().any(|(t, f, _)| t == ty && f == field),
            "{ty}.{field} holds an Approved or the store: {holders:?}"
        );
    }
    let open: Vec<_> = holders.iter().filter(|(_, _, public)| *public).collect();
    assert!(open.is_empty(), "pub approval holders: {open:?}");
    for owner in APPROVED_VARIANT_OWNERS {
        let found = files
            .iter()
            .filter(|src| src.file.starts_with("yw-engine/"))
            .flat_map(|src| enum_variants(src, owner))
            .any(|variant| variant == "Approved");
        assert!(
            found,
            "{owner} is a yw-engine enum with the variant Approved"
        );
    }
    let mut consumes = Vec::new();
    for src in files
        .iter()
        .filter(|src| src.file.starts_with("yw-engine/src/wallet/"))
    {
        for (at, token) in ident_tokens(&src.code) {
            if token == "consume" {
                let func = fn_at(&src.code, &src.blocks, at).unwrap_or_default();
                consumes.push(format!("{}:{func}", src.file));
            }
        }
    }
    assert_eq!(
        consumes,
        ["yw-engine/src/wallet/app_approval.rs:consume_and_sign"],
        "the wallet's one consume"
    );
}

/// The variants of `enum <name>` in `src`.
fn enum_variants(src: &Src, name: &str) -> Vec<String> {
    let mut variants = Vec::new();
    for block in &src.blocks {
        let block_head = normalized(head(&src.code, block.open));
        let words: Vec<&str> = block_head.split_whitespace().collect();
        if words.windows(2).any(|pair| pair == ["enum", name]) {
            variants.extend(
                body_items(&src.code, block.open)
                    .into_iter()
                    .map(leading_ident),
            );
        }
    }
    variants
}

#[test]
fn approval_capability_names_on_made_up_code() {
    let steps: BTreeSet<String> = ["card_begin", "dispatch_evm_sign", "push_sign_waiter"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let carriers: BTreeSet<String> = ["SignEvm", "CardUnused", "ZecKeyJob"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for (code, name) in [
        ("fn f(a: yw_core::approval::Approved) {}", "Approved"),
        ("let held: Option<Box<Approved>> = None;", "Approved"),
        ("use yw_core::approval::{ApprovalId, Approved};", "Approved"),
        ("use yw_core::approval::Approved as Token;", "Approved"),
        ("let x = some::alias::Approved;", "Approved"),
        ("let mut store = ApprovalStore::new();", "ApprovalStore"),
        ("let a = store.consume(id, digest, now);", "consume"),
        ("let a = <_>::consume(&mut s, id, d, n);", "consume"),
        ("ids.map(Store::consume)", "consume"),
        ("use yw_core::approval::store;", "approval::store"),
        (
            "use yw_core::approval::{ApprovalId, store::X};",
            "approval::store",
        ),
        ("self.wallet.card_begin(a, kind, None);", "card_begin"),
        (
            "Wallet::dispatch_evm_sign(w, t, a, i, f)",
            "dispatch_evm_sign",
        ),
        ("self.wallet.btc.consumed(ctx, a, &item);", "consumed"),
        ("self.wallet.sol_consumed(a, c, 0);", "sol_consumed"),
        (
            "let t = w.push_sign_waiter(SignWaiter::App);",
            "push_sign_waiter",
        ),
        ("KeyJob::SignEvm { approved, .. } => {}", "SignEvm"),
        (
            "if let KeyOutcome::CardUnused(a, _) = outcome {}",
            "CardUnused",
        ),
        ("use yw_engine::testkit::WalletTestExt;", "testkit"),
        ("let p: StoreProbe<'_> = w.evm_store_mut();", "StoreProbe"),
        // 2026-11-23 (S4 E4 review): the nested carrier and the renamed variant owners.
        (
            "if let Some((_, KeyJob::Zec(job))) = queue.pop() { \
             if let yw_engine::workers::journal::zec::ZecKeyJob::Sign { approved, .. } = *job {} }",
            "ZecKeyJob",
        ),
        (
            "use yw_engine::workers::journal::zec::ZecKeyJob::*;",
            "ZecKeyJob",
        ),
        ("use yw_core::approval as QueueOutcome;", "as QueueOutcome"),
        (
            "use yw_core::approval::{self as InteractionStatus};",
            "as InteractionStatus",
        ),
        (
            "mod QueueOutcome { pub use yw_core::approval::*; }",
            "mod QueueOutcome",
        ),
    ] {
        let found = capability_names(&code_only(code), &steps, &carriers);
        assert!(
            found.iter().any(|(_, found)| found == name),
            "{code}: {found:?}"
        );
    }
    for code in [
        "QueueOutcome::Approved => {}",
        "yw_engine::approval::QueueOutcome::Approved",
        "InteractionStatus :: Approved",
        "let consumed_at_ms = 0; let consumer = 1; let consumes = 2;",
        "struct ApprovedX; struct UnApproved; let approval_store = 0;",
        "use yw_engine::approval::{QueueOutcome, QueueSource};",
        "let s = \"Approved consume card_begin testkit\"; // ApprovalStore",
        "self.wallet.card_begins(); self.wallet.on_cmd(cmd);",
        "if let Some((_, KeyJob::Zec(job))) = queue.pop() { queue.push(KeyJob::Lock); }",
        "use yw_engine::approval::QueueOutcome as Outcome; match o { Outcome::Rejected => {} }",
    ] {
        let found = capability_names(&code_only(code), &steps, &carriers);
        assert!(found.is_empty(), "{code}: {found:?}");
    }
}

/// The set of `names`.
fn set_of(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn approval_takers_holders_and_carriers_on_made_up_code() {
    let none = BTreeSet::new();
    for sig in [
        "fn f(&mut self, approved: Approved)",
        "fn f(a: yw_core::approval::Approved, b: u8)",
        "fn f(a: Box<Approved>)",
        "fn f() -> Result<(), Box<Approved>>",
        "fn f(a: &u8) -> Option<yw_core::approval::Approved>",
    ] {
        assert!(takes_approval_by_value(sig, &none), "{sig}");
    }
    for sig in [
        "fn f(a: &Approved)",
        "fn f(a: &yw_core::approval::Approved) -> u8",
        "fn f<'a>(a: &'a Approved)",
        "fn f(a: &mut Approved)",
        "fn f(o: QueueOutcome, a: ApprovedX)",
        "fn f(a: Held)",
    ] {
        assert!(!takes_approval_by_value(sig, &none), "{sig}");
    }
    // 2026-11-23 (S4 E4 review): an alias of the type is the type.
    let held = set_of(&["Held"]);
    assert!(takes_approval_by_value("fn f(a: Held)", &held));
    assert!(takes_approval_by_value("pub fn f() -> Option<Held>", &held));
    assert!(!takes_approval_by_value("fn f(a: &Held)", &held));
    assert_eq!(return_type("fn f(a: Held) -> u8"), " u8");
    assert_eq!(return_type("fn f(g: impl Fn(u8) -> Held)"), "");
    let src = Src::new(
        "yw-engine/src/wallet/made_up.rs".to_owned(),
        code_only(
            "pub struct A { pub approved: Box<Approved>, id: u64 }
pub struct B(pub(crate) ApprovalStore);
enum C { Held(Approved), Empty }
pub enum D { Sign { approved: Box<Approved> } }
struct E;
pub struct F { pub(crate) store: ApprovalStore, pub shown: u64 }
pub type Held = Box<yw_core::approval::Approved>;
pub type Again<'a> = Option<Held>;
pub enum Status { Approved, Rejected }
pub struct G { pub kept: Again<'static>, pub status: Status }",
        ),
    );
    let aliases = approval_aliases(&[&src]);
    assert_eq!(aliases, set_of(&["Again", "Held"]));
    assert_eq!(
        approval_holders(std::slice::from_ref(&src), &aliases),
        [
            ("A".to_owned(), "approved".to_owned(), true),
            ("B".to_owned(), "ApprovalStore".to_owned(), false),
            ("F".to_owned(), "store".to_owned(), false),
            ("G".to_owned(), "kept".to_owned(), true),
            ("C".to_owned(), "Held".to_owned(), false),
            ("D".to_owned(), "Sign".to_owned(), true),
        ]
    );
}

/// [`approval_carriers`] on made-up code (2026-11-23, S4 E4 review): a nested enum, a struct
/// and an alias that carry an `Approved`, to a fixed point that stops at the job enums.
#[test]
fn approval_carriers_on_made_up_code() {
    let events = Src::new(
        "yw-engine/src/events.rs".to_owned(),
        code_only(
            "pub enum KeyJob { Lock, SignEvm { ticket: u64, approved: Box<Approved> }, \
             #[doc(hidden)] Gone(Box<Approved>, u8), Load { a: Result<(), u8> }, \
             Zec(Box<crate::workers::journal::zec::NestJob>), Wrapped(Wrap), Aliased(Token) }
pub enum KeyOutcome { Done, Back(Box<NestJob>, u8) }
pub struct KeyQueue { jobs: Vec<KeyJob> }
pub struct Wrap { pub approved: Token }",
        ),
    );
    let nest = Src::new(
        "yw-engine/src/workers/journal_zec.rs".to_owned(),
        code_only(
            "pub enum NestJob { Public { n: u8 }, Sign { approved: Box<Approved> }, \
             SignCard(Box<Token>, u8) }
pub type Token = Approved;
pub type Signer<'a> = dyn FnMut(&Vault, Approved) -> u8 + 'a;
pub enum QueueOutcome { Approved, Rejected }
pub struct Plain { pub n: u8 }",
        ),
    );
    let carriers = approval_carriers(&[&events, &nest]);
    assert_eq!(
        carriers.variants,
        set_of(&["Aliased", "Gone", "SignEvm", "Wrapped"])
    );
    assert_eq!(
        carriers.types.keys().cloned().collect::<BTreeSet<_>>(),
        set_of(&["NestJob", "Signer", "Token", "Wrap"])
    );
    assert_eq!(
        carriers.types.get("NestJob"),
        Some(&set_of(&["Sign", "SignCard"]))
    );
    assert_eq!(
        carriers.nested,
        [("Back", "NestJob"), ("Zec", "NestJob")]
            .into_iter()
            .map(|(variant, ty)| (variant.to_owned(), ty.to_owned()))
            .collect::<BTreeSet<_>>()
    );
    let barred = carriers.barred();
    for name in [
        "KeyJob",
        "KeyOutcome",
        "KeyQueue",
        "Zec",
        "QueueOutcome",
        "Plain",
    ] {
        assert!(!barred.contains(name), "{name} is barred: {barred:?}");
    }
}

/// The secret form's actions split at `on_secret_action` (2026-11-22, S4c W12, preflight critic
/// C12; plan §3.6, §7.3): the shell's `apply_form_action` keeps only the window's own arms
/// (repaint, paste, copy) and hands each of the five wallet actions to the wallet's half
/// `on_secret_action` (in [`WALLET_FNS`], so [`wallet_fns_name_no_shell`] keeps it free of the
/// shell), which is called from nowhere else in production code: no other path turns a form
/// action into wallet work. It finds both fns (A-20).
///
/// 2026-11-22 (S4c W12 review): the doc said "no wallet write is left in the shell's half for
/// W15 to find"; that was not so. The copy arm's `copy_secret` still calls `drop_clip_notice`
/// (it writes the wallet's `banners`) and `refresh`, through `DerefMut`. They are now the named
/// exceptions of [`SECRET_FORM_SHELL_WALLET_CALLS`]: the shell half's own fns (`paste`,
/// `copy_secret`) call no other `App` fn and write no wallet field, and W15 (the non-test
/// `DerefMut` goes) must resolve the two. The check also pins what the review found unpinned:
/// the shell half starts by dropping another serial's action (`secret_session_is`; the stale
/// `Cancel` of `secret_sessions_follow_their_window_results` is dropped by `on_secret_action`
/// too, so that test passes without it, and a stale `Redraw`, `Paste` or `Copy` would act on
/// whatever secret window is open), and `on_submit`/`on_cancel`, which take the submission and
/// the purpose, have no production caller but `on_secret_action` (plan §7.3 item 3).
#[test]
fn the_secret_form_action_splits_at_on_secret_action() {
    let files = production_code();
    let app = &app_and_wallet(&files);
    let shell = fn_bodies(app, "apply_form_action");
    assert_eq!(shell.len(), 1, "one apply_form_action");
    let wallet = fn_bodies(app, "on_secret_action");
    assert_eq!(wallet.len(), 1, "one on_secret_action");
    assert!(
        WALLET_FNS.contains(&("W12", "on_secret_action")),
        "on_secret_action is wallet code"
    );
    let shell_calls = app_calls(shell[0]);
    for wallet_step in [
        "on_submit",
        "on_cancel",
        "close_secret",
        "refresh",
        "key",
        "yk_hold_complete",
        "mn_hold_complete",
    ] {
        assert!(
            !shell_calls.contains(wallet_step),
            "apply_form_action calls {wallet_step} itself"
        );
        assert!(
            app_calls(wallet[0]).contains(wallet_step),
            "on_secret_action no longer calls {wallet_step}"
        );
    }
    let fields = self_fields(shell[0]);
    for field in ["info", "yk_words", "secret_session", "settings"] {
        assert!(
            !fields.contains(field),
            "apply_form_action names self.{field}"
        );
    }
    let shell_text = normalized(shell[0]);
    for action in [
        "Submit(submission)",
        "Cancel",
        "TimedOut",
        "Close",
        "HoldComplete",
    ] {
        assert_eq!(
            shell_text
                .matches(&format!(
                    "self.on_secret_action(serial, SecretAction::{action})"
                ))
                .count(),
            1,
            "apply_form_action hands {action} to on_secret_action"
        );
    }
    // 2026-11-22 (S4c W12 review): the shell half drops another serial's action first.
    let opening = shell_text
        .split_once('{')
        .map(|(_, rest)| rest.trim_start())
        .unwrap_or_default();
    assert!(
        opening.starts_with("if !self.secret_session_is(serial) { return; }"),
        "apply_form_action no longer starts by dropping another serial's action"
    );
    assert_secret_form_shell_reach(app, &shell_calls);
    let callers_of = |wanted: &str| {
        files
            .iter()
            .flat_map(|src| {
                fn_blocks(src)
                    .into_iter()
                    .map(move |(name, body)| (src, name, body))
            })
            .filter(|(_, _, body)| app_calls(body).contains(wanted))
            .map(|(src, name, _)| format!("{}:{name}", src.file))
            .collect::<Vec<_>>()
    };
    // 2026-11-25 (spec/15 §9.1 A2-7): and the Android screen host, which gives the wallet the
    // window actions its secret host made from the form's (`secret_host::SecretHost::act`, a
    // gone window's `on_gone`) after the batch: `answer` for an input's, `drain` for an effect's.
    assert_eq!(
        callers_of("on_secret_action"),
        [
            "yw-android/src/ui_host.rs:answer",
            "yw-android/src/ui_host.rs:drain",
            "yw-app/src/app.rs:apply_form_action",
        ]
    );
    assert_android_secret_actions(&files);
    // 2026-11-22 (S4c W12 review): the submission and the purpose enter only through it.
    // 2026-11-23 (S4d E0b): `on_secret_action` is in the wallet half `app/wallet.rs`.
    for purpose_step in ["on_submit", "on_cancel"] {
        assert_eq!(
            callers_of(purpose_step),
            ["yw-engine/src/wallet/mod.rs:on_secret_action"],
            "{purpose_step} has a production caller other than on_secret_action"
        );
    }
}

/// 2026-11-25 (spec/15 §9.1 A2-7): no Android code but the secret host's `act` (the form's
/// actions) and `on_gone` (a destroyed window) builds a `SecretAction`.
fn assert_android_secret_actions(files: &[Src]) {
    let built: Vec<String> = files
        .iter()
        .filter(|src| src.file.starts_with("yw-android/"))
        .flat_map(|src| {
            fn_blocks(src)
                .into_iter()
                .filter(|(_, body)| body.contains("SecretAction::"))
                .map(move |(name, _)| format!("{}:{name}", src.file))
        })
        .collect();
    assert_eq!(
        built,
        [
            "yw-android/src/secret_host.rs:on_gone",
            "yw-android/src/secret_host.rs:act",
        ],
        "the Android code that builds a SecretAction"
    );
}

/// The shell half of the secret form's actions (`apply_form_action`, whose `App` calls are
/// `shell_calls`) calls only the guard, its own arms and the wallet half, and its own arms
/// (`paste`, `copy_secret`) call no `App` fn but their [`SECRET_FORM_SHELL_WALLET_CALLS`] and
/// write no wallet field (2026-11-22, S4c W12 review).
fn assert_secret_form_shell_reach(app: &Src, shell_calls: &BTreeSet<String>) {
    assert_eq!(
        *shell_calls,
        [
            "copy_secret",
            "on_secret_action",
            "paste",
            "secret_session_is"
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>(),
        "apply_form_action's calls"
    );
    let wallet_state = wallet_fields(app);
    for own in ["paste", "copy_secret"] {
        let bodies = fn_bodies(app, own);
        assert_eq!(bodies.len(), 1, "one {own}");
        let allowed: BTreeSet<String> = SECRET_FORM_SHELL_WALLET_CALLS
            .iter()
            .filter(|&&(from, _, _)| from == own)
            .map(|&(_, call, _)| call.to_owned())
            .collect();
        assert_eq!(
            app_calls(bodies[0]),
            allowed,
            "{own} calls an App fn that is not its named exception"
        );
        let writes = wallet_writes(bodies[0], &wallet_state);
        assert!(writes.is_empty(), "{own} writes wallet state: {writes:?}");
    }
    for (_, call, reason) in SECRET_FORM_SHELL_WALLET_CALLS {
        assert!(!reason.is_empty(), "{call}: no reason");
    }
}

/// The wallet calls left in the shell's half of the secret form's actions, each with its reason
/// (2026-11-22, S4c W12 review, preflight critic C12): `(shell fn, App fn it calls, why)`.
/// [`the_secret_form_action_splits_at_on_secret_action`] allows nothing else. W15, which removes
/// the non-test `DerefMut`, must resolve them (make `drop_clip_notice` wallet code, as `refresh`
/// already is, and call both through the wallet, or carry the notice drop in an answer).
/// 2026-11-22 (S4c W15): resolved the first way — `drop_clip_notice` is `impl Wallet` (row W15
/// of [`WALLET_FNS`]) and `copy_secret` calls both on the wallet (`self.wallet.`), as
/// [`SHELL_WALLET_CALLS`] lists; they stay here as the shell half's only `App`-level calls.
/// 2026-11-24 (spec/15 §11.4 S5-9): resolved the other way — the notice's end is the
/// `Cmd::SecretClip(ClipNote::NoticeEnds { cleared: false })` it sends (before, the two lines
/// `drop_clip_notice` and `refresh`).
const SECRET_FORM_SHELL_WALLET_CALLS: [(&str, &str, &str); 1] = [(
    "copy_secret",
    "on_cmd",
    "the clip-clear notice (spec/04 §4.8): a new copy replaced one whose clear was still being \
     retried and noticed, so T-CLIP-NOT-CLEARED leaves the wallet's `banners` and the screen is \
     laid out again; the shell knows it where the clipboard answered and sends it as \
     `Cmd::SecretClip` (2026-11-24, S5-9)",
)];

/// The shell's fns of the `rpc.json` import and the `App` fns each may call (2026-11-22, S4c
/// W13, critique B-5): `(shell fn, its App calls)`. The press handler finds the file
/// (`rpc_json_path`, a free fn) and hands each press on; the read and the delete do the file
/// work (`read_plan`, `delete_file`) and hand the result to the wallet's half. The networks a
/// plan is built for (`url_networks`) are read from the wallet.
///
/// 2026-11-24 (spec/15 §11.4 S5-9): the press handler takes only the read and the delete (the
/// confirmation, its cancel and the delete question are the wallet's `on_rpc_import_press`, in
/// the press; before, its arms called `finish_rpc_import`, `rpc_import_cancel` and
/// `rpc_json_delete_asked`), and the delete's result goes as `Cmd::RpcJsonDeleted` (`on_cmd`;
/// before, `on_rpc_json_deleted` by name).
const RPC_IMPORT_SHELL_CALLS: [(&str, &[&str]); 3] = [
    ("on_rpc_import", &["begin_rpc_import", "delete_rpc_json"]),
    ("begin_rpc_import", &["on_rpc_json_read", "url_networks"]),
    ("delete_rpc_json", &["on_cmd"]),
];

/// The wallet's halves of the `rpc.json` import (2026-11-22, S4c W13, critique B-5), all W13
/// lines of [`WALLET_FNS`] (2026-11-24, S5-9: and its press handler `on_rpc_import_press`, S5-9's).
const RPC_IMPORT_WALLET_FNS: [&str; 7] = [
    "on_rpc_import_press",
    "on_rpc_json_read",
    "finish_rpc_import",
    "rpc_import_cancel",
    "rpc_json_delete_asked",
    "on_rpc_json_deleted",
    "push_rejected",
];

/// The `rpc.json` import splits at typed wallet entries (2026-11-22, S4c W13, critique B-5; plan
/// §7, owner decision O-13 keeps the file Windows-only in the shell): the shell's fns of
/// `app_rpc_import.rs` ([`RPC_IMPORT_SHELL_CALLS`]: the press handler and the read and delete
/// of the file) write no wallet field and call no `App` fn but their listed ones; the wallet's
/// halves ([`RPC_IMPORT_WALLET_FNS`], in [`WALLET_FNS`] so free of the shell) touch no file:
/// they call none of the file fns (`rpc_json_path`, `read_plan`, `plan_from_bytes`,
/// `delete_file`) and name no `std::fs` or path. The parsed plan enters the wallet only through
/// `on_rpc_json_read`, called by `begin_rpc_import` alone (the delete's result only through
/// `on_rpc_json_deleted`, called by `delete_rpc_json` alone), and no yw-engine `Effect` or `Cmd`
/// source names the plan's types: a plan holds RPC URLs and an endpoint token, so it never
/// travels in a `Cmd` or an `Effect` (§7.1). Before W13, the press handler's arms and
/// `begin_rpc_import`/`delete_rpc_json` wrote the import state, the band and the confirmation
/// themselves. It finds every fn and source it names (A-20). Since the W13 review
/// (2026-11-22) also: no wallet half calls one of the shell's three fns, those are called only
/// from the press path (`on_family` → `on_rpc_import` → the read or the delete; since S4c W15,
/// 2026-11-22, the shell's `on_command` → `on_rpc_import`, critique B-5), and
/// `finish_rpc_import` keeps B-5's order (apply → `save_apikeys` → `save_settings` →
/// `fill_template_gaps` → `queue_rpc_tests`), which the lifecycle scenario pins only in part.
#[test]
fn the_rpc_import_plan_enters_the_wallet_typed() {
    let files = production_code();
    let app = &app_and_wallet(&files);
    let import = src_of(&files, "yw-app/src/app_rpc_import.rs");
    // 2026-11-23 (S4d E0b): the wallet's halves are in `app_rpc_plan.rs` (were `app_rpc_import.rs`'s
    // `impl Wallet` blocks), which also holds the plan and its checks.
    let plan = src_of(&files, "yw-engine/src/wallet/app_rpc_plan.rs");
    assert!(
        !import.code.contains("impl Wallet {"),
        "app_rpc_import.rs holds no wallet code"
    );
    let wallet_state = wallet_fields(app);
    assert!(
        wallet_state.contains("rpc_import"),
        "the import state is the wallet's"
    );
    for (shell_fn, calls) in RPC_IMPORT_SHELL_CALLS {
        let bodies = fn_bodies(import, shell_fn);
        assert_eq!(bodies.len(), 1, "one {shell_fn}");
        assert!(
            !WALLET_FNS.iter().any(|&(_, name)| name == shell_fn),
            "{shell_fn} is the shell's"
        );
        let expected: BTreeSet<String> = calls.iter().map(|&call| call.to_owned()).collect();
        assert_eq!(app_calls(bodies[0]), expected, "{shell_fn}'s App calls");
        let writes = wallet_writes(bodies[0], &wallet_state);
        assert!(
            writes.is_empty(),
            "{shell_fn} writes wallet state: {writes:?}"
        );
    }
    for wallet_fn in RPC_IMPORT_WALLET_FNS {
        assert!(
            WALLET_FNS.contains(&("W13", wallet_fn)) || WALLET_FNS.contains(&("S5-9", wallet_fn)),
            "{wallet_fn} is W13 (or S5-9) wallet code"
        );
        let bodies = fn_bodies(plan, wallet_fn);
        assert_eq!(bodies.len(), 1, "one {wallet_fn}");
        let text = normalized(bodies[0]);
        for file_step in [
            "rpc_json_path(",
            "read_plan(",
            "plan_from_bytes(",
            "delete_file(",
            "std::fs",
            "Path",
        ] {
            assert!(!text.contains(file_step), "{wallet_fn} names {file_step}");
        }
        // 2026-11-22 (S4c W13 review): nor through the shell's fns, which do the file work
        // (a call of `on_rpc_import(…DeleteConfirm)` from a wallet half passed before).
        let calls = app_calls(bodies[0]);
        for (shell_fn, _) in RPC_IMPORT_SHELL_CALLS {
            assert!(!calls.contains(shell_fn), "{wallet_fn} calls {shell_fn}");
        }
    }
    finish_rpc_import_keeps_its_order(plan);
    let callers_of = |wanted: &str| {
        files
            .iter()
            .flat_map(|src| {
                fn_blocks(src)
                    .into_iter()
                    .map(move |(name, body)| (src, name, body))
            })
            .filter(|(_, _, body)| app_calls(body).contains(wanted))
            .map(|(src, name, _)| format!("{}:{name}", src.file))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        callers_of("on_rpc_json_read"),
        ["yw-app/src/app_rpc_import.rs:begin_rpc_import"]
    );
    rpc_import_results_enter_as_cmds(&files);
    // The shell's fns are reached from the press path only (2026-11-22, S4c W13 review): the
    // family router, then the press handler. No wallet fn reaches the file work through them,
    // directly or through a helper. 2026-11-22 (S4c W15, critique B-5): the shell's press entry
    // `on_command` runs it right after the press reached the wallet; before, the wallet's family
    // router `on_family`.
    assert_eq!(
        callers_of("on_rpc_import"),
        ["yw-app/src/app.rs:on_command"]
    );
    for shell_step in ["begin_rpc_import", "delete_rpc_json"] {
        assert_eq!(
            callers_of(shell_step),
            ["yw-app/src/app_rpc_import.rs:on_rpc_import"],
            "{shell_step}'s callers"
        );
    }
    let carriers: Vec<&Src> = files
        .iter()
        .filter(|src| {
            src.file == "yw-engine/src/effect.rs" || src.file.starts_with("yw-engine/src/cmd/")
        })
        .collect();
    for file in ["yw-engine/src/effect.rs", "yw-engine/src/cmd/mod.rs"] {
        assert!(
            carriers.iter().any(|src| src.file == file),
            "{file} scanned"
        );
    }
    for src in carriers {
        for name in ["ImportPlan", "ImportEntry", "RpcImportPlan", "HttpsUrl"] {
            assert!(!src.code.contains(name), "{} names {name}", src.file);
        }
    }
}

/// Part of [`the_rpc_import_plan_enters_the_wallet_typed`] (2026-11-24, spec/15 §11.4 S5-9): the
/// delete's result arrives as `Cmd::RpcJsonDeleted` (`on_cmd`), sent by `delete_rpc_json`
/// alone, and the card's other presses are the wallet's press handler, which only the family
/// router calls. Before, `delete_rpc_json` called `on_rpc_json_deleted` by name, and the shell's
/// `on_rpc_import` called the other wallet halves.
fn rpc_import_results_enter_as_cmds(files: &[Src]) {
    let in_fns = |wanted: &dyn Fn(&str) -> bool| {
        files
            .iter()
            .flat_map(|src| {
                fn_blocks(src)
                    .into_iter()
                    .map(move |(name, body)| (src, name, body))
            })
            .filter(|(_, _, body)| wanted(body))
            .map(|(src, name, _)| format!("{}:{name}", src.file))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        in_fns(&|body| app_calls(body).contains("on_rpc_json_deleted")),
        ["yw-engine/src/wallet/mod.rs:on_cmd"]
    );
    assert_eq!(
        in_fns(&|body| normalized(body).contains("Cmd::RpcJsonDeleted(")),
        [
            "yw-app/src/app_rpc_import.rs:delete_rpc_json",
            "yw-engine/src/wallet/mod.rs:on_cmd"
        ]
    );
    assert_eq!(
        in_fns(&|body| app_calls(body).contains("on_rpc_import_press")),
        ["yw-engine/src/wallet/mod.rs:on_family"]
    );
}

/// The confirmation's order (2026-11-22, S4c W13 review; critique B-5: "in today's order"),
/// part of [`the_rpc_import_plan_enters_the_wallet_typed`]: apply, save the keys, save the
/// settings, fill the template's gaps, queue the tests. The lifecycle scenario
/// `rpc_import_on_temp_data` does not see the settings save move past the gap filling, so the
/// order is read from the source.
fn finish_rpc_import_keeps_its_order(import: &Src) {
    let finish = fn_bodies(import, "finish_rpc_import");
    assert_eq!(finish.len(), 1, "one finish_rpc_import");
    let finish = normalized(finish[0]);
    let steps = [
        "apply_plan(",
        "self.save_apikeys(",
        "self.save_settings(",
        "self.fill_template_gaps(",
        "self.queue_rpc_tests(",
    ];
    for pair in steps.windows(2) {
        let last = finish
            .rfind(pair[0])
            .expect("finish_rpc_import calls the step");
        let next = finish
            .find(pair[1])
            .expect("finish_rpc_import calls the step");
        assert!(
            last < next,
            "finish_rpc_import: {} after {}",
            pair[0],
            pair[1]
        );
    }
}

/// The scanners of [`wallet_fns_name_no_shell`] on made-up code: they can fail.
#[test]
fn shell_reach_on_made_up_code() {
    let shell: BTreeSet<String> = ["main", "controls"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let shell_fns: BTreeSet<String> = ["drain"].into_iter().map(str::to_owned).collect();
    let none = BTreeSet::new();
    let nowhere = Src::new("yw-app/src/y.rs".to_owned(), String::new());
    assert_eq!(
        shell_reach(
            "{ let t = self.form.text(f); self.wallet.controls.text(1); self.drain(); \
             let w = yw_win::ui::x(); self.refresh(); if self.main.is_some() {} }",
            &nowhere,
            &shell,
            &shell_fns,
            &none,
        ),
        [
            "names self.controls",
            "names self.main",
            "names yw_win",
            "calls App::drain"
        ]
    );
    assert!(
        shell_reach(
            "{ self.form.set(a, b); self.refresh(); self.main_hidden(); }",
            &nowhere,
            &shell,
            &shell_fns,
            &none
        )
        .is_empty()
    );
    let one = |body: &str| -> BTreeMap<String, Vec<(String, String, bool)>> {
        [(
            "f".to_owned(),
            vec![("x.rs".to_owned(), body.to_owned(), true)],
        )]
        .into_iter()
        .collect()
    };
    assert_eq!(
        shell_namers(&one("{ self.main.as_ref(); }"), &shell),
        ["f".to_owned()].into_iter().collect::<BTreeSet<_>>()
    );
    assert!(shell_namers(&one("{ self.main_hidden(); self.form.x(); }"), &shell).is_empty());
    // Two levels (2026-11-21, S4 W3 review): `notice` calls a helper that calls a shell fn; the
    // fixed point finds the helper, so `notice`'s call of it is a reach. `refresh` stays wallet.
    let fns: BTreeMap<String, Vec<(String, String, bool)>> = [
        ("render_main", "{ self.controls.clear(); }"),
        ("probe", "{ self.render_main(); }"),
        ("deeper", "{ self.wallet.probe(); }"),
        ("notice", "{ self.banner(); self.deeper(); }"),
        ("refresh", "{ self.emit(Effect::Render); }"),
    ]
    .into_iter()
    .map(|(name, body)| {
        (
            name.to_owned(),
            vec![("x.rs".to_owned(), body.to_owned(), true)],
        )
    })
    .collect();
    let closed = shell_closure(&fns, shell_namers(&fns, &shell));
    assert_eq!(
        closed,
        ["deeper", "notice", "probe", "render_main"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        shell_reach(
            "{ self.banner(); self.deeper(); }",
            &nowhere,
            &shell,
            &closed,
            &none
        ),
        ["calls App::deeper"]
    );
    assert!(shell_reach("{ self.refresh(); }", &nowhere, &shell, &closed, &none).is_empty());
}

/// [`app_calls`] in [`shell_reach`] and [`shell_closure`] on made-up code (2026-11-21, S4 W7
/// review): `Self::`, `App::` (also after a path) and a closure's `app.` (through `app.wallet.`
/// too) are calls of an `App` fn, in a wallet fn and in the fixed point; another type's path or
/// another receiver is not. Before, only `self.<fn>(` was followed.
#[test]
fn app_calls_on_made_up_code() {
    let shell: BTreeSet<String> = ["main", "controls"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let shell_fns: BTreeSet<String> = ["drain"].into_iter().map(str::to_owned).collect();
    let none = BTreeSet::new();
    let nowhere = Src::new("yw-app/src/y.rs".to_owned(), String::new());
    for body in [
        "{ Self::drain(self); }",
        "{ crate::app::App::drain(self); }",
        "{ self.after(|app| app.drain()); }",
        "{ self.after(|app| app.wallet.drain()); }",
        // 2026-11-22 (S4 W9 review): a closure's parameter typed as an `App`, any name.
        "{ let _ = |x: &mut Self| x.drain(); }",
        "{ self.after(|mut me: &mut App| me.wallet.drain()); }",
        "{ let f = |a: &'a crate::app::App| a.drain(); }",
    ] {
        assert_eq!(
            shell_reach(body, &nowhere, &shell, &shell_fns, &none),
            ["calls App::drain"],
            "{body}"
        );
    }
    assert!(
        shell_reach(
            "{ Other::drain(self); self.app.drain(); my_app.drain(); MyApp::drain(); \
             let f = Self::drain; let g = |x: &mut Other| x.drain(); \
             let h = |y: &Selfish, z: &mut AppState| { y.drain(); z.drain() }; }",
            &nowhere,
            &shell,
            &shell_fns,
            &none
        )
        .is_empty()
    );
    let fns: BTreeMap<String, Vec<(String, String, bool)>> = [
        ("render_main", "{ self.controls.clear(); }"),
        ("by_path", "{ Self::render_main(self); }"),
        ("by_app", "{ let x = App::by_path(self); }"),
        (
            "by_closure",
            "{ self.later(Box::new(|app| app.by_app())); }",
        ),
        ("plain", "{ Other::render_main(); self.app.by_app(); }"),
    ]
    .into_iter()
    .map(|(name, body)| {
        (
            name.to_owned(),
            vec![("x.rs".to_owned(), body.to_owned(), true)],
        )
    })
    .collect();
    assert_eq!(
        shell_closure(&fns, shell_namers(&fns, &shell)),
        ["by_app", "by_closure", "by_path", "render_main"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
}

/// The free-fn scanners of [`wallet_fns_name_no_shell`] on made-up code (2026-11-21, S4 W6
/// review): they can fail.
#[test]
fn free_fn_reach_on_made_up_code() {
    let shell: BTreeSet<String> = ["main"].into_iter().map(str::to_owned).collect();
    // `stamp` names `yw_win`, `label` and the inline module's `deep` call it, `plain` does not,
    // and `method` is no free fn. A wallet fn in `y.rs`, which imports `stamp`, reaches the shell
    // by a bare `stamp(` and by `x::label(`; a method call, a type's path, another module's path,
    // a bare call of a fn it does not import, a definition and a longer name do not.
    let x = Src::new(
        "yw-app/src/x.rs".to_owned(),
        "fn stamp(s: u64) -> u64 { yw_win::time::now(s) }\n\
         pub(crate) fn label(s: u64) -> u64 { stamp(s) }\n\
         fn plain() {}\n\
         mod inner { fn deep() { super::label(1); } }\n\
         impl App { fn method(&self) { stamp(1); } }\n"
            .to_owned(),
    );
    let y = Src::new(
        "yw-app/src/y.rs".to_owned(),
        "use crate::x::stamp;\n".to_owned(),
    );
    let files = [x, y];
    let free = free_fns(&files);
    assert_eq!(
        free.keys().map(String::as_str).collect::<Vec<_>>(),
        ["deep", "label", "plain", "stamp"]
    );
    let shell_free = shell_free_fns(&files, &free);
    let no_fns = BTreeSet::new();
    assert_eq!(
        shell_free
            .iter()
            .map(|(_, name)| name.as_str())
            .collect::<Vec<_>>(),
        ["deep", "label", "stamp"]
    );
    assert_eq!(
        shell_reach(
            "{ let a = stamp(at); let b = crate::x::label (at); }",
            &files[1],
            &shell,
            &no_fns,
            &shell_free
        ),
        ["calls label", "calls stamp"]
    );
    assert!(
        shell_reach(
            "{ self.stamp(1); a.label(2); Clock::stamp(3); yw_engine::text::label(4); \
             label(5); restamp(6); fn label() {} plain(); }",
            &files[1],
            &shell,
            &no_fns,
            &shell_free
        )
        .is_empty()
    );
}

// ---- The lock's composition (2026-11-21, S4 W3a; critique B-1, A-2, preflight critic C11) ------

/// `the_lock_composition_drains_only_for_suspend` (2026-11-21, S4 W3a, spec/04 §5.3): the shell's
/// `App::lock` is exactly the wallet's first half, the drain for `Suspend` (which applies
/// `Effect::AwaitKeyLock`, the wait for the key worker, before the second half), then the second
/// half; the first half emits `AwaitKeyLock` only for `Suspend` and as its last step; the
/// wallet's own lock (`lock_wallet`, a `WalletLock` with no `Suspend`) composes the halves with
/// no drain; and only the shell's entries (`on_system`, `lock_shortcut`, `shutdown`) call `lock`,
/// through any receiver, so no wallet fn can lock for `Suspend` and send `KeyJob::Load` before
/// the wait (the P10b regression `1fb17c1` fixed), while `lock_wallet` has exactly its five
/// wallet callers (2026-11-21, S4 W3a review), and the halves `lock_steps`/`lock_after_wait`
/// have exactly the two compositions as callers (2026-11-22, S4c W14c review). Finds every fn
/// it checks (A-20).
#[test]
fn the_lock_composition_drains_only_for_suspend() {
    let files: Vec<Src> = production_code()
        .into_iter()
        .filter(|src| in_app_or_wallet(&src.file))
        .collect();
    let app = &app_and_wallet(&files);
    let one = |name: &str| -> String {
        let bodies = fn_bodies(app, name);
        assert_eq!(bodies.len(), 1, "one fn {name} in app.rs");
        bodies[0].split_whitespace().collect()
    };
    // 2026-11-22 (S4c W15): the halves are named on the wallet (non-test builds have no
    // `DerefMut`); before, `self.lock_steps(` and `self.lock_after_wait(`.
    assert_eq!(
        one("lock"),
        "fnlock(&mutself,reason:LockReason){letvault_present=self.wallet.lock_steps(reason);\
         ifreason==LockReason::Suspend{self.drain();}self.wallet.lock_after_wait(vault_present);}"
    );
    assert_eq!(
        one("lock_wallet"),
        "fnlock_wallet(&mutself,reason:WalletLock){letvault_present=\
         self.lock_steps(reason.into());self.lock_after_wait(vault_present);}"
    );
    let steps = one("lock_steps");
    assert_eq!(
        steps.matches("AwaitKeyLock").count(),
        1,
        "one wait: {steps}"
    );
    assert!(
        steps.ends_with(
            "ifreason==LockReason::Suspend{self.emit(Effect::AwaitKeyLock{before,ms:1_500});}\
             vault_present}"
        ),
        "the wait is the first half's last effect, for Suspend only: {steps}"
    );
    let after = one("lock_after_wait");
    assert!(!after.contains("emit("), "the second half emits nothing");
    assert!(after.ends_with("self.key(KeyJob::Load);}"), "{after}");
    // Who calls the composition: the shell's entries only. 2026-11-21 (S4 W3a review): any
    // receiver (`app.lock(..)`, `self.app.lock(..)`, not only `self.`) and any argument; before,
    // only `self.lock(`. A call with no argument (`BtcUi::lock()`, the Bitcoin controller's; a
    // mutex's) is another fn.
    let callers_of = |call: &str| -> Vec<String> {
        let mut callers: Vec<String> = files
            .iter()
            .flat_map(|src| {
                fn_blocks(src)
                    .into_iter()
                    .filter(|(_, body)| calls_with_an_argument(&normalized(body), call))
                    .map(|(name, _)| name)
            })
            .collect();
        callers.sort_unstable();
        callers
    };
    // 2026-11-22 (S4c W3b, critic C11): no longer `shutdown`, whose wallet half
    // `shutdown_steps` locks with `lock_wallet(WalletLock::Shutdown)`.
    assert_eq!(callers_of(".lock("), ["lock_shortcut", "on_system"]);
    // The wallet's own lock: exactly these callers (2026-11-21, S4 W3a review: before, at least
    // five), so a new caller, or one that replaces a current one, is a reviewed change here. The
    // dispatcher's `core.lock_wallet()` (no argument) is another fn. 2026-11-22 (S4c W3b): and
    // `shutdown_steps`.
    assert_eq!(
        callers_of(".lock_wallet("),
        [
            "idle_tick",
            "key_result",
            "on_cancel",
            "on_core",
            "reset_execute",
            "shutdown_steps"
        ]
    );
    // The halves themselves: only the two compositions above call them (2026-11-22, S4c W14c
    // review). Since W14c-2 `lock_steps` is an `impl Wallet` fn that still takes a
    // `LockReason`, `Suspend` included, so a wallet fn calling the halves directly would emit
    // `AwaitKeyLock` with no drain and send `KeyJob::Load` before the wait (the P10b regression);
    // before, only the callers of `.lock(` and `.lock_wallet(` were pinned.
    assert_eq!(callers_of(".lock_steps("), ["lock", "lock_wallet"]);
    assert_eq!(callers_of(".lock_after_wait("), ["lock", "lock_wallet"]);
    the_shutdown_composition_runs_from_the_shell(&files);
}

/// The shutdown's composition (2026-11-22, S4c W3b; preflight critic C11, owner's second batch
/// item 1: `shutdown` is split like the lock; spec/04 §1.5), part of
/// [`the_lock_composition_drains_only_for_suspend`]: `App::shutdown` calls the wallet's three
/// halves in order (`shutdown_begin`, `shutdown_steps`, `shutdown_after_wait`) with the shell's
/// pipe stop before the second, its drain and 5 s wait between the second and the third, and the
/// window and the workers after it; the halves are W3b wallet fns (so
/// [`wallet_fns_name_no_shell`] keeps them free of the shell); only the shell's entries
/// `on_system` and `on_command` call `shutdown`, `on_command` right after the `종료` press, whose
/// wallet arm (`on_core`'s `CorePress::Exit`) does nothing. Before W3b, `on_core` called
/// `shutdown`, the shell's composition, from wallet code. Finds every fn it checks (A-20).
/// 2026-11-22 (S4c W3b review): it also pins the order of the statements inside each half (the
/// lock count read before the wallet's lock above all); before, only the composition's order.
fn the_shutdown_composition_runs_from_the_shell(files: &[Src]) {
    let app = &app_and_wallet(files);
    let flat = |name: &str| -> String {
        let bodies = fn_bodies(app, name);
        assert_eq!(bodies.len(), 1, "one fn {name} in app.rs");
        bodies[0].split_whitespace().collect()
    };
    // Each step of `name`, whitespace-free, after the one before it.
    let in_order = |name: &str, order: &[&str]| {
        let body = flat(name);
        let mut at = 0;
        for step in order {
            let found = body[at..].find(step);
            assert!(found.is_some(), "{name} lost or reordered {step}: {body}");
            at += found.unwrap_or_default() + step.len();
        }
    };
    // 2026-11-22 (S4c W15): the halves are named on the wallet (`self.wallet.`; non-test builds
    // have no `DerefMut`). 2026-11-24 (spec/15 §11.4 S5-10): so is the lock signal the wait reads
    // (non-test builds have no `Deref` either; was `self.lock_signal`).
    in_order(
        "shutdown",
        &[
            "if!self.wallet.shutdown_begin(){return;}",
            "pipe.stop();",
            "letbefore=self.wallet.shutdown_steps();self.drain();",
            "self.wallet.lock_signal.wait_beyond(before,Duration::from_secs(5));\
             self.wallet.shutdown_after_wait();self.save_window_state();",
            "yw_win::ui::quit(0);",
        ],
    );
    // The halves keep the order the one fn had before W3b (2026-11-22, S4c W3b review): the
    // mode before the queue's items finish; the dispatcher's stop, then `WalletConnect`, then the
    // key worker's lock count read before the lock (read after it, a fast worker's signal can
    // land first and every shutdown waits the full 5 s), the lock, the count returned; the key
    // worker's stop, then the RPC worker's, then the AI explanation's. 2026-11-22 (S4d F21, owner
    // decision, spec/15 §18 21): the waiting grant writes come before the mode (`flush_grant_writes`
    // writes only while unlocked); before, the mode came right after the guard.
    in_order(
        "shutdown_begin",
        &[
            "ifself.mode==AppMode::ShuttingDown{returnfalse;}",
            // 2026-12-16: both saves precede the mode change. A grant save
            // already includes the latest received history. 2026-12-17 (spec/15 §18 144): and the
            // in-app browser's visited sites not yet sealed.
            "self.flush_grant_writes();self.received_flush(self.clock.now_ms(),true);self.browser_history_flush(self.clock.now_ms(),true);self.set_mode(AppMode::ShuttingDown);",
            "self.evm.queue.shutdown()",
            "self.approval_finished(",
            "true}",
        ],
    );
    in_order(
        "shutdown_steps",
        &[
            "ifletSome(browser)=self.browser.as_mut(){browser.stop();}",
            "self.wc_shutdown();",
            "letbefore=self.lock_signal.count();",
            "self.lock_wallet(WalletLock::Shutdown);",
            "before}",
        ],
    );
    in_order(
        "shutdown_after_wait",
        &[
            "self.key_queue.push(self.lock_epoch,KeyJob::Shutdown);",
            "ifletSome(tx)=self.rpc_tx.take(){let_=tx.send(RpcJob::Shutdown);}",
            "self.llm_shutdown();",
        ],
    );
    for half in ["shutdown_begin", "shutdown_steps", "shutdown_after_wait"] {
        assert!(WALLET_FNS.contains(&("W3b", half)), "{half} is wallet code");
        let body = flat(half);
        assert!(!body.contains("drain("), "{half} drains");
    }
    assert!(flat("shutdown_steps").contains("self.lock_wallet(WalletLock::Shutdown);"));
    let mut callers: Vec<String> = files
        .iter()
        .flat_map(|src| {
            fn_blocks(src)
                .into_iter()
                .filter(|(_, body)| normalized(body).contains(".shutdown()"))
                .map(|(name, _)| name)
        })
        .collect();
    callers.sort_unstable();
    // `BtcUi`/queue `shutdown()` calls are other fns' (`evm.queue.shutdown()` in
    // `shutdown_begin`); the composition's callers are the shell's entries.
    callers.retain(|name| name != "shutdown_begin");
    assert_eq!(callers, ["on_command", "on_system"]);
    assert!(
        flat("on_command").contains("Press::Core(CorePress::Exit)=>self.shutdown(),"),
        "on_command runs the shutdown after the 종료 press"
    );
    assert!(
        flat("on_core").contains("CorePress::Exit=>{}"),
        "the wallet's 종료 arm does nothing more"
    );
}

/// Whether `body` calls `call` (a `.name(` text) with an argument, through any receiver.
fn calls_with_an_argument(body: &str, call: &str) -> bool {
    body.split(call)
        .skip(1)
        .any(|rest| !rest.trim_start().starts_with(')'))
}

// ---- The main-window mirror (2026-11-21, S4 W3; critique B-10, preflight critic C7) ------------

/// The fns of `src` whose body holds `pattern`, with their bodies (the mirror check).
fn fns_naming<'a>(src: &'a Src, pattern: &str) -> Vec<(String, &'a str)> {
    fn_blocks(src)
        .into_iter()
        .filter(|(_, body)| body.contains(pattern))
        .collect()
}

/// B-10 `the_main_hidden_mirror_changes_where_the_window_does` (2026-11-21, S4 W3): the wallet's
/// `main_hidden` is a mirror (`Cmd::MainHidden`), and the shell sends it at every place the
/// main window's hidden-or-minimized state can change, so the periodic reads pause exactly as
/// when they read the window (before W3, `App::main_hidden` read it at each call):
/// - only the shell's `main_hidden_now` reads the window's state, and its body is exactly
///   `self.main.as_ref().is_some_and(Window::is_hidden_or_minimized)` (2026-11-21, S4 W3 review);
/// - `App::main` is set only in `create_main_window` and taken only in `shutdown`, and each then
///   syncs the mirror; the window is shown only in `show_main_window`, whose callers are
///   `show_main` (which syncs right after) and the executor's `raise_main`; `App::drain`
///   brings the mirror up to date after every effect it applied (`main_hidden_answer`: a
///   `RaiseMain`, or a secret or approval window's close that asks for the main window's
///   foreground, which can show a hidden one); every main window message syncs first
///   (`on_main_msg`: a minimize or restore by the user is a `WM_SIZE`);
/// - the four polling readers read the wallet's `main_hidden()`, an `impl Wallet` fn that
///   returns the field, which only the `Cmd::MainHidden` arm writes.
///
/// Headless (no window is never hidden), the mirror follows `Cmd::MainHidden` and the sync puts
/// it back to the window's value. A hidden window's case is the winui lifecycle golden
/// `polling_while_hidden`. Debug builds check the mirror against `main_hidden_now` at the end
/// of every drain (`assert_main_hidden_in_step`): that finds a missed sync, not a wrong read
/// (both sides use the same read), hence the exact body above. 2026-11-21 (S4 W3 review): a
/// visible, a minimized and a hidden real main window, with a due balance tick each, are checked
/// only by the on-request windowed `ui::tour_forms` (`main_hidden_follows_the_window`), not by
/// the gate; before, this note said `ui::tour_forms` checked the shown window, which it did not.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one fn per B-10 place; 2026-12-04 (A5-4 review) the arm's fingerprint re-ask"
)]
fn the_main_hidden_mirror_changes_where_the_window_does() {
    let files: Vec<Src> = production_code()
        .into_iter()
        .filter(|src| in_app_or_wallet(&src.file))
        .collect();
    let app = &app_and_wallet(&files);
    let named = |src: &Src, pattern: &str| -> Vec<String> {
        fns_naming(src, pattern)
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    };
    let mut readers = Vec::new();
    for src in &files {
        readers.extend(named(src, "is_hidden_or_minimized"));
    }
    assert_eq!(readers, ["main_hidden_now"], "who reads the window's state");
    let flat = |body: &str| body.split_whitespace().collect::<String>();
    let body_of = |name: &str| -> String {
        let bodies = fn_bodies(app, name);
        assert_eq!(bodies.len(), 1, "one fn {name}");
        flat(bodies[0])
    };
    // The live read, exactly (2026-11-21, S4 W3 review): a window that exists and is hidden or
    // minimized, the read `App::main_hidden` made before W3. The drain-end debug check compares
    // the mirror with this same read, so it cannot find a wrong read; the windowed
    // `ui::tour_forms` (`main_hidden_follows_the_window`) checks it on a real window.
    assert_eq!(
        body_of("main_hidden_now"),
        "fnmain_hidden_now(&self)->bool{self.main.as_ref().is_some_and(Window::is_hidden_or_minimized)}"
    );
    // The window comes and goes; each time the mirror follows in the same fn.
    assert_eq!(named(app, "state.main = "), ["create_main_window"]);
    assert!(
        body_of("create_main_window")
            .ends_with("state.main=Some(window);state.sync_main_hidden();Ok(())}")
    );
    assert_eq!(named(app, ".main.take()"), ["shutdown"]);
    let shutdown = body_of("shutdown");
    assert!(
        shutdown.ends_with("yw_win::ui::quit(0);self.sync_main_hidden();}"),
        "{shutdown}"
    );
    for src in &files {
        if src.file != "yw-app/src/app.rs" {
            for pattern in [".main = ", "main.take()", "main.replace("] {
                assert!(named(src, pattern).is_empty(), "{}: {pattern}", src.file);
            }
        }
    }
    // Shown: only `show_main_window` shows it; its callers sync or answer.
    let mut shows = Vec::new();
    for src in &files {
        for pattern in ["main.show()", "main.show_maximized()"] {
            shows.extend(named(src, pattern));
        }
    }
    shows.dedup();
    assert_eq!(shows, ["show_main_window"]);
    let mut callers = Vec::new();
    for src in &files {
        callers.extend(named(src, "self.show_main_window()"));
    }
    callers.sort_unstable();
    assert_eq!(callers, ["raise_main", "show_main"]);
    assert!(
        body_of("show_main")
            .starts_with("fnshow_main(&mutself){self.show_main_window();self.sync_main_hidden();")
    );
    // Every applied effect (`RaiseMain`, a close that asks for the main window's foreground, …)
    // is followed by the mirror's answer in the drain, before the effect's own answer.
    let effects = src_of(&files, "yw-app/src/app_effects.rs");
    let drain = flat(fn_bodies(effects, "drain")[0]);
    // 2026-11-22 (S4c W15): the answers go to `Wallet::on_cmd`, named on the wallet.
    let mirror = concat!(
        "ifletSome(hidden)=self.main_hidden_answer(){self.wallet.on_cmd(hidden);}",
        "ifletSome(answer)=answer{self.wallet.on_cmd(answer);}"
    );
    assert!(drain.contains(mirror), "{drain}");
    // Every main window message syncs first.
    assert!(body_of("on_main_msg").starts_with(
        "fnon_main_msg(&mutself,window:&Window,msg:&Msg)->Reply{self.sync_main_hidden();"
    ));
    assert!(body_of("sync_main_hidden").contains("self.dispatch(cmd);"));
    // The wallet's side: the readers, the accessor and its one writer.
    let mut users = Vec::new();
    for src in &files {
        users.extend(named(src, "self.main_hidden()"));
    }
    users.sort_unstable();
    assert_eq!(
        users,
        [
            "evm_balance_tick",
            "hc_tick",
            "received_tick",
            "sol_balance_tick",
            // 2026-12-11 (A7-2, spec/15 §12.1): the relay lifetime reads the app-level front
            // (Android only; nothing on Windows).
            "wc_lifetime_sync"
        ]
    );
    let accessor = impl_fns(&files, "Wallet");
    let accessor = accessor.get("main_hidden").expect("Wallet::main_hidden");
    assert_eq!(accessor.len(), 1);
    assert!(flat(&accessor[0].1).ends_with("{self.main_hidden}"));
    let mut writers = Vec::new();
    for src in &files {
        writers.extend(named(src, "self.main_hidden ="));
    }
    assert_eq!(writers, ["on_cmd"]);
    // 2026-12-04 (A5-4 review, spec/15 §6.2): the arm writes the mirror first, then has the lock
    // screen ask fingerprint unlock again at the front (before: `=> self.main_hidden = hidden,`).
    let on_cmd = body_of("on_cmd");
    assert!(
        on_cmd.contains("Cmd::MainHidden(hidden)=>{self.main_hidden=hidden;"),
        "the Cmd's arm"
    );
    assert!(
        on_cmd.contains(
            "if!hidden&&self.mode==AppMode::Locked&&!self.bio.prompting{self.bio_ask();}"
        ),
        "the arm's fingerprint re-ask"
    );
    // 2026-12-11 (A7-2, spec/15 §12.1): then the relay lifetime (Android only); 2026-12-11 (A7-3
    // review, spec/15 §12.2): then a held pairing link's arm delay again at the front (nothing
    // held on Windows). Before the review the arm ended after the relay lifetime.
    assert!(
        on_cmd.contains(
            "{self.bio_ask();}self.wc_lifetime_sync();if!hidden{self.wc_front_again();}}"
        ),
        "the arm's relay lifetime and pairing arm"
    );
}

/// The mirror headless (2026-11-21, S4 W3, critique B-10): with no main window the shell's
/// answer is "not hidden"; `Cmd::MainHidden` sets the wallet's mirror, which the polling reads
/// see, and the shell's sync puts it back to the window's value in an entry of its own.
#[test]
fn the_main_hidden_mirror_follows_its_cmd_and_the_sync() {
    use yw_engine::cmd::Cmd;
    let (mut app, dir) = super::unlocked_app("main-hidden-mirror", false);
    assert!(app.main.is_none() && !app.main_hidden());
    assert!(
        app.main_hidden_answer().is_none(),
        "no window: nothing to send"
    );
    app.sync_main_hidden();
    assert!(!app.main_hidden());
    app.on_cmd(Cmd::MainHidden(true));
    assert!(app.main_hidden(), "the Cmd sets the mirror");
    assert!(
        matches!(app.main_hidden_answer(), Some(Cmd::MainHidden(false))),
        "the window (none) is not hidden"
    );
    app.sync_main_hidden();
    assert!(!app.main_hidden(), "the sync follows the window");
    assert_eq!(app.queued_effects(), 0);
    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}

// 2026-11-23 (spec/15 §11.4 S4d E1, preflight critic C10): source check S11
// `moving_files_name_no_shell` (2026-11-22, S4d E0c; E0b review, E0c review, S4d E0b), its
// made-up-code tests and its word lists are gone: the files it scanned are yw-engine's now, and
// yw-engine depends on no yw-app or yw-win item and its `clippy.toml` bans the file, process,
// network, wall-clock and environment calls, so the compiler and clippy refuse what it found.

/// Source check `the_probe_is_installed_only_by_tests` (2026-11-23, S4d E0b, preflight O-4): the
/// wallet code's probe notes (`yw_engine::probe`) reach a sink only in tests. The only install of
/// a sink in yw-app's and yw-engine's sources, test files included, is the yw-app test seam
/// `app/secret_seam.rs` (a `cfg(test)` module) besides the definition in `probe.rs`, and the
/// notes are the two the secret characterization logs. Finds what it checks (A-20).
#[test]
fn the_probe_is_installed_only_by_tests() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut installs = Vec::new();
    let mut notes = Vec::new();
    let mut scanned = 0_usize;
    // 2026-11-23 (S5-0): every crate of `production_crates` (before, yw-app and yw-engine by name).
    for krate in production_crates() {
        let root = crates.join(krate);
        let mut stack = vec![root.join("src"), root.join("tests")];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    scanned += 1;
                    let rel = path
                        .strip_prefix(&crates)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    let code = code_only(&std::fs::read_to_string(&path).unwrap());
                    for (at, _) in code.match_indices("install(") {
                        let before = code[..at].trim_end();
                        if before.ends_with("probe::")
                            || before.ends_with("fn") && rel.ends_with("probe.rs")
                        {
                            installs.push(rel.clone());
                        }
                    }
                    notes.extend(code.match_indices("probe::note(").map(|_| rel.clone()));
                }
            }
        }
    }
    assert!(scanned > 100, "scanned {scanned} files");
    installs.sort_unstable();
    assert_eq!(
        installs,
        ["yw-app/src/app/secret_seam.rs", "yw-engine/src/probe.rs"],
        "who installs a probe sink"
    );
    notes.sort_unstable();
    assert_eq!(
        notes,
        [
            "yw-engine/src/wallet/app_approval.rs",
            "yw-engine/src/wallet/mod.rs"
        ],
        "who notes a probe"
    );
    let seam =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/app.rs")).unwrap();
    assert!(
        seam.contains("#[cfg(test)]\npub(crate) mod secret_seam;"),
        "the seam module is cfg(test)"
    );
}

/// The form of a facade entry's re-export as S4d E3b kept it (2026-11-23, S4 E3b review; critic
/// C16): `#[doc(hidden)] pub` for the entries a frozen integration test named, `#[cfg(test)]
/// pub(crate)` for those only frozen unit tests named. Since S5-0 no entry is kept; the forms
/// stay for the readers' made-up tests.
const DOC_HIDDEN: &str = "#[doc(hidden)] pub";
/// See [`DOC_HIDDEN`].
const TEST_ONLY: &str = "#[cfg(test)] pub(crate)";

/// The S2 facade entries that S4d E3b kept for the bodies of the tests frozen at F-A
/// (`yw-app/src/lib.rs`: `btc, errors, events, meta, workers` `#[doc(hidden)] pub`, `flow,
/// network, sol, yubikey` `#[cfg(test)] pub(crate)`) and the S4d E1 test-path shim modules of
/// `lib.rs` (`app_browser`, `app_btc`, `app_card`, `app_evm`, `app_sol_dapp`), all gone since
/// S5-0 (2026-11-23, spec/15 §11.4 S5-0, §18 28: the first commit after the S4 freeze) ...
const GONE_LIB_FACADE: [&str; 14] = [
    "app_browser",
    "app_btc",
    "app_card",
    "app_evm",
    "app_sol_dapp",
    "btc",
    "errors",
    "events",
    "flow",
    "meta",
    "network",
    "sol",
    "workers",
    "yubikey",
];
/// ... and those of `yw-app/src/ui/mod.rs` (`#[doc(hidden)] pub`).
const GONE_UI_FACADE: [&str; 2] = ["approval", "approval_view"];

/// The `pub`/`pub(…)` re-exports of yw-engine items in yw-app `src` (2026-11-23, S4 E3b review),
/// as `file|form use path` with the whitespace collapsed; any other is refused, so no facade
/// entry or test-path shim comes back. The store's own API names of the reset (2026-11-17, S2:
/// defined in `wallet_files`, named `crate::store::…` by the store's callers; items, not a moved
/// module). 2026-11-23 (S5-0): the S4d E1 test-path shims of the frozen tests (`app.rs`
/// `TestState` and `AppMode`, `Purpose`, `Wallet`, the chain-sites test holder's glob, the
/// `lib.rs` modules) are gone (10 → 2).
const OTHER_ENGINE_REEXPORTS: [&str; 2] = [
    "src/store.rs|pub use yw_engine::wallet_files::file_name",
    "src/store/reset.rs|pub use yw_engine::wallet_files::{FOLDER_PREFIX, README_NAME, \
     ResetError, ResetReport}",
];

fn is_gone(list: &[&str], name: &str) -> bool {
    list.contains(&name)
}

/// The identifier that starts at `at` in `code` (empty when none does).
fn ident_at(code: &str, at: usize) -> &str {
    let end = code[at..]
        .bytes()
        .position(|byte| !is_ident(byte))
        .map_or(code.len(), |n| at + n);
    &code[at..end]
}

/// The offsets where the entries of the `{ … }` group whose `{` is at `open` of `code` start
/// (its own entries; a `,` of a nested group splits nothing here).
fn group_entries(code: &str, open: usize) -> Vec<usize> {
    let bytes = code.as_bytes();
    let close = close_of(bytes, open);
    let mut depth = 0_usize;
    let mut entry = open + 1;
    let mut leads = Vec::new();
    for (n, &byte) in bytes.iter().enumerate().take(close + 1).skip(open + 1) {
        match byte {
            b'{' => depth += 1,
            b',' | b'}' if depth == 0 => {
                let text = &code[entry..n];
                if !text.trim().is_empty() {
                    leads.push(entry + (text.len() - text.trim_start().len()));
                }
                entry = n + 1;
            }
            b'}' => depth -= 1,
            _ => {}
        }
    }
    leads
}

/// The gone facade entries a path names whose first segment (or `{ … }` group) starts at `at` of
/// `code`: `errors::…`, `ui::approval::…`, `{errors::…, ui::{approval::…}}`, `ui::{approval::…,
/// qr}` (2026-11-23, S4 E3b review: before, a group right after `ui::` was not read).
fn gone_entries_at(code: &str, at: usize) -> Vec<String> {
    if code[at..].starts_with('{') {
        return group_entries(code, at)
            .into_iter()
            .flat_map(|lead| gone_entries_at(code, lead))
            .collect();
    }
    let first = ident_at(code, at);
    if is_gone(&GONE_LIB_FACADE, first) {
        return vec![first.to_owned()];
    }
    let after = at + first.len();
    if first != "ui" || !code[after..].starts_with("::") {
        return Vec::new();
    }
    let rest = after + 2;
    let seconds = if code[rest..].starts_with('{') {
        group_entries(code, rest)
    } else {
        vec![rest]
    };
    seconds
        .into_iter()
        .map(|lead| ident_at(code, lead))
        .filter(|second| is_gone(&GONE_UI_FACADE, second))
        .map(|second| format!("ui::{second}"))
        .collect()
}

/// The offsets of every use of a gone facade entry in `code`, with the entry: a path that starts
/// at one of `roots` (`crate::` and, for the binary `main.rs`, `yw_app::` in yw-app `src`;
/// `yw_app::` in `tests/`) or at `super::` (relative paths; no yw-app module has a child of one
/// of these names), whole or inside `{ … }` groups at any depth.
fn facade_uses(code: &str, roots: &[&str]) -> Vec<(usize, String)> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    for &start in roots.iter().chain(&["super::"]) {
        for (at, _) in code.match_indices(start) {
            if (at > 0 && is_ident(bytes[at - 1])) || code[..at].ends_with("::") {
                continue;
            }
            let mut rest = at + start.len();
            while code[rest..].starts_with("super::") {
                rest += "super::".len();
            }
            found.extend(
                gone_entries_at(code, rest)
                    .into_iter()
                    .map(|entry| (at, entry)),
            );
        }
    }
    found
}

/// The outer attributes and the visibility of the item whose `use` keyword is at `at` of `code`,
/// separated by one space (`#[doc(hidden)] pub`; empty for a private `use` with no attribute).
/// An inner attribute (`#![…]`) ends the search.
fn item_form(code: &str, at: usize) -> String {
    let mut head = code[..at].trim_end();
    let mut vis = "";
    for word in ["pub(crate)", "pub(super)", "pub(self)", "pub"] {
        if let Some(rest) = head.strip_suffix(word)
            && rest.bytes().next_back().is_none_or(|byte| !is_ident(byte))
        {
            vis = word;
            head = rest.trim_end();
            break;
        }
    }
    let mut parts = vec![vis.to_owned()];
    while head.ends_with(']') {
        let bytes = head.as_bytes();
        let mut depth = 0_usize;
        let mut open = None;
        for (n, &byte) in bytes.iter().enumerate().rev() {
            match byte {
                b']' => depth += 1,
                b'[' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        open = Some(n);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(open) = open.filter(|&open| head[..open].ends_with('#')) else {
            break;
        };
        let attr: String = head[open - 1..]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        parts.insert(0, attr);
        head = head[..open - 1].trim_end();
    }
    parts.retain(|part| !part.is_empty());
    parts.join(" ")
}

/// The names the `use yw_engine::…;` statements at depth 0 of `code` bind, each with its item's
/// form (`item_form`), sorted.
fn engine_reexports(code: &str) -> Vec<(String, String)> {
    let blocks = blocks_of(code.as_bytes());
    let mut names = Vec::new();
    for (at, _) in code.match_indices("use yw_engine::") {
        if blocks
            .iter()
            .any(|block| block.open < at && at < block.close)
        {
            continue;
        }
        let form = item_form(code, at);
        let end = code[at..].find(';').map_or(code.len(), |n| at + n);
        let path = &code[at + "use yw_engine::".len()..end];
        let entries: Vec<&str> = match path.find('{') {
            Some(open) => path[open + 1..path.rfind('}').unwrap_or(path.len())]
                .split(',')
                .collect(),
            None => vec![path],
        };
        for entry in entries.iter().map(|entry| entry.trim()) {
            if entry.is_empty() {
                continue;
            }
            let bound = match entry.rsplit_once(" as ") {
                Some((_, alias)) => alias,
                None => entry.rsplit("::").next().unwrap_or(entry),
            };
            names.push((bound.trim().to_owned(), form.clone()));
        }
    }
    names.sort();
    names
}

/// Every `pub`/`pub(…)` `use yw_engine::…;` of `code` (in a block too, unless `depth0` is
/// false: then only those inside a block), as `file|form use path` with the whitespace
/// collapsed.
fn pub_engine_uses(rel: &str, code: &str, depth0: bool) -> Vec<String> {
    let blocks = blocks_of(code.as_bytes());
    let mut found = Vec::new();
    for (at, _) in code.match_indices("use yw_engine::") {
        let nested = blocks
            .iter()
            .any(|block| block.open < at && at < block.close);
        let form = item_form(code, at);
        if !(depth0 || nested) || !form.split(' ').any(|word| word.starts_with("pub")) {
            continue;
        }
        let end = code[at..].find(';').map_or(code.len(), |n| at + n);
        let text: Vec<&str> = code[at..end].split_whitespace().collect();
        found.push(format!("{rel}|{form} {}", text.join(" ")));
    }
    found
}

/// Source check `the_s2_facade_and_test_shims_are_gone` (2026-11-23, spec/15 §11.4 S5-0, §18 28;
/// was `the_kept_facade_is_named_only_by_frozen_tests`, S4d E3b and its review): the S2 facade
/// and the S4d E1 test-path shims, which S4 kept for the bodies of the tests frozen at F-A, are
/// gone with the S4 freeze. No `crate::`/`yw_app::`/`super::` path in yw-app `src` and no
/// `yw_app::`/`super::` path in yw-app `tests/` starts with a gone entry (whole or in `{ … }`
/// groups); `lib.rs` and `ui/mod.rs` re-export nothing from yw-engine and `lib.rs` declares no
/// shim module; `browser/mod.rs` re-exports nothing; and yw-app `src` has no other public
/// yw-engine re-export than `OTHER_ENGINE_REEXPORTS`. Before S5-0, the kept entries were allowed
/// inside the bodies of the frozen tests only. Finds what it checks (A-20): over 100 files.
#[test]
fn the_s2_facade_and_test_shims_are_gone() {
    let app = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |rel: &str| code_only(&std::fs::read_to_string(app.join(rel)).unwrap());
    let mut scanned = 0_usize;
    let mut stray = Vec::new();
    let mut reexports = Vec::new();
    let src: &[&str] = &["crate::", "yw_app::"];
    for (dir, roots) in [("src", src), ("tests", &["yw_app::"])] {
        let mut stack = vec![app.join(dir)];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                stack.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let rel = path
                .strip_prefix(app)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let code = code_only(&std::fs::read_to_string(&path).unwrap());
            let facade = rel == "src/lib.rs" || rel == "src/ui/mod.rs";
            if dir == "src" {
                reexports.extend(pub_engine_uses(&rel, &code, !facade));
            }
            scanned += 1;
            for (at, entry) in facade_uses(&code, roots) {
                let line = code[..at].matches('\n').count() + 1;
                stray.push(format!("{rel}:{line} {entry}"));
            }
        }
    }
    assert!(scanned > 100, "scanned {scanned} files");
    assert!(
        stray.is_empty(),
        "paths through the gone facade or shims: {stray:#?}"
    );
    let lib = read("src/lib.rs");
    assert_eq!(engine_reexports(&lib), [], "lib.rs re-exports");
    assert_eq!(
        engine_reexports(&read("src/ui/mod.rs")),
        [],
        "ui/mod.rs re-exports"
    );
    let declared: Vec<&str> = GONE_LIB_FACADE
        .iter()
        .copied()
        .filter(|name| {
            lib.contains(&format!("mod {name} ")) || lib.contains(&format!("mod {name};"))
        })
        .collect();
    assert!(declared.is_empty(), "lib.rs declares {declared:?}");
    assert!(
        !read("src/browser/mod.rs").contains("use "),
        "browser/mod.rs re-exports nothing"
    );
    reexports.sort();
    let mut listed: Vec<String> = OTHER_ENGINE_REEXPORTS
        .iter()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    listed.sort();
    assert_eq!(
        reexports, listed,
        "the public yw-engine re-exports of yw-app src"
    );
}

/// The facade check's readers on made-up code (they can fail).
#[test]
fn facade_uses_on_made_up_code() {
    let code = "use crate::{errors::ErrorCode, ui::approval::QueueSource, store};\n\
                fn frozen() { let x = crate::network::NetworkId::Solana; }\n\
                fn other() { super::super::events::KeyJob::Lock; crate::ui::qr::x(); }\n\
                mod m { pub(crate) use yw_engine::sol; }\n\
                use yw_engine::{btc, errors as e};\n\
                use yw_engine::approval::view as approval_view;\n";
    let uses = facade_uses(code, &["crate::"]);
    let entries: Vec<&str> = uses.iter().map(|(_, entry)| entry.as_str()).collect();
    assert_eq!(entries, ["errors", "ui::approval", "network", "events"]);
    assert_eq!(
        engine_reexports(code),
        [("approval_view", ""), ("btc", ""), ("e", "")].map(|(n, f)| (n.to_owned(), f.to_owned())),
        "depth 0 only, aliases bound"
    );
    let tests = "fn t() { yw_app::ui::approval_view::x(); yw_app::ui::approval_input::y(); }";
    let found: Vec<String> = facade_uses(tests, &["yw_app::"])
        .into_iter()
        .map(|u| u.1)
        .collect();
    assert_eq!(found, ["ui::approval_view"]);
    // 2026-11-23 (S5-0): the test-path shim modules; `app_browser_x` and `app::Wallet` are not.
    let shims = "use crate::app_browser::SignWaiter;\n\
                 fn f() { crate::app_sol_dapp::SolBroadcast; yw_app::app_btc::NOT_SENT; }\n\
                 use crate::{app_browser_x::y, app::Wallet};\n";
    let found: Vec<String> = facade_uses(shims, &["crate::", "yw_app::"])
        .into_iter()
        .map(|u| u.1)
        .collect();
    assert_eq!(found, ["app_browser", "app_sol_dapp", "app_btc"]);
    // 2026-11-23 (S4 E3b review): groups after `ui::` and groups in groups.
    let groups = "use crate::ui::{approval::QueueOutcome, qr};\n\
                  use crate::{ui::{approval_view::Block}, store::{a, b}};\n\
                  use crate::ui::{self, approval_input::x, approval_view};\n\
                  use crate::{store::{ui, errors_x}, sol};\n\
                  fn f() { super::{errors::E, ui::{qr, approval::{Q, R}}}; }\n\
                  use yw_app::ui::{approval::QueueOutcome};\n\
                  use yw_app::{ui::{approval_view::Block}};\n";
    let found: Vec<String> = facade_uses(groups, &["crate::", "yw_app::"])
        .into_iter()
        .map(|u| u.1)
        .collect();
    assert_eq!(
        found,
        [
            "ui::approval",
            "ui::approval_view",
            "ui::approval_view",
            "sol",
            "ui::approval",
            "ui::approval_view",
            "errors",
            "ui::approval",
        ]
    );
    // The forms of the re-exports (2026-11-23, S4 E3b review).
    let forms = "#![forbid(unsafe_code)]\n// note\n#[doc(hidden)]\npub use yw_engine::{btc, meta};\n\
                 #[cfg(test)]\npub(crate) use yw_engine::flow;\nuse yw_engine::sol;\n\
                 pub use yw_engine::network;\nmod m {\n    pub(crate) use yw_engine::zec::X;\n}\n";
    assert_eq!(
        engine_reexports(&code_only(forms)),
        [
            ("btc", DOC_HIDDEN),
            ("flow", TEST_ONLY),
            ("meta", DOC_HIDDEN),
            ("network", "pub"),
            ("sol", ""),
        ]
        .map(|(n, f)| (n.to_owned(), f.to_owned()))
    );
    assert_eq!(
        pub_engine_uses("x.rs", &code_only(forms), false),
        ["x.rs|pub(crate) use yw_engine::zec::X"]
    );
    assert_eq!(
        pub_engine_uses("x.rs", &code_only(forms), true).len(),
        4,
        "btc/meta, flow, network, zec; not the private sol"
    );
}

/// Whether `file` (a `crate/src/path` of [`production_code`]) is render code: yw-engine's screen
/// builders `screen/build/` (2026-11-24, spec/15 §11.4 S5-5; from S5-3 until then, yw-app's
/// `ui/screens*.rs` with their text and sub-modules and `ui/removed.rs`, [`is_ids_file`] now).
fn is_render_file(file: &str) -> bool {
    file.starts_with("yw-engine/src/screen/build/")
}

/// Whether `file` is one of yw-app's `ui/screens*.rs`, which since S5-5 (2026-11-24) hold only
/// their control ids (`pub mod ids`) and test items.
fn is_ids_file(file: &str) -> bool {
    file.strip_prefix("yw-app/src/ui/")
        .is_some_and(|rel| rel.starts_with("screens") || rel == "removed.rs")
}

// 2026-11-24 (spec/15 §11.4 S5-5): `RENDER_SHELL_PATHS` (the four yw-app paths render code still
// named at S5-3: `crate::app::App`, `crate::app::T_PASSWORD_OLD_COPIES`,
// `crate::app_extension::{CHROME_EXTENSIONS_URL,ExtensionStatus}`, `crate::app_rpc_import::text`),
// `RENDER_UI_MODULES` (`main_window`, `qr`) and `RENDER_SHELL_FNS` (`facts`) are gone: the
// builders moved to yw-engine with those items (S5 plan critic C7), and the compiler refuses a
// yw-app path, a yw-app `ui` module or an `impl App` fn there.

/// Words render code never names (S5-3): the Windows crate, the shell's folders and pipe host,
/// file and process probes. The facts are asked through `ScreenFacts` (`self.facts()`).
const RENDER_BANNED_WORDS: [&str; 11] = [
    "yw_win",
    "paths",
    "PipeHost",
    "is_file",
    "is_dir",
    "metadata",
    "symlink_metadata",
    "read_dir",
    "current_exe",
    "temp_dir",
    "var_os",
];

/// What `code` (blanked as [`production_code`] leaves it) reaches of the shell other than through
/// its facts: `word <w>` for a [`RENDER_BANNED_WORDS`] word, `std <path>` for a `std` path,
/// `macro <m>!` for `env!`/`option_env!`/`include_str!`/`include_bytes!`, `field .pipe` for the
/// shell's pipe field (not the fact `.pipe()`), `super super` for a path out of `ui`, and
/// `path <p>` for every `crate::` path outside `crate::ui` (a `{…}` group squeezed).
/// 2026-11-24 (S5-3 review): also `bare crate` (a `crate` that starts no path, e.g. `use crate as
/// root;`; `pub(crate)` is none), `macro $crate`, a spaced path read as one ([`crate_path`]), and
/// `ui <module>` for each `crate::ui` module named that is not a render file.
fn render_shell_reach(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    for word in RENDER_BANNED_WORDS {
        if has_word(code, word) {
            found.push(format!("word {word}"));
        }
    }
    for (at, _) in code.match_indices("std") {
        if (at == 0 || !is_ident(bytes[at - 1]))
            && bytes.get(at + 3).is_none_or(|&b| !is_ident(b))
            && code[at + 3..].trim_start().starts_with("::")
        {
            let path: String = code[at..]
                .chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                .collect();
            found.push(format!("std {path}"));
        }
    }
    for name in ["env", "option_env", "include_str", "include_bytes"] {
        for (at, _) in code.match_indices(name) {
            if (at == 0 || !is_ident(bytes[at - 1]))
                && code[at + name.len()..].trim_start().starts_with('!')
            {
                found.push(format!("macro {name}!"));
            }
        }
    }
    for (at, _) in code.match_indices(".pipe") {
        let after = &code[at + ".pipe".len()..];
        if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && !after.trim_start().starts_with('(')
        {
            found.push("field .pipe".to_owned());
        }
    }
    if code
        .split_whitespace()
        .collect::<String>()
        .contains("super::super")
    {
        found.push("super super".to_owned());
    }
    for (at, _) in code.match_indices("crate") {
        if (at > 0 && is_ident(bytes[at - 1])) || bytes.get(at + 5).is_some_and(|&b| is_ident(b)) {
            continue;
        }
        // 2026-11-24 (S5-3 review): `$crate` and a `crate` that starts no path (`use crate as
        // root;`, which rustfmt keeps) are findings; before, both were skipped, so
        // `root::app_extension::extension_dir()` passed. `pub(crate)` is a visibility.
        if at > 0 && bytes[at - 1] == b'$' {
            found.push("macro $crate".to_owned());
            continue;
        }
        let path = crate_path(&code[at..]);
        if path == "crate" {
            let visibility = code[..at].trim_end().ends_with('(')
                && code[at + 5..].trim_start().starts_with(')');
            if !visibility {
                found.push("bare crate".to_owned());
            }
        } else if let Some(rest) = path.strip_prefix("crate::ui::") {
            for module in ui_modules(rest) {
                if !(module.starts_with("screens") || module == "removed") {
                    found.push(format!("ui {module}"));
                }
            }
        } else {
            found.push(format!("path {path}"));
        }
    }
    found
}

/// The `crate::ui` modules a path's `rest` (after `crate::ui::`, as [`crate_path`] reads it)
/// names: its first segment, or the first segment of each entry of a `{…}` group.
fn ui_modules(rest: &str) -> Vec<String> {
    let Some(group) = rest.strip_prefix('{') else {
        return vec![
            rest.chars()
                .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                .collect(),
        ];
    };
    let mut modules = Vec::new();
    let mut depth = 0_usize;
    let mut entry_start = true;
    for (at, c) in group.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => break,
            '}' => depth -= 1,
            ',' if depth == 0 => entry_start = true,
            _ if entry_start => {
                entry_start = false;
                modules.push(
                    group[at..]
                        .chars()
                        .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
                        .collect(),
                );
            }
            _ => {}
        }
    }
    modules
}

/// The `crate` path `tail` starts with (2026-11-24, S5-3 review): its segments with the blanks
/// around each `::` dropped (`crate :: a ::b` is `crate::a::b`; before, a spaced path was not
/// read), and a `{…}` group after a last `::` squeezed in; `crate` alone when no `::` follows.
fn crate_path(tail: &str) -> String {
    let mut path = String::from("crate");
    let mut rest = &tail["crate".len()..];
    while let Some(after) = rest.trim_start().strip_prefix("::") {
        path.push_str("::");
        let after = after.trim_start();
        let segment: String = after
            .chars()
            .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
            .collect();
        rest = &after[segment.len()..];
        if segment.is_empty() {
            if after.starts_with('{') {
                let close = close_of(after.as_bytes(), 0);
                path.extend(after[..=close].chars().filter(|c| !c.is_whitespace()));
            }
            break;
        }
        path.push_str(&segment);
    }
    path
}

/// spec/15 §11.4 S5-3 (2026-11-24; S5 plan §6 S5-3, critic C7): render code asks the shell only
/// through `ScreenFacts`. In the render files ([`is_render_file`], production code only) nothing
/// names `yw_win`, a `std` path, `env!`, the shell's `paths`/`pipe`/`PipeHost`, or a file or
/// process probe, and the facts are asked (`self.facts()`). Before S5-3 the local times called
/// `yw_win::time::local_wall_ms`, the data folder was `self.paths.data`, the `rpc.json` probe
/// `rpc_json_path().is_some_and(|p| p.is_file())`, the extension folder
/// `app_extension::{extension_dir, expected_dir}`, the S10 status line read `self.pipe`, and the
/// version line was `build_info::version_text`. 2026-11-24 (S5-3 review): also a `crate` alias,
/// `$crate` and a spaced path are findings.
///
/// 2026-11-24 (spec/15 §11.4 S5-5): the render files are yw-engine's `screen/build/`, where the
/// compiler is the boundary S5-3's path rules stood in for (yw-engine depends on no yw-app or
/// yw-win item, and its clippy bans files, processes, the wall clock and the environment): an
/// engine `crate::` path is no finding there, every other finding of [`render_shell_reach`]
/// still is. And yw-app's `ui/screens*.rs` ([`is_ids_file`]) hold no render code any more: their
/// production code is their `pub mod ids` blocks and nothing else (no fn, impl, type, const,
/// catalogue or `use` outside them). Before S5-5 the check read yw-app's 27 render files, which
/// could name four listed yw-app paths, two `ui` modules and one `impl App` fn (`facts`).
#[test]
fn render_asks_the_shell_only_through_facts() {
    let files = production_code();
    let render: Vec<&Src> = files
        .iter()
        .filter(|src| is_render_file(&src.file))
        .collect();
    // 2026-12-12 (A7-7): 30 with `screen/build/device_key.rs` (before, 29).
    assert_eq!(
        render.len(),
        30,
        "the render files moved: review this check"
    );
    let mut findings = Vec::new();
    let mut asks = 0_usize;
    for src in &render {
        for finding in render_shell_reach(&src.code) {
            // An engine path: the compiler keeps it in yw-engine.
            if !finding.starts_with("path crate::") {
                findings.push(format!("{}: {finding}", src.file));
            }
        }
        asks += src.code.matches("self.facts()").count();
    }
    let ids: Vec<&Src> = files.iter().filter(|src| is_ids_file(&src.file)).collect();
    assert_eq!(ids.len(), 19, "yw-app's id files moved: review this check");
    for src in &ids {
        let rest = without_ids_module(src);
        if !rest.trim().is_empty() {
            findings.push(format!(
                "{}: code outside `pub mod ids`: {}",
                src.file,
                rest.split_whitespace()
                    .take(12)
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
    }
    assert!(
        findings.is_empty(),
        "render code reaches the shell: {findings:#?}"
    );
    assert!(asks >= 20, "the facts are asked ({asks})");
}

/// What screen code that names a control id looks like (2026-11-24, spec/15 §11.4 S5-4): an
/// `ids::` path (any module's control ids), the transitional `Legacy` act, an id taken as a
/// `u16` (`id: u16`, `From<u16>`), or a `u16` constant named like an id or an id range
/// (`…_ID`, `…_BASE`, `…_SPAN`, `…_STRIDE`). Row bounds (`screen::rows`) are plain counts, not
/// ids.
fn control_id_reach(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    for (at, _) in code.match_indices("ids") {
        if (at == 0 || !is_ident(bytes[at - 1])) && bytes.get(at + 3).is_none_or(|&b| !is_ident(b))
        {
            let rest = code[at + 3..].trim_start();
            if rest.starts_with("::") {
                found.push("path ids::".to_owned());
            } else if starts_with_word(rest, "as") {
                // 2026-11-24 (S5-4 review): an alias (`use …::ids as z;`, `{ids as z}`) whose
                // `z::` paths the line above does not see.
                found.push("alias ids as".to_owned());
            }
        }
    }
    if has_word(code, "Legacy") {
        found.push("word Legacy".to_owned());
    }
    let typed_u16 = |rest: &str| {
        rest.trim_start()
            .strip_prefix(':')
            .is_some_and(|rest| starts_with_word(rest.trim_start(), "u16"))
    };
    if code.match_indices("id").any(|(at, _)| {
        (at == 0 || !is_ident(bytes[at - 1]))
            && bytes.get(at + 2).is_none_or(|&b| !is_ident(b))
            && typed_u16(&code[at + 2..])
    }) {
        found.push("an id as u16".to_owned());
    }
    let flat: String = code.split_whitespace().collect();
    if flat.contains("From<u16>forAct") {
        found.push("From<u16> for Act".to_owned());
    }
    for (at, _) in code.match_indices("const") {
        if (at > 0 && is_ident(bytes[at - 1])) || bytes.get(at + 5).is_some_and(|&b| is_ident(b)) {
            continue;
        }
        let rest = code[at + 5..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|&c| c.is_ascii_alphanumeric() || c == '_')
            .collect();
        if typed_u16(&rest[name.len()..])
            && ["_ID", "_BASE", "_SPAN", "_STRIDE"]
                .iter()
                .any(|end| name.ends_with(end))
        {
            found.push(format!("const {name}"));
        }
    }
    found
}

/// `code` without its `pub mod ids { … }` block (the Windows control-id table each of yw-app's
/// `ui/screens*.rs` keeps; since S5-5, 2026-11-24, all they hold).
fn without_ids_module(src: &Src) -> String {
    let mut code = src.code.clone().into_bytes();
    for (at, _) in src.code.match_indices("pub mod ids") {
        let Some(open) = src.code[at..].find('{').map(|offset| at + offset) else {
            continue;
        };
        if let Some(block) = src.blocks.iter().find(|block| block.open == open) {
            for byte in code.iter_mut().take(block.close + 1).skip(at) {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
        }
    }
    String::from_utf8(code).unwrap()
}

/// S5-4 (2026-11-24, spec/15 §11.3, §11.4 S5; S5 plan critic C8): the screen model and the code
/// that builds it name no control id. In yw-engine's `screen/` (production code) there is no
/// `ids::` path, no `Legacy` act, no id taken as a `u16` (`id: u16`, `From<u16> for Act`) and no
/// `u16` id constant: a control names its press or field (`yw_engine::screen::model::Act`), and
/// only the Windows lowering gives it an id (`ui::lower`, `cmd_table::id_of`). Before, the
/// screens built the Windows list with control ids (until the first S5-4 commit) and then named
/// them through the transitional `Act::Legacy(u16)` (until this commit). The scanner is tried on
/// made-up code in [`control_id_reach_on_made_up_code`]. 2026-11-24 (spec/15 §11.4 S5-5): the
/// builders are part of `screen/` now (`screen/build/`), where the presses are counted; before,
/// the check also read yw-app's 27 render files without their `ids` modules, which hold only
/// those modules now ([`render_asks_the_shell_only_through_facts`]).
#[test]
fn the_screen_model_names_no_control_id() {
    let files = production_code();
    let screen: Vec<&Src> = files
        .iter()
        .filter(|src| src.file.starts_with("yw-engine/src/screen/"))
        .collect();
    assert!(
        screen.len() >= 30
            && screen.iter().any(|src| src.file.ends_with("/model.rs"))
            && screen.iter().any(|src| is_render_file(&src.file)),
        "the screen model moved: review this check"
    );
    let mut findings = Vec::new();
    let mut presses = 0_usize;
    for src in &screen {
        for finding in control_id_reach(&src.code) {
            findings.push(format!("{}: {finding}", src.file));
        }
        if is_render_file(&src.file) {
            presses += src.code.matches("Press::").count();
        }
    }
    assert!(
        findings.is_empty(),
        "screen code names a control id: {findings:#?}"
    );
    assert!(presses > 500, "the screens name presses ({presses})");
}

/// [`control_id_reach`] on made-up code (2026-11-24, S5-4).
#[test]
fn control_id_reach_on_made_up_code() {
    let code = code_only(concat!(
        "fn a() { let _ = Ctl::button(ids::LOCK, \"x\"); let _ = crate::ui::screens_evm::ids :: A; }\n",
        "fn b(id: u16) -> Act { Act::Legacy(id) }\n",
        "impl From < u16 > for Act { fn from(id: u16) -> Self { todo() } }\n",
        "pub const ROW_BASE: u16 = 1; const LOCK_ID : u16 = 2; const X_SPAN: u16 = 3;\n",
        "// ids::LOCK and Legacy in a comment\n",
        "use crate::ui::screens_zec::ids as z; use crate::ui::screens::{ids  as c, x};\n",
    ));
    assert_eq!(
        control_id_reach(&code),
        [
            "path ids::",
            "path ids::",
            "alias ids as",
            "alias ids as",
            "word Legacy",
            "an id as u16",
            "From<u16> for Act",
            "const ROW_BASE",
            "const LOCK_ID",
            "const X_SPAN",
        ]
    );
    let clean = code_only(concat!(
        "fn c(row: usize) -> Option<Row> { rows::row(row, rows::NETWORKS) }\n",
        "pub const NETWORKS: u16 = 40; const fn d() {} fn e(ids_text: Vec<u16>, valid: u16) {}\n",
        "fn f() { let _ = Ctl::button(CorePress::Lock, \"ids::LOCK\"); }\n",
    ));
    assert!(
        control_id_reach(&clean).is_empty(),
        "{:?}",
        control_id_reach(&clean)
    );
}

/// [`render_shell_reach`] on made-up code (2026-11-24, S5-3): it finds each way out and passes
/// the facts and `crate::ui` paths.
#[test]
fn render_shell_reach_on_made_up_code() {
    let code = code_only(concat!(
        "use crate::app_extension as e;\nuse crate::app::App;\n",
        "use crate::app_extension::{ CHROME_EXTENSIONS_URL, extension_dir };\n",
        "fn a(app: &App) { let _ = yw_win::time::local_wall_ms(1); let _ = &app.paths.data; }\n",
        "fn b(app: &App) { let _ = app.pipe.as_ref(); let _ = app.facts().pipe(); }\n",
        "fn c() { let _ = crate::build_info::version_text(); let _ = ::std::env::var(1); }\n",
        "fn d() { let _ = env!(1); let _ = super::super::app_rpc_import::x(); }\n",
        "fn e(p: &P) { let _ = p.is_file(); let _ = crate::ui::screens::ids::A; }\n",
        "// yw_win and self.paths in a comment\n",
    ));
    assert_eq!(
        render_shell_reach(&code),
        [
            "word yw_win",
            "word paths",
            "word is_file",
            "std std::env::var",
            "macro env!",
            "field .pipe",
            "super super",
            "path crate::app_extension",
            "path crate::app::App",
            "path crate::app_extension::{CHROME_EXTENSIONS_URL,extension_dir}",
            "path crate::build_info::version_text",
        ]
    );
    let clean = code_only(concat!(
        "use crate::app::App;\n",
        "fn g(app: &App) -> u64 { app.facts().local_wall_ms(1).unwrap_or(0) }\n",
        "fn h(pipe: PipeStatus) -> bool { pipe.server && crate::ui::screens::x() }\n",
        "pub(crate) fn i() { let _ = crate::ui::{screens_evm::A, removed::B}; }\n",
        "pub( crate ) fn j() {}\nconst CRATES: u8 = 1; fn crate_x() {}\n",
    ));
    assert_eq!(render_shell_reach(&clean), ["path crate::app::App"]);
    // 2026-11-24 (S5-3 review): an alias of `crate`, `$crate`, a spaced path and a `crate::ui`
    // module other than the render files.
    let hidden = code_only(concat!(
        "use crate as root;\nfn k() { let _ = root::app_extension::extension_dir(); }\n",
        "macro_rules! m { () => { $crate::app::x() }; }\n",
        "fn l() { let _ = crate :: app_extension ::extension_dir(); }\n",
        "fn n() { let _ = crate::ui::qr::draw(); }\n",
        "use crate::ui::{ main_window::Item, screens::ids, cmd_table::{A, B} };\n",
    ));
    assert_eq!(
        render_shell_reach(&hidden),
        [
            "bare crate",
            "macro $crate",
            "path crate::app_extension::extension_dir",
            "ui qr",
            "ui main_window",
            "ui cmd_table",
        ]
    );
}

// ---- spec/15 §18 31 (ㄴ)(ㄷ): what of yw-engine's test-only `pub` surface stays (S5-5) --------

/// What of spec/15 §18 31's residual surface stays `pub` in yw-engine, each as (file under
/// `yw-engine/src/`, item, reason) (2026-11-24, spec/15 §11.4 S5-5, §18 31 (ㄴ)(ㄷ), S5 plan
/// critic C5, O-14; 주인 상시 결정(2026-11-21): 권고안). (ㄴ): the debug builds' credential log,
/// read by the shell. (ㄷ): what yw-app non-test code names, what a body frozen at F-A names (a
/// narrowing must not change one, S5 freeze regime) and what a public testkit signature takes;
/// the rest of (ㄷ) is crate-private ([`ENGINE_NARROWED_FOR_TESTS`]). Before S5-5 every item of
/// (ㄷ) was `#[doc(hidden)] pub` for yw-app (the render builders and tests).
///
/// 2026-11-24 (spec/15 §11.4 S5-10): and `ai_tick`, which no yw-app non-test code names since the
/// window's timer tail became `ApprovalSignal::TimerTail` (before, the shell's timer tail called
/// it).
const ENGINE_PUB_FOR_SHELL: [(&str, &str, &str); 9] = [
    (
        "wallet/mod.rs",
        "cred_misses",
        "(ㄴ) the debug builds' count of credential reads a press did not use, which yw-app's \
         `#[cfg(debug_assertions)]` `App::cred_misses` reads (`app.rs`; the census asserts it 0)",
    ),
    (
        "wallet/mod.rs",
        "take_cred_log",
        "(ㄴ) the debug builds' log of the credential fields a press took, which yw-app's \
         `#[cfg(debug_assertions)]` shell check `cred_check` reads (`app.rs`; lengths and \
         SHA-256 only)",
    ),
    (
        "wallet/mod.rs",
        "cred_fingerprint",
        "(ㄴ) the length and SHA-256 that `cred_check` compares with the shadow read \
         (`app.rs`, `#[cfg(debug_assertions)]`)",
    ),
    (
        "wallet/app_card.rs",
        "T_CARD_TOUCH",
        "(ㄷ) named by the body of `approved_requests_go_to_the_key_worker_or_the_presign_check`, \
         frozen at F-A (`frozen-tests.txt`); a narrowing changes no frozen body",
    ),
    (
        "wallet/app_card.rs",
        "touch_text",
        "(ㄷ) the same frozen body",
    ),
    (
        "wallet/app_card.rs",
        "T_CARD_SITE_REVOKED",
        "(ㄷ) named by the frozen bodies of `a_card_step_waiting_for_its_pin_ends_when_its_site_goes` \
         and `a_refused_pin_after_the_site_went_ends_the_step_quietly`",
    ),
    (
        "wallet/app_card.rs",
        "T_CARD_SITE_GONE",
        "(ㄷ) named by the frozen body of `a_card_step_waiting_for_its_pin_ends_when_its_site_goes`",
    ),
    (
        "wallet/app_approval.rs",
        "ai_tick",
        "(ㄷ) yw-app's AI repaint tests (`the_ai_panel_repaints_through_an_effect`, \
         `the_ai_repaint_reaches_only_its_window`) tick the AI panel at chosen times, and a \
         `pub(crate)` head breaks the S3 scan `ai_never_touches_the_gate` (a frozen helper line), \
         which reads a `fn ai_*` head up to its first `(`; a narrowing must not change a frozen \
         helper (S5-10)",
    ),
    (
        "wallet/app_approval.rs",
        "AfterOpen",
        "(ㄷ) the type testkit's `WalletTestExt` steps take (`after_open_steps`, `keep_after_open`, \
         `show_next_approval_then`, `after_pending_open`; the headless approval tests and \
         yw-engine's `approval_flow` test build it): a crate-private type cannot stand in a \
         public trait's signature",
    ),
];

/// The items of spec/15 §18 31 (ㄷ) made crate-private in S5-5 (2026-11-24; before,
/// `#[doc(hidden)] pub`), as (file under `yw-engine/src/`, item): yw-app's tests name each through
/// `yw_engine::testkit` (a constant re-declared there, a fn wrapped), which production code never
/// names. 2026-11-24 (S5-5 review): also S23's status type and texts and the receive QR's texts
/// (yw-engine `screen::extension`, `screen::qr`), which S5-5 had left `pub` for yw-app's tests
/// only; testkit re-exports them from `testkit::screen`.
const ENGINE_NARROWED_FOR_TESTS: [(&str, &str); 23] = [
    ("wallet/app_approval.rs", "network_badge"),
    ("wallet/app_approval.rs", "order_badges"),
    ("wallet/app_btc_commands.rs", "fee_choice"),
    ("wallet/app_card.rs", "T_CARD_CANCELLED"),
    ("wallet/app_sol.rs", "SOL_REVIEW_CHANGED_TEXT"),
    ("wallet/app_sol.rs", "SOL_SAVING_TEXT"),
    ("wallet/app_sol.rs", "SOL_SAVE_FAILED_TEXT"),
    ("wallet/app_sol.rs", "SOL_SCAN_RECONFIRM_TEXT"),
    ("wallet/app_sol.rs", "SOL_SCAN_NO_TARGET_TEXT"),
    ("wallet/app_yubikey.rs", "T_YK_SAME"),
    ("wallet/app_yubikey.rs", "T_YK_OCCUPIED"),
    ("wallet/app_yubikey.rs", "T_YK_WALLET"),
    ("wallet/app_yubikey.rs", "T_YK_WORDS_UNUSED"),
    ("wallet/app_yubikey/connect.rs", "T_YK_UNKNOWN_PATH"),
    ("wallet/app_yubikey/manage.rs", "CLEAR_WORD"),
    ("wallet/app_yubikey/manage.rs", "LOSS_WORD"),
    ("wallet/app_yubikey/manage.rs", "T_YK_RESLOT_WORDS"),
    ("wallet/app_yubikey/manage.rs", "T_YK_KEY_LOST"),
    ("wallet/app_yubikey/manage.rs", "T_YK_CLEAR_FUNDS"),
    ("wallet/mod.rs", "quicknode_input"),
    ("screen/extension.rs", "ExtensionStatus"),
    ("screen/extension.rs", "text"),
    ("screen/qr.rs", "text"),
];

/// The visibility `item` is declared with in `code` (production code of one file): the words
/// before `fn`/`const`/`enum`/`struct`/`type`/`mod` (2026-11-24, S5-5 review)/a field's `:`
/// on the declaring line (`pub`, `pub(crate)`, `pub const`, …), `None` when it is not declared
/// there.
fn declared_visibility(code: &str, item: &str) -> Option<String> {
    let bytes = code.as_bytes();
    for (at, _) in code.match_indices(item) {
        if (at > 0 && is_ident(bytes[at - 1]))
            || bytes.get(at + item.len()).is_some_and(|&b| is_ident(b))
        {
            continue;
        }
        let line_start = code[..at].rfind('\n').map_or(0, |n| n + 1);
        let before = code[line_start..at].trim();
        let after = code[at + item.len()..].trim_start();
        let declares = ["fn", "const", "enum", "struct", "type", "static", "mod"]
            .iter()
            .any(|kind| ends_with_word(before, kind))
            || (before.starts_with("pub") && after.starts_with(':') && !after.starts_with("::"));
        if declares {
            return Some(
                before
                    .split_whitespace()
                    .filter(|word| word.starts_with("pub"))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
    }
    None
}

/// spec/15 §18 31 (ㄴ)(ㄷ) pinned (2026-11-24, spec/15 §11.4 S5-5, S5 plan critic C5, O-14): each
/// item of [`ENGINE_PUB_FOR_SHELL`] is declared `pub` in its yw-engine file, with a reason, and
/// each of [`ENGINE_NARROWED_FOR_TESTS`] is declared `pub(crate)` there and named by testkit. So a
/// later change that widens a narrowed item again, or narrows a listed one, updates the list and
/// its reason here.
#[test]
fn item_31_surface_is_pinned() {
    let files = production_code();
    let engine = |rel: &str| src_of(&files, &format!("yw-engine/src/{rel}")).code.clone();
    let testkit = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../yw-engine/src/testkit.rs"),
    )
    .unwrap();
    let mut problems = Vec::new();
    for (rel, item, reason) in ENGINE_PUB_FOR_SHELL {
        if reason.is_empty() {
            problems.push(format!("{item}: no reason"));
        }
        let visibility = declared_visibility(&engine(rel), item);
        if visibility.as_deref() != Some("pub") {
            problems.push(format!(
                "{rel} {item}: declared {visibility:?}, listed as pub"
            ));
        }
    }
    for (rel, item) in ENGINE_NARROWED_FOR_TESTS {
        let visibility = declared_visibility(&engine(rel), item);
        if visibility.as_deref() != Some("pub(crate)") {
            problems.push(format!(
                "{rel} {item}: declared {visibility:?}, listed as pub(crate)"
            ));
        }
        if !has_word(&testkit, item) {
            problems.push(format!("{item}: not named by testkit"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    assert_eq!(
        declared_visibility("struct A { pub(crate) x: u8, pub y: u8 }\n", "x"),
        None,
        "one line: the field is not at a line start"
    );
    assert_eq!(
        declared_visibility("    pub(crate) const fn f() {}\n    pub g: u8,\n", "f").as_deref(),
        Some("pub(crate)")
    );
    assert_eq!(
        declared_visibility("    pub(crate) const fn f() {}\n    pub g: u8,\n", "g").as_deref(),
        Some("pub")
    );
}

/// The shell's half of the engine's form state (2026-11-24, spec/15 §11.4 S5-6 review): the
/// executor's `Render` arm samples the plain edit that has the keyboard focus
/// (`controls.focused_id()` through `cmd_table::field_of`) before it lays the screen out, and
/// answers `Cmd::Rendered { focus }` exactly when `render_main` says it synced the controls,
/// which it says only after `controls.sync`; no other production code of yw-app builds the answer.
/// The census and the headless tests have no main window (nothing is drawn, nothing answered), so
/// a shell that stopped answering or sampled the focus after the layout passed every gated test
/// (only the on-request windowed form test `ui::tour_forms` draws). A gated windowed test cannot
/// draw either: `ControlSet::sync`'s `WM_SETREDRAW(TRUE)` makes a hidden main window visible, and
/// gate step winui shows no window. So this check pins the code, and the table test
/// `ui::main_window::tests::the_engine_keeps_what_the_window_keeps` the rule the answer feeds.
#[test]
fn the_render_arm_answers_what_it_drew() {
    let files = production_code();
    let flat = |text: &str| text.split_whitespace().collect::<String>();
    let effects = src_of(&files, "yw-app/src/app_effects.rs");
    let apply = fn_bodies(effects, "apply");
    assert_eq!(apply.len(), 1, "one apply");
    let apply = flat(apply[0]);
    let arm_at = apply.find("Effect::Render=>{");
    assert!(arm_at.is_some(), "the Render arm: {apply}");
    let arm = &apply[arm_at.unwrap_or_default()..];
    let arm = &arm[..arm.find("Effect::StartTimer").unwrap_or(arm.len())];
    let sample = "letfocus=self.controls.focused_id().and_then(cmd_table::field_of);";
    let answer = "self.render_main().then_some(Cmd::Rendered{focus})}";
    assert!(
        arm.contains(sample) && arm.ends_with(answer),
        "the arm samples the focus, then answers what it drew: {arm}"
    );
    assert!(arm.find(sample) < arm.find("self.render_main()"));
    assert_eq!(arm.matches("render_main").count(), 1, "{arm}");
    // `render_main` says `true` only after the controls were synced, as its last expression.
    let app = src_of(&files, "yw-app/src/app.rs");
    let render = fn_bodies(app, "render_main");
    assert_eq!(render.len(), 1, "one render_main");
    let render = flat(render[0]);
    let sync = render.find("self.controls.sync(main,&placed,fonts,client);");
    assert!(sync.is_some(), "{render}");
    assert!(render.ends_with("main.invalidate();true}"), "{render}");
    assert_eq!(render.matches("true").count(), 1, "{render}");
    assert!(!render.contains("returntrue"), "{render}");
    // The arm is the one builder of the answer in the shell.
    let mut builders = Vec::new();
    for src in files.iter().filter(|src| src.file.starts_with("yw-app/")) {
        let count = src.code.matches("Cmd::Rendered").count();
        builders.extend(core::iter::repeat_n(src.file.clone(), count));
    }
    assert_eq!(builders, ["yw-app/src/app_effects.rs"]);
}

/// A main-window `EN_CHANGE` dropped inside the `App`'s borrow is read again (2026-11-24, spec/15
/// §11.4 S5-6 review, spec/04 §1.3): the main window's `Forward` notes it in the branch where it
/// cannot borrow the app (after the owed paint, before it returns `Reply::Default`), and the drain
/// asks for the next noted edit each time its queue is empty, hands its change to the wallet and
/// drains again, until none is left; the debug checks come after the loop. The behaviour is
/// pinned headless by `app::tests::an_edit_change_dropped_in_a_borrow_reaches_the_wallet`; this
/// pins the wiring that test cannot reach (a real `EN_CHANGE` needs a drawn main window).
#[test]
fn a_dropped_edit_change_is_read_again() {
    let files = production_code();
    let flat = |text: &str| text.split_whitespace().collect::<String>();
    let app = src_of(&files, "yw-app/src/app.rs");
    let on = fn_bodies(app, "on");
    let forward = on
        .iter()
        .map(|body| flat(body))
        .find(|body| body.contains("Target::Main=>app.on_main(window,msg)"));
    assert!(forward.is_some(), "the main Forward's on");
    let forward = forward.unwrap_or_default();
    assert!(
        forward.contains(concat!(
            "letOk(mutapp)=app.try_borrow_mut()else{ifmatches!(msg,Msg::Paint){",
            "window.defer_paint();returnReply::Handled(0);}",
            "note_dropped(self.target,msg);returnReply::Default;};"
        )),
        "{forward}"
    );
    let note = flat(fn_bodies(app, "note_dropped")[0]);
    assert!(
        note.contains("target==Target::Main&&letMsg::Command{id,code}=msg&&*code==EN_CHANGE"),
        "{note}"
    );
    let effects = src_of(&files, "yw-app/src/app_effects.rs");
    let drain = flat(fn_bodies(effects, "drain")[0]);
    let queue = drain.find("loop{whileletSome(effect)=self.wallet.next_effect(){");
    let ask = drain.find(
        "}letSome(edit)=self.edit_changed_in_borrow()else{break;};self.wallet.on_cmd(edit);}",
    );
    let check = drain.find("self.check_form_in_step();");
    assert!(
        queue.is_some() && queue < ask && ask < check,
        "the drain asks once its queue is empty, before its checks: {drain}"
    );
    let mut callers = Vec::new();
    for src in &files {
        for (name, block) in fn_blocks(src) {
            if block.contains("edit_changed_in_borrow()") {
                callers.push(name);
            }
        }
    }
    assert_eq!(callers, ["drain"]);
}

/// The form's file, the Windows map and the engine's event types (spec/15 §11.4 S5-7).
/// 2026-11-24 (S5-8): the form is the engine's (was yw-app `ui/secret.rs`, which keeps the
/// paint, [`SECRET_PAINT_FILE`]).
const SECRET_FORM_FILE: &str = "yw-engine/src/secret/form.rs";
/// The Windows paint of the secret windows (2026-11-24, S5-8): it names no key or pointer entry
/// either.
const SECRET_PAINT_FILE: &str = "yw-app/src/ui/secret.rs";
const SECRET_MAP_FILE: &str = "yw-app/src/ui/secret_input.rs";
const SECRET_EVENTS_FILE: &str = "yw-engine/src/secret/input.rs";
/// The Android shell's map of the app keyboard and the secret window's buttons (2026-11-25,
/// spec/15 §9.2 A2-7): it names the events as the Windows map does.
const ANDROID_SECRET_MAP_FILE: &str = "yw-android/src/secret_keys.rs";
/// The Android shell's secret windows (2026-11-25, spec/15 §9.1 A2-7): it feeds the form what
/// its map built, in its one fn `feed`.
const ANDROID_SECRET_HOST_FILE: &str = "yw-android/src/secret_host.rs";

/// The form entry, the map result its call in `App::on_secret` starts with, and the `Msg` arm
/// it belongs in (2026-11-24, S5-7 review).
const SECRET_ARMS: [(&str, &str, &str); 6] = [
    (".on_key(", "map_secret_char(", "Char"),
    (".on_key(", "map_secret_key(", "KeyDown"),
    (".on_key(", "ime_key()", "ImeAttempt"),
    (".on_pointer(", "hits.down(", "MouseDown"),
    (".on_pointer(", "hits.up(", "MouseUp"),
    (".on_pointer(", "hits.moved(", "MouseMove"),
];

/// The variant of the last `Msg::` path before `at` in `code` (the match arm a call is in).
fn msg_arm_before(code: &str, at: usize) -> &str {
    code[..at].rfind("Msg::").map_or("", |start| {
        let rest = &code[start + "Msg::".len()..];
        let end = rest
            .bytes()
            .position(|b| !is_ident(b))
            .unwrap_or(rest.len());
        &rest[..end]
    })
}

/// 2026-11-24 (S5-7 review): the hit layout the pointer arms of `App::on_secret` read is the
/// one the window's paint returned: `on_secret` paints the form once, in its `Msg::Paint` arm,
/// and stores the result in `*hits`. Before, nothing checked it, and a dropped paint result (no
/// press ever hit a field or button) passed every test. 2026-11-24 (S5-8): the paint is
/// `paint_form(&form.view(), …)` (was `form.paint(…)`); since the S5-8 review (2026-11-24)
/// `paint_form(&form.paint_view(), …)`, found as every `paint_form(` call of `on_secret` (any
/// line breaks after the parenthesis, as rustfmt now wraps it), each of which must take the
/// form's paint view.
fn secret_paint_findings(src: &Src, findings: &mut Vec<String>) {
    let name = src.file.as_str();
    let code = src.code.as_str();
    if name != "yw-app/src/app.rs" {
        return;
    }
    let paints: Vec<usize> = code
        .match_indices("paint_form(")
        .map(|(at, _)| at)
        .filter(|&at| at == 0 || !is_ident(code.as_bytes()[at - 1]))
        .filter(|&at| fn_at(code, &src.blocks, at).as_deref() == Some("on_secret"))
        .collect();
    if paints.len() != 1 {
        findings.push(format!(
            "{name}: fn on_secret paints the form {} times",
            paints.len()
        ));
    }
    for at in paints {
        let stored = code[..at]
            .trim_end()
            .strip_suffix('=')
            .is_some_and(|before| before.trim_end().ends_with("*hits"));
        let arm = msg_arm_before(code, at);
        if !stored || arm != "Paint" {
            findings.push(format!(
                "{name}: fn on_secret's `paint_form(` in the `Msg::{arm}` arm is not stored in \
                 `*hits`"
            ));
        }
        if !code[at + "paint_form(".len()..]
            .trim_start()
            .starts_with("&form.paint_view(),")
        {
            findings.push(format!(
                "{name}: fn on_secret's `paint_form(` does not take `&form.paint_view()`"
            ));
        }
    }
}

/// 2026-11-25 (spec/15 §9.2 A2-7): whether a form entry call is the Android host's one feeder
/// taking the step its map built (`Step::Key(key)`, `Step::Pointer(pointer)`) and nothing else.
fn android_feed_call(name: &str, func: &str, call: &str, argument: &str) -> bool {
    name == ANDROID_SECRET_HOST_FILE
        && func == "feed"
        && ((call == ".on_key(" && argument.starts_with("key, now_ms)"))
            || (call == ".on_pointer(" && argument.starts_with("pointer, now_ms)")))
}

/// What [`secret_keys_are_mapped_only_by_the_mapper`] finds in `files` (production code as
/// [`production_code`] reads it), and how many form entries it found mapped.
fn secret_key_findings(files: &[Src]) -> (Vec<String>, usize) {
    let mut findings = Vec::new();
    let mut mapped = 0_usize;
    for src in files {
        let name = src.file.as_str();
        let code = src.code.as_str();
        if name == SECRET_FORM_FILE || name == SECRET_PAINT_FILE {
            // The form names no virtual-key code, modifier, Win32 message or pixel entry, and
            // neither does its Windows paint (2026-11-24, S5-8).
            for word in [
                "vk",
                "ctrl",
                "shift",
                "alt",
                "VK_TAB",
                "VK_ESCAPE",
                "VK_INSERT",
                "VK_PROCESSKEY",
                "Msg",
                "is_down",
                "on_mouse_down",
                "on_mouse_move",
                "on_mouse_up",
            ] {
                if has_word(code, word) {
                    findings.push(format!("{name}: the form names `{word}`"));
                }
            }
            let lower = code.to_ascii_lowercase();
            for hex in ["0x09", "0x1b", "0x2d", "0x43", "0x56", "0xe5"] {
                if has_word(&lower, hex) {
                    findings.push(format!("{name}: the form names the key code {hex}"));
                }
            }
            if code.contains("u16::from(b") {
                findings.push(format!("{name}: the form names a key by its letter"));
            }
            if name == SECRET_PAINT_FILE {
                continue;
            }
            let flat: String = code.split_whitespace().collect();
            for head in [
                "pubfnon_key(&mutself,key:SecretKey,now_ms:u64)->FormAction{",
                "pubfnon_pointer(&mutself,pointer:SecretPointer,now_ms:u64)->(FormAction,bool){",
            ] {
                if flat.matches(head).count() != 1 {
                    findings.push(format!("{name}: no one `{head}`"));
                }
            }
            continue;
        }
        if [SECRET_MAP_FILE, SECRET_EVENTS_FILE, ANDROID_SECRET_MAP_FILE].contains(&name) {
            continue;
        }
        // Nothing else builds or matches a key or pointer event ...
        for path in ["SecretKey::", "SecretPointer::", "SecretTarget::"] {
            if code.contains(path) {
                findings.push(format!("{name}: names `{path}`"));
            }
        }
        // ... and the form's entries take only what the map built, in the secret window's
        // entry `on_secret`.
        let calls = code
            .match_indices(".on_key(")
            .chain(code.match_indices(".on_pointer("));
        for (at, call) in calls {
            let func = fn_at(code, &src.blocks, at).unwrap_or_default();
            let argument = code[at + call.len()..].trim_start();
            // 2026-11-24 (S5-7 review): each map result goes with its own message arm, so a
            // release that moves or a press that releases is reported.
            let entry = SECRET_ARMS
                .iter()
                .find(|&&(entry, start, _)| entry == call && argument.starts_with(start));
            let arm = msg_arm_before(code, at);
            let shown = argument.chars().take(30).collect::<String>();
            match entry {
                _ if android_feed_call(name, &func, call, argument) => {}
                Some(&(_, _, expected)) if name == "yw-app/src/app.rs" && func == "on_secret" => {
                    mapped += 1;
                    if arm != expected {
                        findings.push(format!(
                            "{name}: `{call}` in the `Msg::{arm}` arm of fn {func} takes `{shown}`"
                        ));
                    }
                }
                _ => findings.push(format!("{name}: `{call}` in fn {func} takes `{shown}`")),
            }
        }
        secret_paint_findings(src, &mut findings);
        // The map's key fns are called nowhere else (their `use` aside).
        let bytes = code.as_bytes();
        let uses: Vec<(usize, usize)> = code
            .match_indices("use ")
            .filter(|&(at, _)| at == 0 || !is_ident(bytes[at - 1]))
            .map(|(at, _)| (at, code[at..].find(';').map_or(code.len(), |n| at + n)))
            .collect();
        for word in ["map_secret_key", "map_secret_char", "ime_key"] {
            for (at, _) in code.match_indices(word) {
                let whole = (at == 0 || !is_ident(bytes[at - 1]))
                    && bytes.get(at + word.len()).is_none_or(|&b| !is_ident(b));
                let in_use = uses.iter().any(|&(start, end)| (start..end).contains(&at));
                let func = fn_at(code, &src.blocks, at).unwrap_or_default();
                if whole && !in_use && !(name == "yw-app/src/app.rs" && func == "on_secret") {
                    findings.push(format!("{name}: `{word}` in fn {func}"));
                }
            }
        }
    }
    (findings, mapped)
}

/// spec/15 §11.4 S5-7 (2026-11-24; spec/04 §4.3): a secret window's keys and pointer messages
/// reach its form only as neutral events that the Windows map `ui::secret_input` built. The form
/// (`ui/secret.rs`) names no virtual-key code, modifier, Win32 message or pixel entry and has
/// one `on_key(SecretKey)` and one `on_pointer(SecretPointer)`; no production code but the form,
/// the map and the engine's `secret::input` names a `SecretKey`, `SecretPointer` or
/// `SecretTarget` variant; every production call of the two entries is in `App::on_secret` and
/// takes a map result (`map_secret_char`, `map_secret_key`, `ime_key()`, or the hit layout's
/// `down`/`up`/`moved`) in its own message's arm (`Char`, `KeyDown`, `ImeAttempt`, `MouseDown`,
/// `MouseUp`, `MouseMove`; 2026-11-24, S5-7 review), the hit layout they read is the one the
/// `Msg::Paint` arm's one `paint_form(&form.paint_view(), …)` stored in `*hits` (`view` before
/// the S5-8 review), and the map's key fns are called nowhere else. 2026-11-24 (S5-8): the form is yw-engine's
/// `secret/form.rs`; the Windows paint (`ui/secret.rs`) names no key or pointer entry either. Before S5-7 the form
/// compared the virtual-key codes itself (`on_key(vk, ctrl, shift, alt)`) and kept its own hit
/// rects. The test-only callers (the tour hooks, the headless secret host, the SW tests and the
/// differential test) are not production code.
#[test]
fn secret_keys_are_mapped_only_by_the_mapper() {
    let files = production_code();
    for file in [
        SECRET_FORM_FILE,
        SECRET_PAINT_FILE,
        SECRET_MAP_FILE,
        SECRET_EVENTS_FILE,
    ] {
        let _ = src_of(&files, file);
    }
    let (findings, mapped) = secret_key_findings(&files);
    assert!(findings.is_empty(), "{findings:#?}");
    // `WM_CHAR`, `WM_KEYDOWN`, the IME attempt, press, release, move.
    assert_eq!(
        mapped, 6,
        "the secret window's entry calls the form six times"
    );
    // 2026-11-25 (spec/15 §9.2 A2-7): the Android host feeds the form in `feed` only, once by key
    // and once by pointer, each with the step its map built.
    let android = src_of(&files, ANDROID_SECRET_HOST_FILE);
    let feed = fn_bodies(android, "feed");
    assert_eq!(feed.len(), 1, "one feed");
    let feed = normalized(feed[0]);
    for call in [
        "Step::Key(key) => form.on_key(key, now_ms),",
        "Step::Pointer(pointer) => form.on_pointer(pointer, now_ms).0,",
    ] {
        assert_eq!(feed.matches(call).count(), 1, "feed: {call}");
    }
    let _ = src_of(&files, ANDROID_SECRET_MAP_FILE);
}

/// [`secret_key_findings`] on made-up code: it can fail.
#[test]
fn secret_key_findings_on_made_up_code() {
    let src = |file: &str, text: &str| Src::new(file.to_owned(), code_only(text));
    let clean = [
        src(
            SECRET_FORM_FILE,
            "impl SecretForm { pub fn on_key(&mut self, key: SecretKey, now_ms: u64) -> \
             FormAction { match key { SecretKey::Other => FormAction::None } } pub fn \
             on_pointer(&mut self, pointer: SecretPointer, now_ms: u64) -> (FormAction, bool) { \
             todo() } }",
        ),
        src(
            "yw-app/src/app.rs",
            "use crate::ui::secret_input::{ime_key, map_secret_char, map_secret_key}; impl App { \
             fn on_secret(&mut self) { match msg { Msg::Paint => { *hits = \
             paint_form(&form.paint_view(), &mut dc); } Msg::Char(unit) => form.on_key(map_secret_char(*unit), now), Msg::KeyDown { vk, .. } \
             => form.on_key(map_secret_key(*vk, c, s, a), now), Msg::ImeAttempt => \
             form.on_key(ime_key(), now), Msg::MouseDown { x, y } => \
             form.on_pointer(hits.down(*x, *y), now), } } }",
        ),
    ];
    let (findings, mapped) = secret_key_findings(&clean);
    assert!(findings.is_empty(), "{findings:#?}");
    assert_eq!(mapped, 4);
    for (file, text, expected) in [
        (
            SECRET_FORM_FILE,
            "impl SecretForm { pub fn on_key(&mut self, vk: u16, now_ms: u64) -> FormAction { if \
             vk == 0xE5 { } } }",
            "names `vk`",
        ),
        (
            SECRET_FORM_FILE,
            "const VK_TAB: u16 = 9; fn f() { u16::from(b'V') }",
            "names `VK_TAB`",
        ),
        (
            SECRET_FORM_FILE,
            "fn f() { if code == 0x1B { } }",
            "key code 0x1b",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { form.on_key(SecretKey::Escape, now); } }",
            "names `SecretKey::`",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn other(&mut self) { form.on_key(map_secret_char(1), now); } }",
            "in fn other takes",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { form.on_pointer(pointer, now); } }",
            "`.on_pointer(` in fn on_secret takes `pointer",
        ),
        (
            "yw-engine/src/wallet/mod.rs",
            "impl Wallet { fn key(&self) { let k = map_secret_key(9, false, false, false); } }",
            "`map_secret_key` in fn key",
        ),
        // 2026-11-24 (S5-7 review): a map result in another message's arm, and a paint whose
        // hit layout is dropped or made outside the paint arm.
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { match msg { Msg::Paint => { *hits = \
             paint_form(&form.paint_view(), &mut dc); } Msg::MouseUp { x, y } => form.on_pointer(hits.moved(*x, *y), \
             now).0, } } }",
            "`.on_pointer(` in the `Msg::MouseUp` arm of fn on_secret takes `hits.moved(",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { match msg { Msg::Paint => { *hits = \
             paint_form(&form.paint_view(), &mut dc); } Msg::KeyDown { vk, .. } => form.on_key(map_secret_char(*vk), \
             now), } } }",
            "`.on_key(` in the `Msg::KeyDown` arm of fn on_secret takes `map_secret_char(",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { match msg { Msg::Paint => { let _ = \
             paint_form(&form.paint_view(), &mut dc); } } } }",
            "`paint_form(` in the `Msg::Paint` arm is not stored",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { match msg { Msg::Size => { *hits = \
             paint_form(&form.paint_view(), &mut dc); } } } }",
            "`paint_form(` in the `Msg::Size` arm is not stored",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { match msg { Msg::Close => {} } } }",
            "paints the form 0 times",
        ),
    ] {
        let (findings, _) = secret_key_findings(&[src(file, text)]);
        assert!(
            findings.iter().any(|finding| finding.contains(expected)),
            "{expected}: {findings:#?}"
        );
    }
}

/// 2026-11-24 (S5-8 review): the paint call of `App::on_secret` is found however rustfmt wraps
/// it, and one that draws from something other than the form's paint view is a finding.
#[test]
fn secret_paint_findings_see_a_wrapped_call() {
    let src = |text: &str| Src::new("yw-app/src/app.rs".to_owned(), code_only(text));
    let mut findings = Vec::new();
    secret_paint_findings(
        &src(
            "impl App { fn on_secret(&mut self) { match msg { Msg::Paint => { *hits = \
              paint_form(\n &form.paint_view(),\n &mut dc,\n now,\n ); } } } }",
        ),
        &mut findings,
    );
    assert!(findings.is_empty(), "{findings:#?}");
    secret_paint_findings(
        &src(
            "impl App { fn on_secret(&mut self) { match msg { Msg::Paint => { *hits = \
              paint_form(\n &other, &mut dc); } } } }",
        ),
        &mut findings,
    );
    assert_eq!(
        findings,
        ["yw-app/src/app.rs: fn on_secret's `paint_form(` does not take `&form.paint_view()`"]
    );
}

/// Every mention of the secret form's view maker `SecretForm::paint_view` in `files`, as
/// `file: fn <fn>` with the `Msg::` arm it stands in when that fn is `on_secret`, and every
/// `SecretView { … }` the code builds, as `file: SecretView built in fn <fn>` (2026-11-24, S5-8
/// review). It counts the identifier token, not a call shape, so a method call
/// (`form.paint_view()`), a path call (`SecretForm::paint_view(&form)`, `<SecretForm>::paint_view(`,
/// `Self::paint_view(self)`) and the fn named as a value (`.map(SecretForm::paint_view)`) are each
/// a site, as in [`the_only_consume_is_wallet_code`]. Before the review it found only the text
/// `.view()` (the fn was `view`, a name the approval flow's read model shares), so a path call
/// such as `SecretForm::view(&secret.form)` in `App::paste` passed it.
fn paint_view_sites(files: &[Src]) -> Vec<String> {
    let mut sites = Vec::new();
    for src in files {
        let code = src.code.as_str();
        let spans = fn_spans(code);
        let fn_of = |at: usize| {
            spans
                .iter()
                .filter(|span| span.start <= at && at <= span.end)
                .max_by_key(|span| span.start)
                .map_or_else(String::new, |span| span.name.clone())
        };
        for (at, token) in ident_tokens(code) {
            if token == "paint_view" {
                let func = fn_of(at);
                let arm = if func == "on_secret" {
                    format!(" in Msg::{}", msg_arm_before(code, at))
                } else {
                    String::new()
                };
                sites.push(format!("{}: fn {func}{arm}", src.file));
            } else if token == "SecretView"
                && code[at + token.len()..].trim_start().starts_with('{')
            {
                sites.push(format!(
                    "{}: SecretView built in fn {}",
                    src.file,
                    fn_of(at)
                ));
            }
        }
    }
    sites
}

/// spec/15 §11.4 S5-8 (2026-11-24; S5 plan critic C10; spec/04 §4.2, §4.8): the secret form's
/// contents leave it, in a shell, only for drawing and for the one Windows copy. Its read-only
/// paint view `SecretView` (and its `FieldView`) is named by no shell code but the Windows paint
/// (`ui/secret.rs`), and the form's view is made only in `App::on_secret`'s `Msg::Paint` arm
/// ([`PAINT_VIEW_SITES`]; 2026-11-24, S5-8 review: every mention of `paint_view`, any call form,
/// and the one `SecretView { … }`, [`paint_view_sites`]); the display secret's copy
/// `SecretForm::copy_units` is called only by the Windows shell's copy arm `App::copy_secret`
/// (which first checks `allowSecretCopy`, spec/04 §4.8). The view's and the field view's `Debug`
/// are redacted (`yw_engine::secret::form::tests::the_view_reads_what_the_form_holds`).
#[test]
fn the_secret_form_is_read_only_by_its_paint_and_copy() {
    let files = production_code();
    let sites = |word: &str| -> Vec<String> {
        files
            .iter()
            .flat_map(|src| {
                word_sites(&src.code, word)
                    .into_iter()
                    .map(move |site| format!("{}: {site}", src.file))
            })
            .collect()
    };
    assert_eq!(
        sites("copy_units"),
        [
            "yw-app/src/app.rs: fn copy_secret",
            "yw-engine/src/secret/form.rs: fn copy_units",
        ],
        "the display secret's copy: the form's own fn and the shell's copy arm"
    );
    for word in ["SecretView", "FieldView"] {
        let found = sites(word);
        assert!(!found.is_empty(), "{word} found");
        let outside: Vec<&String> = found
            .iter()
            .filter(|site| {
                !site.starts_with(&format!("{SECRET_FORM_FILE}: "))
                    && !site.starts_with(&format!("{SECRET_PAINT_FILE}: "))
            })
            .collect();
        assert!(
            outside.is_empty(),
            "{word} named outside the form and its paint: {outside:?}"
        );
    }
    assert_eq!(
        paint_view_sites(&files),
        PAINT_VIEW_SITES,
        "every mention of `paint_view` and every `SecretView {{ … }}` of production code"
    );
}

/// Every mention of `paint_view` in production code and the one `SecretView { … }` (2026-11-24,
/// S5-8 review; was `VIEW_CALLS`, the `.view()` calls, which also listed the approval flow's two
/// `flow.view()`): the paint arm of the secret window, the fn itself and the view it builds.
///
/// 2026-11-25 (spec/15 §9.1 A2-7): and the Android host's three reads (the active field of a key,
/// a fill's units, the window model), all in its one file.
const PAINT_VIEW_SITES: [&str; 6] = [
    "yw-android/src/secret_host.rs: fn take_key",
    "yw-android/src/secret_host.rs: fn fill",
    "yw-android/src/secret_host.rs: fn model",
    "yw-app/src/app.rs: fn on_secret in Msg::Paint",
    "yw-engine/src/secret/form.rs: fn paint_view",
    "yw-engine/src/secret/form.rs: SecretView built in fn paint_view",
];

/// [`paint_view_sites`] finds the view made in every call form and outside the paint arm, and a
/// second `SecretView` maker (2026-11-24, S5-8 review: the reviewer's probe
/// `SecretForm::view(&secret.form)` in `App::paste` passed the `.view()` scan).
#[test]
fn the_paint_view_check_finds_every_call_form() {
    let src = |file: &str, text: &str| Src::new(file.to_owned(), code_only(text));
    assert_eq!(
        paint_view_sites(&[
            src(
                "yw-app/src/app.rs",
                "impl App { fn on_secret(&mut self) { match msg { Msg::Paint => { *hits = \
                 paint_form(&form.paint_view(), &mut dc); } } } }",
            ),
            src(
                SECRET_FORM_FILE,
                "impl SecretForm { pub const fn paint_view(&self) -> SecretView<'_> { SecretView \
                 { form: self } } }",
            ),
        ]),
        PAINT_VIEW_SITES[3..],
        "the allowed sites"
    );
    for (file, text, expected) in [
        (
            "yw-app/src/app.rs",
            "impl App { fn paste(&mut self) { let _ = secret.form.paint_view().shown_text(); } }",
            "yw-app/src/app.rs: fn paste",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn paste(&mut self) { let _probe = \
             SecretForm::paint_view(&secret.form).shown_text().map(str::len); } }",
            "yw-app/src/app.rs: fn paste",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn paste(&mut self) { let _ = <SecretForm>::paint_view(&secret.form); } }",
            "yw-app/src/app.rs: fn paste",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn paste(&mut self) { let _ = self.secret.as_ref().map(|secret| \
             &secret.form).map(SecretForm::paint_view); } }",
            "yw-app/src/app.rs: fn paste",
        ),
        (
            SECRET_PAINT_FILE,
            "pub fn paint_form(form: &SecretForm) { let make = SecretForm::paint_view; let _ = \
             make(form); }",
            "yw-app/src/ui/secret.rs: fn paint_form",
        ),
        (
            "yw-app/src/app.rs",
            "impl App { fn on_secret(&mut self) { match msg { Msg::Size => { let _ = \
             form.paint_view(); } } } }",
            "yw-app/src/app.rs: fn on_secret in Msg::Size",
        ),
        (
            SECRET_FORM_FILE,
            "impl SecretForm { fn leak(&self) -> usize { Self::paint_view(self).details().len() \
             } }",
            "yw-engine/src/secret/form.rs: fn leak",
        ),
        (
            SECRET_FORM_FILE,
            "impl SecretForm { fn other(&self) -> SecretView<'_> { SecretView { form: self } } }",
            "yw-engine/src/secret/form.rs: SecretView built in fn other",
        ),
    ] {
        let found = paint_view_sites(&[src(file, text)]);
        assert!(
            found.iter().any(|site| site == expected),
            "{expected}: {found:#?}"
        );
    }
}

/// spec/04 §4.8 (2026-11-24, spec/15 §11.4 S5-9 review): every clear of a secret copy hands its
/// notice to the wallet. The lock's `SecretEffect::ClearClip { at_exit: false }` answers with
/// what `clear_secret_clip` returned (`App::drain` sends an applied effect's answer to `on_cmd`),
/// the main tick sends it and then drains, the start's clear of an earlier run's copy and a
/// secret copy that replaced a noticed one send theirs, and `clear_secret_clip` returns its note
/// on every path. Why a source check: a test build has no main window, so `clear_secret_clip`
/// ends before the clipboard is touched and no notice is made — the headless `s4_secret`
/// `clear-clip` lines pin the clears' order only (a probe whose lock arm dropped the answer
/// passed every lib test). What the wallet writes for each note is the engine test
/// `tests/shell_cmds.rs` `clip_notes_write_the_clip_notices`.
#[test]
fn clip_clear_notices_reach_the_wallet() {
    let files = production_code();
    let app = src_of(&files, "yw-app/src/app.rs");
    let one = |name: &str| {
        let bodies = fn_bodies(app, name);
        assert_eq!(bodies.len(), 1, "one {name}");
        normalized(bodies[0])
    };
    let apply = one("apply_secret_effect");
    assert!(
        apply.contains(
            "SecretEffect::ClearClip { at_exit } => { if at_exit { \
             self.clear_secret_clip_at_exit(); None } else { \
             self.clear_secret_clip(self.clock.now_ms()) } }"
        ),
        "the lock's clear answers with its notice: {apply}"
    );
    let tick = one("tick");
    assert!(
        tick.contains(
            "if let Some(note) = self.clear_secret_clip(now) { self.on_cmd(note); } self.drain();"
        ),
        "the main tick's clear sends its notice: {tick}"
    );
    let clear = one("clear_secret_clip");
    assert!(
        clear.ends_with("note.map(Cmd::SecretClip) }"),
        "clear_secret_clip returns its note: {clear}"
    );
    for note in [
        "then_some(ClipNote::NoticeEnds { cleared })",
        "notice.then_some(ClipNote::NotCleared)",
        "(!pending.retry.noticed).then_some(ClipNote::NotCleared)",
    ] {
        assert!(clear.contains(note), "clear_secret_clip: {note}");
    }
    assert!(
        one("clear_earlier_secret_clip")
            .contains("self.on_cmd(Cmd::SecretClip(ClipNote::EarlierRunCleared));"),
        "the start's clear sends its notice"
    );
    assert!(
        one("copy_secret")
            .contains("self.on_cmd(Cmd::SecretClip(ClipNote::NoticeEnds { cleared: false }));"),
        "a copy that replaced a noticed one ends its notice"
    );
    let mut callers: Vec<String> = files
        .iter()
        .flat_map(|src| {
            fn_blocks(src)
                .into_iter()
                .map(move |(name, body)| (src, name, body))
        })
        .filter(|(_, _, body)| app_calls(body).contains("clear_secret_clip"))
        .map(|(src, name, _)| format!("{}:{name}", src.file))
        .collect();
    callers.sort();
    assert_eq!(
        callers,
        [
            "yw-app/src/app.rs:apply_secret_effect",
            "yw-app/src/app.rs:tick"
        ]
    );
}

/// 2026-11-28 (A3-5b, spec/15 §18 49): the platform's `Wording` only picks words. Outside its two
/// files (`screen/facts.rs`, which declares it, and `wording.rs`, which swaps the texts), the
/// production code names the type only in a platform's flags constant (`wording: Wording::…`)
/// and its `use`, and reads the field only as the argument of a `wording::` call — so no screen,
/// form, gate or handler decides what it draws, offers or approves by the platform's words. In
/// `wording.rs` the type is matched only in `worded` and `items`.
#[test]
fn wording_only_picks_words() {
    let files = production_code();
    let mut bad = Vec::new();
    let mut reads = 0;
    let mut in_module = 0;
    for file in &files {
        let own = matches!(
            file.file.as_str(),
            "yw-engine/src/screen/facts.rs" | "yw-engine/src/wording.rs"
        );
        for (number, line) in file.code.lines().enumerate() {
            let at = format!("{}:{}", file.file, number + 1);
            let trimmed = line.trim_start();
            if file.file == "yw-engine/src/wording.rs" {
                in_module += line.matches("Wording::").count();
                continue;
            }
            if own {
                continue;
            }
            if has_word(line, "Wording")
                && !trimmed.starts_with("wording: Wording::")
                && !trimmed.starts_with("use ")
            {
                bad.push(format!("{at}: names Wording: {trimmed}"));
            }
            if line.contains(".wording") {
                reads += 1;
                if !line.contains("wording::") {
                    bad.push(format!(
                        "{at}: reads the words outside a wording:: call: {trimmed}"
                    ));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    // `Screen::worded_model` (2026-11-28 A3-5b review; before, `Wallet::screen`, which calls it),
    // the secret form's error, info, backup reset and intro.
    assert_eq!(reads, 5, "the field's reads");
    // `worded`'s two arms and `items`' test.
    assert_eq!(in_module, 3, "`Wording::` in wording.rs");
}

/// The Android approval window's input map (2026-11-28, spec/15 §8.6 A3-9).
const ANDROID_APPROVAL_MAP_FILE: &str = "yw-android/src/approval_input.rs";

/// The Android approval host, the one sender of what the map built (2026-11-28, spec/15 §8 A3-8).
const ANDROID_APPROVAL_HOST_FILE: &str = "yw-android/src/approval_host.rs";

/// What only the Android map may name in yw-android: the pointer events it builds, any
/// interaction event or approval signal path, and the approval input literal.
const ANDROID_MAPPED: [&str; 6] = [
    "PointerPressed",
    "PointerReleased",
    "PointerMoved",
    "InteractionEvent::",
    "ApprovalSignal::",
    "ApprovalInput {",
];

/// What no code of yw-android names, the map included (spec/15 §8.1: no key approves, so neither
/// the activation nor Space is ever built on Android).
const ANDROID_NEVER: [&str; 3] = ["ApproveActivated", "SpacePressed", "SpaceReleased"];

/// The approval types only the map names in yw-android, as bare words (2026-11-28 A3-9 review: a
/// renamed import or an alias, `ApprovalSignal as Sig` or `type Sig = ApprovalSignal`, then built
/// `Sig::Seen { .. }` with none of [`ANDROID_MAPPED`]); and no file, the map included, renames one
/// with `as`.
const ANDROID_MAPPED_TYPES: [&str; 3] = ["ApprovalInput", "ApprovalSignal", "InteractionEvent"];

/// Whether `word` occurs in `code` with no identifier character right before it.
fn names_from(code: &str, word: &str) -> bool {
    code.match_indices(word)
        .any(|(at, _)| at == 0 || !is_ident(code.as_bytes()[at - 1]))
}

/// What [`android_approval_input_is_built_only_by_the_mapper`] finds in `files` (production code
/// as [`production_code`] reads it), and how many yw-android files it read.
fn android_approval_findings(files: &[Src]) -> (Vec<String>, usize) {
    let mut findings = Vec::new();
    let mut read = 0_usize;
    for src in files {
        let name = src.file.as_str();
        if !name.starts_with("yw-android/src/") {
            continue;
        }
        read += 1;
        let code = src.code.as_str();
        for word in ANDROID_NEVER {
            if has_word(code, word) {
                findings.push(format!("{name}: names `{word}`"));
            }
        }
        // 2026-11-28 A3-8: the approval host sends what the map built in one place, its fn
        // `fact`; no other file or fn names `Cmd::Approval` (a call or the variant as a value; not
        // `Cmd::ApprovalOpened`). Before A3-8 nothing sent one (`Cmd::Approval(` was refused in
        // every file).
        let sends: Vec<String> = code
            .match_indices("Cmd::Approval")
            .filter(|&(at, word)| {
                code.as_bytes()
                    .get(at + word.len())
                    .is_none_or(|byte| !is_ident(*byte))
            })
            .map(|(at, _)| fn_at(code, &src.blocks, at).unwrap_or_default())
            .collect();
        let allowed: &[&str] = if name == ANDROID_APPROVAL_HOST_FILE {
            &["fact"]
        } else {
            &[]
        };
        if sends != allowed {
            findings.push(format!("{name}: sends `Cmd::Approval` in {sends:?}"));
        }
        for word in ANDROID_MAPPED_TYPES {
            if renames(code, word) > 0 {
                findings.push(format!("{name}: renames `{word}`"));
            }
        }
        if name != ANDROID_APPROVAL_MAP_FILE {
            for word in ANDROID_MAPPED {
                if names_from(code, word) {
                    findings.push(format!("{name}: names `{word}`"));
                }
            }
            for word in ANDROID_MAPPED_TYPES {
                if has_word(code, word) {
                    findings.push(format!("{name}: names `{word}`"));
                }
            }
            continue;
        }
        // The map: one `ApprovalInput {` literal, in its fn `input`; the approving press built
        // once, in its fn `down`; it names no wallet, command or effect (it builds, never sends).
        for (word, func) in [("ApprovalInput {", "input"), ("PointerPressed", "down")] {
            let at: Vec<String> = code
                .match_indices(word)
                .filter(|&(at, _)| at == 0 || !is_ident(code.as_bytes()[at - 1]))
                // A return type (`-> ApprovalInput {`) is no literal.
                .filter(|&(at, _)| !code[..at].trim_end().ends_with("->"))
                .map(|(at, _)| fn_at(code, &src.blocks, at).unwrap_or_default())
                .collect();
            if at != [func] {
                findings.push(format!("{name}: `{word}` in {at:?}, not once in fn {func}"));
            }
        }
        for word in ["Wallet", "Cmd", "Effect", "on_cmd", "on_approval_input"] {
            if has_word(code, word) {
                findings.push(format!("{name}: the map names `{word}`"));
            }
        }
    }
    (findings, read)
}

/// spec/15 §8.6 (2026-11-28 A3-9, the Android twin of S8 in `app_approval_input_tests.rs`, which
/// reads yw-app and yw-engine only and is a frozen file): in yw-android's production code only the
/// approval input map `approval_input.rs` names a pointer event, an `InteractionEvent::` or
/// `ApprovalSignal::` path or an `ApprovalInput {` literal; it has one such literal (fn `input`)
/// and builds `PointerPressed` once (fn `down`, after its press checks); no file of the crate,
/// the map included, names `ApproveActivated`, `SpacePressed` or `SpaceReleased`; only the approval
/// host's fn `fact` sends what the map built (`Cmd::Approval`, 2026-11-28 A3-8: before, no file
/// sent one), and the map names no wallet, `Cmd` or `Effect`. yw-android's own source check `no_approval_input_is_decoded` keeps
/// the wire free of an approval decoder. 2026-11-28 (A3-9 review): outside the map no file names
/// `ApprovalInput`, `ApprovalSignal` or `InteractionEvent` at all, and no file renames one with
/// `as` ([`ANDROID_MAPPED_TYPES`]; before, a renamed import or an alias in a folder file such as
/// `ui_host/` built `ToggleAck` or `Seen` unseen).
#[test]
fn android_approval_input_is_built_only_by_the_mapper() {
    let files = production_code();
    let _ = src_of(&files, ANDROID_APPROVAL_MAP_FILE);
    let _ = src_of(&files, ANDROID_APPROVAL_HOST_FILE);
    let (findings, read) = android_approval_findings(&files);
    assert!(findings.is_empty(), "{findings:#?}");
    assert!(read >= 20, "yw-android was read: {read}");
}

/// [`android_approval_findings`] on made-up code: it can fail.
#[test]
#[expect(clippy::too_many_lines, reason = "one made-up case per finding")]
fn android_approval_findings_on_made_up_code() {
    let src = |file: &str, text: &str| Src::new(file.to_owned(), code_only(text));
    let map = src(
        ANDROID_APPROVAL_MAP_FILE,
        "impl ApprovalTouch { const fn input(&self, foreground: bool, signal: ApprovalSignal) -> \
         ApprovalInput { ApprovalInput { shown: self.shown, foreground, signal } } fn down(&mut \
         self) { self.event(out, InteractionEvent::PointerPressed { inside: true }); } fn up(&mut \
         self) { self.event(out, InteractionEvent::PointerReleased { physical_down: false }); } }",
    );
    let other = |text: &str| src("yw-android/src/ui_host.rs", text);
    let (findings, read) = android_approval_findings(&[map, other("fn f() {}")]);
    assert!(findings.is_empty(), "{findings:#?}");
    assert_eq!(read, 2);
    let bad = [
        (
            other("fn f() { let e = InteractionEvent::OtherPress; }"),
            "names `InteractionEvent::`",
        ),
        (
            other("fn f() { let s = ApprovalSignal::Close; }"),
            "names `ApprovalSignal::`",
        ),
        (
            other("fn f() { ApprovalInput { shown, foreground, signal } }"),
            "names `ApprovalInput {`",
        ),
        (
            other("fn f() { wallet.on_cmd(Cmd::Approval(input)); }"),
            "sends `Cmd::Approval` in [\"f\"]",
        ),
        // 2026-11-28 A3-8: the variant as a value counts too, and in the host only fn `fact`.
        (
            other("fn f() { inputs.into_iter().map(Cmd::Approval); }"),
            "sends `Cmd::Approval` in [\"f\"]",
        ),
        (
            src(
                ANDROID_APPROVAL_HOST_FILE,
                "impl ApprovalHost { pub fn fact(&self) { x.map(Cmd::Approval); } fn draw(&self) \
                 { wallet.on_cmd(Cmd::Approval(i)); } }",
            ),
            "sends `Cmd::Approval` in [\"fact\", \"draw\"]",
        ),
        (
            src(
                ANDROID_APPROVAL_HOST_FILE,
                "impl ApprovalHost { pub fn fact(&self) {} }",
            ),
            "sends `Cmd::Approval` in []",
        ),
        // 2026-11-28 (A3-9 review): a renamed import in a folder file, and an alias.
        (
            src(
                "yw-android/src/ui_host/x.rs",
                "use yw_engine::approval::flow::{ApprovalInput as In, ApprovalSignal as Sig}; fn \
                 f() { In { shown, foreground: true, signal: Sig::ToggleAck } }",
            ),
            "renames `ApprovalInput`",
        ),
        (
            src(
                "yw-android/src/ui_host/x.rs",
                "use yw_engine::approval::flow::{ApprovalInput as In, ApprovalSignal as Sig};",
            ),
            "names `ApprovalSignal`",
        ),
        (
            other("type Sig = ApprovalSignal; fn f() { let s = Sig::Seen { view_rev, regions }; }"),
            "names `ApprovalSignal`",
        ),
        (
            other("fn f(input: ApprovalInput) {}"),
            "names `ApprovalInput`",
        ),
        (
            src(
                ANDROID_APPROVAL_MAP_FILE,
                "use yw_engine::approval::interaction::InteractionEvent as E; const fn input(&self) \
                 -> ApprovalInput { ApprovalInput { shown } } fn down(&self) { PointerPressed }",
            ),
            "renames `InteractionEvent`",
        ),
        (
            src(
                ANDROID_APPROVAL_MAP_FILE,
                "fn key(&self) { self.event(out, InteractionEvent::ApproveActivated { physical: \
                 true }); }",
            ),
            "names `ApproveActivated`",
        ),
        (
            src(
                ANDROID_APPROVAL_MAP_FILE,
                "const fn input(&self) -> ApprovalInput { ApprovalInput { shown } } fn tick(&self) \
                 { ApprovalInput { shown } } fn down(&self) { PointerPressed }",
            ),
            "not once in fn input",
        ),
        (
            src(
                ANDROID_APPROVAL_MAP_FILE,
                "const fn input(&self) -> ApprovalInput { ApprovalInput { shown } } fn key(&self) \
                 { PointerPressed }",
            ),
            "not once in fn down",
        ),
        (
            src(
                ANDROID_APPROVAL_MAP_FILE,
                "const fn input(&self) -> ApprovalInput { ApprovalInput { shown } } fn down(&self) \
                 { PointerPressed; wallet.on_cmd(x); }",
            ),
            "the map names `on_cmd`",
        ),
    ];
    for (file, expected) in bad {
        let (findings, _) = android_approval_findings(&[file]);
        assert!(
            findings.iter().any(|finding| finding.contains(expected)),
            "{expected}: {findings:#?}"
        );
    }
}
