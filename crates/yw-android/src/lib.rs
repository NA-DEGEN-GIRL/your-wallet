//! yw-android: the Rust half of the Android shell, `libyw.so` (spec/15 §3, D4, D40).
//!
//! With yw-win, the second and last crate allowed `unsafe` (D4; spec/15 §3.1): only in FFI modules whose
//! first line is `#![allow(unsafe_code)]`, one unsafe operation per block, each with a `// SAFETY:`
//! comment (spec/01 §5.1). Those modules are compiled for Android only. On every other target (the
//! Windows gate, spec/15 §13) the crate is its platform-neutral helpers and their unit tests:
//! [`jni_table`] (the hand-declared JNI function-table indices and the five registered methods) and
//! [`slot_plan`] (the locked-slot size and budget arithmetic), and since 2026-11-24 A2-3
//! [`interim`] (the fixed inputs `call` knows before the wire format of A2-6).
//!
//! 2026-11-24 A2-1 (spec/15 §17 A2): the skeleton. `JNI_OnLoad` calls `prctl(PR_SET_DUMPABLE, 0)`
//! first, installs the panic hook and registers the five methods of spec/15 §3.2 as stubs; `slot`
//! holds `LockedSlot` pages (`mmap` + `mlock` + `madvise(MADV_DONTDUMP)`, fail closed); the panic hook
//! wipes every live slot, writes the one `app.panic` line and `_exit`s (2026-11-24 A2-1 review: wipe
//! first; before, the line came first). `JNI_OnLoad` sets a loaded flag only after all five methods
//! are registered, and each method answers "nothing" without it. The engine, the wire format,
//! storage and the screens come in the later A2 steps.
//!
//! 2026-11-25 A2-4b (spec/15 §5.1–§5.3, §3.2): storage. Platform-neutral and tested on the gate:
//! [`io_request`] (the platform I/O requests `next`/`ioComplete` serve), [`device_key`] (the
//! Keystore device key as yw-core's `DeviceKey`, and the memory facts), [`sealed_files`] (the
//! `YWK2` envelope under yw-engine's `FileStorage`), [`storage`] (the key worker's platform and the
//! app store), [`kdf_gate`] (the memory check before Argon2) and [`log_file`] (the log file).
//! Android only: `android_files` (the std/`libc` `Files`), `purge` (`mallopt(M_PURGE)`), `shell`
//! (the broker, the data folder, the Argon2 wrapper) and, in a `-DeviceTest` debug build only,
//! `devtest` (the create → kill → reopen round trip).
//!
//! 2026-11-25 A2-5 (spec/15 §1.1, §3.3, §5.3, §8.2): [`device`] (the newest device facts from the
//! interim facts input and the build's test-build constant; the tier and band decisions are
//! yw-engine `protection`), Java's uncaught-exception end with its own log line
//! (`panic_hook::java_uncaught`), and in a `-DeviceTest` build the panic test's fault points
//! (`devtest::fault_points`).
//!
//! 2026-11-25 A2-7 (spec/15 §9.1–§9.2, §3.2, §18 42 N22·N23): the secret windows —
//! [`secret_host`] (the engine form's instance per window, the two-phase open with the display
//! host, the window model with fill handles, `secretFill`'s units), [`secret_keys`] (the app
//! keyboard's and the window buttons' map to the form's events) and [`secret_wire`] (the secret
//! windows' inputs and frames); `jni` gives `secretKey` and `secretFill` their bodies.
//!
//! 2026-11-25 A2-8 (spec/15 §5.3–§5.4, §17 A2): the wallet runs — `shell` starts the key worker
//! (its Argon2 calls behind the memory check and `M_PURGE`) and the RPC worker with no transport,
//! [`ui_host`] drains their events and composes the locks (manual, idle, screen off, background),
//! [`away`] keeps the time away for the background lock, and on Android the clock is
//! `CLOCK_BOOTTIME` (`boottime`, the clock of `elapsedRealtime`).
//!
//! 2026-11-26 A3-2 (spec/15 §12, §3.2): the network — [`http_io`] (the HTTPS transport over the
//! broker's HTTP lane, with the deadline and the cancel in Rust) and the HTTP lane of
//! [`io_request`]; `shell` gives the RPC worker that transport. Java's `HttpWorker` runs the
//! requests on `HttpsURLConnection`.
//!
//! 2026-11-27 A3-3b (spec/15 §3.2): the local time — [`tz`] (the offset table Java pushes, no
//! text, and the local wall time from it); [`ui_host`] keeps it in its facts.
//!
//! 2026-11-28 A3-9 (spec/15 §8.1, §8.2, §8.4, §8.6): [`approval_input`], the one builder of the
//! approval window's inputs (touch, key, focus, lifecycle, tick, scroll, AI and close facts
//! against Rust's own hit map; the approval host that feeds it comes in A3-8).
//!
//! 2026-11-28 A3-8 (spec/15 §8, §3.2): [`approval_host`], the approval window's shell half (the
//! two-phase open, the layout in Rust from Java's measured widths, the model and bar frames, the
//! map's revisions, the one place that sends the input map's outputs to the wallet) and
//! [`approval_wire`] (its facts and frames); `clock::uptime_ms` is the handling time.
//!
//! 2026-12-03 A3-13f (spec/15 §8.2, §18 93): [`presentation`], whether an approval or secret window
//! is shown whole (API 35+ trusted-presentation listener; a covered window counts as obscured).
//!
//! 2026-12-04 A5-4 (spec/15 §6): [`bio`], fingerprint unlock's platform (`bio.ywb` sealed, the
//! Keystore key `yw.bio.v1` and the prompt through the broker's prompt lane, the boot facts).
//!
//! 2026-12-08 A6-1 (spec/15 §10, §3.2): the `YubiKey` — [`card_io`] (the engine's card source and
//! the management cipher over the broker's card lane) and [`ccid`] (USB CCID messages, checked
//! whole). Java's NFC and USB transports come in A6-3; until then the shell keeps `NoReaders`.
//! (2026-12-08 A6-3: they came — Java `CardWorker` over `CardLane`, `NfcReader`, `UsbCcid` — and
//! the shell's key worker has `AndroidCards` with the USB transport (NFC off until A6-4's switch);
//! `card_loopback` is the `-DeviceTest` build's mock card behind Java's loopback ports.)
//!
//! 2026-12-11 A7-1 (spec/15 §12, spec/13 §4): the `WalletConnect` relay — [`ws_io`] (the relay
//! socket over the broker's socket lane, yw-engine's RFC 6455 framing over Java's TLS bytes, and
//! the `WcPlatform` with the Verify client and Java's P-256 check), handed to the wallet by the
//! shell.
//!
//! 2026-12-11 A7-3 (spec/15 §12.2): [`pairing`], the `WalletConnect` pairing inputs' shell half
//! (the main screen's paste, a link another app or the in-app browser handed to Java, each the
//! answer of a hand-over id, never `call`'s JSON); they only prefill.
//!
//! 2026-12-11 A7-4b (spec/04 §2.20, spec/15 §18 124): [`reset_move`], the wallet reset's moves (the
//! data folder renamed whole, the kept names put back, a reset a kill interrupted finished at the
//! next start).
//!
//! 2026-12-12 A7-5 (spec/06 §9, spec/15 §12, §18 57): [`llm_io`], the AI explanation's transport
//! (`Services::llm`: [`http_io`] for an `https://` endpoint, none for a loopback one), handed to
//! the wallet by the shell with `Services::loopback_ai` off.

pub mod approval_host;
pub mod approval_input;
pub mod approval_wire;
pub mod away;
pub mod bio;
pub mod capture;
pub mod card_io;
#[cfg(any(test, yw_device_test))]
pub mod card_loopback;
pub mod ccid;
pub mod clip;
pub mod clock;
pub mod cred;
pub mod device;
pub mod device_key;
pub mod doc_host;
pub mod http_io;
pub mod interim;
pub mod io_request;
pub mod jni_table;
pub mod kdf_gate;
pub mod key_check;
pub mod llm_io;
pub mod log_file;
pub mod pairing;
pub mod presentation;
pub mod qr_scan;
pub mod reset_move;
pub mod sealed_files;
pub mod secret_host;
pub mod secret_keys;
pub mod secret_wire;
pub mod slot_plan;
pub mod storage;
pub mod tz;
pub mod ui_host;
pub mod ws_io;

#[cfg(target_os = "android")]
mod android_files;
#[cfg(target_os = "android")]
mod boottime;
#[cfg(all(target_os = "android", yw_device_test))]
mod devtest;
#[cfg(target_os = "android")]
mod jni;
#[cfg(target_os = "android")]
mod panic_hook;
#[cfg(target_os = "android")]
mod purge;
#[cfg(target_os = "android")]
mod shell;
#[cfg(target_os = "android")]
pub mod slot;

#[cfg(test)]
mod source_checks;
