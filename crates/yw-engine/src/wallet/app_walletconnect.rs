//! `WalletConnect` on the UI thread (spec/13 §6–§8): the worker's lifetime, the session list and
//! its persistence in meta, the pairing inputs (pasted URI, clipboard screenshot, image file),
//! and the hooks that show a session's self-claimed origin in the connect and approval windows
//! (`WalletConnect: {url} (사이트가 주장한 주소 — 확인되지 않음)`) with the Verify warnings.

use std::sync::Arc;

use crate::form::{ClipInput, ImageInput};
use yw_core::approval::{ApprovalDraft, ApprovalOrigin};
use yw_core::policy::{BrowserOrigin, ProviderError};

use crate::browser::{SiteRequest, VaultView};
use crate::cmd::Row;
use crate::cmd::{WcNote, WcPress};
use crate::effect::{Effect, WcAsk};
use crate::form::EditField;
use crate::logging::{self, Field};
use crate::wallet::Wallet;
use crate::walletconnect::engine::ProposalView;
use crate::walletconnect::pairing::{HeldLink, PairFail, PairFrom, text as pairing_text};
use crate::walletconnect::store::WcStore;
use crate::walletconnect::worker::{
    ProposalEnd, RelayStatus, SessionView, WcCommand, WcEvent, WcHandle,
};
use crate::walletconnect::{Metadata, VerifyStatus, is_session_origin};
use yw_core::secret::Zeroizing;

/// The panel texts of the UI side (spec/13 §6; English spec/14).
pub mod text {
    yw_core::texts! {
        PROPOSAL_ARRIVED = "연결 요청이 도착했습니다 — 연결 창을 확인하세요."
            / "A connection request arrived — check the connection window.";
        REFUSED_WHILE_LOCKED(1) = "지갑이 잠겨 있는 동안 WalletConnect 요청 {0}개를 거절했습니다(잠금 해제 창은 열지 않습니다). 필요하면 dApp에서 다시 요청하세요."
            / "Refused {0} WalletConnect requests while the wallet was locked (no unlock window is opened). Request again from the dApp if needed.";
        END_CONNECTED = "연결을 승인했습니다. 아래 WalletConnect 세션 카드에서 확인하세요."
            / "Connection approved. See the WalletConnect session card below.";
        END_TOO_LATE = "연결 요청이 그 사이 만료되어 연결하지 않았습니다. dApp에서 다시 연결하세요."
            / "The connection request expired in the meantime, so nothing was connected. Connect again from the dApp.";
        // 2026-12-13 A7-14 (spec/13 §3.3).
        END_NOT_SENT = "시스템 난수를 얻지 못해 dApp에 보낼 연결 메시지를 암호화할 수 없어 연결하지 않았습니다. dApp에서 다시 연결하세요."
            / "The system random source failed, so the connection messages for the dApp could not be encrypted and nothing was connected. Connect again from the dApp.";
        END_LOCKED = "지갑이 잠겨 있어 연결 요청을 거절했습니다(잠금 해제 창은 열지 않습니다). 잠금을 해제한 뒤 dApp에서 다시 연결하세요."
            / "The connection request was refused because the wallet is locked (no unlock window is opened). Unlock, then connect again from the dApp.";
        END_REJECTED = "연결 요청을 거절했습니다." / "Connection request rejected.";
        END_EXPIRED = "연결 창의 시간이 지나 연결하지 않았습니다. dApp에서 다시 연결하세요."
            / "The connection window timed out, so nothing was connected. Connect again from the dApp.";
        END_NO_EVM = "지갑에 EVM 계정이 없어 연결할 수 없습니다. EVM 개인키를 가져온 뒤 dApp에서 다시 연결하세요."
            / "The wallet has no EVM account, so it cannot connect. Import an EVM private key, then connect again from the dApp.";
        END_PASSPHRASE = "확인되지 않은 BIP39 추가 암호(passphrase)로 연 지갑이라 연결할 수 없습니다. 잠근 뒤 올바른 추가 암호로 다시 여세요."
            / "The wallet was opened with an unverified passphrase, so it cannot connect. Lock it and open it again with the correct passphrase.";
        END_TOO_MANY_SITES = "연결된 사이트가 이미 256개라 연결하지 않았습니다. 연결된 사이트에서 하나를 해제한 뒤 dApp에서 다시 연결하세요."
            / "256 sites are already connected, so nothing was connected. Disconnect one in Connected sites, then connect again from the dApp.";
        END_FAILED(1) = "연결 요청을 처리하지 못했습니다 (코드 {0}). dApp에서 다시 연결하세요."
            / "The connection request could not be handled (code {0}). Connect again from the dApp.";
        PAIR_NO_PROJECT = "먼저 Reown Project ID를 저장하세요. dashboard.reown.com에서 무료 프로젝트를 만들면 ID를 받을 수 있습니다."
            / "Save a Reown Project ID first. You get one by creating a free project at dashboard.reown.com.";
        PAIR_LOCKED = "지갑 잠금을 해제한 뒤 연결하세요." / "Unlock the wallet, then connect.";
        QR_NOT_WC = "QR을 읽었지만 WalletConnect 연결 주소(wc:)가 아닙니다."
            / "The QR code was read, but it is not a WalletConnect link (wc:).";
        QR_NOT_FOUND = "이미지에서 QR 코드를 찾지 못했습니다. QR 전체가 보이게 캡처했는지 확인하세요."
            / "No QR code was found in the image. Check that the capture shows the whole QR code.";
        CLIPBOARD_FORMAT = "클립보드 이미지 형식을 읽을 수 없습니다."
            / "The clipboard image format cannot be read.";
        CLIPBOARD_NO_IMAGE = "클립보드에 이미지가 없습니다. Win+Shift+S로 QR 부분을 캡처한 뒤 다시 누르세요."
            / "There is no image on the clipboard. Capture the QR code with Win+Shift+S, then press again.";
        CLIPBOARD_OPEN = "클립보드를 열 수 없습니다. 잠시 후 다시 시도하세요."
            / "Cannot open the clipboard. Try again in a moment.";
        FILE_EMPTY = "이미지 파일 경로를 입력하세요." / "Enter the image file path.";
        FILE_KIND = "PNG·JPEG·BMP·GIF 이미지 파일만 읽을 수 있습니다 (64 MB 이하)."
            / "Only PNG, JPEG, BMP and GIF image files can be read (64 MB or less).";
        FILE_OPEN = "이미지 파일을 열 수 없습니다 (PNG·JPEG·BMP·GIF)."
            / "Cannot open the image file (PNG, JPEG, BMP, GIF).";
        PROJECT_FORMAT = "Project ID는 32자리 16진수입니다(dashboard.reown.com 프로젝트의 Project ID)."
            / "The Project ID is 32 hex digits (the Project ID of your dashboard.reown.com project).";
        PROJECT_CLEARED = "Project ID를 지웠습니다. WalletConnect가 꺼집니다."
            / "Project ID removed. WalletConnect turns off.";
        PROJECT_SAVED = "Project ID를 저장했습니다." / "Project ID saved.";
        CLIPBOARD_LINK = "클립보드의 연결 주소(wc:)로 연결합니다."
            / "Connecting with the link (wc:) on the clipboard.";
    }
}

/// The starts of a `WalletConnect` pairing link: `wc:`, or the whole link percent-encoded
/// (`wc%3A…`, which the URI parser also takes); ASCII case ignored.
const PAIRING_LINK_STARTS: [&str; 2] = ["wc:", "wc%3a"];

/// Whether `text` starts like a pairing link (leading whitespace ignored).
#[must_use]
pub fn looks_like_pairing_link(text: &str) -> bool {
    let text = text.trim_start();
    PAIRING_LINK_STARTS.iter().any(|prefix| {
        text.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// [`looks_like_pairing_link`] on UTF-16 clipboard units (leading whitespace already skipped),
/// without copying any of them out of the wiped buffer.
#[must_use]
pub fn units_look_like_pairing_link(units: &[u16]) -> bool {
    PAIRING_LINK_STARTS.iter().any(|prefix| {
        units.len() >= prefix.len()
            && units.iter().zip(prefix.bytes()).all(|(unit, byte)| {
                u8::try_from(*unit).is_ok_and(|unit| unit.to_ascii_lowercase() == byte)
            })
    })
}

/// Largest clipboard bitmap read (bytes; a 4K screenshot is ≈ 33 MB).
pub const MAX_CLIPBOARD_IMAGE: usize = 80 * 1_048_576;

/// The UI-side state.
#[derive(Debug, Default)]
pub struct WcUi {
    /// The worker (started at the first unlock with a project id).
    pub handle: Option<WcHandle>,
    /// Relay state.
    pub status: RelayStatus,
    /// Sessions (worker snapshot).
    pub sessions: Vec<SessionView>,
    /// Proposals waiting for their connect window.
    pub proposals: Vec<ProposalView>,
    /// The last panel message.
    pub notice: Option<String>,
    /// The URI edit text.
    pub uri_text: String,
    /// The image path edit text.
    pub file_text: String,
    /// The project id edit text (`None`: the saved value).
    pub project_text: Option<String>,
    /// `Project ID 바꾸기 ▸` is open (a saved id is otherwise one read-only line).
    pub project_open: bool,
    /// `다른 방법 (이미지 파일) ▸` is open.
    pub file_open: bool,
    /// The topic behind each `연결 해제` row button as last drawn.
    pub rows: std::cell::RefCell<Vec<[u8; 32]>>,
    /// The relay lifetime last sent to the worker (2026-12-11 A7-2, spec/15 §12.1; Android only,
    /// `WcPlatform::front_only`); `None`: none sent to this worker yet.
    pub lifetime: Option<crate::walletconnect::worker::Lifetime>,
    /// The short foreground service was started and not yet ended (2026-12-11 A7-2;
    /// `Effect::WcService`).
    pub sending: bool,
    /// The holds sent to the worker (2026-12-11 A7-2, `WcCommand::Hold`'s `seq`): a
    /// `WcEvent::Sending` that took an older one never ends the service.
    pub hold_seq: u64,
    /// The pairing link an Android input handed in, waiting for `연결` (2026-12-11 A7-3,
    /// spec/15 §12.2): it only prefills; wiped by a lock, a pair, `지우기` and the reset, and
    /// never drawn (its line shows its length and source only).
    pub held: Option<crate::walletconnect::pairing::HeldLink>,
    /// While `연결` waits before it takes the held link (2026-12-11 A7-3 review, spec/15 §12.2):
    /// the wallet clock's ms from which the main timer turns it on (`Wallet::wc_arm_tick`),
    /// `pairing::PAIR_ARM_MS` after each change of [`Self::held`] and each front of the main
    /// screen; `None` once on. The panel draws `연결` off and its press does nothing meanwhile.
    pub held_wait: Option<u64>,
    /// The other-app link switch as the shell read it last (2026-12-11 A7-3; `None`: not read
    /// yet, or no such switch).
    pub links: Option<bool>,
}

impl Wallet {
    /// The peer and Verify state of a session or pending proposal origin.
    pub(crate) fn wc_peer_of(&self, origin: &BrowserOrigin) -> Option<(Metadata, VerifyStatus)> {
        if !is_session_origin(origin) {
            return None;
        }
        let topic = crate::walletconnect::topic_of_origin(origin)?;
        self.wc
            .sessions
            .iter()
            .find(|s| s.topic == topic)
            .map(|s| (s.peer.clone(), s.verify))
            .or_else(|| {
                self.wc
                    .proposals
                    .iter()
                    .find(|p| p.session_topic == topic)
                    .map(|p| (p.peer.clone(), p.verify))
            })
    }

    /// The approval origin of a site request: for a `WalletConnect` session its claimed origin
    /// (so SIWE domain checks compare against what the dApp claims and the window says so), the
    /// site origin otherwise.
    pub(crate) fn site_approval_origin(&self, site: &SiteRequest) -> ApprovalOrigin {
        let claimed = self
            .wc_peer_of(&site.origin)
            .and_then(|(peer, _)| crate::walletconnect::claimed_origin(&peer.url));
        ApprovalOrigin::Site(claimed.unwrap_or_else(|| site.origin.clone()))
    }

    /// What an app notice calls the dApp of `origin`: a `WalletConnect` session's synthetic
    /// `….walletconnect.invalid` origin means nothing to the user (and looks like phishing), so
    /// its claimed origin label, or `WalletConnect dApp` once the session is gone (spec/13 §7);
    /// any other origin as it is.
    pub(crate) fn origin_display(&self, origin: &BrowserOrigin) -> String {
        if !is_session_origin(origin) {
            return origin.as_str().to_owned();
        }
        self.wc_peer_of(origin).map_or_else(
            || "WalletConnect dApp".to_owned(),
            |(peer, _)| crate::walletconnect::origin_label(self.approval_lang(), &peer),
        )
    }

    /// The origin text of a site request for logs-free display and the AI explanation input.
    pub(crate) fn site_origin_text(&self, site: &SiteRequest) -> String {
        self.wc_peer_of(&site.origin).map_or_else(
            || site.origin.as_str().to_owned(),
            |(peer, _)| crate::walletconnect::origin_label(self.approval_lang(), &peer),
        )
    }

    /// A draft about to be shown: a `WalletConnect` request gets the `WalletConnect: …` origin
    /// text and its Verify warning (C01–C04; mismatch and scam are high risk). The warning always
    /// gets a slot: at [`yw_core::approval::MAX_DISPLAY_WARNINGS`] the least severe one gives
    /// way. Returns `false` when the draft could not be decorated — the caller must not show it
    /// (fail closed: the bare claimed origin is never shown as if it were the site).
    #[must_use]
    pub(crate) fn wc_decorate_draft(
        &self,
        origin: Option<&BrowserOrigin>,
        draft: &mut ApprovalDraft,
    ) -> bool {
        let Some(origin) = origin else {
            return true;
        };
        if !is_session_origin(origin) {
            return true;
        }
        let Some((peer, verify)) = self.wc_peer_of(origin) else {
            // A session origin without its session (ended meanwhile): nothing to label it with.
            return false;
        };
        crate::walletconnect::decorate(draft, &peer, verify)
    }

    /// What the connect window of a `WalletConnect` proposal shows instead of the synthetic
    /// origin: the origin label, the chains to approve and the Verify warning.
    pub(crate) fn wc_connect_patch(&self, origin: &BrowserOrigin) -> Option<ConnectPatch> {
        let topic = crate::walletconnect::topic_of_origin(origin)?;
        let proposal = self
            .wc
            .proposals
            .iter()
            .find(|p| p.session_topic == topic)?;
        let chains: Vec<String> = proposal
            .chains
            .iter()
            .map(|id| {
                self.settings
                    .evm_chain_name_in(self.settings.language, *id)
                    .map_or_else(
                        || format!("eip155:{id}"),
                        |name| format!("{name} (eip155:{id})"),
                    )
            })
            .collect();
        Some(ConnectPatch {
            proposal: proposal.clone(),
            chains: chains.join(", "),
        })
    }
}

/// Largest QR image file read (bytes). 2026-11-20 (S4 P5): the shell checks it at the press
/// (`ui::cmd_table`'s `image_file_acceptable`, moved from here).
pub const MAX_IMAGE_FILE: u64 = 64 * 1_048_576;

/// Whether `head` starts like a PNG, JPEG, BMP or GIF file.
#[must_use]
pub fn image_magic_ok(head: &[u8]) -> bool {
    head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(&[0xFF, 0xD8, 0xFF])
        || head.starts_with(b"BM")
        || head.starts_with(b"GIF87a")
        || head.starts_with(b"GIF89a")
}

/// See [`Wallet::wc_connect_patch`].
#[derive(Clone, Debug)]
pub struct ConnectPatch {
    proposal: ProposalView,
    chains: String,
}

impl ConnectPatch {
    /// Rewrites a connect view.
    pub fn apply(&self, view: &mut crate::approval::view::ApprovalView) {
        use crate::approval::view::{Block, Tone};
        use crate::walletconnect::text as wc_text;
        let lang = view.lang;
        let proposal = &self.proposal;
        // The origin line and title carry wallet-normalized text only; the self-claimed name
        // gets its own labelled field, and the Verify state only the badge and warning below.
        let label = crate::walletconnect::origin_label(lang, &proposal.peer);
        view.header = vec![(
            crate::approval::text::CONNECT_ORIGIN.get(lang).to_owned(),
            label.clone(),
        )];
        if let Some(Block::Title(title)) = view.blocks.first_mut() {
            title.clone_from(&label);
        }
        let (text, tone) = match proposal.verify {
            // What the Verify server reported, not a proof (a dApp outside a browser can obtain
            // it, spec/13 §7): a mild caution, never the plain "confirmed" tone.
            VerifyStatus::Valid => (wc_text::CONNECT_VALID, Tone::Warn),
            VerifyStatus::Unknown => (wc_text::CONNECT_UNKNOWN, Tone::Warn),
            VerifyStatus::Invalid => (wc_text::CONNECT_INVALID, Tone::Danger),
            VerifyStatus::Scam => (wc_text::CONNECT_SCAM, Tone::Danger),
        };
        let text = text.get(lang).to_owned();
        let at = view.blocks.len().min(1);
        view.blocks.insert(at, Block::Warning { text, tone });
        view.blocks.insert(
            at + 1,
            Block::Field {
                label: wc_text::SITE_NAME.get(lang).to_owned(),
                value: proposal.peer.display_name(lang),
                mono: false,
            },
        );
        for block in &mut view.blocks {
            if let Block::Field { label, value, .. } = block
                && label == crate::approval::text::CONNECT_NETWORK.get(lang)
            {
                wc_text::NETWORKS.get(lang).clone_into(label);
                value.clone_from(&self.chains);
            }
        }
        if !proposal.unsupported_methods.is_empty() {
            view.blocks.push(Block::Muted(
                wc_text::UNSUPPORTED.fill(lang, [&proposal.unsupported_methods.join(", ")]),
            ));
        }
        if proposal.dropped_names > 0 {
            // Only a count: the names themselves are dApp text the wallet does not know.
            view.blocks.push(Block::Muted(
                wc_text::DROPPED.fill(lang, [&proposal.dropped_names.to_string()]),
            ));
        }
        view.badges
            .push(format!("Verify {}", proposal.verify.label(lang)));
    }
}

impl Wallet {
    // ----- worker lifetime -------------------------------------------------------------

    /// 2026-11-22 (S4d E0c): `pub(crate)` for its App-building tests, children of `app::tests`
    /// since then (before, of this module).
    pub(crate) fn wc_start(&mut self) {
        if self.wc.handle.is_some() {
            return;
        }
        let (Some(browser), Some(events)) = (self.browser.as_ref(), self.events.as_ref()) else {
            return;
        };
        // 2026-11-20 (S4 P2): the platform parts come from the injected `Services` (Windows:
        // `WinWcPlatform`, the same connector, Verify client, P-256 check and `"windows"` user
        // agent word as before, asked for in the same order); none → no worker.
        let Some(platform) = self.services.walletconnect.as_ref() else {
            return;
        };
        let http = platform.verify_http();
        self.wc.handle = crate::walletconnect::worker::start(
            Arc::clone(&browser.core),
            Arc::clone(events) as Arc<dyn crate::walletconnect::worker::WcSink>,
            platform.connector(),
            http,
            platform.p256(),
            // The relay user agent's platform word (S3 D2; the same `…/windows` as before).
            self.services.ua_platform,
        );
        if self.wc.handle.is_none() {
            logging::warn("walletconnect", "worker.start_failed", &[]);
        }
        // 2026-12-11 (A7-2, spec/15 §12.1): a new worker hears the lifetime first, before its
        // project id and sessions (Android only).
        self.wc.lifetime = None;
        self.wc_lifetime_sync();
    }

    /// The relay's lifetime follows the app (2026-12-11 A7-2, spec/15 §12.1): Android's
    /// (`WcPlatform::front_only`) only. Windows keeps spec/13 §8. 2026-12-11 (A7-3, spec/15 §12.2):
    /// and so do the phone's pairing inputs (Windows never has them).
    pub(crate) fn wc_front_only(&self) -> bool {
        self.services
            .walletconnect
            .as_ref()
            .is_some_and(|platform| platform.front_only())
    }

    /// Tells the worker the app's relay lifetime when it changed (2026-12-11 A7-2, spec/15
    /// §12.1; Android only): in front (`Cmd::MainHidden(false)`, the app-level front of §5.4)
    /// and unlocked, in the background, or locked (any vault state but `Unlocked`; during the
    /// lock's first half the dispatcher already reads locked). Sent after the change on this
    /// thread, so a lock's 4100 answers reach the worker before the lock itself.
    pub(crate) fn wc_lifetime_sync(&mut self) {
        use crate::walletconnect::worker::Lifetime;
        if !self.wc_front_only() || self.wc.handle.is_none() {
            return;
        }
        let lifetime = if self.vault_view() != VaultView::Unlocked {
            Lifetime::Locked
        } else if self.main_hidden() {
            Lifetime::Away
        } else {
            Lifetime::Front
        };
        if self.wc.lifetime != Some(lifetime) {
            self.wc.lifetime = Some(lifetime);
            self.wc_send(WcCommand::Lifetime(lifetime));
        }
    }

    /// The approval of a `WalletConnect` session request was consumed (2026-12-11 A7-2, spec/15
    /// §12.1; Android only): the worker holds its answer for the background, and the short
    /// foreground service starts now, while the app is in front (the person just pressed).
    pub(crate) fn wc_hold(&mut self, site: &crate::browser::SiteRequest) {
        if !self.wc_front_only()
            || self.wc.handle.is_none()
            || !crate::walletconnect::is_session_origin(&site.origin)
        {
            return;
        }
        self.wc.hold_seq = self.wc.hold_seq.wrapping_add(1);
        self.wc_send(WcCommand::Hold {
            request: site.reply.correlation.request_id.0,
            seq: self.wc.hold_seq,
        });
        if !self.wc.sending {
            self.wc.sending = true;
            logging::info("walletconnect", "service.start", &[]);
            self.emit(crate::effect::Effect::WcService { on: true });
        }
    }

    /// Ends the short foreground service when it runs (2026-12-11 A7-2): the worker holds no
    /// answer any more, or the wallet locks or stops.
    pub(crate) fn wc_service_end(&mut self) {
        if self.wc.sending {
            self.wc.sending = false;
            logging::info("walletconnect", "service.end", &[]);
            self.emit(crate::effect::Effect::WcService { on: false });
        }
    }

    /// Whether the short foreground service was started and not yet ended (2026-12-11 A7-2; the
    /// Android shell's resync says it again).
    #[must_use]
    pub const fn wc_sending(&self) -> bool {
        self.wc.sending
    }

    fn wc_send(&self, command: WcCommand) {
        if let Some(handle) = self.wc.handle.as_ref() {
            let _ = handle.send(command);
        }
    }

    /// The dispatcher's grants were just written (any change): the worker brings every session
    /// in line with its grant (spec/13 §5.3) — sent after the change on this thread, so the
    /// worker reads the new grants, and after a connect window's answer, so a just-approved
    /// session already has its grant.
    pub(crate) fn wc_grants_changed(&self) {
        self.wc_send(WcCommand::SyncGrants);
    }

    /// The meta state, with a relay client key created (and saved) when a project id is set.
    fn wc_store(&mut self) -> Option<WcStore> {
        let meta = self.meta.as_mut()?;
        let mut store = WcStore::from_value(meta.chain_sites.walletconnect.as_ref());
        if store.client_seed.is_none() && !self.settings.walletconnect_project.is_empty() {
            // 2026-12-13 (A7-13, RNG review F-02): a checked draw (before, the raw `fill_random`).
            let seed = yw_core::entropy::random_secret::<32>().ok()?;
            store.client_seed = Some(seed);
            meta.chain_sites.walletconnect = Some(store.to_value());
            self.save_meta();
        }
        Some(store)
    }

    /// After every unlock with meta: start the worker (project id set), configure it and hand it
    /// the stored sessions (the worker keeps its live state on later unlocks).
    pub(crate) fn wc_after_unlock(&mut self) {
        if self.vault_view() != VaultView::Unlocked
            || (self.settings.walletconnect_project.is_empty() && self.wc.handle.is_none())
        {
            return;
        }
        self.wc_start();
        // 2026-12-11 (A7-2, spec/15 §12.1): unlocked again, in front (Android only).
        self.wc_lifetime_sync();
        let Some(store) = self.wc_store() else {
            return;
        };
        let project = Some(self.settings.walletconnect_project.clone()).filter(|p| !p.is_empty());
        self.wc_send(WcCommand::Configure(project.map(Zeroizing::new)));
        self.wc_send(WcCommand::Load(Box::new(store)));
    }

    /// Shutdown: stop the worker (it closes the relay connection).
    pub(crate) fn wc_shutdown(&mut self) {
        // 2026-12-11 (A7-2): no service outlives the worker (Android only; a no-op on Windows).
        self.wc_service_end();
        self.wc.lifetime = None;
        if let Some(mut handle) = self.wc.handle.take() {
            let _ = handle.send(WcCommand::Shutdown);
            if let Some(thread) = handle.thread.take() {
                let deadline = self.clock.now_ms().saturating_add(1_000);
                while !thread.is_finished() && self.clock.now_ms() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                if thread.is_finished() {
                    let _ = thread.join();
                }
            }
        }
    }

    /// A worker event.
    pub(crate) fn on_wc_event(&mut self, event: WcEvent) {
        match event {
            // 2026-12-11 (A7-2, spec/15 §12.1): no answer held any more ends the short
            // foreground service — unless a later hold was sent that the worker had not taken
            // yet; the worker never starts one (only a consume does, in front). Nothing on the
            // screen changes.
            WcEvent::Sending { on, seq } => {
                if !on && seq == self.wc.hold_seq {
                    self.wc_service_end();
                }
                return;
            }
            WcEvent::Status(status) => self.wc.status = status,
            WcEvent::Notice(notice) => {
                self.wc.notice = Some(notice.text(self.settings.language));
            }
            WcEvent::Proposal(view) => {
                self.wc
                    .proposals
                    .retain(|p| p.session_topic != view.session_topic);
                if self.wc.proposals.len() >= crate::walletconnect::engine::MAX_PROPOSALS {
                    self.wc.proposals.remove(0);
                }
                self.wc.proposals.push(*view);
                self.wc.notice = Some(
                    text::PROPOSAL_ARRIVED
                        .get(self.settings.language)
                        .to_owned(),
                );
            }
            WcEvent::ProposalDone(topic, end) => {
                self.wc.proposals.retain(|p| p.session_topic != topic);
                // "연결 요청이 도착했습니다" never outlives its window (or a refusal that opened
                // none): the panel says how it ended.
                self.wc.notice = Some(self.wc_proposal_end_text(&end));
            }
            WcEvent::RefusedWhileLocked(count) => {
                let text =
                    text::REFUSED_WHILE_LOCKED.fill(self.settings.language, [&count.to_string()]);
                if !self.banners.iter().any(|banner| banner.text == text) {
                    self.notice(text, crate::screen::Tone::Info);
                }
            }
            WcEvent::Sessions(views, store) => {
                if !self.wc_store_is_current(&store) {
                    // A snapshot of another wallet's worker state (sent before a reset): never
                    // shown, never copied into this wallet's meta.
                    logging::info("walletconnect", "sessions.stale", &[]);
                    return;
                }
                self.wc.sessions = views;
                self.wc_persist(&store);
                self.wc_prune_grants();
            }
            WcEvent::Ended(origin) => {
                self.wc.sessions.retain(|s| s.origin != origin);
                self.disconnect_site(&origin);
                logging::info("walletconnect", "session.ended", &[]);
            }
        }
        self.refresh();
    }

    /// The panel line after a proposal's connect request ended (wallet text only).
    fn wc_proposal_end_text(&self, end: &ProposalEnd) -> String {
        let lang = self.settings.language;
        let fixed = match end {
            // 2026-12-11 (A7-3, spec/15 §12.2): on the phone the dApp is another app; the wallet
            // never opens it (`redirect.native` is not read) and says to go back to it.
            ProposalEnd::Connected if self.wc_front_only() => pairing_text::CONNECTED_GO_BACK,
            ProposalEnd::Connected => text::END_CONNECTED,
            ProposalEnd::TooLate => text::END_TOO_LATE,
            ProposalEnd::NotSent => text::END_NOT_SENT,
            ProposalEnd::Locked => text::END_LOCKED,
            ProposalEnd::Refused(ProviderError::UserRejected) => text::END_REJECTED,
            ProposalEnd::Refused(ProviderError::Expired | ProviderError::TimedOut) => {
                text::END_EXPIRED
            }
            ProposalEnd::Refused(ProviderError::NoEvmAccount) => text::END_NO_EVM,
            ProposalEnd::Refused(ProviderError::PassphraseUnverified) => text::END_PASSPHRASE,
            ProposalEnd::Refused(ProviderError::Unauthorized)
                if self.browser_grants().len() >= yw_core::policy::MAX_GRANTS =>
            {
                text::END_TOO_MANY_SITES
            }
            ProposalEnd::Refused(error) => {
                return text::END_FAILED.fill(lang, [&error.code().to_string()]);
            }
        };
        fixed.get(lang).to_owned()
    }

    /// Whether a worker snapshot belongs to the loaded wallet: its relay key is the one in this
    /// meta (created at unlock before the worker's `Load`). Without meta nothing is current.
    fn wc_store_is_current(&self, store: &WcStore) -> bool {
        self.meta.as_ref().is_some_and(|meta| {
            WcStore::from_value(meta.chain_sites.walletconnect.as_ref()).client_seed
                == store.client_seed
        })
    }

    fn wc_persist(&mut self, store: &WcStore) {
        if self.vault_view() != VaultView::Unlocked {
            return;
        }
        let value = store.to_value();
        if let Some(meta) = self.meta.as_mut()
            && meta.chain_sites.walletconnect.as_ref() != Some(&value)
        {
            meta.chain_sites.walletconnect = Some(value);
            self.save_meta();
        }
    }

    /// Grants of `WalletConnect` origins without a live session or pending proposal go (a session
    /// deleted or expired while locked).
    fn wc_prune_grants(&mut self) {
        if self.vault_view() != VaultView::Unlocked {
            return;
        }
        let stale: Vec<BrowserOrigin> = self
            .browser_grants()
            .into_iter()
            .map(|grant| grant.origin)
            .filter(|origin| {
                crate::walletconnect::topic_of_origin(origin).is_some_and(|topic| {
                    !self.wc.sessions.iter().any(|s| s.topic == topic)
                        && !self.wc.proposals.iter().any(|p| p.session_topic == topic)
                })
            })
            .collect();
        for origin in stale {
            self.disconnect_site(&origin);
        }
    }

    // ----- panel actions ---------------------------------------------------------------

    /// Pairs with a pasted or decoded URI.
    ///
    /// 2026-11-21 (S4 F15, spec/13 §6): the trimmed copy sent to the worker is wiped on drop
    /// (`WcCommand::Pair(Zeroizing<String>)`, reserved once at full size). Before, a plain
    /// `String` (`text.trim().to_owned()`). `parse_pairing_uri` below (and again in the worker)
    /// still makes plain copies of the query values, the `symKey` hex included (F15 review;
    /// spec/13 §6, spec/15 §18 item 17). 2026-11-21 (S4 F17, spec/15 §18 item 17): no longer:
    /// its percent-decoded keys and values and its whole-link decode of a `wc%3A` link are
    /// wiped on drop, in this check and in the worker's `pair` alike (yw-core
    /// `walletconnect/uri.rs`).
    pub(crate) fn wc_pair(&mut self, text: &str) {
        if self.settings.walletconnect_project.is_empty() {
            self.wc_notice(text::PAIR_NO_PROJECT);
            return;
        }
        if self.vault_view() != VaultView::Unlocked {
            self.wc_notice(text::PAIR_LOCKED);
            return;
        }
        if let Err(error) = yw_core::walletconnect::parse_pairing_uri(text) {
            self.wc.notice = Some(error.message(self.settings.language).to_owned());
            return;
        }
        self.wc_after_unlock();
        let trimmed = text.trim();
        let mut link = yw_core::secret::Zeroizing::new(String::with_capacity(trimmed.len()));
        link.push_str(trimmed);
        self.wc_send(WcCommand::Pair(link));
        self.wc.uri_text.clear();
        logging::info("walletconnect", "pair", &[]);
    }

    fn wc_notice(&mut self, text: yw_core::lang::Text) {
        self.wc.notice = Some(text.get(self.settings.language).to_owned());
    }

    /// Decodes a QR from BGRA pixels and pairs with it.
    fn wc_pair_pixels(&mut self, width: usize, height: usize, pixels: &[u8], source: &'static str) {
        match crate::walletconnect::qr_decode::decode_bgra_text(width, height, pixels) {
            Some(text) if looks_like_pairing_link(&text) => {
                logging::info(
                    "walletconnect",
                    "qr.decoded",
                    &[("source", Field::Word(source))],
                );
                self.wc_pair(&text);
            }
            Some(_) => self.wc_notice(text::QR_NOT_WC),
            None => self.wc_notice(text::QR_NOT_FOUND),
        }
    }

    /// `클립보드 이미지에서 QR 읽기` (Win+Shift+S places a bitmap on the clipboard).
    /// 2026-11-18 (S3 D1): `clip` is what the shell read from the clipboard with the press
    /// (`ui::cmd_table::capture`); before, this read `CF_DIB` itself. Same notices, same order.
    /// 2026-11-20 (S4 P5): the `CF_DIB` bytes and the BGRA pixels made from them are wiped on
    /// drop (the pixels also when `dib_to_bgra` refuses a `CF_DIB` partway, since the P5 review:
    /// it builds them in a wiped buffer; before, this wrapped them only on success). The
    /// decoder's grayscale copy and the decoded link text are not wiped yet (spec/13 §6).
    /// 2026-11-21 (S4 F15): they are now: `qr_decode::Gray`'s luma, `decode_bgra_text`'s text
    /// and `wc_pair`'s trimmed copy are wiped on drop; the decoder's inner buffers stay plain,
    /// and so (F15 review, older than F15) do yw-core `parse_pairing_uri`'s copies: a plain
    /// `String` per percent-decoded query value, the `symKey` hex included, made twice per pair
    /// (`wc_pair`'s check and the worker's `pair`), and the whole link when it starts `wc%3A`
    /// (spec/13 §6, spec/15 §18 item 17). 2026-11-21 (S4 F17): those parsing copies are wiped
    /// on drop too; the decoder's inner buffers stay plain.
    pub(crate) fn wc_clipboard_qr(&mut self, clip: ClipInput) {
        match clip {
            ClipInput::WinDib(dib) => match crate::walletconnect::qr_decode::dib_to_bgra(&dib) {
                Some((width, height, pixels)) => {
                    self.wc_pair_pixels(width, height, &pixels, "clipboard");
                }
                None => self.wc_notice(text::CLIPBOARD_FORMAT),
            },
            ClipInput::NoImage => self.wc_notice(text::CLIPBOARD_NO_IMAGE),
            ClipInput::OpenFailed => self.wc_notice(text::CLIPBOARD_OPEN),
            // No main window: nothing was read (as before). A link is only read for
            // `클립보드에서 연결`, which pairs with it before coming here.
            ClipInput::NoWindow | ClipInput::Link(_) => {}
        }
    }

    /// `이미지 파일에서 QR 읽기` (PNG, JPEG, BMP, GIF; the path field accepts a quoted path from
    /// Explorer's `경로로 복사`).
    /// 2026-11-20 (S4 P5): `image` is what the shell read and decoded with the press
    /// (`ui::cmd_table::capture`: the empty-path check, then only the four formats of a
    /// screenshot's size handed to GDI+, no EMF/WMF/TIFF/ICO codecs on untrusted files); before,
    /// this opened and decoded `wc.file_text` itself. Same notices, same order; the pixels are
    /// wiped on drop.
    pub(crate) fn wc_file_qr(&mut self, image: ImageInput) {
        match image {
            ImageInput::NoPath => self.wc_notice(text::FILE_EMPTY),
            ImageInput::Refused => self.wc_notice(text::FILE_KIND),
            ImageInput::Unreadable => self.wc_notice(text::FILE_OPEN),
            ImageInput::Pixels {
                width,
                height,
                pixels,
            } => self.wc_pair_pixels(width, height, &pixels, "file"),
        }
    }

    /// Saves the project id (32 hex; empty clears it).
    pub(crate) fn wc_save_project(&mut self) {
        let text = self
            .wc
            .project_text
            .clone()
            .unwrap_or_else(|| self.settings.walletconnect_project.clone())
            .trim()
            .to_ascii_lowercase();
        if !text.is_empty() && !crate::settings::valid_project_id(&text) {
            self.wc_notice(text::PROJECT_FORMAT);
            return;
        }
        let mut settings = self.settings.clone();
        settings.walletconnect_project.clone_from(&text);
        self.save_settings(settings, "walletconnect");
        self.wc.project_text = None;
        self.wc.project_open = false;
        self.wc_notice(if text.is_empty() {
            text::PROJECT_CLEARED
        } else {
            text::PROJECT_SAVED
        });
        if self.wc.handle.is_some() || !text.is_empty() {
            self.wc_after_unlock();
            if text.is_empty() {
                self.wc_send(WcCommand::Configure(None));
            }
        }
    }

    /// Disconnects one session (its grant and waiting requests go; the worker sends
    /// `wc_sessionDelete` when it sees the grant gone).
    pub(crate) fn wc_disconnect(&mut self, topic: [u8; 32]) {
        if let Some(origin) = crate::walletconnect::session_origin(&topic) {
            self.disconnect_site(&origin);
        }
        self.wc_send(WcCommand::Disconnect(topic));
    }

    /// `클립보드에서 연결` (2026-11-08): a copied `wc:` link (also a wholly percent-encoded
    /// `wc%3A…` one) pairs at once; otherwise a copied image goes to the QR reader. The clipboard
    /// is read only on this press, never written, and its text is not logged (only the source
    /// word, as `qr.decoded`). Only a pairing link leaves the wiped buffer as a `String`: other
    /// clipboard text (it may be a copied secret) is never copied out of it.
    /// 2026-11-18 (S3 D1): the shell reads the clipboard with the press and hands over `clip`
    /// (`ui::cmd_table::capture`: the text first, its start checked on the UTF-16 units, else
    /// the bitmap); before, this read it. The link is a `Zeroizing` string now.
    pub(crate) fn wc_clipboard_connect(&mut self, clip: ClipInput) {
        match clip {
            ClipInput::Link(text) => {
                logging::info(
                    "walletconnect",
                    "clipboard.link",
                    &[("source", Field::Word("text"))],
                );
                self.wc_notice(text::CLIPBOARD_LINK);
                self.wc_pair(text.trim());
            }
            image => self.wc_clipboard_qr(image),
        }
    }

    /// `모든 WalletConnect 세션 끊기`.
    pub(crate) fn wc_disconnect_all(&mut self) {
        let topics: Vec<[u8; 32]> = self.wc.sessions.iter().map(|s| s.topic).collect();
        for topic in topics {
            self.wc_disconnect(topic);
        }
    }
}

// 2026-11-23 (spec/15 §11.4 S4d E0b): moved here unchanged from `ui::screens_walletconnect` (wallet code
// in a render file): the panel's handlers.

impl Wallet {
    /// Presses of the panel (2026-11-18, S3 C2: a `WcPress`, the edits' text from the form
    /// state; before, the control id and reads of the edits here).
    pub(crate) fn on_wc(&mut self, press: WcPress) {
        match press {
            // 2026-12-11 (A7-3, spec/15 §12.2): on Android the link an input handed in, taken
            // by this press (the person's own); Windows has none held and reads its edit.
            // 2026-12-11 (A7-3 review): only once armed (`PAIR_ARM_MS` after the link changed or
            // the screen came to the front); before, at once.
            WcPress::Pair if self.wc.held.is_some() && self.wc.held_wait.is_some() => {
                logging::info("walletconnect", "pair.unarmed", &[]);
            }
            WcPress::Pair if self.wc.held.is_some() => {
                if let Some(held) = self.wc.held.take() {
                    logging::info(
                        "walletconnect",
                        "pair.held",
                        &[("from", Field::Word(held.from.word()))],
                    );
                    self.wc_pair(&held.link);
                    // A refused pair (no Project ID, locked, a bad link) keeps nothing: the
                    // notice says why, and the person gets the link again.
                }
            }
            WcPress::Pair => {
                // 2026-11-20 (S4 P5, critique B-12(c)): a wiped string (the link holds the
                // pairing `symKey`); before, a plain `String` from `form_text`.
                let text = self
                    .form_text_wiping(EditField::WcUri)
                    .unwrap_or_else(|| Zeroizing::new(self.wc.uri_text.clone()));
                self.wc_pair(&text);
            }
            // 2026-11-18 (S3 D1): what the shell read from the clipboard with the press; a
            // press without it (none captured) reads nothing, as without a main window.
            WcPress::ClipboardQr => {
                if let Some(clip) = self.input.take_clip() {
                    self.wc_clipboard_qr(clip);
                }
            }
            WcPress::ClipboardConnect => {
                if let Some(clip) = self.input.take_clip() {
                    self.wc_clipboard_connect(clip);
                }
            }
            WcPress::FileToggle => self.wc.file_open = !self.wc.file_open,
            WcPress::FileQr => {
                if let Some(text) = self.form_text(EditField::WcFile) {
                    self.wc.file_text = text;
                }
                // 2026-11-20 (S4 P5): the image file the shell read and decoded with the press
                // (from the same path); before, `wc_file_qr` opened `wc.file_text` itself. A
                // press without it (none captured) reads nothing.
                if let Some(image) = self.input.take_image() {
                    self.wc_file_qr(image);
                }
            }
            WcPress::ProjectSave => {
                if let Some(text) = self.form_text(EditField::WcProject) {
                    self.wc.project_text = Some(text);
                }
                self.wc_save_project();
            }
            WcPress::DisconnectAll => {
                // Every session at once: confirmed first, like `모든 사이트 연결 해제`.
                if !self.wc.sessions.is_empty() {
                    self.set_screen(crate::wallet::Screen::Confirm(
                        crate::wallet::Confirm::WcDisconnectAll,
                    ));
                }
                return;
            }
            WcPress::ProjectToggle => {
                let open = self.wc.project_open || self.wc.project_text.is_some();
                self.wc.project_open = !open;
                self.wc.project_text = None;
            }
            WcPress::ReownCopy => {
                // Only the address string: no browser is started (2026-11-10).
                // A setup step: its instruction stays a band (not the mark at the button).
                // 2026-11-20 (S4 P6): the band rides in the copy's mark and is set when the
                // result arrives (`Wallet::copy_done`; the layout follows at the end of this press);
                // before, this read the result right after the copy (`copied.take()`).
                self.copy_with_band(
                    "https://dashboard.reown.com",
                    crate::cmd::CopyBand::ReownAddress,
                );
            }
            WcPress::Disconnect(Row(offset)) => {
                let topic = self.wc.rows.borrow().get(usize::from(offset)).copied();
                if let Some(topic) = topic {
                    self.wc_disconnect(topic);
                }
            }
            // 2026-12-11 (A7-3, spec/15 §12.2): the Android pairing inputs; each only asks the
            // shell, whose answer (`Cmd::Wc`) only prefills.
            WcPress::Paste
            | WcPress::Scan
            | WcPress::Type
            | WcPress::LinksOn
            | WcPress::LinksOff
                if !self.wc_front_only() => {}
            WcPress::Paste => self.emit(Effect::WcAsk(WcAsk::Paste)),
            WcPress::Scan => self.emit(Effect::WcAsk(WcAsk::Scan)),
            WcPress::Type => self.emit(Effect::WcAsk(WcAsk::Type)),
            WcPress::Forget => {
                if self.wc.held.take().is_some() {
                    self.wc_notice(pairing_text::FORGOTTEN);
                }
            }
            WcPress::LinksOn => self.emit(Effect::WcAsk(WcAsk::Links(true))),
            WcPress::LinksOff => self.emit(Effect::WcAsk(WcAsk::Links(false))),
        }
        self.refresh();
    }

    /// `Cmd::Wc` (2026-12-11 A7-3, spec/15 §12.2): an Android pairing input's result. Nothing
    /// on a platform without them.
    pub(crate) fn on_wc_note(&mut self, note: WcNote) {
        if !self.wc_front_only() {
            return;
        }
        match note {
            WcNote::Prefill { from, link } => self.wc_prefill(from, link),
            WcNote::Failed { from, why } => {
                logging::info(
                    "walletconnect",
                    "input.none",
                    &[
                        ("from", Field::Word(from.word())),
                        ("why", Field::Word(why.word())),
                    ],
                );
                self.wc_notice(match (from, why) {
                    (PairFrom::Paste, PairFail::Empty) => pairing_text::PASTE_EMPTY,
                    (PairFrom::Paste, PairFail::NotLink) => pairing_text::PASTE_NOT_LINK,
                    (_, PairFail::NotLink | PairFail::Empty) => pairing_text::NOT_LINK,
                    (_, PairFail::TooLong) => pairing_text::TOO_LONG,
                    (_, PairFail::CameraDenied) => pairing_text::CAMERA_DENIED,
                    (_, PairFail::NoCamera) => pairing_text::NO_CAMERA,
                    (_, PairFail::NotFound) => pairing_text::SCAN_NOT_FOUND,
                    (PairFrom::Camera, PairFail::Refused) => pairing_text::SCAN_FAILED,
                    (_, PairFail::Refused) => pairing_text::REFUSED,
                });
            }
            WcNote::Links(on) => self.wc.links = Some(on),
        }
        self.refresh();
    }

    /// A link an Android input handed in (spec/15 §12.2): checked as a pairing link, then held
    /// for `연결` — it never pairs here. A link from another app or a page says so (②, ③).
    /// Unlocked, S13 shows it at once; locked, it waits for the unlock (the next lock wipes it).
    ///
    /// 2026-12-11 (A7-3 review): a link from another app or a page never replaces a held one
    /// (the person presses `지우기` first; the person's own paste, typing or scan still does),
    /// every new held link turns `연결` off for `PAIR_ARM_MS`, and another app's or a page's link
    /// moves the screen to S13 only from S10 or S13 with no secret or approval window open (a
    /// form or a flow is left as it is; the notice waits on S13). Before, any newer link
    /// replaced the held one, `연결` was on at once and every link moved an unlocked wallet to
    /// S13.
    fn wc_prefill(&mut self, from: PairFrom, link: Zeroizing<String>) {
        let outside = matches!(from, PairFrom::OtherApp | PairFrom::Browser);
        // 2026-12-15: a late local hand-over cannot recreate a link after lock.
        if !outside && self.vault_view() != VaultView::Unlocked {
            // 2026-12-15: previously a local link could disappear silently after paste.
            logging::info(
                "walletconnect",
                "input.not_unlocked",
                &[("from", Field::Word(from.word()))],
            );
            if from == PairFrom::Paste {
                let lang = self.settings.language;
                self.wc.notice = Some(format!(
                    "{} {}",
                    pairing_text::NEEDS_UNLOCK.get(lang),
                    pairing_text::PASTE_CLEARED.get(lang)
                ));
            } else {
                self.wc_notice(pairing_text::NEEDS_UNLOCK);
            }
            return;
        }
        if outside && self.wc.held.is_some() {
            logging::info(
                "walletconnect",
                "input.kept_held",
                &[("from", Field::Word(from.word()))],
            );
            self.wc.notice = Some(
                pairing_text::HELD_KEPT
                    .get(self.settings.language)
                    .to_owned(),
            );
            return;
        }
        if let Err(error) = yw_core::walletconnect::parse_pairing_uri(&link) {
            logging::info(
                "walletconnect",
                "input.refused",
                &[("from", Field::Word(from.word()))],
            );
            self.wc.notice = Some(error.message(self.settings.language).to_owned());
            return;
        }
        logging::info(
            "walletconnect",
            "input.held",
            &[("from", Field::Word(from.word()))],
        );
        self.wc.held = Some(HeldLink { link, from });
        self.wc_disarm();
        let notice = match from {
            PairFrom::OtherApp => pairing_text::RECEIVED_OTHER_APP,
            PairFrom::Browser => pairing_text::RECEIVED_BROWSER,
            PairFrom::Paste | PairFrom::Typed | PairFrom::Camera => pairing_text::RECEIVED,
        };
        let notice = if from == PairFrom::Paste {
            format!(
                "{} {}",
                notice.get(self.settings.language),
                pairing_text::PASTE_CLEARED.get(self.settings.language)
            )
        } else {
            notice.get(self.settings.language).to_owned()
        };
        self.wc.notice = Some(notice);
        let resting = !outside
            || (matches!(self.screen, crate::wallet::Screen::Main)
                && !self.secret_open()
                && self.evm.approval.is_none()
                && self.evm.queue.shown().is_none());
        if self.vault_view() == VaultView::Unlocked
            && resting
            && !matches!(self.screen, crate::wallet::Screen::Sites)
        {
            self.set_screen(crate::wallet::Screen::Sites);
        } else if self.vault_view() == VaultView::Unlocked
            && matches!(self.screen, crate::wallet::Screen::Sites)
            && !self.secret_open()
            && self.evm.approval.is_none()
            && self.evm.queue.shown().is_none()
        {
            // S13 can already be scrolled through many sites when a link
            // arrives. Show the panel without focusing its pairing button.
            self.emit(Effect::ScrollTop);
        }
    }

    /// Turns `연결` off for `PAIR_ARM_MS` (2026-12-11 A7-3 review, spec/15 §12.2): a new held
    /// link, or the main screen back in front with one held.
    fn wc_disarm(&mut self) {
        self.wc.held_wait = Some(
            self.clock
                .now_ms()
                .saturating_add(crate::walletconnect::pairing::PAIR_ARM_MS),
        );
    }

    /// The main screen came to the front (`Cmd::MainHidden(false)`; 2026-12-11 A7-3 review):
    /// a held link waits `PAIR_ARM_MS` again, so a tap that brought or followed the wallet up
    /// never pairs. Nothing without a held link (always on Windows).
    pub(crate) fn wc_front_again(&mut self) {
        if self.wc.held.is_some() {
            let armed = self.wc.held_wait.is_none();
            self.wc_disarm();
            if armed {
                self.refresh();
            }
        }
    }

    /// The main timer's arm of `연결` (2026-12-11 A7-3 review): on once `PAIR_ARM_MS` passed
    /// with a link held. Nothing without one (always on Windows).
    pub(crate) fn wc_arm_tick(&mut self, now: u64) {
        if self.wc.held.is_some() && self.wc.held_wait.is_some_and(|from| now >= from) {
            self.wc.held_wait = None;
            self.refresh();
        }
    }

    /// Edit changes of the panel: `text` is the field's text now (2026-11-18, S3 C2: from
    /// `Cmd::Edit`; before, a read of the edit by id); `false` when `field` is not one of them.
    pub(crate) fn on_wc_edit(&mut self, field: EditField, text: &str) -> bool {
        match field {
            EditField::WcUri => text.clone_into(&mut self.wc.uri_text),
            EditField::WcFile => text.clone_into(&mut self.wc.file_text),
            EditField::WcProject => self.wc.project_text = Some(text.to_owned()),
            _ => return false,
        }
        true
    }
}
