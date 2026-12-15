//! The localhost toggle lasts one process on Android (2026-12-06 A4-8b, spec/15 §18 106 (9),
//! spec/05 §4.6): with `Services::session_localhost` the wallet starts with the toggle off
//! whatever `settings.json` says, turning it off ends the grants of every `http` (loopback) site
//! while an `https` site keeps its grant, and a loopback grant met at an unlock while the toggle
//! is off ends too — in each of the three families, EVM, Solana and Bitcoin (2026-12-06 A4-8b
//! review: before, only EVM grants were set up here). Without the service (Windows) nothing of
//! this happens. No worker, no file, no network.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::browser::{Harness, NOW_UNIX};
use yw_core::btc::{BtcNetwork, BtcPubKey, ScriptType};
use yw_core::evm::address::parse_address;
use yw_core::evm::chain::SEPOLIA;
use yw_core::lang::Lang;
use yw_core::policy::{
    BrowserOrigin, BtcGrant, BtcGrantAddress, BtcPurpose, ConnectedSite, SolGrant,
};
use yw_core::vault::FileKind;
use yw_engine::apikeys::ApiKeys;
use yw_engine::app_store::{AppStore, SealedRead};
use yw_engine::browser::VaultView;
use yw_engine::browser::read::ReadContext;
use yw_engine::cmd::{Cmd, CorePress, Press};
use yw_engine::form::PressInput;
use yw_engine::meta::Meta;
use yw_engine::services::Services;
use yw_engine::settings::Settings;
use yw_engine::wallet::app_browser::{BrowserUi, GrantWrite, SiteRows};
use yw_engine::wallet::{AppMode, Wallet};

const A0: &str = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
const LOOPBACK: &str = "http://localhost:5173";
const HTTPS: &str = "https://app.example";
/// Public test vectors (BIP-84's first address and the generator point's key).
const P2WPKH: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const BTC_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

struct NoFiles;

impl AppStore for NoFiles {
    fn write_settings(&self, _json: &[u8]) -> bool {
        true
    }

    fn read_sealed_keys(&self) -> SealedRead {
        SealedRead::NotFound
    }

    fn write_sealed_keys(&self, _plain: &[u8]) -> bool {
        true
    }

    fn vault_file_info(&self) -> Option<(u64, u64)> {
        None
    }

    fn prev_exists(&self, _kind: FileKind) -> bool {
        false
    }

    fn reset_candidates(&self, _include_settings: bool) -> Vec<String> {
        Vec::new()
    }
}

struct Clock;

impl yw_platform::clock::Clock for Clock {
    fn now_ms(&self) -> u64 {
        1_000_000
    }

    fn now_unix_ms(&self) -> u64 {
        NOW_UNIX + 1_000_000
    }

    fn sleep_ms(&self, _ms: u64) {}
}

#[expect(clippy::unwrap_used, reason = "test setup: fixed origin")]
fn sol_grant(origin: &str) -> SolGrant {
    SolGrant {
        origin: BrowserOrigin::parse(origin).unwrap(),
        public: [7; 32],
        granted_at_unix_ms: NOW_UNIX,
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "test setup: fixed origin, address and key"
)]
fn btc_grant(origin: &str) -> BtcGrant {
    BtcGrant::new(
        BrowserOrigin::parse(origin).unwrap(),
        BtcNetwork::Mainnet,
        vec![BtcGrantAddress {
            purpose: BtcPurpose::Payment,
            address: P2WPKH.to_owned(),
            pubkey: BtcPubKey::Compressed(yw_core::hex::decode_array::<33>(BTC_KEY).unwrap()),
            script_type: ScriptType::P2wpkh,
        }],
        NOW_UNIX,
    )
    .unwrap()
}

/// An unlocked wallet on a dispatcher that holds a loopback and an https grant in each family
/// (EVM, Solana, Bitcoin); the file's toggle is on.
#[expect(clippy::unwrap_used, reason = "test setup: fixed origins and address")]
fn wallet(session: bool) -> (Harness, Wallet) {
    let file = Settings {
        allow_localhost_dapps: true,
        ..Settings::default()
    };
    let h = Harness::with(VaultView::Unlocked, &file);
    let account = parse_address(A0).unwrap();
    for origin in [LOOPBACK, HTTPS] {
        h.core.upsert_grant(
            ConnectedSite::new(
                BrowserOrigin::parse(origin).unwrap(),
                vec![account],
                SEPOLIA,
                NOW_UNIX,
            )
            .unwrap(),
        );
        assert!(h.core.upsert_sol_grant(sol_grant(origin)));
        assert!(h.core.upsert_btc_grant(btc_grant(origin)));
    }
    let mut wallet = Wallet::new(
        Box::new(NoFiles),
        Services {
            llm: Arc::new(|_endpoint| None),
            walletconnect: None,
            ua_platform: "test",
            touch_approval: false,
            biometrics: false,
            session_localhost: session,
            in_app_browser: session,
            card_tap: false,
            card_nfc: None,
            loopback_ai: true,
        },
        true,
        file,
        ApiKeys::default(),
        Arc::new(Clock),
        1_000_000,
    );
    wallet.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    let mut meta = Meta::new_in(Lang::Ko);
    meta.evm_accounts = vec![yw_engine::meta::Account {
        index: 0,
        label: "계정 1".to_owned(),
        address: account.to_lower_hex(),
        hidden: false,
    }];
    wallet.meta = Some(meta);
    wallet.browser = Some(BrowserUi {
        core: Arc::clone(&h.core),
        reads: Arc::new(ReadContext::new(None)),
        connections: 1,
        waiters: HashMap::new(),
        broadcasts: HashMap::new(),
        sol_broadcasts: HashMap::new(),
        dapp_unlock: false,
        unlocked: true,
        locking: false,
        grant_write: GrantWrite::default(),
        site_rows: SiteRows::default(),
    });
    (h, wallet)
}

fn origins(wallet: &Wallet) -> Vec<String> {
    let mut found: Vec<String> = wallet
        .browser_grants()
        .iter()
        .map(|site| site.origin.as_str().to_owned())
        .collect();
    found.sort();
    found
}

/// The Solana and the Bitcoin grants' origins, each sorted.
fn chain_origins(h: &Harness) -> (Vec<String>, Vec<String>) {
    let mut sol: Vec<String> = h
        .core
        .sol_grants()
        .iter()
        .map(|grant| grant.origin.as_str().to_owned())
        .collect();
    let mut btc: Vec<String> = h
        .core
        .btc_grants()
        .iter()
        .map(|grant| grant.origin.as_str().to_owned())
        .collect();
    sol.sort();
    btc.sort();
    (sol, btc)
}

fn toggle(wallet: &mut Wallet, checked: bool) {
    wallet.on_cmd(Cmd::Press {
        press: Press::Core(CorePress::LocalhostToggle(Some(checked))),
        input: PressInput::default(),
    });
}

#[test]
fn android_starts_with_the_toggle_off_and_turning_it_off_ends_loopback_grants() {
    let (h, mut wallet) = wallet(true);
    assert!(
        !wallet.settings.allow_localhost_dapps,
        "the file's toggle is not taken"
    );
    assert_eq!(origins(&wallet), [LOOPBACK, HTTPS]);
    let both = vec![LOOPBACK.to_owned(), HTTPS.to_owned()];
    assert_eq!(chain_origins(&h), (both.clone(), both));
    // The user turns it on for this process (the confirm step), then off.
    wallet.settings.allow_localhost_dapps = true;
    toggle(&mut wallet, false);
    assert!(!wallet.settings.allow_localhost_dapps);
    assert_eq!(origins(&wallet), [HTTPS], "only the loopback grant ended");
    let https = vec![HTTPS.to_owned()];
    assert_eq!(
        chain_origins(&h),
        (https.clone(), https),
        "the Solana and Bitcoin loopback grants ended too"
    );
    let meta = wallet.meta.as_ref().map(|meta| {
        (
            yw_engine::browser::grants::sol_sites_from_values(&meta.chain_sites.sol).len(),
            yw_engine::browser::grants::btc_sites_from_values(&meta.chain_sites.btc).len(),
        )
    });
    assert_eq!(meta, Some((1, 1)), "meta written without them");
}

#[test]
fn windows_keeps_the_file_toggle_and_every_grant() {
    let (h, mut wallet) = wallet(false);
    assert!(wallet.settings.allow_localhost_dapps, "spec/05 §4.6");
    toggle(&mut wallet, false);
    assert!(!wallet.settings.allow_localhost_dapps);
    assert_eq!(
        origins(&wallet),
        [LOOPBACK, HTTPS],
        "spec/05 §4.6: existing grants are not removed"
    );
    let both = vec![LOOPBACK.to_owned(), HTTPS.to_owned()];
    assert_eq!(chain_origins(&h), (both.clone(), both));
}

#[test]
fn a_loopback_grant_met_at_an_unlock_while_off_ends() {
    let (h, mut wallet) = wallet(true);
    // The grants as meta holds them; the wallet is unlocked again (the dispatcher's unlock merge
    // in `sync_browser`) with the toggle off: the loopback grant of each family it reads ends.
    let sites = wallet.browser_grants();
    let (sol, btc) = (h.core.sol_grants(), h.core.btc_grants());
    if let Some(meta) = wallet.meta.as_mut() {
        meta.connected_sites = yw_engine::browser::grants::sites_to_values(&sites);
        meta.chain_sites.sol = sol
            .iter()
            .map(yw_engine::browser::grants::sol_site_to_value)
            .collect();
        meta.chain_sites.btc = btc
            .iter()
            .map(yw_engine::browser::grants::btc_site_to_value)
            .collect();
    }
    if let Some(browser) = wallet.browser.as_mut() {
        browser.unlocked = false;
    }
    wallet.sync_browser();
    assert_eq!(origins(&wallet), [HTTPS]);
    let https = vec![HTTPS.to_owned()];
    assert_eq!(chain_origins(&h), (https.clone(), https));
    let kept = wallet
        .meta
        .as_ref()
        .map(|meta| yw_engine::browser::grants::sites_from_values(&meta.connected_sites))
        .unwrap_or_default();
    assert_eq!(kept.len(), 1, "meta written without it");
    let chain_kept = wallet.meta.as_ref().map(|meta| {
        (
            yw_engine::browser::grants::sol_sites_from_values(&meta.chain_sites.sol)
                .iter()
                .map(|grant| grant.origin.as_str().to_owned())
                .collect::<Vec<_>>(),
            yw_engine::browser::grants::btc_sites_from_values(&meta.chain_sites.btc)
                .iter()
                .map(|grant| grant.origin.as_str().to_owned())
                .collect::<Vec<_>>(),
        )
    });
    assert_eq!(
        chain_kept,
        Some((vec![HTTPS.to_owned()], vec![HTTPS.to_owned()])),
        "meta written without the Solana and Bitcoin loopback grants"
    );
}
