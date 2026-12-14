//! The tests of `app_hypercore.rs` that build an `App` (2026-11-21, S4 W0, spec/09 §2.1),
//! moved unchanged from its inline `mod tests` (where every test builds an `App`).
//! It was a `#[cfg(test)] #[path]` child of `crate::app_hypercore`, not of `app::tests`, to keep
//! the access of the inline module, so no production item of that file was widened. 2026-11-22 (S4d
//! E0c, spec/09 §2.1): a child of `app::tests` (that file moves to yw-engine at S4d E1 and these
//! tests need `App`); it reaches nothing private there, so nothing was widened.

use yw_core::evm::address::{Address, parse_address};
use yw_core::hypercore::{HcEvmLink, HcKind, HcNetwork, HcPerpState, HcSpotBalance, HcToken};
use yw_engine::testkit::ScreenTestExt;

use crate::app::{App, Paths};
use crate::ui::main_window::{Ctl, Item};
use crate::ui::screens_hypercore::ids;
use yw_engine::apikeys::ApiKeys;
use yw_engine::flow::evm::form::AddressNote;
use yw_engine::hypercore::HcBalances;
use yw_engine::meta::{Account, EvmAccountPref, Meta};
use yw_engine::screen::Tone;
use yw_engine::settings::Settings;
use yw_engine::wallet::app_hypercore::{HcActivity, HcAsset, HcForm, HcFormKind, HcStatus, text};
use yw_engine::wallet::{AppMode, Screen};

const OWN: &str = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
const OTHER: &str = "0x00000000000000000000000000000000000000b2";
/// Look-alikes of `OWN` (the first and the last six hex digits).
const LOOK_A: &str = "0x9858ef1111111111111111111111111111aeda94";
const LOOK_B: &str = "0x9858ef2222222222222222222222222222aeda94";

fn address(text: &str) -> Address {
    parse_address(text).unwrap()
}

/// An unlocked wallet with EVM accounts `OWN` (selected) and `OTHER`, the mainnet `HyperCore`
/// balances of `OWN` (100 USDC perp; 1.23456789 of a token whose `HyperEVM` side has two
/// decimals fewer) and S-HC open.
fn app() -> App {
    let dir = std::env::temp_dir().join(format!("yw-app-hc-ui-{}", std::process::id()));
    let mut app = App::new(
        Paths {
            data: dir.clone(),
            logs: dir.join("logs"),
        },
        true,
        Settings::default(),
        ApiKeys::default(),
    );
    app.mode = AppMode::Unlocked {
        alt_passphrase: false,
    };
    let mut meta = Meta::default();
    meta.evm_accounts[0].address = OWN.to_owned();
    meta.evm_accounts.push(Account {
        index: 1,
        label: "계정 2".to_owned(),
        address: OTHER.to_owned(),
        hidden: false,
    });
    app.meta = Some(meta);
    let token = HcToken {
        name: "TKN".to_owned(),
        index: 1,
        token_id: "0x0000000000000000000000000000000a".to_owned(),
        sz_decimals: 2,
        wei_decimals: 8,
        evm: Some(HcEvmLink {
            address: address("0x00000000000000000000000000000000000000c3"),
            extra_wei_decimals: -2,
        }),
        full_name: None,
    };
    app.hypercore.tokens = Some((HcNetwork::Mainnet, vec![token]));
    app.hypercore.balances = Some((
        HcNetwork::Mainnet,
        address(OWN),
        HcBalances {
            spot: vec![HcSpotBalance {
                coin: "TKN".to_owned(),
                token: 1,
                total: "1.23456789".to_owned(),
                hold: "0.0".to_owned(),
            }],
            perp: HcPerpState {
                account_value: "100.0".to_owned(),
                withdrawable: "100.0".to_owned(),
                positions: 0,
            },
        },
    ));
    app.screen = Screen::HyperCore;
    app
}

fn form(app: &mut App, kind: HcFormKind, to: &str, amount: &str) {
    app.hypercore.form = HcForm {
        kind,
        to_text: to.to_owned(),
        amount_text: amount.to_owned(),
        to_perp: true,
        asset: if kind == HcFormKind::ToEvm {
            HcAsset::Spot(1)
        } else {
            HcAsset::PerpUsdc
        },
        ..HcForm::default()
    };
    app.hc_validate();
}

fn shown(app: &App, card: bool) -> Vec<Item> {
    let mut items = Vec::new();
    if card {
        app.screen_view(&app.facts()).hc_card(&mut items);
    } else {
        app.screen_view(&app.facts()).hc_screen(&mut items);
    }
    crate::ui::lower::lowered(items)
}

fn banners(items: &[Item]) -> Vec<(String, Tone)> {
    items
        .iter()
        .filter_map(|item| match item {
            Item::Banner(text, tone) => Some((text.clone(), *tone)),
            _ => None,
        })
        .collect()
}

fn control(items: &[Item], id: u16) -> Option<Ctl> {
    items
        .iter()
        .flat_map(|item| match item {
            Item::Row(row) | Item::LabeledRow(_, row) => row.clone(),
            _ => Vec::new(),
        })
        .find(|ctl| ctl.id == id)
}

/// The look-alike acknowledgement covers one recipient: a change to another look-alike drops
/// it (S11 and the Bitcoin form do the same).
#[test]
fn look_alike_acknowledgement_follows_the_recipient() {
    let mut app = app();
    form(&mut app, HcFormKind::Send, LOOK_A, "1");
    assert!(app.hypercore.form.error.is_none());
    assert!(app.hypercore.form.notes.iter().any(AddressNote::needs_ack));
    assert!(!app.hc_can_review());
    app.hc_toggle_ack();
    assert!(app.hc_can_review());
    // Another look-alike in the field: not acknowledged.
    app.hypercore.form.to_text = LOOK_B.to_owned();
    app.hc_validate();
    assert!(app.hypercore.form.notes.iter().any(AddressNote::needs_ack));
    assert!(!app.hypercore.form.ack && !app.hc_can_review());
    app.hc_toggle_ack();
    assert!(app.hc_can_review());
    // An acknowledgement recorded for another address does not count.
    app.hypercore.form.ack_for = Some(address(LOOK_A));
    assert!(!app.hc_can_review());
}

/// The card lists the selected account's transfers only.
#[test]
fn card_activity_is_the_selected_accounts() {
    let mut app = app();
    app.screen = Screen::Main;
    // Whole next to HyperEVM (the card folds to one line next to other chains, 2026-11-10).
    app.settings.evm_chain_id = 999;
    for (account, amount) in [(OWN, "10 USDC"), (OTHER, "20 USDC")] {
        app.hypercore.activity.push(HcActivity {
            network: HcNetwork::Mainnet,
            nonce: 1_790_000_000_000,
            account: address(account),
            kind: HcKind::UsdSend,
            amount: amount.to_owned(),
            to: Some(address(LOOK_A)),
            status: HcStatus::Ok,
        });
    }
    let texts = |app: &App| -> Vec<String> {
        shown(app, true)
            .into_iter()
            .filter_map(|item| match item {
                Item::Text(text) => Some(text),
                _ => None,
            })
            .collect()
    };
    let own = texts(&app);
    assert!(own.iter().any(|text| text.contains("10 USDC")), "{own:?}");
    assert!(!own.iter().any(|text| text.contains("20 USDC")), "{own:?}");
    app.meta.as_mut().unwrap().prefs.evm_account = EvmAccountPref::Index(1);
    let other = texts(&app);
    assert!(
        other.iter().any(|text| text.contains("20 USDC")),
        "{other:?}"
    );
    assert!(
        !other.iter().any(|text| text.contains("10 USDC")),
        "{other:?}"
    );
}

/// S-HC shows what can be sent and `최대` fills it at the form's decimals (a `HyperEVM` move
/// cuts the digits the EVM side lacks); a withdrawal to the signing account is information;
/// a failed load says so with `새로고침` instead of "loading" forever.
#[test]
fn forms_show_the_available_amount_and_the_load_state() {
    let mut app = app();
    form(&mut app, HcFormKind::Withdraw, OWN, "");
    assert!(control(&shown(&app, false), ids::MAX).is_some_and(|ctl| ctl.enabled));
    app.hc_fill_max();
    assert_eq!(app.hypercore.form.amount_text, "100");
    assert!(app.hypercore.form.error.is_none() && app.hc_can_review());
    let items = shown(&app, false);
    assert!(
        banners(&items).contains(&(text::WITHDRAW_OWN.ko.to_owned(), Tone::Info)),
        "{:?}",
        banners(&items)
    );

    form(&mut app, HcFormKind::ToEvm, "", "");
    assert_eq!(
        app.hc_form_available(),
        Some(("1.234567".to_owned(), "TKN".to_owned()))
    );
    app.hc_fill_max();
    assert_eq!(app.hypercore.form.amount_text, "1.234567");
    assert!(
        app.hypercore.form.error.is_none(),
        "{:?}",
        app.hypercore.form.error
    );

    // The load failed: the reason and `새로고침`, not an endless "불러오는 중".
    app.hypercore.balances = None;
    app.hypercore.loading = false;
    app.hypercore.error = Some("Hyperliquid API에 연결할 수 없습니다".to_owned());
    app.hc_validate();
    let error = app.hypercore.form.error.clone().unwrap();
    assert!(error.contains("불러오지 못했습니다"), "{error}");
    let items = shown(&app, false);
    assert!(control(&items, ids::REFRESH).is_some());
    assert!(
        banners(&items)
            .iter()
            .any(|(text, _)| text == "Hyperliquid API에 연결할 수 없습니다")
    );
    assert!(control(&items, ids::MAX).is_some_and(|ctl| !ctl.enabled));
}

/// 2026-12-13 (A7-12, spec/11 §5, review F05): a failed refresh leaves no balance to spend:
/// `최대` fills nothing and the amount check says the load failed until a load succeeds; a
/// submitted action drops the balances too until the reload answers. Before, the last good
/// answer stayed under the error band and `최대` filled it.
#[test]
fn a_failed_refresh_leaves_no_balance_to_spend() {
    use yw_engine::hypercore::HcEvent;
    let mut app = app();
    let good = app.hypercore.balances.clone().unwrap().2;
    form(&mut app, HcFormKind::Withdraw, OWN, "");
    assert!(app.hc_form_available().is_some());
    let loaded = |app: &mut App, balances: Result<HcBalances, String>| {
        app.hypercore.loading = true;
        let job = app.hypercore.job;
        app.hc_rpc_event(HcEvent::Loaded {
            job,
            network: HcNetwork::Mainnet,
            account: address(OWN),
            meta: None,
            balances,
        });
    };
    loaded(
        &mut app,
        Err("Hyperliquid API에 연결할 수 없습니다".to_owned()),
    );
    assert!(app.hc_form_available().is_none());
    app.hc_fill_max();
    assert_eq!(app.hypercore.form.amount_text, "");
    form(&mut app, HcFormKind::Withdraw, OWN, "50");
    let error = app.hypercore.form.error.clone().unwrap();
    assert!(error.contains("불러오지 못했습니다"), "{error}");
    assert!(!app.hc_can_review());
    loaded(&mut app, Ok(good));
    form(&mut app, HcFormKind::Withdraw, OWN, "50");
    assert!(app.hypercore.form.error.is_none());
    // A submitted action: the balances it was planned on are gone until the reload answers.
    app.hc_rpc_event(HcEvent::Submitted {
        network: HcNetwork::Mainnet,
        nonce: 1,
        result: Ok(yw_core::hypercore::HcExchangeReply::Ok),
    });
    assert!(app.hypercore.balances.is_none());
    assert!(app.hc_form_available().is_none());
}

/// 2026-12-13 (A7-12, spec/11 §5, review F06): spot → perp `최대` is `total − hold` at the
/// balance's own precision, cut once to the six decimals of the action, and the amount check
/// uses the same value (before, both were cut first: `10.00000000 − 0.00000125` gave
/// `9.999999`, more than the `9.99999875` there).
#[test]
fn spot_to_perp_max_never_exceeds_the_balance() {
    let mut app = app();
    if let Some((_, _, balances)) = app.hypercore.balances.as_mut() {
        balances.spot.push(HcSpotBalance {
            coin: "USDC".to_owned(),
            token: 0,
            total: "10.00000000".to_owned(),
            hold: "0.00000125".to_owned(),
        });
    }
    form(&mut app, HcFormKind::ClassTransfer, "", "");
    assert_eq!(
        app.hc_form_available(),
        Some(("9.999998".to_owned(), "USDC".to_owned()))
    );
    app.hc_fill_max();
    assert_eq!(app.hypercore.form.amount_text, "9.999998");
    assert!(app.hypercore.form.error.is_none());
    form(&mut app, HcFormKind::ClassTransfer, "", "9.999999");
    assert!(app.hypercore.form.error.is_some(), "above the balance");
}

/// Ends every queued or shown approval as rejected (the next review may queue again).
fn reject_all(app: &mut App) {
    use yw_engine::testkit::WalletTestExt;
    while !app.evm.queue.is_empty() {
        let before = app.evm.queue.len();
        app.wallet
            .finish_approval(yw_engine::approval::QueueOutcome::Rejected);
        if app.evm.queue.len() == before {
            let _ = app.evm.queue.shutdown();
        }
    }
}

/// 2026-12-13 (A7-12, spec/11 §4, review F-05): every action nonce is above the last one this
/// wallet issued, whatever the clock says, and is kept in the meta for the next run; a meta that
/// lost it still never repeats one in this run. (2026-12-14, A7-12 review: each review's
/// approval is rejected before the next, which an open action refuses.)
#[test]
fn action_nonces_always_rise() {
    let mut app = app();
    let ahead = 4_000_000_000_000_u64;
    app.meta.as_mut().unwrap().hc_last_nonce = ahead;
    for expected in [ahead + 1, ahead + 2] {
        form(&mut app, HcFormKind::Withdraw, OWN, "50");
        app.hc_review();
        assert_eq!(app.hypercore.last_nonce, expected);
        assert_eq!(app.meta.as_ref().unwrap().hc_last_nonce, expected);
        reject_all(&mut app);
    }
    app.meta.as_mut().unwrap().hc_last_nonce = 0;
    form(&mut app, HcFormKind::Withdraw, OWN, "50");
    app.hc_review();
    assert_eq!(app.hypercore.last_nonce, ahead + 3);
}

/// 2026-12-14 (A7-12 review, spec/11 §5): while an action of the account waits for its
/// approval, signature or answer, its funds may be spent already: `최대` fills nothing and the
/// amount check refuses another review until it ends (and its answer drops the balances until
/// the reload). Before, a second review in that time used the balances read before the first.
#[test]
fn an_open_action_leaves_no_balance_to_spend() {
    let mut app = app();
    let good = app.hypercore.balances.clone();
    form(&mut app, HcFormKind::Withdraw, OWN, "50");
    assert!(app.hc_can_review());
    app.hc_review();
    let nonce = app.hypercore.last_nonce;
    assert!(!app.evm.queue.is_empty(), "queued for approval");
    let refused = |app: &mut App| {
        form(app, HcFormKind::Withdraw, OWN, "");
        assert!(app.hc_form_available().is_none());
        app.hc_fill_max();
        assert_eq!(app.hypercore.form.amount_text, "");
        form(app, HcFormKind::Withdraw, OWN, "50");
        assert_eq!(
            app.hypercore.form.error.as_deref(),
            Some(text::ACTION_OPEN.get(app.settings.language))
        );
        assert!(!app.hc_can_review());
    };
    refused(&mut app);
    // Rejected: the balances are a base again.
    reject_all(&mut app);
    form(&mut app, HcFormKind::Withdraw, OWN, "50");
    assert!(app.hypercore.form.error.is_none());
    assert!(app.hc_form_available().is_some());
    // Approved and being signed or posted: refused again until its answer.
    for status in [HcStatus::Signing, HcStatus::Submitting] {
        app.hypercore.activity = vec![HcActivity {
            network: HcNetwork::Mainnet,
            nonce,
            account: address(OWN),
            kind: HcKind::Withdraw,
            amount: "50 USDC".to_owned(),
            to: Some(address(OWN)),
            status,
        }];
        refused(&mut app);
    }
    app.hc_rpc_event(yw_engine::hypercore::HcEvent::Submitted {
        network: HcNetwork::Mainnet,
        nonce,
        result: Ok(yw_core::hypercore::HcExchangeReply::Ok),
    });
    assert!(
        app.hc_form_available().is_none(),
        "dropped until the reload"
    );
    // Another account's open action leaves this one's balances alone.
    app.hypercore.balances = good;
    app.hypercore.activity[0].account = address(OTHER);
    app.hypercore.activity[0].status = HcStatus::Submitting;
    form(&mut app, HcFormKind::Withdraw, OWN, "50");
    assert!(app.hypercore.form.error.is_none());
    assert!(app.hc_form_available().is_some());
}
