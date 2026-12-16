//! 2026-12-16, spec/02 §5.3. Only the confirmed display projection is sealed.
//! Never feed this into balances, pending tracking, contacts or signing.
#![deny(clippy::indexing_slicing)]

use super::{Incoming, ListKey, MAX_ENTRIES, RecvChain};
use crate::text::{json_str, json_u64};
use yw_core::lang::Lang;
use yw_json::Value;

pub(crate) const KEY: &str = "received_history";
const TOTAL: usize = 3000;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Cache(Vec<(ListKey, Vec<Incoming>)>, Option<Value>);

impl core::fmt::Debug for Cache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Cache").field(&self.0.len()).finish()
    }
}

fn display_row(row: &Incoming) -> Incoming {
    Incoming {
        token: row.token.clone(),
        key: row.key.clone(),
        hash: row.hash.clone(),
        time_ms: row.time_ms,
        block: row.block,
        symbol: row.symbol.clone(),
        amount: row.amount.clone(),
        from: row.from.clone(),
        ..Incoming::default()
    }
}

fn string(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    (s.len() <= 192 && s.chars().all(|c| !c.is_control())).then(|| s.to_owned())
}

fn parse_row(value: &Value) -> Option<Incoming> {
    let [key, hash, time, block, amount, symbol, from, token] = value.as_array()? else {
        return None;
    };
    let number = |v: &Value| {
        if v.is_null() {
            Some(None)
        } else {
            Some(Some(v.as_number()?.as_u64()?))
        }
    };
    let row = Incoming {
        token: if token.is_null() {
            None
        } else {
            Some(string(token)?)
        },
        key: string(key)?,
        hash: string(hash)?,
        time_ms: number(time)?,
        block: number(block)?,
        amount: string(amount)?,
        symbol: string(symbol)?,
        from: if from.is_null() {
            None
        } else {
            Some(string(from)?)
        },
        ..Incoming::default()
    };
    (row.key.starts_with(&row.hash)
        && !row.key.is_empty()
        && row.hash.bytes().all(|b| b.is_ascii_alphanumeric())
        && !row.amount.is_empty()
        && !row.symbol.is_empty())
    .then_some(row)
}

impl Cache {
    pub(crate) fn rows(&self, key: &ListKey, lang: Lang, tokens: &[String]) -> Vec<Incoming> {
        let Some((_, rows)) = self.0.iter().find(|(k, _)| k == key) else {
            return Vec::new();
        };
        let mut rows: Vec<_> = rows
            .iter()
            .filter(|r| match (&r.token, key.chain) {
                (Some(id), RecvChain::Evm | RecvChain::Sol) => tokens.contains(id),
                (None, RecvChain::Evm) => false,
                (None, RecvChain::Sol) => r.symbol == "SOL" && r.key.ends_with(":SOL"),
                _ => true,
            })
            .cloned()
            .collect();
        for row in &mut rows {
            row.cached = true;
            row.from_note = match key.chain {
                RecvChain::Zec => Some(super::zec::text::NO_SENDER.get(lang)),
                RecvChain::Hc if row.from.is_none() => Some(
                    if row.key.ends_with(":deposit") {
                        super::hc::text::DEPOSIT
                    } else {
                        super::hc::text::FROM_EVM
                    }
                    .get(lang),
                ),
                _ => None,
            };
        }
        rows
    }

    pub(crate) fn update(&mut self, key: &ListKey, entries: &[Incoming]) -> bool {
        // An unreadable optional value belongs to its writer (2026-12-16).
        if self.1.is_some() {
            return false;
        }
        let rows: Vec<_> = entries
            .iter()
            .filter(|r| {
                !r.pending
                    && match key.chain {
                        RecvChain::Evm => (r.verified || r.cached) && r.token.is_some(),
                        RecvChain::Sol => r.verified || r.cached,
                        _ => true,
                    }
            })
            .take(MAX_ENTRIES)
            .map(display_row)
            .collect();
        if rows.is_empty() || self.0.iter().any(|(k, v)| k == key && *v == rows) {
            return false;
        }
        self.0.retain(|(k, _)| k != key);
        self.0.insert(0, (key.clone(), rows));
        let mut left = TOTAL;
        self.0.retain_mut(|(_, list)| {
            list.truncate(left);
            left = left.saturating_sub(list.len());
            !list.is_empty()
        });
        true
    }

    pub(crate) fn json(&self) -> Option<Value> {
        if self.1.is_some() {
            return self.1.clone();
        }
        if self.0.is_empty() {
            return None;
        }
        Some(Value::Array(
            self.0
                .iter()
                .map(|(key, rows)| {
                    let list = rows
                        .iter()
                        .map(|r| {
                            Value::Array(vec![
                                json_str(&r.key),
                                json_str(&r.hash),
                                r.time_ms.map_or(Value::Null, json_u64),
                                r.block.map_or(Value::Null, json_u64),
                                json_str(&r.amount),
                                json_str(&r.symbol),
                                r.from.as_deref().map_or(Value::Null, json_str),
                                r.token.as_deref().map_or(Value::Null, json_str),
                            ])
                        })
                        .collect();
                    Value::Array(vec![
                        json_str(key.chain.word()),
                        json_str(&key.network),
                        json_str(&key.account),
                        Value::Array(list),
                    ])
                })
                .collect(),
        ))
    }

    pub(crate) fn read(value: &Value, meta: &crate::meta::Meta) -> Self {
        let Some(mut cache) = Self::parse(value) else {
            return Self(Vec::new(), Some(value.clone()));
        };
        // Account sources include additional phrases, imported keys and cards.
        // Derive each first receive address only once, even for a large record.
        let btc = std::cell::LazyCell::new(|| {
            meta.btc
                .as_deref()
                .into_iter()
                .chain(&meta.btc_accounts.accounts)
                .filter_map(|m| m.address(yw_core::bip32::path::BtcChain::Receive, 0).ok())
                .map(|a| a.as_str().to_owned())
                .collect::<Vec<_>>()
        });
        cache.0.retain(|(k, _)| {
            let a = &k.account;
            match k.chain {
                RecvChain::Evm | RecvChain::Hc => {
                    meta.evm_accounts
                        .iter()
                        .chain(&meta.hw_accounts.evm)
                        .chain(meta.mnemonics.iter().flat_map(|m| &m.evm))
                        .any(|v| v.address == *a)
                        || meta.evm_raw_accounts.iter().any(|v| v.address == *a)
                }
                RecvChain::Sol => {
                    meta.sol_accounts
                        .iter()
                        .chain(&meta.hw_accounts.sol)
                        .chain(meta.mnemonic_accounts.sol.iter().map(|(_, v)| v))
                        .any(|v| v.address == *a)
                        || meta.sol_raw_accounts.iter().any(|v| v.address == *a)
                }
                RecvChain::Btc => btc.contains(a),
                RecvChain::Zec => meta
                    .zcash
                    .mainnet
                    .iter()
                    .chain(&meta.zcash.testnet)
                    .any(|v| v.address() == *a),
            }
        });
        cache
    }

    fn parse(value: &Value) -> Option<Self> {
        let mut cache = Self::default();
        let mut remaining = TOTAL;
        for item in value.as_array()? {
            let [chain, network, account, rows] = item.as_array()? else {
                return None;
            };
            let key = ListKey {
                chain: RecvChain::ALL
                    .into_iter()
                    .find(|c| Some(c.word()) == chain.as_str())?,
                network: string(network)?,
                account: string(account)?,
            };
            let list = rows.as_array()?;
            remaining = remaining.checked_sub(list.len())?;
            if list.is_empty() || list.len() > MAX_ENTRIES || cache.0.iter().any(|(k, _)| *k == key)
            {
                return None;
            }
            let rows = list.iter().map(parse_row).collect::<Option<Vec<_>>>()?;
            cache.0.push((key, rows));
        }
        Some(cache)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::{Meta, parse};
    #[test]
    fn received_key_is_optional_and_round_trips_byte_for_byte() {
        let mut meta = Meta::default();
        meta.evm_accounts.first_mut().unwrap().address = format!("0x{}", "ab".repeat(20));
        let plain = meta.to_json();
        assert_eq!(parse(&plain).unwrap().meta.to_json(), plain);
        let key = ListKey {
            chain: RecvChain::Evm,
            network: "eip155:1".into(),
            account: meta.evm_accounts.first().unwrap().address.clone(),
        };
        let mut entries = vec![Incoming {
            pending: true,
            ..Incoming::default()
        }];
        entries.extend((0..501).rev().map(|i| Incoming {
            key: format!("abc:{i}"),
            hash: "abc".into(),
            block: Some(i),
            verified: true,
            token: Some("contract".into()),
            amount: "1".into(),
            symbol: "USDC".into(),
            via: vec![4],
            ..Incoming::default()
        }));
        assert!(meta.received_history.update(&key, &entries));
        assert!(!meta.received_history.update(&key, &entries));
        let bytes = meta.to_json();
        let mut old = Meta::default();
        old.evm_accounts.clone_from(&meta.evm_accounts);
        old.unknown
            .push((KEY.to_owned(), meta.received_history.json().unwrap()));
        assert_eq!(old.to_json(), bytes);
        let restored = parse(&old.to_json()).unwrap().meta;
        assert_eq!(restored.to_json(), bytes);
        assert!(restored.unknown.is_empty());
        let list = restored
            .received_history
            .rows(&key, Lang::Ko, &["contract".into()]);
        assert!(
            restored
                .received_history
                .rows(&key, Lang::Ko, &["other".into()])
                .is_empty()
        );
        old.evm_accounts.first_mut().unwrap().address.clear();
        assert!(
            parse(&old.to_json())
                .unwrap()
                .meta
                .received_history
                .json()
                .is_none()
        );
        assert_eq!(list.len(), 500);
        assert_eq!(list.last().unwrap().block, Some(1));
        assert!(list.iter().all(|r| !r.pending && r.via.is_empty()));
        for other in [
            ListKey {
                network: "eip155:999".into(),
                ..key.clone()
            },
            ListKey {
                account: "b".into(),
                ..key
            },
        ] {
            assert!(
                restored
                    .received_history
                    .rows(&other, Lang::Ko, &["contract".into()])
                    .is_empty()
            );
        }
    }

    #[test]
    fn unverified_evm_and_sol_never_enter_the_record() {
        for chain in [RecvChain::Evm, RecvChain::Sol] {
            let key = ListKey {
                chain,
                network: "net".into(),
                account: "a".into(),
            };
            let mut row = Incoming {
                token: Some("id".into()),
                symbol: "USDC".into(),
                ..Incoming::default()
            };
            let mut cache = Cache::default();
            assert!(!cache.update(&key, std::slice::from_ref(&row)));
            assert!(cache.json().is_none());
            row.verified = true;
            assert!(cache.update(&key, &[row]));
            assert!(cache.rows(&key, Lang::Ko, &[]).is_empty());
            assert_eq!(cache.rows(&key, Lang::Ko, &["id".into()]).len(), 1);
        }
    }

    #[test]
    fn unreadable_history_survives_a_meta_save() {
        let mut meta = Meta::default();
        meta.unknown
            .push((KEY.to_owned(), Value::Array(vec![json_str("future")])));
        let bytes = meta.to_json();
        let restored = parse(&bytes).unwrap().meta;
        assert_eq!(restored.to_json(), bytes);
    }
}
