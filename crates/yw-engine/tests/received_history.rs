//! 2026-12-16. Deterministic received-history reads, without a live endpoint.
use yw_core::codec::base58::base58_encode;
use yw_core::evm::address::Address;
use yw_core::lang::Lang;
use yw_core::sol::{SolAddress, SolCluster};
use yw_engine::received::{Back, Cursor, TokenRef, evm, hc, sol};
use yw_platform::http::{HttpError, HttpReply, HttpsUrl, Transport};

struct Mock<F>(F);

impl<F: Fn(&str) -> String + Send + Sync> Transport for Mock<F> {
    fn post_json(&self, _: &HttpsUrl, body: &[u8], _: usize) -> Result<HttpReply, HttpError> {
        let text = std::str::from_utf8(body).map_err(|_| HttpError::Timeout)?;
        let result = (self.0)(text);
        if result.is_empty() {
            return Err(HttpError::Timeout);
        }
        let request =
            yw_json::parse(body, &yw_json::Limits::RESPONSE).map_err(|_| HttpError::Timeout)?;
        let response = if let Some(id) = request.as_object().ok_or(HttpError::Timeout)?.get("id") {
            let id = id
                .as_number()
                .and_then(yw_json::Number::as_u64)
                .ok_or(HttpError::Timeout)?;
            format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#)
        } else {
            result
        };
        Ok(HttpReply {
            status: 200,
            body: response.into_bytes(),
        })
    }
}

#[test]
fn evm_rechecks_the_live_suffix_before_sealing() {
    let owner = Address::from_bytes([7; 20]);
    let token = TokenRef {
        address: Address::from_bytes([8; 20]),
        symbol: "TEST".into(),
        decimals: 6,
    };
    let read = |head: u64, cursor: &Cursor| {
        let mock = Mock(|body: &str| {
            if body.contains("eth_blockNumber") {
                return format!(r#""0x{head:x}""#);
            }
            assert!(body.contains("eth_getLogs"));
            if head > 16 {
                assert!(body.contains(r#""fromBlock":"0x10""#));
            }
            format!(
                r#"[{{"address":"{}","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef","0x{}","0x{}{}"],"data":"0x{:064x}","blockNumber":"0x10","blockTimestamp":"0x10","transactionHash":"0x{}","logIndex":"0x0"}}]"#,
                token.address.to_lower_hex(),
                "00".repeat(32),
                "00".repeat(12),
                "07".repeat(20),
                1_000_000,
                "ab".repeat(32)
            )
        });
        evm::fetch(
            &mock,
            &HttpsUrl::parse("https://rpc.example.test/").unwrap(),
            &owner,
            std::slice::from_ref(&token),
            cursor,
            1,
            Lang::En,
        )
        .unwrap()
    };
    let live = read(16, &Cursor::Start);
    let row = live.found.entries.first().unwrap();
    assert!(!row.verified);
    assert_eq!(row.token, Some(token.address.to_lower_hex()));
    let mature = read(80, &live.cursor);
    assert!(mature.found.entries.first().unwrap().verified);
}

#[test]
fn pruned_solana_history_does_not_trap_the_before_cursor() {
    let owner = SolAddress::from_bytes([7; 32]);
    let cluster = SolCluster::Mainnet;
    let sig = |n| base58_encode(&[n; 64]);
    let before = sig(42);
    let cursor = Cursor::Older(Back::Signatures(vec![(owner.to_base58(), before.clone())]));
    let mock = Mock(|body: &str| {
        if body.contains("getGenesisHash") {
            return format!(r#""{}""#, base58_encode(&cluster.genesis()));
        }
        if body.contains("getSignaturesForAddress") {
            assert!(body.contains(&before));
            return format!("[{}]",(1..=20).map(|n|format!(r#"{{"signature":"{}","slot":{},"confirmationStatus":"finalized","err":null}}"#,sig(n),30-n)).collect::<Vec<_>>().join(","));
        }
        assert!(body.contains("getTransaction") && body.contains("finalized"));
        if body.contains(&sig(1)) {
            String::new()
        } else {
            "null".into()
        }
    });
    let endpoint = yw_engine::sol::flow::SolEndpoint {
        cluster,
        url: HttpsUrl::parse("https://rpc.example.test/").unwrap(),
    };
    let page = sol::fetch(&mock, &endpoint, &owner, &cursor, Lang::En).unwrap();
    assert_eq!(page.skipped, 20);
    assert_eq!(
        page.older,
        Some(Back::Signatures(vec![(owner.to_base58(), sig(20))]))
    );
}

#[test]
fn a_full_ledger_page_never_skips_the_unread_half() {
    let mock = Mock(|body: &str| {
        assert!(body.contains(r#""endTime":99"#));
        if body.contains(r#""startTime":0"#) {
            format!("[{}]", vec![r#"{"time":10}"#; 500].join(","))
        } else {
            assert!(body.contains(r#""startTime":50"#));
            r#"[{"time":73,"delta":{"type":"deposit","usdc":"1"}}]"#.into()
        }
    });
    let endpoint = yw_engine::hypercore::HcEndpoint {
        network: yw_core::hypercore::HcNetwork::Mainnet,
        api: "https://rpc.example.test".into(),
        lang: Lang::En,
    };
    let page = hc::fetch(
        &mock,
        &endpoint,
        &Address::from_bytes([7; 20]),
        &Cursor::Older(Back::Time(100)),
        100,
    )
    .unwrap();
    assert_eq!(page.range, Some((50, 99)));
    assert_eq!(page.older, Some(Back::Time(50)));
    assert_eq!(page.found.entries.len(), 1);
}
