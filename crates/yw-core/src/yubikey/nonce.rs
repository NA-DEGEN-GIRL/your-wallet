//! The card signature nonce record (2026-12-13 A7-13, spec/10 §6.6, spec/02 §5.3; RNG review
//! F-06).
//!
//! A `YubiKey` chooses the nonce of every ECDSA signature itself (`OpenPGP` secp256k1), and an
//! Ed25519 signature (PIV) derives its `R` from the key and the message. Two signatures of one key
//! that share `r` (ECDSA) or `R` (Ed25519) over different contents give the private key away. The
//! wallet verifies every card signature against the recorded key, which a correctly formed
//! signature with a repeated nonce passes, so it also keeps this record: per public key, the last
//! [`MAX_PER_KEY`] `(H(r), H(digest))` pairs of the signatures it accepted (hashes only, 16 bytes
//! each, domain-separated and bound to the key). A signature whose `r` is already in the record
//! with another digest is refused before anything uses it ([`NonceRecord::check`]) and the key is
//! marked blocked: every later card signing job of that key is refused before the card is asked
//! ([`NonceRecord::blocked`]). The same `r` over the same digest is a deterministic signer signing
//! the same thing again and is allowed.
//!
//! The record is pure data: yw-engine's key worker keeps it while unlocked, checks every card
//! signature of every chain against it, and seals it in meta (`hw_card_nonces`) after each card
//! job, so it outlives the session. It cannot see a bias or a leak that never repeats `r`
//! (EUCLEAK, spec/10 §2).
#![deny(clippy::indexing_slicing)]

use yw_json::{Object, Value};

use super::record::HwPublicKey;

/// Signatures remembered per key (the oldest goes first).
pub const MAX_PER_KEY: usize = 256;
/// Keys remembered (the least recently used key that is not blocked goes first; a blocked key is
/// never dropped).
pub const MAX_KEYS: usize = 64;
/// Bytes of each hash kept.
const TAG_LEN: usize = 16;
/// One remembered signature: `H(r) ‖ H(digest)`.
const ENTRY_LEN: usize = 2 * TAG_LEN;

/// The record's members in meta.
const KEY_MEMBER: &str = "key";
const SEEN_MEMBER: &str = "seen";
const BLOCKED_MEMBER: &str = "blocked";

/// A card signature repeated a nonce of its key over another content (or the key was blocked for
/// that before): it must not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceRepeated;

impl core::fmt::Display for NonceRepeated {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("card signature nonce repeated")
    }
}

impl std::error::Error for NonceRepeated {}

/// One key's part (hashes only; `Debug` for the tests' comparisons).
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyNonces {
    key: [u8; TAG_LEN],
    blocked: bool,
    seen: Vec<[u8; ENTRY_LEN]>,
}

/// The record (see the module documentation). `Debug` prints counts only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NonceRecord {
    /// Least recently used first.
    keys: Vec<KeyNonces>,
    /// Changed since [`Self::take_changed`].
    changed: bool,
}

impl core::fmt::Debug for NonceRecord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("NonceRecord")
            .field("keys", &self.keys.len())
            .field(
                "blocked",
                &self.keys.iter().filter(|key| key.blocked).count(),
            )
            .finish_non_exhaustive()
    }
}

fn tag(domain: &[u8], parts: &[&[u8]]) -> [u8; TAG_LEN] {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(domain);
    for part in parts {
        bytes.extend_from_slice(part);
    }
    let digest = crate::codec::sha256(&bytes);
    let mut out = [0_u8; TAG_LEN];
    for (slot, byte) in out.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    out
}

fn key_tag(public: &HwPublicKey) -> [u8; TAG_LEN] {
    tag(b"yw.card.nonce.key.v1\0", &[&public.field()])
}

impl NonceRecord {
    /// Whether `public` is blocked (a repeated nonce was seen for it).
    #[must_use]
    pub fn blocked(&self, public: &HwPublicKey) -> bool {
        let key = key_tag(public);
        self.keys
            .iter()
            .any(|entry| entry.key == key && entry.blocked)
    }

    /// Whether any key is blocked (logs).
    #[must_use]
    pub fn blocked_keys(&self) -> usize {
        self.keys.iter().filter(|entry| entry.blocked).count()
    }

    /// Checks one signature of `public` whose nonce is `r` (the ECDSA `r`, or the Ed25519 `R`)
    /// over `digest` (the signed 32-byte digest, or the SHA-256 of the Ed25519 message) and
    /// remembers it.
    ///
    /// # Errors
    ///
    /// [`NonceRepeated`] when `public` is blocked, or when `r` was seen for `public` with another
    /// digest: the key is then blocked.
    pub fn check(
        &mut self,
        public: &HwPublicKey,
        r: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<(), NonceRepeated> {
        let key = key_tag(public);
        let r_tag = tag(b"yw.card.nonce.r.v1\0", &[&key, r]);
        let digest_tag = tag(b"yw.card.nonce.digest.v1\0", &[&key, digest]);
        let at = if let Some(at) = self.keys.iter().position(|entry| entry.key == key) {
            at
        } else {
            self.make_room();
            self.keys.push(KeyNonces {
                key,
                blocked: false,
                seen: Vec::new(),
            });
            self.keys.len().saturating_sub(1)
        };
        // Most recently used last.
        let mut entry = self.keys.remove(at);
        let verdict = if entry.blocked {
            Err(NonceRepeated)
        } else {
            let mut repeated = false;
            let mut same = false;
            for seen in &entry.seen {
                if seen.get(..TAG_LEN) == Some(r_tag.as_slice()) {
                    if seen.get(TAG_LEN..) == Some(digest_tag.as_slice()) {
                        same = true;
                    } else {
                        repeated = true;
                    }
                }
            }
            if repeated {
                entry.blocked = true;
                self.changed = true;
                Err(NonceRepeated)
            } else {
                if !same {
                    let mut pair = [0_u8; ENTRY_LEN];
                    for (slot, byte) in pair.iter_mut().zip(r_tag.iter().chain(digest_tag.iter())) {
                        *slot = *byte;
                    }
                    entry.seen.push(pair);
                    if entry.seen.len() > MAX_PER_KEY {
                        let excess = entry.seen.len().saturating_sub(MAX_PER_KEY);
                        entry.seen.drain(..excess);
                    }
                    self.changed = true;
                }
                Ok(())
            }
        };
        self.keys.push(entry);
        verdict
    }

    /// Drops the least recently used key that is not blocked while the record is full.
    fn make_room(&mut self) {
        while self.keys.len() >= MAX_KEYS {
            match self.keys.iter().position(|entry| !entry.blocked) {
                Some(at) => {
                    self.keys.remove(at);
                    self.changed = true;
                }
                // Only blocked keys: they all stay (the list then grows past the bound).
                None => return,
            }
        }
    }

    /// Whether the record changed since the last call (the key worker then seals it).
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    /// Marks the record changed again (2026-12-14 A7-13 review: the key worker's seal failed, so
    /// the next job tries again).
    pub fn mark_unsaved(&mut self) {
        self.changed = true;
    }

    /// Lays `sealed` (a record read from meta) under this one (2026-12-14 A7-13 review, spec/10
    /// §6.6): a key blocked in either stays blocked, a key only `sealed` has is added as the least
    /// recently used, and a key's pairs are `sealed`'s missing here followed by this one's (the
    /// newest [`MAX_PER_KEY`] kept). Nothing this record holds is lost, so a meta reloaded in the
    /// middle of a session (or a seal that failed) never takes a block back. Changed when anything
    /// was added.
    pub fn merge(&mut self, sealed: &Self) {
        let mut added = Vec::new();
        for theirs in &sealed.keys {
            let Some(ours) = self.keys.iter_mut().find(|entry| entry.key == theirs.key) else {
                added.push(theirs.clone());
                continue;
            };
            // 2026-12-15: check across both histories before trimming older entries.
            let conflict = theirs.seen.iter().any(|pair| {
                ours.seen
                    .iter()
                    .any(|prior| pair.get(..TAG_LEN) == prior.get(..TAG_LEN) && pair != prior)
            });
            if (theirs.blocked || conflict) && !ours.blocked {
                ours.blocked = true;
                self.changed = true;
            }
            let mut seen: Vec<[u8; ENTRY_LEN]> = theirs
                .seen
                .iter()
                .filter(|pair| !ours.seen.contains(pair))
                .copied()
                .collect();
            if seen.is_empty() {
                continue;
            }
            seen.extend_from_slice(&ours.seen);
            let excess = seen.len().saturating_sub(MAX_PER_KEY);
            seen.drain(..excess);
            if seen != ours.seen {
                ours.seen = seen;
                self.changed = true;
            }
        }
        if added.is_empty() {
            return;
        }
        self.changed = true;
        added.append(&mut self.keys);
        self.keys = added;
        while self.keys.len() > MAX_KEYS {
            match self.keys.iter().position(|entry| !entry.blocked) {
                Some(at) => {
                    self.keys.remove(at);
                }
                None => return,
            }
        }
    }

    /// Whether nothing is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The meta value (`hw_card_nonces`, spec/02 §5.3): an array, least recently used key first,
    /// of `{"key": hex(16), "seen": hex(n × 32), "blocked": true}` (`blocked` only when set);
    /// `None` when empty (the key is then not written).
    #[must_use]
    pub fn to_json(&self) -> Option<Value> {
        if self.keys.is_empty() {
            return None;
        }
        let items = self
            .keys
            .iter()
            .filter_map(|entry| {
                let mut seen = Vec::with_capacity(entry.seen.len().saturating_mul(ENTRY_LEN));
                for pair in &entry.seen {
                    seen.extend_from_slice(pair);
                }
                let mut members = vec![
                    (
                        KEY_MEMBER.to_owned(),
                        Value::String(crate::hex::encode(&entry.key)),
                    ),
                    (
                        SEEN_MEMBER.to_owned(),
                        Value::String(crate::hex::encode(&seen)),
                    ),
                ];
                if entry.blocked {
                    members.push((BLOCKED_MEMBER.to_owned(), Value::Bool(true)));
                }
                Object::from_pairs(members).map(Value::Object)
            })
            .collect();
        Some(Value::Array(items))
    }

    /// Reads the meta value strictly: any member, length, character or count this build does not
    /// write is `None` (the caller rejects the whole document: a meta that says blocked must never
    /// read as not blocked).
    #[must_use]
    pub fn from_json(value: &Value) -> Option<Self> {
        let items = value.as_array()?;
        let mut keys = Vec::with_capacity(items.len());
        for item in items {
            let object = item.as_object()?;
            let blocked = match object.get(BLOCKED_MEMBER) {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return None,
            };
            let expected = 2 + usize::from(blocked);
            if object.len() != expected {
                return None;
            }
            let key_text = object.get(KEY_MEMBER)?.as_str()?;
            let seen_text = object.get(SEEN_MEMBER)?.as_str()?;
            let mut key = [0_u8; TAG_LEN];
            if key_text.len() != 2 * TAG_LEN {
                return None;
            }
            crate::hex::decode_into(key_text.as_bytes(), &mut key, false).ok()?;
            if seen_text.len() % (2 * ENTRY_LEN) != 0 {
                return None;
            }
            let count = seen_text.len() / (2 * ENTRY_LEN);
            if count > MAX_PER_KEY {
                return None;
            }
            let mut bytes = vec![0_u8; count.checked_mul(ENTRY_LEN)?];
            crate::hex::decode_into(seen_text.as_bytes(), &mut bytes, false).ok()?;
            let seen: Vec<[u8; ENTRY_LEN]> = bytes
                .chunks_exact(ENTRY_LEN)
                .map(|chunk| chunk.try_into().ok())
                .collect::<Option<_>>()?;
            if keys.iter().any(|other: &KeyNonces| other.key == key) {
                return None;
            }
            keys.push(KeyNonces { key, blocked, seen });
        }
        if keys.is_empty() || keys.iter().filter(|entry| !entry.blocked).count() > MAX_KEYS {
            return None;
        }
        Some(Self {
            keys,
            changed: false,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "test fixtures")]
mod tests {
    use super::{MAX_KEYS, MAX_PER_KEY, NonceRecord, NonceRepeated};
    use crate::yubikey::record::HwPublicKey;

    fn key(n: u8) -> HwPublicKey {
        let mut bytes = [0x02_u8; 33];
        bytes[1] = n;
        HwPublicKey::Secp256k1(bytes)
    }

    #[test]
    fn review2_merge_checks_conflicts_between_records() {
        let mut memory = NonceRecord::default();
        memory.check(&key(1), &[7; 32], &[1; 32]).unwrap();
        let mut sealed = NonceRecord::default();
        sealed.check(&key(1), &[7; 32], &[2; 32]).unwrap();
        let _ = memory.take_changed();
        memory.merge(&sealed);
        assert!(memory.blocked(&key(1)));
        assert!(memory.take_changed());
    }

    #[test]
    fn a_repeated_r_over_another_digest_blocks_the_key() {
        let mut record = NonceRecord::default();
        assert_eq!(record.check(&key(1), &[7; 32], &[1; 32]), Ok(()));
        assert!(record.take_changed());
        // The same digest again with the same r: a deterministic signer, allowed, nothing new.
        assert_eq!(record.check(&key(1), &[7; 32], &[1; 32]), Ok(()));
        assert!(!record.take_changed());
        // Another key with the same r: its own record.
        assert_eq!(record.check(&key(2), &[7; 32], &[2; 32]), Ok(()));
        assert!(!record.blocked(&key(1)));
        // The same r over another digest: refused, the key blocked, every later signature too.
        assert_eq!(
            record.check(&key(1), &[7; 32], &[2; 32]),
            Err(NonceRepeated)
        );
        assert!(record.take_changed());
        assert!(record.blocked(&key(1)));
        assert!(!record.blocked(&key(2)));
        assert_eq!(
            record.check(&key(1), &[8; 32], &[3; 32]),
            Err(NonceRepeated)
        );
        assert_eq!(record.blocked_keys(), 1);
    }

    #[test]
    fn the_record_is_bounded_and_round_trips() {
        let mut record = NonceRecord::default();
        for n in 0..=u16::try_from(MAX_PER_KEY).unwrap() {
            let [a, b] = n.to_be_bytes();
            let mut r = [0_u8; 32];
            r[0] = a;
            r[1] = b;
            record.check(&key(1), &r, &r).unwrap();
        }
        // The oldest (r = 0) went: it no longer conflicts.
        assert_eq!(record.check(&key(1), &[0; 32], &[9; 32]), Ok(()));
        let mut r1 = [0_u8; 32];
        r1[1] = 5;
        let value = record.to_json().unwrap();
        let mut back = NonceRecord::from_json(&value).unwrap();
        assert_eq!(back.keys, record.keys);
        assert_eq!(back.check(&key(1), &r1, &[9; 32]), Err(NonceRepeated));
        assert!(back.blocked(&key(1)));
        let blocked = NonceRecord::from_json(&back.to_json().unwrap()).unwrap();
        assert!(blocked.blocked(&key(1)));
        assert!(NonceRecord::default().to_json().is_none());
        // Keys: the least recently used unblocked key goes, a blocked key stays.
        let mut many = blocked;
        for n in 0..u8::try_from(MAX_KEYS + 3).unwrap() {
            many.check(&key(n.wrapping_add(10)), &[n; 32], &[n; 32])
                .unwrap();
        }
        assert_eq!(many.keys.len(), MAX_KEYS);
        assert!(many.blocked(&key(1)));
    }

    /// 2026-12-14 (A7-13 review): a sealed record laid under the one in memory keeps every block
    /// and pair of both; the record in memory never loses one.
    #[test]
    fn a_merge_keeps_every_block_and_pair() {
        let mut memory = NonceRecord::default();
        memory.check(&key(1), &[7; 32], &[1; 32]).unwrap();
        assert!(memory.check(&key(1), &[7; 32], &[2; 32]).is_err());
        memory.check(&key(2), &[8; 32], &[1; 32]).unwrap();
        let mut sealed = NonceRecord::default();
        sealed.check(&key(2), &[9; 32], &[1; 32]).unwrap();
        sealed.check(&key(3), &[5; 32], &[1; 32]).unwrap();
        assert!(sealed.check(&key(3), &[5; 32], &[2; 32]).is_err());
        let _ = memory.take_changed();
        // A stale copy (the record before the block) takes nothing back.
        let stale = NonceRecord::default();
        memory.merge(&stale);
        assert!(!memory.take_changed());
        assert!(memory.blocked(&key(1)));
        memory.merge(&sealed);
        assert!(memory.take_changed());
        assert!(memory.blocked(&key(1)) && memory.blocked(&key(3)));
        assert!(!memory.blocked(&key(2)));
        // Key 2 has both pairs: r 9 over another digest is a repeat now, r 8 too.
        assert_eq!(
            memory.clone().check(&key(2), &[9; 32], &[3; 32]),
            Err(NonceRepeated)
        );
        assert_eq!(
            memory.clone().check(&key(2), &[8; 32], &[3; 32]),
            Err(NonceRepeated)
        );
        // Merging the same again changes nothing.
        memory.merge(&sealed);
        assert!(!memory.take_changed());
        memory.mark_unsaved();
        assert!(memory.take_changed());
    }

    #[test]
    fn a_record_this_build_does_not_write_is_refused() {
        let mut record = NonceRecord::default();
        record.check(&key(1), &[7; 32], &[1; 32]).unwrap();
        let good = String::from_utf8(yw_json::to_vec(&record.to_json().unwrap())).unwrap();
        let parse = |text: &str| {
            yw_json::parse(text.as_bytes(), &yw_json::Limits::RESPONSE)
                .ok()
                .and_then(|value| NonceRecord::from_json(&value))
        };
        assert!(parse(&good).is_some());
        let empty_seen = format!("[{{\"key\":\"{}\",\"seen\":\"\"}}]", "0".repeat(32));
        assert!(parse(&empty_seen).is_some());
        for bad in [
            "[]".to_owned(),
            "{}".to_owned(),
            good.replace("\"seen\":\"", "\"seen\":\"0"),
            good.replace("\"key\":\"", "\"key\":\"00"),
            good.replace('}', ",\"blocked\":false}"),
            good.replace('}', ",\"other\":1}"),
            format!("[{{\"key\":\"zz{}\",\"seen\":\"\"}}]", "0".repeat(30)),
            format!("[{{\"key\":\"{}\",\"seen\":\"\"}}]", "0".repeat(32)) + "x",
            format!("[{0},{0}]", &good[1..good.len() - 1]),
        ] {
            assert!(parse(&bad).is_none(), "{bad}");
        }
    }
}
