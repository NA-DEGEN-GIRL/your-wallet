//! `bio.ywb` format tests (spec/02 §5.6, spec/09 §3.12; 2026-12-04 A5-3): the vector, the
//! fixed fields, the record's age rules and what `Debug` shows. The vault-level cases (unlock with
//! the DEK against the password path, rotations, kill points, fuzz-lite) are `vault::tests::bio`.

use sha2::{Digest, Sha256};

use super::{
    BioError, BioKey, BootFacts, FILE_LEN, PASSWORD_MAX_AGE_MS, PasswordDue, WRAPPED_KEY_LEN, due,
    open, password_due_hint, refresh_with, seal_parts, wrapped_key,
};
use crate::entropy::ScriptedRandom;
use crate::hex;

fn seq<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0_u8; N];
    for (offset, byte) in out.iter_mut().enumerate() {
        *byte = start.wrapping_add(u8::try_from(offset).unwrap());
    }
    out
}

const AT: BootFacts = BootFacts {
    boot_count: 7,
    elapsed_ms: 123_456_789,
};

/// `ct ‖ tag` of the sealed DEK and `record ‖ tag` of the record of [`vector`], and the SHA-256
/// of the whole file: computed independently with Node's `chacha20-poly1305` after a
/// hand-written `HChaCha20` (checked against draft-irtf-cfrg-xchacha §2.2.1) and Node's
/// `hkdfSync` (2026-12-04 A5-3 review: recomputed for the record in the clear; the DEK part is
/// unchanged).
const VECTOR_DEK: &str = "5d180f883f7252cc70f71af6040a4f9e6d04836f8bc650e2b93806725364b45de5fbb9fb593f584d4bd23aa903e64d97";
const VECTOR_RECORD: &str = "070000000000000015cd5b0700000000eb64ba1e3a0e3dc73b459ffe3bad8340";
const VECTOR_SHA256: &str = "7c4b7f8bbe27d188b8fa0d28cfe63b06c86cfe1861e28df723b2a2e6a49bb37c";

fn vector_key() -> BioKey {
    BioKey::from_answer(&seq::<32>(0x00)).unwrap()
}

fn vector_file() -> Vec<u8> {
    seal_parts(
        &vector_key(),
        &[0x77; WRAPPED_KEY_LEN],
        &seq(0xa0),
        &seq(0x40),
        AT,
        &seq(0x20),
        &seq(0x60),
    )
    .unwrap()
}

/// The spec/02 §5.6 vector: bio key 00..1f, wrapped key 77×60, key-section hash a0..bf, DEK
/// 40..5f, DEK nonce 20..37, record nonce 60..77, record (7, 123456789).
#[test]
fn vector() {
    let file = vector_file();
    assert_eq!(file.len(), FILE_LEN);
    assert_eq!(&file[..8], b"YWB2\x01\x01\x3c\x00");
    assert_eq!(&file[8..68], &[0x77; 60]);
    assert_eq!(&file[68..100], &seq::<32>(0xa0));
    assert_eq!(&file[100..124], &seq::<24>(0x20));
    assert_eq!(hex::encode(&file[124..172]), VECTOR_DEK);
    assert_eq!(&file[172..196], &seq::<24>(0x60));
    assert_eq!(hex::encode(&file[196..228]), VECTOR_RECORD);
    assert_eq!(hex::encode(&Sha256::digest(&file)), VECTOR_SHA256);
    assert_eq!(wrapped_key(&file), Ok([0x77; 60]));
    let opened = open(&vector_key(), &file, &seq(0xa0), AT).unwrap();
    assert_eq!(opened.dek(), &seq::<32>(0x40));
    assert_eq!(opened.section(), &seq::<32>(0xa0));
}

#[test]
fn every_fixed_field_and_length_is_checked() {
    let file = vector_file();
    let key = vector_key();
    // Magic (the never-used `YWB1` too), version (a downgrade or a newer one), kind, key length.
    for (at, value) in [
        (3, b'1'),
        (0, b'X'),
        (4, 0),
        (4, 2),
        (5, 0),
        (5, 2),
        (6, 0x3b),
        (7, 1),
    ] {
        let mut bad = file.clone();
        bad[at] = value;
        assert_eq!(
            open(&key, &bad, &seq(0xa0), AT).err(),
            Some(BioError::Damaged),
            "{at}"
        );
        assert_eq!(wrapped_key(&bad), Err(BioError::Damaged), "{at}");
    }
    for len in [0, 8, 227, 229, 456] {
        let mut bad = file.clone();
        bad.resize(len, 0);
        assert_eq!(
            open(&key, &bad, &seq(0xa0), AT).err(),
            Some(BioError::Damaged),
            "{len}"
        );
    }
}

/// Every single bit of the file is covered: a flip in the hash is `Stale` (checked before any
/// key is used), anywhere else `Damaged` or `Refused` — never the DEK.
#[test]
fn every_bit_is_bound() {
    let file = vector_file();
    let key = vector_key();
    for at in 0..FILE_LEN {
        for bit in 0..8 {
            let mut bad = file.clone();
            bad[at] ^= 1 << bit;
            let result = open(&key, &bad, &seq(0xa0), AT).map(|_| ());
            let expected = match at {
                0..8 => BioError::Damaged,
                68..100 => BioError::Stale,
                _ => BioError::Refused,
            };
            assert_eq!(result, Err(expected), "byte {at} bit {bit}");
        }
    }
}

#[test]
fn another_key_section_or_bio_key_is_refused() {
    let file = vector_file();
    assert_eq!(
        open(&vector_key(), &file, &seq(0xa1), AT).err(),
        Some(BioError::Stale)
    );
    let other = BioKey::from_answer(&seq::<32>(0x01)).unwrap();
    assert_eq!(
        open(&other, &file, &seq(0xa0), AT).err(),
        Some(BioError::Refused)
    );
    assert!(BioKey::from_answer(&[0; 31]).is_none());
    assert!(BioKey::from_answer(&[0; 33]).is_none());
}

#[test]
fn the_record_asks_for_the_password_after_a_reboot_72_hours_or_a_clock_back() {
    let at = |boot_count, elapsed_ms| BootFacts {
        boot_count,
        elapsed_ms,
    };
    assert_eq!(PASSWORD_MAX_AGE_MS, 72 * 60 * 60 * 1000);
    let record = at(7, 1_000);
    assert_eq!(due(record, record), None);
    assert_eq!(due(record, at(7, 1_000 + PASSWORD_MAX_AGE_MS - 1)), None);
    assert_eq!(
        due(record, at(7, 1_000 + PASSWORD_MAX_AGE_MS)),
        Some(PasswordDue::Expired)
    );
    assert_eq!(due(record, at(7, u64::MAX)), Some(PasswordDue::Expired));
    assert_eq!(due(record, at(7, 999)), Some(PasswordDue::Backwards));
    assert_eq!(due(record, at(8, 1_000)), Some(PasswordDue::Reboot));
    assert_eq!(due(record, at(6, 1_000)), Some(PasswordDue::Reboot));
    assert_eq!(due(record, at(8, 0)), Some(PasswordDue::Reboot));

    let file = vector_file();
    let key = vector_key();
    for (now, reason) in [
        (at(8, AT.elapsed_ms), PasswordDue::Reboot),
        (
            at(7, AT.elapsed_ms + PASSWORD_MAX_AGE_MS),
            PasswordDue::Expired,
        ),
        (at(7, AT.elapsed_ms - 1), PasswordDue::Backwards),
    ] {
        assert_eq!(
            open(&key, &file, &seq(0xa0), now).err(),
            Some(BioError::PasswordDue(reason))
        );
    }
    assert!(!BioError::PasswordDue(PasswordDue::Reboot).drops_file());
    assert!(BioError::Stale.drops_file() && BioError::Damaged.drops_file());
    assert!(BioError::Refused.drops_file());
}

/// The hint reads the record without the DEK (2026-12-04 A5-3 review): it gives what the
/// authenticated open would, but a record edited to look fresh, which the hint believes, is
/// refused by the open.
#[test]
fn the_hint_reads_the_record_before_the_fingerprint() {
    let file = vector_file();
    let key = vector_key();
    let at = |boot_count, elapsed_ms| BootFacts {
        boot_count,
        elapsed_ms,
    };
    for (now, reason) in [
        (AT, None),
        (at(8, AT.elapsed_ms), Some(PasswordDue::Reboot)),
        (
            at(7, AT.elapsed_ms + PASSWORD_MAX_AGE_MS),
            Some(PasswordDue::Expired),
        ),
        (at(7, AT.elapsed_ms - 1), Some(PasswordDue::Backwards)),
    ] {
        assert_eq!(password_due_hint(&file, now), Ok(reason));
        assert_eq!(
            open(&key, &file, &seq(0xa0), now).err(),
            reason.map(BioError::PasswordDue)
        );
    }
    // Edited to the boot of `now`: the hint believes it, the open does not.
    let mut edited = file.clone();
    edited[196] = 8;
    let now = at(8, AT.elapsed_ms);
    assert_eq!(password_due_hint(&edited, now), Ok(None));
    assert_eq!(
        open(&key, &edited, &seq(0xa0), now).err(),
        Some(BioError::Refused)
    );
    assert_eq!(password_due_hint(&file[..227], AT), Err(BioError::Damaged));
}

/// A refresh keeps bytes 0..172 and writes only a new record; it needs the DEK and the same key
/// section, and a record sealed under any other key (the bio key itself among them) is refused.
#[test]
fn refresh_writes_only_the_record_and_needs_the_dek() {
    let file = vector_file();
    let key = vector_key();
    let later = BootFacts {
        boot_count: 8,
        elapsed_ms: 5,
    };
    let mut rng = ScriptedRandom::new(&[]);
    let refreshed = refresh_with(&mut rng, &file, &seq(0xa0), &seq(0x40), later).unwrap();
    assert_eq!(&refreshed[..172], &file[..172]);
    assert_ne!(&refreshed[172..], &file[172..]);
    assert!(open(&key, &refreshed, &seq(0xa0), later).is_ok());
    assert_eq!(
        open(&key, &refreshed, &seq(0xa0), AT).err(),
        Some(BioError::PasswordDue(PasswordDue::Reboot))
    );
    // Another DEK, another section.
    assert_eq!(
        refresh_with(&mut rng, &file, &seq(0xa0), &seq(0x41), later).err(),
        Some(BioError::Refused)
    );
    assert_eq!(
        refresh_with(&mut rng, &file, &seq(0xa1), &seq(0x40), later).err(),
        Some(BioError::Stale)
    );
    // A record sealed under any key but the DEK's record key (here the bio key itself).
    let mut forged = file[..172].to_vec();
    super::append_record(&mut forged, key.expose(), later, &seq(0x10)).unwrap();
    assert_eq!(
        open(&key, &forged, &seq(0xa0), later).err(),
        Some(BioError::Refused)
    );
    // A record moved over from another file of the same DEK is bound to that file's bytes.
    let other = seal_parts(
        &key,
        &[0x77; WRAPPED_KEY_LEN],
        &seq(0xa0),
        &seq(0x40),
        later,
        &seq(0x21),
        &seq(0x61),
    )
    .unwrap();
    let mut moved = file[..172].to_vec();
    moved.extend_from_slice(&other[172..]);
    assert_eq!(
        open(&key, &moved, &seq(0xa0), later).err(),
        Some(BioError::Refused)
    );
}

#[test]
fn debug_shows_no_key() {
    let key = vector_key();
    assert_eq!(format!("{key:?}"), "BioKey(..)");
    let opened = open(&key, &vector_file(), &seq(0xa0), AT).unwrap();
    assert_eq!(format!("{opened:?}"), "BioDek(..)");
    for error in [
        BioError::Damaged,
        BioError::Stale,
        BioError::Refused,
        BioError::PasswordDue(PasswordDue::Expired),
    ] {
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn a_stuck_generator_makes_no_key() {
    let mut stuck = ScriptedRandom::new(&[0x42; 64]);
    assert!(BioKey::generate_with(&mut stuck).is_err());
    assert!(BioKey::generate().is_ok());
}
