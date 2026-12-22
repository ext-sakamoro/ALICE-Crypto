//! `fragment_v2`: a fragment that says why it does not open
//!
//! oracle: the fixed fragment was written by another implementation (Python: blake3 and libsodium). The
//! fragments under test are built here from the byte layout, blake3 and the cipher (not by
//! `seal_fragment_v2`). The expected reason of every damaged fragment comes from the position that was
//! touched, and the number of each reason is counted from the format before the run: with p plaintext bytes
//! the message is n = 52 + p bytes, M = ceil(4n/3) characters, the fragment F = 48 + M
#![cfg(all(feature = "aead", feature = "hash", feature = "rng"))]

use std::collections::BTreeSet;

use alice_crypto::base64::Base64;
use alice_crypto::fragment_v2::{
    open_fragment_v2, seal_fragment_v2, FragmentV2Error, FRAGMENT_V2_MAX_PLAINTEXT,
};
use alice_crypto::stream::{decrypt_in_place_aead, encrypt_in_place_aead, Nonce};
use alice_crypto::Key;
use FragmentV2Error::{Altered, Cut, Damaged, WrongKey};

const B64: Base64 = Base64::URL_SAFE_NO_PAD;
const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const KEY_ID: u32 = 7;
const AAD: &[u8] = b"aad";
/// First character of the key, of the message and of the message past its head
const KEY_AT: usize = 2;
const MESSAGE_AT: usize = 48;
const BODY_AT: usize = 64;
/// Every remainder of the message length by 3, and a longer one
const LENGTHS: [usize; 5] = [0, 1, 2, 3, 200];

const FIXED: &str = "k=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&m=AgAAAAcAADmmdaoEQEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXvFxpHL8zuIzx3xf7bpjVvmdeiNki";

fn key_bytes() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}

fn check(key: &[u8; 32], head: &[u8]) -> [u8; 4] {
    let k = blake3::derive_key("alice-crypto fragment v2 key check", key);
    blake3::keyed_hash(&k, head).as_bytes()[..4]
        .try_into()
        .unwrap()
}

/// A message built from the layout, with the version, key id and length given
fn message(key: &[u8; 32], version: u8, key_id: u32, total: u32, plaintext: &[u8]) -> Vec<u8> {
    let mut m = vec![version];
    m.extend(key_id.to_be_bytes());
    m.extend(&total.to_be_bytes()[1..]);
    m.extend(check(key, &m));
    let aad = [&m[..], AAD].concat();
    let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
    let mut body = plaintext.to_vec();
    body.resize(plaintext.len() + 16, 0);
    encrypt_in_place_aead(
        &Key::from_bytes(*key),
        &Nonce(nonce),
        &mut body,
        plaintext.len(),
        &aad,
    )
    .unwrap();
    m.extend(nonce);
    m.extend(body);
    m
}

fn text(key: &[u8; 32], message: &[u8]) -> String {
    format!("k={}&m={}", B64.encode(key), B64.encode(message))
}

fn plain(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 5) as u8).collect()
}

fn hand_made(plaintext: &[u8]) -> String {
    let total = 52 + plaintext.len() as u32;
    text(
        &key_bytes(),
        &message(&key_bytes(), 2, KEY_ID, total, plaintext),
    )
}

fn open(fragment: &str) -> Result<Vec<u8>, FragmentV2Error> {
    open_fragment_v2(fragment, KEY_ID, AAD)
}

fn replaced(fragment: &str, at: usize, with: char) -> String {
    let mut s = fragment.to_string();
    s.replace_range(at..=at, with.encode_utf8(&mut [0; 4]));
    s
}

fn symbol(c: u8) -> usize {
    ALPHABET.bytes().position(|a| a == c).unwrap()
}

/// How many of the 64 symbols can end a text of `chars` characters (the bits past the last byte are 0)
fn last_symbol_step(chars: usize) -> usize {
    match chars % 4 {
        0 => 1,
        2 => 16,
        3 => 4,
        _ => unreachable!("no such length"),
    }
}

/// Counts of [cut, wrong key, altered, damaged]
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally([usize; 4]);

impl Tally {
    fn add(&mut self, fragment: &str, expected: FragmentV2Error) {
        assert_eq!(open(fragment), Err(expected), "{fragment}");
        let i = [Cut, WrongKey, Altered, Damaged]
            .iter()
            .position(|e| *e == expected)
            .unwrap();
        self.0[i] += 1;
    }
}

#[test]
fn the_fixed_fragment_of_another_implementation_opens() {
    assert_eq!(open(FIXED).unwrap(), b"hello");
    assert_eq!(hand_made(b"hello"), FIXED);
}

#[test]
fn what_seal_writes_reads_back_by_the_layout() {
    let k = key_bytes();
    let f = seal_fragment_v2(&Key::from_bytes(k), KEY_ID, AAD, b"hello").unwrap();
    assert_eq!(&f[KEY_AT..45], B64.encode(&k));
    let m = B64.decode(&f[MESSAGE_AT..]).unwrap();
    assert_eq!(m.len(), 57);
    assert_eq!(m[..8], [2, 0, 0, 0, 7, 0, 0, 57]);
    assert_eq!(m[8..12], check(&k, &m[..8]));
    let mut body = m[36..].to_vec();
    let n = decrypt_in_place_aead(
        &Key::from_bytes(k),
        &Nonce(m[12..36].try_into().unwrap()),
        &mut body,
        &[&m[..12], AAD].concat(),
    )
    .unwrap();
    assert_eq!(&body[..n], b"hello");
    // the nonce is drawn for every fragment
    let g = seal_fragment_v2(&Key::from_bytes(k), KEY_ID, AAD, b"hello").unwrap();
    assert_ne!(f, g);
}

#[test]
fn every_good_fragment_opens() {
    let mut opened = 0;
    for len in LENGTHS {
        assert_eq!(open(&hand_made(&plain(len))).unwrap(), plain(len));
        opened += 1;
    }
    for i in 0..1000 {
        let key = Key::generate().unwrap();
        let f = seal_fragment_v2(&key, KEY_ID, AAD, &plain(i % 300)).unwrap();
        assert_eq!(open(&f).unwrap(), plain(i % 300));
        opened += 1;
    }
    assert_eq!(opened, 1005);
}

#[test]
fn every_beginning_is_cut_and_the_empty_one_is_damaged() {
    for (len, cuts) in LENGTHS.into_iter().zip([117, 118, 119, 121, 383]) {
        let f = hand_made(&plain(len));
        let mut t = Tally::default();
        for end in 0..f.len() {
            t.add(&f[..end], if end == 0 { Damaged } else { Cut });
        }
        assert_eq!(t, Tally([cuts, 0, 0, 1]));
    }
}

#[test]
fn a_beginning_that_is_not_well_formed_is_damage_and_not_a_cut() {
    let f = hand_made(&plain(1));
    assert_eq!(f.len(), 119);
    let mut outside = Tally::default();
    let mut spare = Tally::default();
    for end in 1..f.len() {
        for at in (KEY_AT..45)
            .chain(MESSAGE_AT..f.len())
            .filter(|at| *at < end)
        {
            for c in ['.', ' ', '%', 'あ'] {
                outside.add(&replaced(&f[..end], at, c), Damaged);
            }
        }
        // a whole key whose last character sets one of the 2 bits past its last byte
        if end >= 45 {
            for (_, c) in ALPHABET.chars().enumerate().filter(|(v, _)| v % 4 != 0) {
                spare.add(&replaced(&f[..end], 44, c), Damaged);
            }
        }
    }
    // a character at `at` is in the 118 - at beginnings longer than it: 4085 over the key, 2485 over the message
    assert_eq!(outside, Tally([0, 0, 0, 4 * (4085 + 2485)]));
    assert_eq!(spare, Tally([0, 0, 0, 48 * (119 - 45)]));
}

#[test]
fn one_changed_character_of_the_key_is_another_key() {
    let f = hand_made(&plain(1));
    let mut t = Tally::default();
    for at in KEY_AT..45 {
        for (value, c) in ALPHABET.chars().enumerate() {
            if f.as_bytes()[at] == c as u8 {
                continue;
            }
            // 43 characters hold 258 bits: the last one must leave its low 2 bits 0
            let written = at < 44 || value % 4 == 0;
            t.add(
                &replaced(&f, at, c),
                if written { WrongKey } else { Damaged },
            );
        }
    }
    assert_eq!(t, Tally([0, 2661, 0, 48]));
}

#[test]
fn one_changed_character_of_the_head_is_another_key_only_in_the_key_check() {
    let f = hand_made(&plain(1));
    let mut t = Tally::default();
    for at in MESSAGE_AT..BODY_AT {
        let old = symbol(f.as_bytes()[at]);
        for (value, c) in ALPHABET.chars().enumerate() {
            if value == old {
                continue;
            }
            // the key check starts at bit 64 of the message: the low 2 bits of character 10
            let only_check = match at - MESSAGE_AT {
                0..=9 => false,
                10 => value >> 2 == old >> 2,
                _ => true,
            };
            t.add(
                &replaced(&f, at, c),
                if only_check { WrongKey } else { Damaged },
            );
        }
    }
    assert_eq!(t, Tally([0, 318, 0, 690]));
}

#[test]
fn one_changed_character_past_the_head_is_altered() {
    let expected = [(3342, 60), (3417, 48), (3528, 0), (3594, 60), (20160, 0)];
    for (len, (altered, damaged)) in LENGTHS.into_iter().zip(expected) {
        let f = hand_made(&plain(len));
        let step = last_symbol_step(f.len() - MESSAGE_AT);
        let mut t = Tally::default();
        for at in BODY_AT..f.len() {
            for (value, c) in ALPHABET.chars().enumerate() {
                if f.as_bytes()[at] == c as u8 {
                    continue;
                }
                let written = at + 1 < f.len() || value % step == 0;
                t.add(
                    &replaced(&f, at, c),
                    if written { Altered } else { Damaged },
                );
            }
        }
        assert_eq!(t, Tally([0, 0, altered, damaged]));
    }
}

#[test]
fn one_lost_character_is_cut_only_past_the_head() {
    for (len, cuts) in LENGTHS.into_iter().zip([54, 55, 56, 58, 320]) {
        let f = hand_made(&plain(len));
        let mut t = Tally::default();
        for at in (KEY_AT..45).chain(MESSAGE_AT..f.len()) {
            let mut s = f.clone();
            s.remove(at);
            t.add(&s, if at < BODY_AT { Damaged } else { Cut });
        }
        assert_eq!(t, Tally([cuts, 0, 0, 43 + 16]));
    }
}

#[test]
fn characters_past_the_end_or_outside_the_alphabet_are_damage() {
    for (len, outside) in LENGTHS.into_iter().zip([452, 456, 460, 468, 1516]) {
        let f = hand_made(&plain(len));
        let mut past = Tally::default();
        for c in ALPHABET.chars() {
            for n in 1..=8 {
                past.add(&format!("{f}{}", c.to_string().repeat(n)), Damaged);
            }
        }
        assert_eq!(past, Tally([0, 0, 0, 512]));
        let mut t = Tally::default();
        for at in (KEY_AT..45).chain(MESSAGE_AT..f.len()) {
            for c in ['.', ' ', '%', 'あ'] {
                t.add(&replaced(&f, at, c), Damaged);
            }
        }
        assert_eq!(t, Tally([0, 0, 0, outside]));
    }
}

#[test]
fn a_lost_beginning_is_damage() {
    let mut seen = 0;
    for len in LENGTHS {
        let f = hand_made(&plain(len));
        for from in 1..f.len() {
            // a lone `k` is also how a fragment begins
            let expected = if &f[from..] == "k" { Cut } else { Damaged };
            assert_eq!(open(&f[from..]), Err(expected), "{}", &f[from..]);
            seen += 1;
        }
    }
    assert_eq!(seen, 117 + 118 + 119 + 121 + 383);
}

#[test]
fn another_shape_is_damage() {
    let f = hand_made(b"hello");
    let (k, m) = (&f[KEY_AT..45], &f[MESSAGE_AT..]);
    let mut t = Tally::default();
    for bad in [
        format!("m={m}&k={k}"),
        format!("#{f}"),
        format!("{f}&x=1"),
        format!("{f}&utm_source=x"),
        format!("{f}&"),
        format!("k={k}&&m={m}"),
        format!("k={k};m={m}"),
        format!("K={k}&m={m}"),
        format!("k={k}&M={m}"),
        format!("k={}&m={m}", &k[..42]),
        format!("k={k}A&m={m}"),
        format!("k={k}A"),
        format!("k=&m={m}"),
        f.replace('=', "%3D"),
        f.replace('&', "%26"),
        f.replace('=', "%3D").replace('&', "%26"),
        format!("{f}。"),
        format!("{f})"),
        format!("{f}="),
        format!("{f}."),
        format!("{f}\n"),
    ] {
        t.add(&bad, Damaged);
    }
    assert_eq!(t, Tally([0, 0, 0, 21]));
}

#[test]
fn ten_thousand_other_keys_are_wrong_keys() {
    let f = hand_made(b"hello");
    let mut t = Tally::default();
    for i in 0..10_000u32 {
        let other = blake3::hash(&i.to_be_bytes());
        t.add(
            &format!("k={}{}", B64.encode(other.as_bytes()), &f[45..]),
            WrongKey,
        );
    }
    assert_eq!(t, Tally([0, 10_000, 0, 0]));
}

#[test]
fn another_key_id_is_damage_and_other_associated_data_is_altered() {
    assert_eq!(open_fragment_v2(FIXED, KEY_ID + 1, AAD), Err(Damaged));
    assert_eq!(open_fragment_v2(FIXED, KEY_ID, b"other"), Err(Altered));
}

#[test]
fn two_faults_at_once_are_damage() {
    let f = hand_made(b"hello");
    let m = &f[MESSAGE_AT..];
    let zero = B64.encode(&[0; 32]);
    let mut t = Tally::default();
    for end in 16..m.len() {
        t.add(&format!("k={zero}&m={}", &m[..end]), Damaged);
    }
    // another length in the head, whose key check was made for the true one
    let head = B64.decode(&m[..16]).unwrap();
    let mut lengths = 0;
    for total in (52u32..200).filter(|t| *t != 57) {
        let mut h = head.clone();
        h[5..8].copy_from_slice(&total.to_be_bytes()[1..]);
        for end in (16..m.len()).filter(|e| *e != (total as usize * 4).div_ceil(3)) {
            t.add(
                &format!("{}{}{}", &f[..MESSAGE_AT], B64.encode(&h), &m[16..end]),
                Damaged,
            );
        }
        lengths += 1;
    }
    assert_eq!(lengths, 147);
    // 60 cuts of the 76 characters; totals 52 to 56 need 70, 71, 72, 74 and 75 characters, skipped once each
    assert_eq!(t, Tally([0, 0, 0, 60 + 147 * 60 - 5]));
}

#[test]
fn another_version_and_a_length_below_the_overhead_are_damage() {
    let k = key_bytes();
    for version in (0..=255u8).filter(|v| *v != 2) {
        assert_eq!(
            open(&text(&k, &message(&k, version, KEY_ID, 57, b"hello"))),
            Err(Damaged)
        );
    }
    // the message is as long as its length field says (12 bytes, the head, at the least), and its key check
    // holds: nothing but the length itself is wrong
    let mut short = 0;
    for total in 0..52u32 {
        let mut m = message(&k, 2, KEY_ID, total, b"hello");
        m.truncate(total.max(12) as usize);
        assert_eq!(open(&text(&k, &m)), Err(Damaged), "length {total}");
        short += 1;
    }
    assert_eq!(short, 52);
    let v1 = alice_crypto::fragment::seal_fragment(&Key::from_bytes(k), KEY_ID, AAD, b"hello");
    assert_eq!(open(&v1.unwrap()), Err(Damaged));
}

#[test]
fn the_longest_plaintext_seals_and_one_more_byte_does_not() {
    assert_eq!(FRAGMENT_V2_MAX_PLAINTEXT, 16_777_163);
    let key = Key::from_bytes(key_bytes());
    let mut p = vec![0u8; FRAGMENT_V2_MAX_PLAINTEXT];
    let f = seal_fragment_v2(&key, KEY_ID, AAD, &p).unwrap();
    let head = B64.decode(&f[MESSAGE_AT..BODY_AT]).unwrap();
    assert_eq!(head[5..8], [0xff; 3]);
    p.push(0);
    assert_eq!(
        seal_fragment_v2(&key, KEY_ID, AAD, &p),
        Err(FragmentV2Error::TooLong(p.len()))
    );
}

#[test]
fn arbitrary_text_is_refused_without_a_panic() {
    let pieces = [
        "k",
        "=",
        "&",
        "m",
        "k=",
        "&m=",
        "A",
        "_",
        "あ",
        "%",
        "#",
        "\u{0}",
        "AgAAAAcAADmm",
    ];
    let mut reasons = BTreeSet::new();
    for i in 0..20_000u32 {
        let r = blake3::hash(&i.to_le_bytes());
        let mut s = String::new();
        for b in &r.as_bytes()[1..=usize::from(r.as_bytes()[0] % 31)] {
            s.push_str(pieces[usize::from(*b) % pieces.len()]);
        }
        reasons.insert(open(&s).unwrap_err().to_string());
    }
    assert!(reasons.len() > 1, "{reasons:?}");
}

#[test]
fn the_error_says_what_failed() {
    let all = [Cut, WrongKey, Altered, Damaged, FragmentV2Error::TooLong(3)];
    let texts: BTreeSet<String> = all.iter().map(ToString::to_string).collect();
    assert_eq!(texts.len(), all.len());
}
