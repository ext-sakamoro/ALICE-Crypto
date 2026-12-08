//! `fragment`: an envelope and its key carried in a URL fragment as `k=<key>&m=<envelope>`
//!
//! oracle: fragments built here from `envelope::seal_envelope` and `base64::Base64::URL_SAFE_NO_PAD`
//! (not from `seal_fragment`) open to the plaintext; what `seal_fragment` writes opens through
//! `open_envelope` with the key it names. Every prefix of a fragment and every flipped bit of its
//! envelope is refused, each with the error its cause names (wrong key, truncation, swapped or
//! malformed parameters, header, authentication)
#![cfg(all(feature = "aead", feature = "rng"))]

use alice_crypto::base64::{Base64, Base64Error};
use alice_crypto::envelope::{open_envelope, seal_envelope, ENVELOPE_OVERHEAD};
use alice_crypto::fragment::{open_fragment, seal_fragment, FragmentError};
use alice_crypto::Key;

const B64: Base64 = Base64::URL_SAFE_NO_PAD;
const KEY_ID: u32 = 7;
const AAD: &[u8] = b"app-link-v1";

fn key(b: u8) -> Key {
    Key::from_bytes([b; 32])
}

/// A fragment made without `seal_fragment`
fn hand_made(k: &Key, plaintext: &[u8]) -> String {
    let sealed = seal_envelope(k, KEY_ID, AAD, plaintext).unwrap();
    format!("k={}&m={}", B64.encode(&k.0), B64.encode(&sealed))
}

fn parts(fragment: &str) -> (&str, &str) {
    let (k, m) = fragment.split_once('&').unwrap();
    (k.strip_prefix("k=").unwrap(), m.strip_prefix("m=").unwrap())
}

#[test]
fn a_hand_made_fragment_opens_to_the_plaintext() {
    for len in [0usize, 1, 31, 32, 33, 200] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 5) as u8).collect();
        let f = hand_made(&key(3), &plaintext);
        assert_eq!(open_fragment(&f, KEY_ID, AAD).unwrap(), plaintext);
    }
}

#[test]
fn seal_fragment_writes_the_key_and_an_envelope_that_open_envelope_opens() {
    let k = key(9);
    let f = seal_fragment(&k, KEY_ID, AAD, b"hello").unwrap();
    let (kt, mt) = parts(&f);
    // 32 key bytes are 43 symbols without padding; only the URL-safe alphabet appears
    assert_eq!(kt.len(), 43);
    assert!(
        f.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_=&".contains(&c)),
        "{f}"
    );
    assert_eq!(B64.decode(kt).unwrap(), k.0);
    let sealed = B64.decode(mt).unwrap();
    assert_eq!(sealed.len(), ENVELOPE_OVERHEAD + 5);
    assert_eq!(open_envelope(&k, KEY_ID, AAD, &sealed).unwrap(), b"hello");
    assert_eq!(open_fragment(&f, KEY_ID, AAD).unwrap(), b"hello");
}

#[test]
fn another_key_in_the_fragment_is_refused_as_authentication() {
    let f = hand_made(&key(1), b"secret");
    let (_, mt) = parts(&f);
    let wrong = format!("k={}&m={mt}", B64.encode(&key(2).0));
    assert_eq!(
        open_fragment(&wrong, KEY_ID, AAD),
        Err(FragmentError::Authentication)
    );
}

#[test]
fn every_prefix_of_a_fragment_is_refused_and_the_cut_envelope_says_truncated() {
    let f = hand_made(&key(4), b"a message long enough to cut in many places");
    let (_, mt) = parts(&f);
    let m_start = f.len() - mt.len();
    let mut truncated = 0usize;
    for cut in 0..f.len() {
        let r = open_fragment(&f[..cut], KEY_ID, AAD);
        assert!(r.is_err(), "prefix {cut} opened");
        if cut >= m_start {
            let text = &f[m_start..cut];
            let decoded = B64.decode(text);
            match decoded {
                Ok(bytes) if bytes.len() < ENVELOPE_OVERHEAD => {
                    assert_eq!(r, Err(FragmentError::Truncated), "prefix {cut}");
                    truncated += 1;
                }
                Ok(_) => assert_eq!(r, Err(FragmentError::Authentication), "prefix {cut}"),
                Err(e) => assert_eq!(r, Err(FragmentError::Message(e)), "prefix {cut}"),
            }
        }
    }
    assert!(truncated > 0);
}

#[test]
fn every_flipped_bit_of_the_envelope_is_refused() {
    let k = key(5);
    let sealed = seal_envelope(&k, KEY_ID, AAD, b"flip me").unwrap();
    let mut refused = 0usize;
    for byte in 0..sealed.len() {
        for bit in 0..8 {
            let mut s = sealed.clone();
            s[byte] ^= 1 << bit;
            let f = format!("k={}&m={}", B64.encode(&k.0), B64.encode(&s));
            let r = open_fragment(&f, KEY_ID, AAD);
            match byte {
                0 => assert!(
                    matches!(r, Err(FragmentError::UnsupportedVersion(_))),
                    "{r:?}"
                ),
                1..=4 => assert!(
                    matches!(r, Err(FragmentError::KeyIdMismatch { .. })),
                    "{r:?}"
                ),
                _ => assert_eq!(r, Err(FragmentError::Authentication)),
            }
            refused += 1;
        }
    }
    assert_eq!(refused, sealed.len() * 8);
}

#[test]
fn swapped_parameters_are_refused_by_name() {
    let f = hand_made(&key(6), b"x");
    let (kt, mt) = parts(&f);
    assert_eq!(
        open_fragment(&format!("m={mt}&k={kt}"), KEY_ID, AAD),
        Err(FragmentError::SwappedParameters)
    );
    // the values swapped under the right names: the key text is a 32-byte value, not an envelope
    assert_eq!(
        open_fragment(&format!("k={mt}&m={kt}"), KEY_ID, AAD),
        Err(FragmentError::KeyLength(B64.decode(mt).unwrap().len()))
    );
}

#[test]
fn a_fragment_of_another_shape_is_malformed() {
    let f = hand_made(&key(8), b"y");
    let (kt, mt) = parts(&f);
    for bad in [
        String::new(),
        format!("#k={kt}&m={mt}"),
        format!("k={kt}"),
        format!("m={mt}"),
        format!("k={kt}&m={mt}&x=1"),
        format!("k={kt}&k={kt}"),
        format!("m={mt}&m={mt}"),
        format!("k={kt};m={mt}"),
        format!("K={kt}&m={mt}"),
        format!("k={kt}&&m={mt}"),
        format!("k{kt}&m={mt}"),
        format!("k={kt}&m={mt}&"),
    ] {
        assert_eq!(
            open_fragment(&bad, KEY_ID, AAD),
            Err(FragmentError::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn a_key_that_is_not_32_bytes_or_not_base64url_is_refused() {
    let f = hand_made(&key(10), b"z");
    let (_, mt) = parts(&f);
    for n in [0usize, 16, 31, 33, 64] {
        let kt = B64.encode(&vec![1u8; n]);
        assert_eq!(
            open_fragment(&format!("k={kt}&m={mt}"), KEY_ID, AAD),
            Err(FragmentError::KeyLength(n))
        );
    }
    let padded = Base64::STANDARD.encode(&[1u8; 32]);
    assert_eq!(
        open_fragment(&format!("k={padded}&m={mt}"), KEY_ID, AAD),
        Err(FragmentError::Key(Base64Error::InvalidSymbol))
    );
}

#[test]
fn another_associated_data_or_key_id_is_refused() {
    let f = hand_made(&key(11), b"w");
    assert_eq!(
        open_fragment(&f, KEY_ID, b"other"),
        Err(FragmentError::Authentication)
    );
    assert_eq!(
        open_fragment(&f, KEY_ID + 1, AAD),
        Err(FragmentError::KeyIdMismatch {
            expected: KEY_ID + 1,
            found: KEY_ID
        })
    );
}

#[test]
fn the_error_says_what_failed() {
    for e in [
        FragmentError::Malformed,
        FragmentError::SwappedParameters,
        FragmentError::Key(Base64Error::InvalidLength),
        FragmentError::KeyLength(3),
        FragmentError::Message(Base64Error::NonCanonical),
        FragmentError::Truncated,
        FragmentError::UnsupportedVersion(9),
        FragmentError::KeyIdMismatch {
            expected: 1,
            found: 2,
        },
        FragmentError::Authentication,
    ] {
        assert!(!e.to_string().is_empty());
    }
}
