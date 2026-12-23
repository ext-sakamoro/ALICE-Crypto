//! Version 2 of the [`fragment`](crate::fragment): one that says why it does not open
//!
//! The fragment is `k=<key>&m=<message>` as in version 1, both in base64url without padding. The message
//! starts with a head of 12 bytes (exactly 16 characters), which states the message's length and a check of
//! the key, so a cut fragment, another key and changed contents are told apart:
//!
//! | bytes | contents |
//! |---|---|
//! | 0 | version, 2 |
//! | 1-4 | key id, big-endian |
//! | 5-7 | length of the whole message in bytes, big-endian |
//! | 8-11 | key check: the first 4 bytes of keyed BLAKE3 over bytes 0-7, under a key derived from the message key ([`KEY_CHECK_CONTEXT`]) |
//! | 12-35 | nonce |
//! | 36- | XChaCha20-Poly1305 ciphertext and tag |
//!
//! The associated data of the cipher is bytes 0-11 (the whole head), then the caller's associated data, in
//! that order and with nothing between them.
//!
//! The key check depends on the key and the head only, not on the plaintext. Two fragments under one key
//! show that they share it, so seal every fragment under a fresh key.
//!
//! # Refusals
//!
//! [`open_fragment_v2`] judges in this order:
//!
//! 1. empty: [`FragmentV2Error::Damaged`]
//! 2. a well-formed beginning that ends before the head does: [`FragmentV2Error::Cut`]
//! 3. any other shape, a character outside base64url, a key that is not 43 characters, another version or key
//!    id, or a stated length below the fixed overhead: [`FragmentV2Error::Damaged`]
//! 4. fewer characters than the stated length needs: [`FragmentV2Error::Cut`] if the key check holds, else
//!    [`FragmentV2Error::Damaged`]; more characters: [`FragmentV2Error::Damaged`]
//! 5. bits set past the last byte of the key or the message: [`FragmentV2Error::Damaged`]
//! 6. the key check does not hold: [`FragmentV2Error::WrongKey`]
//! 7. the message does not authenticate: [`FragmentV2Error::Altered`]
//!
//! These are descriptions of what was found, not proofs of what happened: a character lost from the middle
//! reads as cut, a change to the key check alone reads as another key, and whoever holds the fragment holds
//! the key and can seal another one.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "rng")]
//! # fn main() -> Result<(), alice_crypto::fragment_v2::FragmentV2Error> {
//! use alice_crypto::fragment_v2::{open_fragment_v2, seal_fragment_v2, FragmentV2Error};
//! use alice_crypto::Key;
//!
//! let key = Key::from_bytes([7; 32]);
//! let fragment = seal_fragment_v2(&key, 0, b"app-v1", b"hello")?;
//! assert_eq!(open_fragment_v2(&fragment, 0, b"app-v1")?, b"hello");
//! let cut = &fragment[..fragment.len() - 3];
//! assert_eq!(open_fragment_v2(cut, 0, b"app-v1"), Err(FragmentV2Error::Cut));
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "rng"))]
//! # fn main() {}
//! ```

#[cfg(feature = "rng")]
use alloc::format;
#[cfg(feature = "rng")]
use alloc::string::String;
use alloc::vec::Vec;

use crate::base64::Base64;
use crate::hash::{derive_key, keyed_hash};
#[cfg(feature = "rng")]
use crate::stream::encrypt_in_place_aead;
use crate::stream::{decrypt_in_place_aead, CipherError, Key, Nonce, TAG_SIZE};
use zeroize::Zeroizing;

const B64: Base64 = Base64::URL_SAFE_NO_PAD;

/// The version byte of the head
pub const FRAGMENT_V2_VERSION: u8 = 2;
/// Bytes of the head: version, key id, length, key check
pub const FRAGMENT_V2_HEAD_SIZE: usize = 12;
/// Bytes a message adds to its plaintext: head, nonce and tag
pub const FRAGMENT_V2_OVERHEAD: usize = FRAGMENT_V2_HEAD_SIZE + Nonce::SIZE + TAG_SIZE;
/// The longest plaintext, in bytes: the length field has 24 bits
pub const FRAGMENT_V2_MAX_PLAINTEXT: usize = (1 << 24) - 1 - FRAGMENT_V2_OVERHEAD;
/// The BLAKE3 key-derivation context of the key check. The label names the format, not the library
pub const KEY_CHECK_CONTEXT: &str = "sealed fragment v2 key check";

/// Bytes of the head the key check covers
const CHECKED: usize = 8;
/// Characters of a 32-byte key
const KEY_CHARS: usize = 43;
/// Characters of the head
const HEAD_CHARS: usize = 16;

/// Why a version 2 fragment was not sealed or not opened (module documentation, "Refusals")
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FragmentV2Error {
    /// Part of the fragment is missing
    Cut,
    /// The key is not the one the message was sealed under
    WrongKey,
    /// Well-formed and the key's own, but the contents do not authenticate
    Altered,
    /// Not a fragment of this form
    Damaged,
    /// The plaintext is longer than [`FRAGMENT_V2_MAX_PLAINTEXT`] (sealing)
    TooLong(usize),
    /// Sealing failed (the random nonce could not be drawn, or encryption failed)
    Seal(CipherError),
}

impl core::fmt::Display for FragmentV2Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cut => f.write_str("fragment: part of it is missing"),
            Self::WrongKey => f.write_str("fragment: the key is not this message's"),
            Self::Altered => f.write_str("fragment: the contents do not authenticate"),
            Self::Damaged => f.write_str("fragment: not a version 2 fragment"),
            Self::TooLong(n) => write!(
                f,
                "fragment: a plaintext of {n} bytes, more than {FRAGMENT_V2_MAX_PLAINTEXT}"
            ),
            Self::Seal(e) => write!(f, "fragment: sealing failed: {e}"),
        }
    }
}

impl core::error::Error for FragmentV2Error {}

/// The key check of the head's first [`CHECKED`] bytes
fn key_check(key: &Key, checked: &[u8]) -> [u8; FRAGMENT_V2_HEAD_SIZE - CHECKED] {
    let check_key = Zeroizing::new(derive_key(KEY_CHECK_CONTEXT, &key.0));
    let h = keyed_hash(&check_key, checked).0;
    [h[0], h[1], h[2], h[3]]
}

fn full_aad(head: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(head.len() + aad.len());
    v.extend_from_slice(head);
    v.extend_from_slice(aad);
    v
}

/// Seal `plaintext` under `key`, labelled `key_id` and bound to `aad`, and write the version 2 fragment that
/// carries the key and the message (without the leading `#`)
///
/// # Errors
/// [`FragmentV2Error::TooLong`] past [`FRAGMENT_V2_MAX_PLAINTEXT`]; [`FragmentV2Error::Seal`] if the nonce
/// cannot be drawn or encryption fails
#[cfg(feature = "rng")]
pub fn seal_fragment_v2(
    key: &Key,
    key_id: u32,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, FragmentV2Error> {
    if plaintext.len() > FRAGMENT_V2_MAX_PLAINTEXT {
        return Err(FragmentV2Error::TooLong(plaintext.len()));
    }
    let total = FRAGMENT_V2_OVERHEAD + plaintext.len();
    let nonce = Nonce::generate().map_err(FragmentV2Error::Seal)?;

    let mut out = Vec::with_capacity(total);
    out.push(FRAGMENT_V2_VERSION);
    out.extend_from_slice(&key_id.to_be_bytes());
    // `total` is below 2^24, so the first of the four bytes is 0
    out.extend_from_slice(&(total as u32).to_be_bytes()[1..]);
    let check = key_check(key, &out);
    out.extend_from_slice(&check);
    let bound = full_aad(&out, aad);
    out.extend_from_slice(&nonce.0);
    let body = out.len();
    out.extend_from_slice(plaintext);
    out.resize(total, 0);
    encrypt_in_place_aead(key, &nonce, &mut out[body..], plaintext.len(), &bound)
        .map_err(FragmentV2Error::Seal)?;

    let key_text = Zeroizing::new(B64.encode(&key.0));
    Ok(format!("k={}&m={}", *key_text, B64.encode(&out)))
}

fn is_base64url(text: &str) -> bool {
    text.bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// The key a 43-character text writes, if it writes one
fn read_key(text: &str) -> Option<Key> {
    if text.len() != KEY_CHARS {
        return None;
    }
    // cleared on drop, and written straight into the `Key` (which clears itself), so no copy is left
    let bytes = Zeroizing::new(B64.decode(text).ok()?);
    let mut key = Key([0u8; Key::SIZE]);
    if bytes.len() != Key::SIZE {
        return None;
    }
    key.0.copy_from_slice(&bytes);
    Some(key)
}

/// Whether `text` is a non-empty beginning of a well-formed fragment that ends before its head does
fn ends_before_the_head(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("k=") else {
        return text == "k";
    };
    let Some((key_text, rest)) = rest.split_once('&') else {
        return is_base64url(rest)
            && (rest.len() < KEY_CHARS || (rest.len() == KEY_CHARS && read_key(rest).is_some()));
    };
    if read_key(key_text).is_none() {
        return false;
    }
    match rest.strip_prefix("m=") {
        Some(message) => message.len() < HEAD_CHARS && is_base64url(message),
        None => rest.is_empty() || rest == "m",
    }
}

/// Open a fragment written by [`seal_fragment_v2`] (without the leading `#`), expecting `key_id` and `aad`
///
/// # Errors
/// [`FragmentV2Error::Cut`], [`FragmentV2Error::WrongKey`], [`FragmentV2Error::Altered`] or
/// [`FragmentV2Error::Damaged`] (module documentation, "Refusals")
pub fn open_fragment_v2(
    fragment: &str,
    key_id: u32,
    aad: &[u8],
) -> Result<Vec<u8>, FragmentV2Error> {
    use FragmentV2Error::{Altered, Cut, Damaged, WrongKey};

    if ends_before_the_head(fragment) {
        return Err(Cut);
    }
    let (key_text, message) = fragment
        .strip_prefix("k=")
        .and_then(|rest| rest.split_once("&m="))
        .ok_or(Damaged)?;
    let key = read_key(key_text).ok_or(Damaged)?;
    if !is_base64url(message) {
        return Err(Damaged);
    }

    let head = message
        .get(..HEAD_CHARS)
        .and_then(|text| B64.decode(text).ok())
        .ok_or(Damaged)?;
    let id = key_id.to_be_bytes();
    if head[0] != FRAGMENT_V2_VERSION || head[1..5] != id {
        return Err(Damaged);
    }
    let total = usize::from(head[5]) << 16 | usize::from(head[6]) << 8 | usize::from(head[7]);
    if total < FRAGMENT_V2_OVERHEAD {
        return Err(Damaged);
    }
    let key_holds = key_check(&key, &head[..CHECKED]) == head[CHECKED..];
    let expected_chars = (total * 4).div_ceil(3);
    if message.len() < expected_chars && key_holds {
        return Err(Cut);
    }
    if message.len() != expected_chars {
        return Err(Damaged);
    }
    let mut sealed = B64.decode(message).map_err(|_| Damaged)?;
    if !key_holds {
        return Err(WrongKey);
    }

    let mut nonce = Nonce([0u8; Nonce::SIZE]);
    let body = FRAGMENT_V2_HEAD_SIZE + Nonce::SIZE;
    nonce
        .0
        .copy_from_slice(&sealed[FRAGMENT_V2_HEAD_SIZE..body]);
    let mut buffer = sealed.split_off(body);
    let len = decrypt_in_place_aead(&key, &nonce, &mut buffer, &full_aad(&head, aad))
        .map_err(|_| Altered)?;
    buffer.truncate(len);
    Ok(buffer)
}
