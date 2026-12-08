//! An envelope and the key that opens it, carried in the fragment of a URL
//!
//! The fragment (the part after `#`, which a browser does not send to the server) is
//! `k=<key>&m=<envelope>`: the 32-byte key and an [`envelope`](crate::envelope) sealed under it,
//! both in base64url without padding ([`Base64::URL_SAFE_NO_PAD`]). Whoever holds the URL opens the
//! message; the server that serves the page sees neither the key nor the envelope. The caller passes
//! the fragment without the `#`.
//!
//! # Refusals
//!
//! [`open_fragment`] accepts exactly one shape, `k=` then `&` then `m=`, and says why anything else
//! was refused:
//!
//! - another shape (a leading `#`, a missing, repeated, unknown or extra parameter, an empty parameter
//!   as in `&&`): [`FragmentError::Malformed`]; the two parameters in the other order:
//!   [`FragmentError::SwappedParameters`]; an empty value is judged as what it decodes to: `k=` is a
//!   key of 0 bytes ([`FragmentError::KeyLength`]) and `m=` an envelope of 0 bytes
//!   ([`FragmentError::Truncated`])
//! - a key that is not base64url ([`FragmentError::Key`]) or not 32 bytes
//!   ([`FragmentError::KeyLength`]); an envelope that is not base64url ([`FragmentError::Message`])
//! - an envelope shorter than its fixed overhead, as a cut fragment leaves it
//!   ([`FragmentError::Truncated`]); a header of another version or key id
//!   ([`FragmentError::UnsupportedVersion`] / [`FragmentError::KeyIdMismatch`])
//! - another key, another associated data, a changed byte, or a cut past the overhead:
//!   [`FragmentError::Authentication`] (the AEAD cannot tell these apart, and says nothing more)
//!
//! # Example
//!
//! ```
//! use alice_crypto::fragment::{open_fragment, seal_fragment};
//! use alice_crypto::Key;
//!
//! # fn main() -> Result<(), alice_crypto::fragment::FragmentError> {
//! let key = Key::from_bytes([7; 32]);
//! let fragment = seal_fragment(&key, 0, b"app-v1", b"hello")?;
//! assert!(fragment.starts_with("k="));
//! assert_eq!(open_fragment(&fragment, 0, b"app-v1")?, b"hello");
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "rng")]
use alloc::format;
#[cfg(feature = "rng")]
use alloc::string::String;
use alloc::vec::Vec;

use crate::base64::{Base64, Base64Error};
#[cfg(feature = "rng")]
use crate::envelope::seal_envelope;
use crate::envelope::{open_envelope, EnvelopeError, ENVELOPE_OVERHEAD};
use crate::stream::{CipherError, Key};
use zeroize::Zeroizing;

const B64: Base64 = Base64::URL_SAFE_NO_PAD;

/// Why a fragment was not sealed or not opened
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FragmentError {
    /// Not of the shape `k=<key>&m=<envelope>`
    Malformed,
    /// The two parameters in the order `m=` then `k=`
    SwappedParameters,
    /// The key is not base64url without padding
    Key(Base64Error),
    /// The key decodes to this many bytes, not 32
    KeyLength(usize),
    /// The envelope is not base64url without padding
    Message(Base64Error),
    /// The envelope is shorter than its fixed overhead (header, nonce and tag)
    Truncated,
    /// The envelope's version byte is not one this crate reads
    UnsupportedVersion(u8),
    /// The envelope names another key id than the one expected
    KeyIdMismatch {
        /// The key id the caller expected
        expected: u32,
        /// The key id in the envelope
        found: u32,
    },
    /// The envelope does not authenticate under the key and associated data
    Authentication,
    /// Sealing failed (the random nonce could not be drawn, or encryption failed)
    Seal(CipherError),
}

impl core::fmt::Display for FragmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed => f.write_str("fragment: not of the shape k=<key>&m=<envelope>"),
            Self::SwappedParameters => f.write_str("fragment: m= before k="),
            Self::Key(e) => write!(f, "fragment: key: {e}"),
            Self::KeyLength(n) => write!(f, "fragment: the key is {n} bytes, not 32"),
            Self::Message(e) => write!(f, "fragment: envelope: {e}"),
            Self::Truncated => f.write_str("fragment: the envelope is cut short"),
            Self::UnsupportedVersion(v) => write!(f, "fragment: envelope version {v} is not read"),
            Self::KeyIdMismatch { expected, found } => {
                write!(f, "fragment: key id {found} where {expected} was expected")
            }
            Self::Authentication => f.write_str("fragment: the envelope does not authenticate"),
            Self::Seal(e) => write!(f, "fragment: sealing failed: {e}"),
        }
    }
}

impl core::error::Error for FragmentError {}

/// Seal `plaintext` under `key`, labelled `key_id` and bound to `aad`, and write the fragment that
/// carries the key and the envelope (without the leading `#`)
///
/// # Errors
/// [`FragmentError::Seal`] if the nonce cannot be drawn or encryption fails
#[cfg(feature = "rng")]
pub fn seal_fragment(
    key: &Key,
    key_id: u32,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, FragmentError> {
    let sealed = seal_envelope(key, key_id, aad, plaintext).map_err(|e| match e {
        EnvelopeError::Cipher(c) => FragmentError::Seal(c),
        // sealing only fails in the cipher
        _ => FragmentError::Seal(CipherError::EncryptionFailed),
    })?;
    Ok(format!(
        "k={}&m={}",
        B64.encode(&key.0),
        B64.encode(&sealed)
    ))
}

/// Open a fragment written by [`seal_fragment`] (without the leading `#`), expecting `key_id` and
/// `aad`
///
/// # Errors
/// The [`FragmentError`] that names the cause (module documentation, "Refusals")
pub fn open_fragment(fragment: &str, key_id: u32, aad: &[u8]) -> Result<Vec<u8>, FragmentError> {
    let (first, second) = fragment.split_once('&').ok_or(FragmentError::Malformed)?;
    let (n1, v1) = first.split_once('=').ok_or(FragmentError::Malformed)?;
    let (n2, v2) = second.split_once('=').ok_or(FragmentError::Malformed)?;
    if v1.contains('&') || v2.contains('&') {
        return Err(FragmentError::Malformed);
    }
    let (key_text, message_text) = match (n1, n2) {
        ("k", "m") => (v1, v2),
        ("m", "k") => return Err(FragmentError::SwappedParameters),
        _ => return Err(FragmentError::Malformed),
    };

    // the decoded key bytes are cleared when they go out of scope, and the key is written straight
    // into the `Key` (which clears itself on drop), so no copy of it is left on the stack
    let key_bytes = Zeroizing::new(B64.decode(key_text).map_err(FragmentError::Key)?);
    if key_bytes.len() != Key::SIZE {
        return Err(FragmentError::KeyLength(key_bytes.len()));
    }
    let mut key = Key([0u8; Key::SIZE]);
    key.0.copy_from_slice(&key_bytes);

    let sealed = B64.decode(message_text).map_err(FragmentError::Message)?;
    if sealed.len() < ENVELOPE_OVERHEAD {
        return Err(FragmentError::Truncated);
    }
    open_envelope(&key, key_id, aad, &sealed).map_err(|e| match e {
        EnvelopeError::TooShort => FragmentError::Truncated,
        EnvelopeError::UnsupportedVersion(v) => FragmentError::UnsupportedVersion(v),
        EnvelopeError::KeyIdMismatch { expected, found } => {
            FragmentError::KeyIdMismatch { expected, found }
        }
        EnvelopeError::Cipher(_) => FragmentError::Authentication,
    })
}
