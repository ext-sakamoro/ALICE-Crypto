//! Base64 (RFC 4648): the standard alphabet (section 4) and the URL- and file-name-safe alphabet
//! (section 5), each with or without padding, through one encoder
//!
//! # Strict decoding
//!
//! A text decodes only when the encoder of the same alphabet and padding would have written exactly
//! that text for the bytes it gives back, so one byte string has one text:
//!
//! - every symbol is in the alphabet; white space, line breaks and the other alphabet's 62 and 63 are
//!   refused ([`Base64Error::InvalidSymbol`])
//! - with [`Padding::Required`] the length is a multiple of 4 and the last group carries 0, 1 or 2
//!   `=`; with [`Padding::Absent`] no `=` appears and the length is not 1 past a whole group
//!   ([`Base64Error::InvalidLength`] / [`Base64Error::InvalidPadding`] / [`Base64Error::InvalidSymbol`])
//! - the bits below the last byte of a shortened group are zero ([`Base64Error::NonCanonical`])
//!
//! The checks are made in that order and the first one that fails is reported.
//!
//! # Mapping of symbols
//!
//! A symbol is mapped to its 6-bit value, and back, by arithmetic on the byte without a table indexed by
//! the value and without a branch on it (the functions marked `// CONSTANT-TIME:`, checked by
//! `scripts/constant_time_guard.py`), so that a key carried in base64 is not read through a
//! value-dependent memory access. The length, the padding and the result (accepted or the error) are
//! public. This is a property of the source, not a measurement of the machine code.
//!
//! # Example
//!
//! ```
//! use alice_crypto::base64::Base64;
//!
//! let text = Base64::URL_SAFE_NO_PAD.encode(&[0xfb, 0xff]);
//! assert_eq!(text, "-_8");
//! assert_eq!(Base64::URL_SAFE_NO_PAD.decode(&text).unwrap(), [0xfb, 0xff]);
//! assert_eq!(Base64::STANDARD.encode(b"f"), "Zg==");
//! ```

use alloc::string::String;
use alloc::vec::Vec;

/// The two symbols that differ between the alphabets: values 62 and 63
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Alphabet {
    /// RFC 4648 section 4: `+` and `/`
    Standard,
    /// RFC 4648 section 5: `-` and `_` (safe in a URL and a file name)
    UrlSafe,
}

impl Alphabet {
    const fn symbols_62_63(self) -> (u8, u8) {
        match self {
            Self::Standard => (b'+', b'/'),
            Self::UrlSafe => (b'-', b'_'),
        }
    }
}

/// Whether a shortened last group is filled up to 4 symbols with `=`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Padding {
    /// The text is a multiple of 4 symbols, the last group filled with `=` (decoding requires it)
    Required,
    /// No `=` is written (decoding refuses it)
    Absent,
}

/// Why a text was refused by [`Base64::decode`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Base64Error {
    /// The number of symbols cannot come from the encoder: not a multiple of 4 with padding, or 1 past
    /// a whole group without
    InvalidLength,
    /// More than two `=` at the end of the text
    InvalidPadding,
    /// A byte that is not a symbol of the alphabet, or a `=` that is not padding at the end
    InvalidSymbol,
    /// The bits below the last byte of a shortened group are not zero (another text decodes to the
    /// same bytes)
    NonCanonical,
}

impl core::fmt::Display for Base64Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "base64: the number of symbols cannot come from the encoder",
            Self::InvalidPadding => "base64: more than two padding symbols",
            Self::InvalidSymbol => "base64: a byte outside the alphabet or padding inside the text",
            Self::NonCanonical => "base64: non-zero bits below the last byte",
        })
    }
}

impl core::error::Error for Base64Error {}

/// One alphabet and one padding rule: the same value encodes and decodes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base64 {
    alphabet: Alphabet,
    padding: Padding,
}

impl Base64 {
    /// The standard alphabet with padding (RFC 4648 section 4; MIME without line breaks, the RFC 6455
    /// accept value)
    pub const STANDARD: Self = Self::new(Alphabet::Standard, Padding::Required);
    /// The URL-safe alphabet without padding (RFC 4648 section 5 as used in a URL and in JWS / JWT)
    pub const URL_SAFE_NO_PAD: Self = Self::new(Alphabet::UrlSafe, Padding::Absent);

    /// An encoder for `alphabet` and `padding`
    #[must_use]
    pub const fn new(alphabet: Alphabet, padding: Padding) -> Self {
        Self { alphabet, padding }
    }

    /// The alphabet of this encoder
    #[must_use]
    pub const fn alphabet(&self) -> Alphabet {
        self.alphabet
    }

    /// The padding rule of this encoder
    #[must_use]
    pub const fn padding(&self) -> Padding {
        self.padding
    }

    /// The text of `data`
    #[must_use]
    pub fn encode(&self, data: &[u8]) -> String {
        let (c62, c63) = self.alphabet.symbols_62_63();
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            let groups = [n >> 18, (n >> 12) & 63, (n >> 6) & 63, n & 63];
            // a chunk of k bytes gives k + 1 symbols (the length is public)
            for (i, g) in groups.iter().enumerate() {
                if i <= chunk.len() {
                    out.push(char::from(encode_symbol(*g as u8, c62, c63)));
                } else if self.padding == Padding::Required {
                    out.push('=');
                }
            }
        }
        out
    }

    /// The bytes of `text`, refused unless the encoder of this alphabet and padding writes exactly
    /// `text` for them (module documentation, "Strict decoding")
    ///
    /// # Errors
    /// [`Base64Error`]: the first of length, padding, symbol and trailing bits that fails
    pub fn decode(&self, text: &str) -> Result<Vec<u8>, Base64Error> {
        let (c62, c63) = self.alphabet.symbols_62_63();
        let bytes = text.as_bytes();
        let body = match self.padding {
            Padding::Required => {
                if bytes.len() % 4 != 0 {
                    return Err(Base64Error::InvalidLength);
                }
                let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
                if pad > 2 {
                    return Err(Base64Error::InvalidPadding);
                }
                &bytes[..bytes.len() - pad]
            }
            Padding::Absent => {
                if bytes.len() % 4 == 1 {
                    return Err(Base64Error::InvalidLength);
                }
                bytes
            }
        };

        let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
        // the OR of every symbol's value: negative when any symbol is outside the alphabet
        let mut bad = 0i32;
        let mut groups = body.chunks_exact(4);
        for g in groups.by_ref() {
            let v = [
                decode_symbol(g[0], c62, c63),
                decode_symbol(g[1], c62, c63),
                decode_symbol(g[2], c62, c63),
                decode_symbol(g[3], c62, c63),
            ];
            bad |= v[0] | v[1] | v[2] | v[3];
            let n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
            out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
        }
        // the low bits a shortened group must leave zero
        let mut tail_bits = 0i32;
        match *groups.remainder() {
            [] => {}
            [a, b] => {
                let (a, b) = (decode_symbol(a, c62, c63), decode_symbol(b, c62, c63));
                bad |= a | b;
                out.push(((a << 2) | (b >> 4)) as u8);
                tail_bits = b & 0x0f;
            }
            [a, b, c] => {
                let (a, b, c) = (
                    decode_symbol(a, c62, c63),
                    decode_symbol(b, c62, c63),
                    decode_symbol(c, c62, c63),
                );
                bad |= a | b | c;
                let n = (a << 12) | (b << 6) | c;
                out.extend_from_slice(&[(n >> 10) as u8, (n >> 2) as u8]);
                tail_bits = c & 0x03;
            }
            // with padding, 1 symbol left means 3 '=' (refused above); without, the length check
            _ => return Err(Base64Error::InvalidLength),
        }
        if bad < 0 {
            return Err(Base64Error::InvalidSymbol);
        }
        if tail_bits != 0 {
            return Err(Base64Error::NonCanonical);
        }
        Ok(out)
    }
}

/// `-1` (all ones) when `lo <= c <= hi`, else `0`, for `c` in 0..=255 and bounds in 1..=254
// CONSTANT-TIME: arithmetic on the byte, no branch and no table
#[inline(always)]
const fn in_range(c: i32, lo: i32, hi: i32) -> i32 {
    // both differences are in -256..=255, so their AND is negative exactly when both are, and shifting
    // a value in -256..=-1 right by 8 gives -1
    ((lo - 1 - c) & (c - (hi + 1))) >> 8
}

/// The symbol of the 6-bit value `v` (0..=63), `c62` and `c63` being the alphabet's last two symbols
// CONSTANT-TIME: arithmetic on the value, no branch and no table
#[inline(always)]
const fn encode_symbol(v: u8, c62: u8, c63: u8) -> u8 {
    let v = v as i32;
    let (c62, c63) = (c62 as i32, c63 as i32);
    // start from 'A' + v and move each range onto its first symbol: v >= 26 to 'a' (+6),
    // v >= 52 to '0' (-75), v >= 62 to c62, v = 63 to c63; ((k - v) >> 8) is -1 exactly when v > k
    let mut d = v + b'A' as i32;
    d += ((25 - v) >> 8) & 6;
    d -= ((51 - v) >> 8) & 75;
    d -= ((61 - v) >> 8) & (b'0' as i32 + 10 - c62);
    d += ((62 - v) >> 8) & (c63 - c62 - 1);
    d as u8
}

/// The 6-bit value of the symbol `c`, or `-1` when `c` is not a symbol of the alphabet whose last two
/// symbols are `c62` and `c63`
// CONSTANT-TIME: arithmetic on the byte, no branch and no table
#[inline(always)]
const fn decode_symbol(c: u8, c62: u8, c63: u8) -> i32 {
    let c = c as i32;
    let (c62, c63) = (c62 as i32, c63 as i32);
    // each term adds value + 1 inside its range and 0 outside, so the sum stays -1 outside the alphabet
    let mut r = -1;
    r += in_range(c, b'A' as i32, b'Z' as i32) & (c - b'A' as i32 + 1);
    r += in_range(c, b'a' as i32, b'z' as i32) & (c - b'a' as i32 + 27);
    r += in_range(c, b'0' as i32, b'9' as i32) & (c - b'0' as i32 + 53);
    r += in_range(c, c62, c62) & 63;
    r += in_range(c, c63, c63) & 64;
    r
}

#[cfg(test)]
mod tests {
    use super::{decode_symbol, encode_symbol};

    #[test]
    fn the_symbol_maps_are_inverse_on_all_64_values_of_both_alphabets() {
        for (c62, c63) in [(b'+', b'/'), (b'-', b'_')] {
            for v in 0..64u8 {
                assert_eq!(
                    decode_symbol(encode_symbol(v, c62, c63), c62, c63),
                    i32::from(v)
                );
            }
            let symbols = (0..=255u8)
                .filter(|c| decode_symbol(*c, c62, c63) >= 0)
                .count();
            assert_eq!(symbols, 64);
        }
    }
}
