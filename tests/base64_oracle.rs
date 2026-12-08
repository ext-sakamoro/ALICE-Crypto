//! `base64`: RFC 4648 base64 with the standard and the URL-safe alphabet
//!
//! oracle: RFC 4648 section 10 test vectors, RFC 6455 section 1.3 accept value, and an independent
//! table-driven encoder written here (a 64-byte table indexed by the 6-bit group) compared on every
//! input of 0, 1 and 2 bytes. The decoder is checked on every byte value at every symbol position and
//! on the strictness rules (padding where none is allowed, missing padding, padding count, symbols
//! outside the alphabet, non-zero trailing bits, a length of one symbol past a whole group)

use alice_crypto::base64::{Alphabet, Base64, Base64Error, Padding};

const STD_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The reference: 3 bytes to 4 symbols through the table, the last group padded or cut
fn reference(table: &[u8; 64], pad: bool, data: &[u8]) -> String {
    let mut out = Vec::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let syms = [n >> 18, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        let keep = chunk.len() + 1;
        for (i, s) in syms.iter().enumerate() {
            if i < keep {
                out.push(table[*s as usize]);
            } else if pad {
                out.push(b'=');
            }
        }
    }
    String::from_utf8(out).unwrap()
}

#[test]
fn rfc4648_section_10_vectors_in_both_alphabets() {
    let vectors: [(&[u8], &str); 7] = [
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for (data, padded) in vectors {
        assert_eq!(Base64::STANDARD.encode(data), padded);
        assert_eq!(Base64::STANDARD.decode(padded).unwrap(), data);
        let bare = padded.trim_end_matches('=');
        assert_eq!(Base64::URL_SAFE_NO_PAD.encode(data), bare);
        assert_eq!(Base64::URL_SAFE_NO_PAD.decode(bare).unwrap(), data);
    }
}

#[test]
fn the_two_alphabets_differ_only_in_62_and_63() {
    let data = [0xfb, 0xff, 0xbf];
    assert_eq!(Base64::STANDARD.encode(&data), "+/+/");
    assert_eq!(Base64::URL_SAFE_NO_PAD.encode(&data), "-_-_");
    assert_eq!(
        Base64::new(Alphabet::UrlSafe, Padding::Required).encode(&[0xfb]),
        "-w=="
    );
    assert_eq!(
        Base64::new(Alphabet::Standard, Padding::Absent).encode(&[0xfb]),
        "+w"
    );
    assert_eq!(
        Base64::STANDARD.decode("-_-_"),
        Err(Base64Error::InvalidSymbol)
    );
    assert_eq!(
        Base64::URL_SAFE_NO_PAD.decode("+/+/"),
        Err(Base64Error::InvalidSymbol)
    );
}

#[test]
fn every_input_of_up_to_two_bytes_matches_the_table_reference_and_round_trips() {
    let mut inputs: Vec<Vec<u8>> = vec![Vec::new()];
    inputs.extend((0..=255u8).map(|a| vec![a]));
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            inputs.push(vec![a, b]);
        }
    }
    let mut compared = 0usize;
    for (table, alphabet) in [
        (STD_TABLE, Alphabet::Standard),
        (URL_TABLE, Alphabet::UrlSafe),
    ] {
        for (pad, padding) in [(true, Padding::Required), (false, Padding::Absent)] {
            let codec = Base64::new(alphabet, padding);
            for data in &inputs {
                let text = codec.encode(data);
                assert_eq!(text, reference(table, pad, data), "{data:?}");
                assert_eq!(codec.decode(&text).unwrap(), *data, "{text}");
                compared += 1;
            }
        }
    }
    assert_eq!(compared, 4 * (1 + 256 + 65_536));
}

#[test]
fn longer_inputs_round_trip_against_the_reference() {
    // every length 0..=64 of a fixed byte pattern, so every group position and every tail appears
    let pattern: Vec<u8> = (0..64u32)
        .map(|i| (i.wrapping_mul(97) ^ 0x5a) as u8)
        .collect();
    for len in 0..=pattern.len() {
        let data = &pattern[..len];
        assert_eq!(
            Base64::STANDARD.encode(data),
            reference(STD_TABLE, true, data)
        );
        assert_eq!(
            Base64::URL_SAFE_NO_PAD.encode(data),
            reference(URL_TABLE, false, data)
        );
        assert_eq!(
            Base64::STANDARD
                .decode(&reference(STD_TABLE, true, data))
                .unwrap(),
            data
        );
        assert_eq!(
            Base64::URL_SAFE_NO_PAD
                .decode(&reference(URL_TABLE, false, data))
                .unwrap(),
            data
        );
    }
}

#[test]
fn every_byte_value_at_every_symbol_position_is_accepted_only_inside_the_alphabet() {
    for (table, codec) in [
        (STD_TABLE, Base64::STANDARD),
        (URL_TABLE, Base64::URL_SAFE_NO_PAD),
    ] {
        let mut accepted = 0usize;
        for pos in 0..4 {
            for c in 0..=255u8 {
                if c == b'=' {
                    // padding, not a symbol: its positions are checked in the_decoder_is_strict
                    continue;
                }
                let mut group = *b"AAAA";
                group[pos] = c;
                let Ok(text) = core::str::from_utf8(&group) else {
                    // a byte that is not ASCII cannot be in a &str alone; it is outside the alphabet anyway
                    continue;
                };
                let inside = table.contains(&c);
                assert_eq!(codec.decode(text).is_ok(), inside, "byte {c:#04x} at {pos}");
                if inside {
                    let v = table.iter().position(|t| *t == c).unwrap() as u32;
                    let n = v << (6 * (3 - pos));
                    let want = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
                    assert_eq!(codec.decode(text).unwrap(), want);
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, 4 * 64);
    }
    // a multi-byte UTF-8 character is refused as a symbol, not cut
    assert_eq!(
        Base64::URL_SAFE_NO_PAD.decode("AAé"),
        Err(Base64Error::InvalidSymbol)
    );
}

/// The symbols of a group are judged together: every set of invalid positions is refused, not only
/// a single one (a check that combines the positions so that two invalid symbols cancel, or that one
/// valid symbol hides an invalid one, accepts some of these)
#[test]
fn every_set_of_invalid_positions_in_a_group_or_a_tail_is_refused() {
    let mut checked = 0usize;
    for (table, codec, pad, other) in [
        (STD_TABLE, Base64::STANDARD, true, b"-_"),
        (URL_TABLE, Base64::URL_SAFE_NO_PAD, false, b"+/"),
    ] {
        // bytes outside both alphabets, and the other alphabet's 62 and 63
        let invalid = [b'!', b'*', b'.', b'@', other[0], other[1]];
        // the first and last symbol of each range of the alphabet
        let valid = [
            table[0], table[25], table[26], table[51], table[52], table[63],
        ];
        // a full group, and the two shortened groups that end a text
        for len in [4usize, 2, 3] {
            for mask in 1u32..(1 << len) {
                for i in 0..invalid.len() {
                    for j in 0..valid.len() {
                        let mut text = b"Zm9v".to_vec();
                        for p in 0..len {
                            text.push(if (mask >> p) & 1 == 1 {
                                invalid[(i + p) % invalid.len()]
                            } else {
                                valid[(j + p) % valid.len()]
                            });
                        }
                        if pad {
                            text.resize(4 + 4, b'=');
                        }
                        let text = core::str::from_utf8(&text).unwrap();
                        assert_eq!(
                            codec.decode(text),
                            Err(Base64Error::InvalidSymbol),
                            "{text:?}"
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    // (15 + 3 + 7) sets of positions x 6 invalid bytes x 6 valid fillers x 2 alphabets
    assert_eq!(checked, 25 * 6 * 6 * 2);
}

#[test]
fn the_decoder_is_strict() {
    let std = Base64::STANDARD;
    let url = Base64::URL_SAFE_NO_PAD;
    // padding where none is allowed
    assert_eq!(url.decode("Zg=="), Err(Base64Error::InvalidSymbol));
    assert_eq!(url.decode("Zm8="), Err(Base64Error::InvalidSymbol));
    // padding missing where it is required
    assert_eq!(std.decode("Zg"), Err(Base64Error::InvalidLength));
    assert_eq!(std.decode("Zm8"), Err(Base64Error::InvalidLength));
    // one symbol past a whole group never encodes a byte
    assert_eq!(url.decode("Z"), Err(Base64Error::InvalidLength));
    assert_eq!(url.decode("Zm9vY"), Err(Base64Error::InvalidLength));
    // more than two padding symbols, or padding only
    assert_eq!(std.decode("Z==="), Err(Base64Error::InvalidPadding));
    assert_eq!(std.decode("===="), Err(Base64Error::InvalidPadding));
    // padding inside the text
    assert_eq!(std.decode("Zg==Zg=="), Err(Base64Error::InvalidSymbol));
    assert_eq!(std.decode("Z=g="), Err(Base64Error::InvalidSymbol));
    // white space and line breaks are not skipped (a length the encoder can write, so the symbol
    // check is the one that fails)
    assert_eq!(std.decode("Zm9v\nYmF"), Err(Base64Error::InvalidSymbol));
    assert_eq!(url.decode("Zm9v Ym"), Err(Base64Error::InvalidSymbol));
    // non-zero bits below the last byte: two texts would decode to the same bytes
    assert_eq!(std.decode("Zh=="), Err(Base64Error::NonCanonical));
    assert_eq!(std.decode("Zm9="), Err(Base64Error::NonCanonical));
    assert_eq!(url.decode("Zh"), Err(Base64Error::NonCanonical));
    assert_eq!(url.decode("Zm9"), Err(Base64Error::NonCanonical));
    // the canonical neighbours are accepted
    assert_eq!(std.decode("Zg==").unwrap(), b"f");
    assert_eq!(url.decode("Zm8").unwrap(), b"fo");
}

#[test]
fn every_non_canonical_tail_is_refused() {
    // a 2-symbol tail carries 8 bits in 12, a 3-symbol tail 16 in 18: any of the low bits set is refused
    let url = Base64::URL_SAFE_NO_PAD;
    let mut refused = 0usize;
    for v in 0..64u8 {
        let last = URL_TABLE[usize::from(v)] as char;
        let two = format!("A{last}");
        let three = format!("AA{last}");
        assert_eq!(url.decode(&two).is_ok(), v & 0x0f == 0, "{two}");
        assert_eq!(url.decode(&three).is_ok(), v & 0x03 == 0, "{three}");
        refused += usize::from(v & 0x0f != 0) + usize::from(v & 0x03 != 0);
    }
    assert_eq!(refused, (64 - 4) + (64 - 16));
}

#[test]
fn rfc6455_accept_value_round_trips_in_the_standard_alphabet() {
    // RFC 6455 section 1.3: the Sec-WebSocket-Accept of the sample handshake (base64 of a SHA-1 digest)
    let accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    let digest = Base64::STANDARD.decode(accept).unwrap();
    assert_eq!(digest.len(), 20);
    assert_eq!(Base64::STANDARD.encode(&digest), accept);
}

#[test]
fn the_error_says_what_failed() {
    for e in [
        Base64Error::InvalidLength,
        Base64Error::InvalidPadding,
        Base64Error::InvalidSymbol,
        Base64Error::NonCanonical,
    ] {
        assert!(!e.to_string().is_empty());
    }
}
