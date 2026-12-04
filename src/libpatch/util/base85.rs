// Licensed under the MIT license. See LICENSE.md

use core::mem::MaybeUninit;

use thiserror::Error;

#[allow(clippy::enum_variant_names)]
#[derive(Debug, Error, PartialEq)]
pub enum DecodeError {
    #[error("Length not a multiple of five: {0}")]
    InvalidLength(usize),
    #[error("Character not in the Base85 alphabet: \"{0}\"")]
    InvalidAlphabet(u8),
    #[error("Invalid Base85 sequence: \"{0:?}\"")]
    InvalidSequence([u8; 5]),
}

#[cfg(test)]
const NUM2CHAR: &[u8; 85] = b"0123456789\
                              ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                              abcdefghijklmnopqrstuvwxyz\
                              !#$%&()*+-;<=>?@^_`{|}~";

fn char2num(ch: u8) -> Result<u8, DecodeError> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'A'..=b'Z' => Ok(ch - b'A' + 10),
        b'a'..=b'z' => Ok(ch - b'a' + 36),
        b'!' => Ok(62),
        b'#'..=b'&' => Ok(ch - b'#' + 63),
        b'('..=b'+' => Ok(ch - b'(' + 67),
        b'-' => Ok(71),
        b';'..=b'@' => Ok(ch - b';' + 72),
        b'^'..=b'`' => Ok(ch - b'^' + 78),
        b'{'..=b'~' => Ok(ch - b'{' + 81),
        bad => Err(DecodeError::InvalidAlphabet(bad))
    }
}

// Base85 representation of the largest valid sequence (u32::MAX)
const MAX_BASE85: [u8; 5] = [82, 23, 54, 12, 0];

pub fn decode(input: &[u8]) -> Result<Box<[u8]>, DecodeError> {
    let (in_chunks, remain) = input.as_chunks::<5>();
    if !remain.is_empty() {
        return Err(DecodeError::InvalidLength(input.len()));
    }
    let mut output = Box::new_uninit_slice(in_chunks.len() * 4);
    let (out_chunks, []) = output.as_chunks_mut::<4>() else { unreachable!() };

    for (in_chars, out_bytes) in in_chunks.iter().zip(out_chunks) {
        let in_nums = [
            char2num(in_chars[0])?,
            char2num(in_chars[1])?,
            char2num(in_chars[2])?,
            char2num(in_chars[3])?,
            char2num(in_chars[4])?,
        ];
        if in_nums > MAX_BASE85 {
            return Err(DecodeError::InvalidSequence(*in_chars));
        }

        // NOTE(unwrap): The sequence must be exactly 5 numbers, so not empty.
        let val: u32 = in_nums.iter().copied().map(u32::from)
            .reduce(|acc, n| acc * 85 + n)
            .unwrap();
        out_bytes.copy_from_slice(&val.to_be_bytes().map(MaybeUninit::new));
    }

    // SAFETY: Every element has been initialized by the for loop
    unsafe { Ok(output.assume_init()) }
}

#[cfg(test)]
#[test]
fn test_decode() {
    // empty
    assert_eq!(decode(b""), Ok(Box::from(*b"")));

    // try every valid character
    for c in 0..85 {
        let input = [b'0', b'0', b'0', b'0', NUM2CHAR[c]];
        let expect = [0, 0, 0, c as u8];
        assert_eq!(decode(&input), Ok(Box::from(expect)));
    }
    // min and max (single group)
    assert_eq!(decode(b"00000"), Ok(Box::from([0u8, 0, 0, 0])));
    assert_eq!(decode(b"|NsC0"), Ok(Box::from([0xffu8, 0xff, 0xff, 0xff])));

    // multiple groups
    assert_eq!(decode(b"Xk~0{Z!92pZ*pv8"), Ok(Box::from(*b"hello, world")));
}

#[cfg(test)]
#[test]
fn test_decode_errors() {
    // too short
    assert_eq!(decode(b"1"), Err(DecodeError::InvalidLength(1)));
    assert_eq!(decode(b"12"), Err(DecodeError::InvalidLength(2)));
    assert_eq!(decode(b"123"), Err(DecodeError::InvalidLength(3)));
    assert_eq!(decode(b"1234"), Err(DecodeError::InvalidLength(4)));

    // not a multiple of five
    assert_eq!(decode(b"Xk~0{Z!"), Err(DecodeError::InvalidLength(7)));

    // invalid character
    assert_eq!(decode(b"Xk,0{"), Err(DecodeError::InvalidAlphabet(b',')));

    // invalid sequences (decoded number too big)
    assert_eq!(decode(b"|NsC1"), Err(DecodeError::InvalidSequence(*b"|NsC1")));
    assert_eq!(decode(b"|NsD0"), Err(DecodeError::InvalidSequence(*b"|NsD0")));
    assert_eq!(decode(b"|NtC0"), Err(DecodeError::InvalidSequence(*b"|NtC0")));
    assert_eq!(decode(b"|OsC0"), Err(DecodeError::InvalidSequence(*b"|OsC0")));
    assert_eq!(decode(b"}NsC0"), Err(DecodeError::InvalidSequence(*b"}NsC0")));

    // invalid sequence may be somewhere in the middle
    assert_eq!(decode(b"Xk~0{|NsC1Z*pv8"), Err(DecodeError::InvalidSequence(*b"|NsC1")));
}
