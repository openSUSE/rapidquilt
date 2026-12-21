// Licensed under the MIT license. See LICENSE.md

use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum GitDeltaError {
    #[error("Bad size encoding")]
    BadSize,
}

#[derive(Debug, PartialEq)]
pub struct GitDelta<'a> {
    source_size: usize,
    target_size: usize,
    instructions: &'a [u8],
}

fn get_size(input: &[u8]) -> Result<(usize, usize), GitDeltaError> {
    let mut size = 0;
    let mut pos = 0;
    for &byte in input.iter() {
        if pos * 7 + (byte | 1).ilog2() >= usize::BITS {
            return Err(GitDeltaError::BadSize);
        }
        size |= (byte as usize & 0x7f) << (7 * pos);
        pos += 1;
        if byte & 0x80 == 0 {
            return Ok((size, pos as usize));
        }
    }
    return Err(GitDeltaError::BadSize);
}

impl<'a> GitDelta<'a> {
    pub fn new(buffer: &'a [u8]) -> Result<Self, GitDeltaError> {
        let (source_size, source_enc) = get_size(buffer)?;
        let (target_size, target_enc) = get_size(&buffer[source_enc..])?;
        Ok(Self {
            source_size,
            target_size,
	    instructions: &buffer[source_enc + target_enc..],
        })
    }

    pub fn target_size(&self) -> usize { self.target_size }
}

#[cfg(test)]
#[test]
fn test_git_patch_delta_header() {
    // Basic
    let input = [
        0xb4, 0x24,             // 0x1234
        0xcd, 0xd7, 0x02,       // 0xabcd
    ];
    let delta = GitDelta::new(&input).unwrap();
    assert_eq!(delta.source_size, 0x1234);
    assert_eq!(delta.target_size, 0xabcd);
    assert_eq!(delta.instructions, b"");

    // With some data following
    let input = [
        0xb4, 0x24,             // 0x1234
        0xcd, 0xd7, 0x02,       // 0xabcd
        0x55, 0xaa, 0x00, 0xff, // random nonsense data
    ];
    let delta = GitDelta::new(&input).unwrap();
    assert_eq!(delta.source_size, 0x1234);
    assert_eq!(delta.target_size, 0xabcd);
    assert_eq!(delta.instructions, [0x55, 0xaa, 0x00, 0xff]);

    // Empty
    let ret = GitDelta::new(b"");
    assert_eq!(ret, Err(GitDeltaError::BadSize));

    // Unfinished source size
    let input = [
        0xb4,                   // unfinished
    ];
    let ret = GitDelta::new(&input);
    assert_eq!(ret, Err(GitDeltaError::BadSize));

    // Unfinished target size
    let input = [
        0xb4, 0x24,             // 0x1234
        0xcd, 0xd7,             // unfinished
    ];
    let ret = GitDelta::new(&input);
    assert_eq!(ret, Err(GitDeltaError::BadSize));

    #[cfg(target_pointer_width = "64")]
    {
        // More than 64 bits
        let input = [
            // 0x123456789abcdefbad
            0xad, 0xf7, 0xfb, 0xe6, 0xab, 0x93, 0x9e, 0xab, 0xb4, 0x24,
            0xcd, 0xd7, 0x02        // 0xabcd
        ];
        let ret = GitDelta::new(&input);
        assert_eq!(ret, Err(GitDeltaError::BadSize));

        // Exactly 64 bits
        let input = [
            // 0xb456789abcdefbad
            0xad, 0xf7, 0xfb, 0xe6, 0xab, 0x93, 0x9e, 0xab, 0xb4, 0x01,
            0xcd, 0xd7, 0x02        // 0xabcd
        ];
        let delta = GitDelta::new(&input).unwrap();
        assert_eq!(delta.source_size, 0xb456789abcdefbad);
        assert_eq!(delta.target_size, 0xabcd);
        assert_eq!(delta.instructions, b"");
    }
}
