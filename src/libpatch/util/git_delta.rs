// Licensed under the MIT license. See LICENSE.md

use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum GitDeltaError {
    #[error("Bad size encoding")]
    BadSize,
    #[error("Delta header does not match source size")]
    SourceSizeMismatch,
    #[error("Delta header does not match target size")]
    TargetSizeMismatch,
    #[error("Unexpected ond of delta-encoded data")]
    UnexpectedEndOfData,
    #[error("Invalid delta copy offset and/or size")]
    InvalidCopyBounds,
    #[error("Decoded delta exceeds target size")]
    TargetBufferOverrun,
    #[error("Unexpected delta opcode 0")]
    UnsupportedInstruction,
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
    Err(GitDeltaError::BadSize)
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

    pub fn apply_into_slice(&self, source: &[u8], target: &mut [u8]) -> Result<(), GitDeltaError> {
	fn check_target_buffer(target: &[u8], pos: usize, size: usize)
			       -> Result<(), GitDeltaError>
	{
	    if size > target.len() - pos {
		Err(GitDeltaError::TargetBufferOverrun)
	    } else {
		Ok(())
	    }
	}

	if source.len() != self.source_size {
	    return Err(GitDeltaError::SourceSizeMismatch);
	}
	if target.len() != self.target_size {
	    return Err(GitDeltaError::TargetSizeMismatch);
	}

	let mut delta_pos = 0;
	let mut target_pos = 0;
	while let Some(&cmd) = self.instructions.get(delta_pos) {
	    delta_pos += 1;
	    if cmd & 0x80 != 0 {
		let mut params = [0u8; 8];
		for (bit, param) in params.iter_mut().enumerate().take(7) {
		    if cmd & (1 << bit) != 0 {
			let Some(&val) = self.instructions.get(delta_pos) else {
			    return Err(GitDeltaError::UnexpectedEndOfData);
			};
			*param = val;
			delta_pos += 1;
		    }
		}
		let param = u64::from_le_bytes(params);
		let offset = (param as u32) as usize;
		let size = ((param >> 32) as u32) as usize;
		let size = if size == 0 { 0x10000 } else { size };

		let Some(end) = offset.checked_add(size) else {
		    return Err(GitDeltaError::InvalidCopyBounds);
		};
		if end > source.len() {
		    return Err(GitDeltaError::InvalidCopyBounds);
		}
		check_target_buffer(target, target_pos, size)?;
		target[target_pos..target_pos+size].copy_from_slice(
		    &source[offset..offset+size]);
		target_pos += size;
	    } else if cmd != 0 {
		let size = usize::from(cmd);
		if size > self.instructions.len() - delta_pos {
		    return Err(GitDeltaError::UnexpectedEndOfData);
		}
		check_target_buffer(target, target_pos, size)?;
		target[target_pos..target_pos+size].copy_from_slice(
		    &self.instructions[delta_pos..delta_pos+size]);
		delta_pos += size;
		target_pos += size;
	    } else {
		return Err(GitDeltaError::UnsupportedInstruction);
	    }
	}
	Ok(())
    }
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

#[cfg(test)]
#[test]
fn test_git_patch() {
    // Empty
    let delta = GitDelta {
	source_size: 0,
	target_size: 0,
	instructions: &[],
    };
    let mut output = [];
    delta.apply_into_slice(b"", &mut output).unwrap();
    assert_eq!(&output, b"");

    // All bytes in delta
    let delta = GitDelta {
	source_size: 0,
	target_size: 5,
	instructions: &[ 0x05, b'h', b'e', b'l', b'l', b'o' ],
    };
    let mut output = [0u8; 5];
    delta.apply_into_slice(b"", &mut output).unwrap();
    assert_eq!(&output, b"hello");

    // All bytes in source
    let delta = GitDelta {
	source_size: 5,
	target_size: 5,
	instructions: &[ 0x90, 0x05 ],
    };
    let mut output = [0u8; 5];
    delta.apply_into_slice(b"hello", &mut output).unwrap();
    assert_eq!(&output, b"hello");

    // Source size mismatch
    let delta = GitDelta {
	source_size: 1234,
	target_size: 0,
	instructions: &[],
    };
    let mut output = [];
    assert_eq!(delta.apply_into_slice(b"", &mut output),
	       Err(GitDeltaError::SourceSizeMismatch));

    // Target size mismatch
    let delta = GitDelta {
	source_size: 0,
	target_size: 1234,
	instructions: &[],
    };
    let mut output = [0u8; 2];
    assert_eq!(delta.apply_into_slice(b"", &mut output),
	       Err(GitDeltaError::TargetSizeMismatch));
    // Truncated delta
    let delta = GitDelta {
	source_size: 0,
	target_size: 5,
	instructions: &[ 0x05, b'h', b'e', b'l', b'l' ],
    };
    let mut output = [0u8; 5];
    assert_eq!(delta.apply_into_slice(b"", &mut output),
	       Err(GitDeltaError::UnexpectedEndOfData));

    // Insufficient space in output buffer
    let delta = GitDelta {
	source_size: 0,
	target_size: 4,
	instructions: &[ 0x05, b'h', b'e', b'l', b'l', b'o' ],
    };
    let mut output = [0u8; 4];
    assert_eq!(delta.apply_into_slice(b"", &mut output),
	       Err(GitDeltaError::TargetBufferOverrun));

    // Invalid COPY instruction
    let delta = GitDelta {
	source_size: 5,
	target_size: 5,
	instructions: &[ 0x91, 0x05, 0x05 ],
    };
    let mut output = [0u8; 5];
    assert_eq!(delta.apply_into_slice(b"hello", &mut output),
	       Err(GitDeltaError::InvalidCopyBounds));

    // Extension opcode
    let delta = GitDelta {
	source_size: 0,
	target_size: 5,
	instructions: &[ 0x00 ],
    };
    let mut output = [0u8; 5];
    assert_eq!(delta.apply_into_slice(b"", &mut output),
	       Err(GitDeltaError::UnsupportedInstruction));
}
