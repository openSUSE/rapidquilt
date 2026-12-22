// Licensed under the MIT license. See LICENSE.md

use std::borrow::Cow;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::vec::Vec;

use inflate;
use thiserror::Error;

use crate::patch::*;
use crate::patch::unified::*;
use crate::util::base85;
use crate::util::byte_arena::ByteArena;


#[derive(Debug, PartialEq)]
enum ErrorBuilder<'a> {
    NoMatch,
    UnsupportedMetadata(&'a [u8]),
    MissingFilenameForHunk(&'a [u8]),
    UnexpectedEndOfLine(&'a [u8]),
    UnexpectedEndOfFile,
    BadHunkHeader(&'a [u8]),
    BadLineInHunk(&'a [u8]),
    NumberTooBig(&'a [u8]),
    BadNumber(&'a [u8]),
    BadMode(&'a [u8]),
    BadSequence(&'a [u8]),
    BadHash(&'a [u8]),
    BadCompression(&'a [u8], String),
    BadGitBinaryEncoding(&'a [u8], base85::DecodeError),
    BadGitBinaryLength(&'a [u8]),
}

use ErrorBuilder::*;

fn delimited_error<F>(input: &[u8], delim: F) -> String
where
    F: FnMut(&u8) -> bool,
{
    let index = input.iter().position(delim).unwrap_or(input.len());
    String::from_utf8_lossy(&input[..index]).into()
}

fn error_line(input: &[u8]) -> String {
    delimited_error(input, |&c| c == b'\n')
}

fn error_word(input: &[u8]) -> String {
    delimited_error(input, |c|
                    !c.is_ascii_digit() &&
                    !c.is_ascii_uppercase() &&
                    !c.is_ascii_lowercase())
}

fn error_sequence(input: &[u8]) -> String {
    let index = match input.get(1) {
        None => 1,
        Some(c) => if !(b'0'..=b'3').contains(c) { 2 } else {
            match input.get(2) {
                None => 2,
                Some(c) => if !(b'0'..=b'7').contains(c) { 3 } else { 4 }
            }
        }
    };
    String::from_utf8_lossy(input.get(..index).unwrap_or(input)).into()
}

#[derive(Debug, Error, PartialEq)]
pub enum ParseError {
    #[error("Unsupported metadata: \"{0}\"")]
    UnsupportedMetadata(String),

    #[error("Could not figure out the filename for hunk \"{0}\"")]
    MissingFilenameForHunk(String),

    #[error("Unexpected end of line: {0}")]
    UnexpectedEndOfLine(String),

    #[error("Unexpected end of file")]
    UnexpectedEndOfFile,

    #[error("Malformed hunk header: \"{0}\"")]
    BadHunkHeader(String),

    #[error("Unexpected line in the middle of hunk: \"{0}\"")]
    BadLineInHunk(String),

    #[error("Number too big: \"{0}\"")]
    NumberTooBig(String),

    #[error("Invalid number: \"{0}\"")]
    BadNumber(String),

    #[error("Invalid mode: \"{0}\"")]
    BadMode(String),

    #[error("Cannot change file type from 0{0:o} to 0{1:o}")]
    BadModeChange(u32, u32),

    #[error("Invalid escape sequence: \"{0}\"")]
    BadSequence(String),

    #[error("Invalid object hash: \"{0}\"")]
    BadHash(String),

    #[error("Invalid compressed data ({1}): \"{1}\"")]
    BadCompression(String, String),

    #[error("Invalid GIT binary patch encoding: \"{0}\"")]
    BadGitBinaryEncoding(String, #[source] base85::DecodeError),

    #[error("Decompressed length does not match header: {0}")]
    BadGitBinaryLength(String),
}

impl From<ErrorBuilder<'_>> for ParseError {
    fn from(err: ErrorBuilder) -> Self {
        match err {
            NoMatch =>
                unreachable!("NoMatch must be handled by the parser itself"),

            UnsupportedMetadata(input) =>
                Self::UnsupportedMetadata(error_line(input)),

            MissingFilenameForHunk(input) =>
                Self::MissingFilenameForHunk(error_line(input)),

            UnexpectedEndOfLine(input) =>
                Self::UnexpectedEndOfLine(error_line(input)),

            UnexpectedEndOfFile =>
                Self::UnexpectedEndOfFile,

            BadHunkHeader(input) =>
                Self::BadHunkHeader(error_line(input)),

            BadLineInHunk(input) =>
                Self::BadLineInHunk(error_line(input)),

            NumberTooBig(number_str) =>
                Self::NumberTooBig(String::from_utf8_lossy(number_str).to_string()),

            BadMode(input) =>
                Self::BadMode(error_word(input)),

            BadNumber(input) =>
                Self::BadNumber(error_word(input)),

            BadSequence(input) =>
                Self::BadSequence(error_sequence(input)),

            BadHash(input) =>
                Self::BadHash(error_word(input)),

            BadCompression(input, desc) =>
                Self::BadCompression(error_line(input), desc),

            BadGitBinaryEncoding(input, source) =>
                Self::BadGitBinaryEncoding(error_line(input), source),

            BadGitBinaryLength(input) =>
                Self::BadGitBinaryLength(error_line(input)),
        }
    }
}

/// Tests if `c` is an ASCII space or TAB.
fn is_space(c: u8) -> bool {
    c == b' ' ||
    c == b'\t'
}

/// Tests if `c` is a POSIX white-space character.
fn is_whitespace(c: u8) -> bool {
    c == b' ' ||
    c == 0xc ||
    c == b'\n' ||
    c == b'\r' ||
    c == b'\t' ||
    c == 0xb
}

/// Tests if `c` is an ASCII octal digit.
fn is_oct_digit(c: u8) -> bool {
    (b'0'..= b'7').contains(&c)
}

#[cfg(unix)]
fn permissions_from_mode(mode: u32) -> Option<Permissions> {
    use std::os::unix::fs::PermissionsExt;
    Some(Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn permissions_from_mode(mode: u32) -> Option<Permissions> {
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();

    WARN_ONCE.call_once(|| {
        eprintln!("Permissions are ignored on non-unix systems!");
    });

    None
}

#[derive(Debug, PartialEq)]
enum Filename<'a> {
    /// Actual filename, either as byte slice of the patch file or owned buffer.
    Real(Cow<'a, Path>),

    /// The special "/dev/null" filename.
    DevNull,
}

#[derive(Debug, PartialEq)]
enum MetadataLine<'a> {
    GitDiffSeparator(Filename<'a>, Filename<'a>),

    MinusFilename(Filename<'a>),
    PlusFilename(Filename<'a>),

    // ...?
}

#[derive(Debug, PartialEq)]
enum GitMetadataLine<'a> {
    Index(&'a [u8], &'a[u8], Option<u32>),

    OldMode(u32),
    NewMode(u32),
    DeletedFileMode(u32),
    NewFileMode(u32),

    RenameFrom,
    RenameTo,

    CopyFrom,
    CopyTo,

    GitBinaryPatch,
}

#[derive(Debug, PartialEq)]
enum PatchLine<'a> {
    Garbage(&'a [u8]),
    Metadata(MetadataLine<'a>),
    GitMetadata(GitMetadataLine<'a>),
    EndOfPatch,
}

#[derive(Debug, PartialEq)]
struct HunkHeader<'a> {
    pub add_line: usize,
    pub add_count: usize,
    pub remove_line: usize,
    pub remove_count: usize,

    pub function: &'a [u8],
}

#[derive(Debug, PartialEq)]
enum HunkLineType {
    Add,
    Remove,
    Context,
}

struct InputParser<'a> {
    input: &'a [u8],
    pos: usize,
    arena: &'a ByteArena,
    warnings: Vec<String>,
}

impl<'a> InputParser<'a> {
    pub fn new(input: &'a [u8], arena: &'a ByteArena) -> Self {
        Self {
            input,
            pos: 0,
            arena,
	    warnings: vec![],
        }
    }

    pub fn remain(&self) -> &'a [u8] { &self.input[self.pos..] }
    pub fn eof(&self) -> bool { self.pos == self.input.len() }

    pub fn peek_byte(&self) -> Option<&'a u8> { self.input.get(self.pos) }

    fn advance(&mut self, n: usize) -> &mut Self { self.pos += n; self }
    fn rewind(&mut self, pos: usize) -> &mut Self { self.pos = pos; self }

    fn take_byte(&mut self) -> Option<&'a u8> {
        let byte = self.peek_byte();
        if byte.is_some() { self.advance(1); }
        byte
    }

    fn take_n(&mut self, n: usize) -> &'a [u8] {
        let startpos = self.pos;
        &self.advance(n).input[startpos..self.pos]
    }

    fn strip_prefix(&mut self, prefix: &[u8]) -> Option<&'a [u8]> {
        self.remain().starts_with(prefix).then(|| self.take_n(prefix.len()))
    }

    pub fn newline(&mut self) -> Result<&'a [u8], ErrorBuilder<'a>> {
        match self.peek_byte() {
            Some(&b'\n') => Ok(self.take_n(1)),
            Some(_) => Err(NoMatch),
            None => Err(UnexpectedEndOfFile),
        }
    }

    /// Takes a line from input. The newline byte is skipped but is not part
    /// of the parsed line.
    pub fn take_line_skip(&mut self) -> Result<&'a [u8], ErrorBuilder<'a>> {
        match memchr::memchr(b'\n', self.remain()) {
            Some(index) => Ok(&self.take_n(index+1)[..index]),
            None => Err(UnexpectedEndOfFile),
        }
    }

    /// Takes a line from input including the newline byte.
    pub fn take_line_incl(&mut self) -> Result<&'a [u8], ErrorBuilder<'a>> {
        match memchr::memchr(b'\n', self.remain()) {
            Some(index) => Ok(self.take_n(index+1)),
            None => Err(UnexpectedEndOfFile),
        }
    }

    /// Takes a line from input including the newline byte if present.
    /// It is OK if there is no newline.
    pub fn take_line_or_eof(&mut self) -> &'a [u8] {
        self.take_n(match memchr::memchr(b'\n', self.remain()) {
            Some(index) => index+1,
            None => self.remain().len(),
        })
    }

    /// Takes characters from input until the first element that matches
    /// `pred`. This terminating character is not part of the result.
    pub fn take_until_cond<P>(&mut self, pred: P) -> &'a [u8]
    where
        P: Fn(u8) -> bool,
    {
        self.take_n(self.remain().iter()
                    .position(|&c| pred(c))
                    .unwrap_or(self.remain().len()))
    }

    pub fn take_number_usize(&mut self) -> Result<usize, ErrorBuilder<'a>> {
        let errloc = self.remain();
        let digits = self.take_until_cond(|c| !c.is_ascii_digit());
        if digits.is_empty() {
            return Err(BadNumber(errloc));
        }
        // NOTE(unwrap): We know it is just digits 0-9, so it is guaranteed to be valid UTF8.
        let str = std::str::from_utf8(digits).unwrap();
        usize::from_str(str).map_err(|_| NumberTooBig(digits))
    }

    /// Parses filename as-is included in the patch, delimited by first whitespace.
    /// Returns byte slice of the path as-is in the input data.
    fn take_filename_direct(&mut self) -> Result<&'a [u8], ErrorBuilder<'a>> {
        match self.take_until_cond(is_whitespace) {
            []   => Err(NoMatch),
            name => Ok(name),
        }
    }

    /// Parses an octal triplet. Returns the parsed number as an option
    /// and the number of bytes that could be successfully parsed
    /// from `input`.
    ///
    /// Requires exactly three octal digits that represent a number between
    /// 0 and 0o377.
    fn take_oct3(&mut self) -> Result<u8, ErrorBuilder<'a>> {
        let input = self.remain();
        if input.len() >= 3 &&
            (b'0'..=b'3').contains(&input[0]) &&
            (b'0'..=b'7').contains(&input[1]) &&
            (b'0'..=b'7').contains(&input[2])
        {
            self.advance(3);
            Ok(((input[0] - b'0') << 6) |
               ((input[1] - b'0') << 3) |
                (input[2] - b'0'))
        } else { Err(NoMatch) }
    }

    /// Parses a C-style string. The implementation very closely mimics the
    /// GNU patch function of the same name.
    pub fn take_c_string(&mut self) -> Result<Vec<u8>, ErrorBuilder<'a>> {
        let errloc = self.remain();
        if self.take_byte() != Some(&b'\"') {
            return Err(NoMatch);
        }
        let mut res = Vec::new();
        while let Some(&c) = self.take_byte() {
            let startpos = self.pos;
            match c {
                b'\\' => {
                    let c = match self.take_byte() {
                        Some(b'a') => b'\x07',
                        Some(b'b') => b'\x08',
                        Some(b'f') => b'\x0c',
                        Some(b'n') => b'\n',
                        Some(b'r') => b'\r',
                        Some(b't') => b'\t',
                        Some(b'v') => b'\x0b',
                        Some(b'\\') => b'\\',
                        Some(b'\"') => b'\"',
                        _ => self.rewind(startpos).take_oct3().
                            map_err(|_| BadSequence(&self.input[startpos - 1..]))?,
                    };
                    res.push(c);
                }
                b'\"' => return Ok(res),
                b'\n' => return Err(UnexpectedEndOfLine(errloc)),
                other => res.push(other),
            }
        }
        Err(UnexpectedEndOfFile)
    }

    // Take a filename.
    //
    // Either written directly without any whitespace or inside quotation marks.
    //
    // Similar to `parse_name` function in patch.
    fn take_filename(&mut self) -> Result<Filename<'a>, ErrorBuilder<'a>> {
        self.take_until_cond(|c| !is_space(c));

        // First attempt to parse it as quoted filename. This will reject it
        // quickly if it does not start with a '"' character.
        let startpos = self.pos;
        if let Ok(filename_vec) = self.take_c_string() {
            if filename_vec == NULL_FILENAME {
                return Ok(Filename::DevNull);
            }

            let pathbuf = match () {
                #[cfg(unix)]
                () => {
                    // We have an owned buffer, which must be turned into
                    // an allocated `PathBuf`, but no conversion of encoding
                    // is necessary on unix systems.

                    use std::ffi::OsString;
                    use std::os::unix::ffi::OsStringExt;
                    PathBuf::from(OsString::from_vec(filename_vec))
                }

                #[cfg(not(unix))]
                () => {
                    // In non-unix systems, we don't know how `Path` is
                    // represented, so we can not just take the byte slice
                    // and use it as `Path`. For example on Windows
                    // paths are a form of UTF-16, while the content of
                    // patch file has undefined encoding and we assume
                    // UTF-8. So, conversion must happen.

                    PathBuf::from(String::from_utf8_lossy(bytes).owned())
                }
            };

            Ok(Filename::Real(Cow::Owned(pathbuf)))
        } else {
            // Then attempt to parse it as direct filename (without quotes, spaces or escapes)
            let filename = self.rewind(startpos).take_filename_direct()?;
            if filename == NULL_FILENAME {
                return Ok(Filename::DevNull);
            }

            let path = match () {
                #[cfg(unix)]
                () => {
                    // We have a byte slice, which can be wraped into
                    // a `Path` and used without any heap allocation.

                    use std::ffi::OsStr;
                    use std::os::unix::ffi::OsStrExt;
                    Cow::Borrowed(Path::new(OsStr::from_bytes(filename)))
                }

                #[cfg(not(unix))]
                () => {
                    // In non-unix systems, conversion must happen.
                    // See above.

                    Cow::Owned(PathBuf::from(String::from_utf8_lossy(bytes).owned()))
                }
            };

            Ok(Filename::Real(path))
        }
    }

    /// Similar to `fetchmode` function in patch.
    pub fn take_mode(&mut self) -> Result<u32, ErrorBuilder<'a>> {
        self.take_until_cond(|c| !is_space(c));

        let errloc = self.remain();
        let digits = self.take_until_cond(|c| !is_oct_digit(c));

        if digits.is_empty() {
            return Err(NoMatch);
        }
        // This is what patch requires, but otherwise it fallbacks to 0, so maybe we should too?
        if digits.len() != 6 {
            return Err(BadMode(errloc));
        }

        let mode_str = std::str::from_utf8(digits).unwrap(); // NOTE(unwrap): We know it is just digits 0-7, so it is guaranteed to be valid UTF8.
        match u32::from_str_radix(mode_str, 8) {
            Ok(number) => Ok(number),
            Err(_) => Err(BadMode(errloc)),
        }
    }

    pub fn take_metadata_line(&mut self) -> Result<MetadataLine<'a>, ErrorBuilder<'a>> {
	use MetadataLine::*;

        let remain = self.remain();
        match remain.first().ok_or(NoMatch)? {
            b'd' => {
                if self.strip_prefix(b"diff --git ").is_some() {
                    let old_filename = self.take_filename()?;
                    let new_filename = self.take_filename()?;
                    self.take_line_incl()?;
                    return Ok(GitDiffSeparator(old_filename, new_filename))
                }
            }
            b'-' => {
                if self.strip_prefix(b"--- ").is_some() {
                    let filename = self.take_filename()?;
                    self.take_line_incl()?;
                    return Ok(MinusFilename(filename));
            }
            }
            b'+' => {
                if self.strip_prefix(b"+++ ").is_some() {
                    let filename = self.take_filename()?;
                    self.take_line_incl()?;
                    return Ok(PlusFilename(filename));
                }
            }
            _ => {}
        }
        Err(NoMatch)
    }

    /// Parses a git object hash.
    ///
    /// Git diff produces an abbreviated OID (max 40 lowercase hex digits).
    /// Git apply acccepts uppercase, but rejects hashes longer than 40 digits.
    /// GNU patch does not check hash length, but rejects uppercase hex.
    ///
    /// This function permits both uppercase and long hashes.
    /// Rationale: If git switches to a different hash algorithm, there is
    /// some chance that our code will not have to change.
    pub fn take_git_hash(&mut self) -> Result<&'a [u8], ErrorBuilder<'a>> {
        let errloc = self.remain();
        match self.take_until_cond(|c| !c.is_ascii_hexdigit()) {
            []   => Err(BadHash(errloc)),
            name => Ok(name),
        }
    }

    pub fn take_git_metadata_line(&mut self) -> Result<GitMetadataLine<'a>, ErrorBuilder<'a>> {
	use GitMetadataLine::*;

        let remain = self.remain();
        match remain.first().ok_or(NoMatch)? {
            b'i' => {
                if self.strip_prefix(b"index ").is_some() {
                    let old_hash = self.take_git_hash()?;
                    self.strip_prefix(b"..")
                        .ok_or(NoMatch)?;
                    let new_hash = self.take_git_hash()?;
                    let mode = self.take_mode().map(Some).unwrap_or(None);
                    self.newline()?;
                    return Ok(Index(old_hash, new_hash, mode));
                }
            }
            b'r' => {
                if self.strip_prefix(b"rename from ").is_some() {
                    // The filename behind "rename to" and "rename from" is ignored by patch, so we ignore it too.
                    self.take_line_skip()?;
                    return Ok(RenameFrom);
                } else if self.strip_prefix(b"rename to ").is_some() {
                    self.take_line_skip()?;
                    return Ok(RenameTo);
                }
            }
            b'c' => {
                if self.strip_prefix(b"copy from ").is_some() {
                    self.take_line_skip()?;
                    return Ok(CopyFrom);
                } else if self.strip_prefix(b"copy to ").is_some() {
                    self.take_line_skip()?;
                    return Ok(CopyTo);
                }
            }
            b'G' => {
                if self.strip_prefix(b"GIT binary patch\n").is_some() {
                    return Ok(GitBinaryPatch);
                }
            }
            b'o' => {
                if self.strip_prefix(b"old mode ").is_some() {
                    let mode = self.take_mode()?;
                    self.newline()?;
                    return Ok(OldMode(mode));
                }
            }
            b'n' => {
                if self.strip_prefix(b"new mode ").is_some() {
                    let mode = self.take_mode()?;
                    self.newline()?;
                    return Ok(NewMode(mode));
                } else if self.strip_prefix(b"new file mode ").is_some() {
                    let mode = self.take_mode()?;
                    self.newline()?;
                    return Ok(NewFileMode(mode));
                }
            }
            b'd' => {
                if self.strip_prefix(b"deleted file mode ").is_some() {
                    let mode = self.take_mode()?;
                    self.newline()?;
                    return Ok(DeletedFileMode(mode));
                }
            }
            _ => {}
        }
        Err(NoMatch)
    }

    pub fn take_patch_line(&mut self) -> Result<PatchLine<'a>, ErrorBuilder<'a>> {
        let startpos = self.pos;
        self.take_metadata_line().map(PatchLine::Metadata)
            .or_else(|_| {
                if !self.rewind(startpos).eof() {
                    Ok(PatchLine::Garbage(self.take_line_or_eof()))
                } else {
                    Ok(PatchLine::EndOfPatch)
                }
            })
    }

    pub fn take_git_patch_line(&mut self) -> Result<PatchLine<'a>, ErrorBuilder<'a>> {
        let startpos = self.pos;
        self.take_metadata_line().map(PatchLine::Metadata)
            .or_else(|_| {
                self.rewind(startpos).take_git_metadata_line().map(PatchLine::GitMetadata)
            })
            .or_else(|_| {
                if !self.rewind(startpos).eof() {
                    Ok(PatchLine::Garbage(self.take_line_or_eof()))
                } else {
                    Ok(PatchLine::EndOfPatch)
                }
            })
    }

    // Parses line and count like "3,4" or just "3"
    pub fn take_hunk_line_and_count(&mut self) -> Result<(usize, usize), ErrorBuilder<'a>> {
        let line = self.take_number_usize()?;
        let count = if self.peek_byte() == Some(&b',') {
            self.advance(1).take_number_usize()?
        } else {
            // If there is no ",123" part, then the line count is 1.
            1
        };
        Ok((line, count))
    }

    /// Parses a line like "@@ -3,4 +5,6 @@ function\n"
    pub fn take_hunk_header(&mut self) -> Result<HunkHeader<'a>, ErrorBuilder<'a>> {
        let errloc = self.remain();

        self.strip_prefix(b"@@ -")
            .ok_or(NoMatch)?;

        let (remove_line, remove_count) = self.take_hunk_line_and_count()
            .map_err(|_| BadHunkHeader(errloc))?;
        self.strip_prefix(b" +")
            .ok_or(BadHunkHeader(errloc))?;
        let (add_line, add_count) = self.take_hunk_line_and_count()
            .map_err(|_| BadHunkHeader(errloc))?;
        self.strip_prefix(b" @")
            .ok_or(BadHunkHeader(errloc))?;

        // Parse function if it is separated by " @@ "
        let function = if self.strip_prefix(b"@ ").is_some() {
            self.take_line_skip()?
        } else {
            self.take_line_incl().map(|_| &b""[..])?
        };

        Ok(HunkHeader {
            add_line, add_count,
            remove_line, remove_count,
            function
        })
    }

    pub fn peek_hunk_header(&mut self) -> Result<HunkHeader<'a>, ErrorBuilder<'a>> {
        let startpos = self.pos;
        let result = self.take_hunk_header();
        self.rewind(startpos);
        result
    }

    pub fn take_hunk_line(&mut self) -> Result<(HunkLineType, &'a [u8]), ErrorBuilder<'a>> {
        use HunkLineType::*;

        let startpos = self.pos;
        let (hunk_line_type, line) = match self.take_byte() {
            Some(b'+') => (Add, self.take_line_incl()?),
            Some(b'-') => (Remove, self.take_line_incl()?),
            Some(b' ') => (Context, self.take_line_incl()?),
            // XXX: patch allows context lines starting with TAB character. That TAB is then part of the line.
            Some(b'\t') => (Context, self.rewind(startpos).take_line_incl()?),
            // XXX: patch allows completely empty line as an empty context line.
            Some(b'\n') => (Context, &self.input[startpos..self.pos]),
            Some(_) =>
                return Err(BadLineInHunk(&self.input[startpos..])),
            None =>
                return Err(UnexpectedEndOfFile),
        };
        // Is there a "No newline..." tag?
        match self.peek_byte() {
            // There is, remove the newline at the end
            Some(&c) if c == NO_NEW_LINE_TAG[0] => {
                self.take_line_incl()?;
                Ok((hunk_line_type, &line[..line.len() - 1]))
            }
            // There isn't, return what we have.
            _ => Ok((hunk_line_type, line)),
        }
    }

    pub fn take_hunk(&mut self) -> Result<TextHunk<'a>, ErrorBuilder<'a>> {
        let errloc = self.remain();
        let mut header = self.take_hunk_header()
            .map_err(|err| if err == NoMatch { err }
                     else { BadHunkHeader(errloc) })?;

        let mut hunk = TextHunk::new(
            header.remove_line.saturating_sub(1),
            header.add_line.saturating_sub(1),
            header.function
        );

        hunk.add.content.reserve(header.add_count);
        hunk.remove.content.reserve(header.remove_count);

        let mut there_was_a_non_context_line = false;

        while header.add_count > 0 || header.remove_count > 0 {
            let errloc = self.remain();
            let (line_type, line) = self.take_hunk_line()?;

            match line_type {
                HunkLineType::Add => {
                    if header.add_count == 0 {
                        return Err(BadLineInHunk(errloc));
                    }

                    hunk.add.content.push(line);
                    header.add_count -= 1;

                    there_was_a_non_context_line = true;
                    hunk.suffix_context = 0;
                }
                HunkLineType::Remove => {
                    if header.remove_count == 0 {
                        return Err(BadLineInHunk(errloc));
                    }

                    hunk.remove.content.push(line);
                    header.remove_count -= 1;

                    there_was_a_non_context_line = true;
                    hunk.suffix_context = 0;
                }
                HunkLineType::Context => {
                    if header.remove_count == 0 || header.add_count == 0 {
                        return Err(BadLineInHunk(errloc));
                    }

                    hunk.add.content.push(line);
                    hunk.remove.content.push(line);
                    header.add_count -= 1;
                    header.remove_count -= 1;

                    if !there_was_a_non_context_line {
                        hunk.prefix_context += 1;
                    } else {
                        hunk.suffix_context += 1;
                    }
                }
            }
        }

        Ok(hunk)
    }

    pub fn take_hunks(&mut self) -> Result<HunksVec<'a>, ErrorBuilder<'a>> {
        let mut hunks = HunksVec::new();
        loop {
            match self.take_hunk() {
                Ok(hunk) => hunks.push(hunk),
                Err(NoMatch) =>
                // TODO: Do anything for the case of not even one hunk?
                    return Ok(hunks),
                Err(err) =>
                    return Err(err),
            }
        }
    }

    pub fn take_binary_hunk_header(&mut self) -> Result<GitBinaryHunkHeader, ErrorBuilder<'a>> {
        let method = if self.strip_prefix(b"literal ").is_some() {
            GitBinaryMethod::GitBinaryLiteral
        } else if self.strip_prefix(b"delta ").is_some() {
            GitBinaryMethod::GitBinaryDelta
        } else {
            return Err(match self.peek_byte() {
                Some(b'\n') => UnexpectedEndOfLine(self.remain()),
                Some(_) => UnsupportedMetadata(self.remain()),
                None => UnexpectedEndOfFile,
            });
        };

        let length = self.take_number_usize()?;

        self.take_line_incl()?;

        Ok(GitBinaryHunkHeader {
            method,
            length
        })
    }

    pub fn take_binary_hunk_body(&mut self, header: GitBinaryHunkHeader, hdrpos: usize)
                                 -> Result<GitBinaryHunk<'a>, ErrorBuilder<'a>> {
        let hdrloc = &self.input[hdrpos..];
        let startpos = self.pos;
        let mut decompressor = inflate::InflateStream::from_zlib();
        let payload = self.arena.alloc_bytes(header.length);
        let mut pos = 0;
        while let Some(&c) = self.take_byte() {
            if c == b'\n' {
                break;
            }
            let errloc = &self.input[self.pos - 1..];

            let bytelen = usize::from(
                if c.is_ascii_uppercase() {
                    c - b'A' + 1
                } else if c.is_ascii_lowercase() {
                    c - b'a' + 27
                } else {
                    return Err(BadLineInHunk(errloc));
                }
            );

            let decoded = base85::decode(self.take_line_skip()?)
                .map_err(|err| BadGitBinaryEncoding(errloc, err))?;
            if decoded.len() < bytelen || decoded.len() - bytelen >= 4 {
                return Err(BadLineInHunk(errloc));
            }
            let mut chunk = &decoded[..bytelen];
            while !chunk.is_empty() {
                let (consumed, decompressed) = decompressor.update(chunk)
                    .map_err(|desc| BadCompression(errloc, desc))?;
                let cnt = decompressed.len();
                if pos + cnt > payload.len() {
                    return Err(BadGitBinaryLength(hdrloc));
                }
                payload[pos..pos+cnt].copy_from_slice(decompressed);
                pos += cnt;
                chunk = &chunk[consumed..];
            }
            if pos < header.length {
                return Err(BadGitBinaryLength(hdrloc));
            }
        }

        Ok(GitBinaryHunk {
            header,
            payload,
            encoded: &self.input[startpos..self.pos],
        })
    }

    pub fn take_binary_hunk(&mut self) -> Result<GitBinaryHunk<'a>, ErrorBuilder<'a>> {
        let hdrpos = self.pos;
        let header = self.take_binary_hunk_header()?;
        self.take_binary_hunk_body(header, hdrpos)
    }

    pub fn take_filepatch(&mut self, want_header: bool)
        -> Result<(&'a [u8], FilePatch<'a>), ErrorBuilder<'a>>
    {
        #[derive(Debug, PartialEq)]
        enum MetadataState {
            Normal,
            GitDiff,
        }

	let startpos = self.pos;
        let mut want_header = want_header;
        let mut header = &self.remain()[..0];
        let mut state = MetadataState::Normal;
        let mut extended_headers = false;

        let mut metadata = FilePatchMetadata::default();

        // First we read metadata lines or garbage and wait until we find a first hunk.
        while !metadata.have_filename() || (!metadata.binary &&
                                            self.peek_hunk_header() == Err(NoMatch)) {
            let linestart = self.pos;

            let patch_line = match state {
                MetadataState::Normal => self.take_patch_line()?,
                MetadataState::GitDiff => self.take_git_patch_line()?,
            };

            use PatchLine::*;
            use MetadataLine::*;
            use GitMetadataLine::*;

            if let GitMetadata(_) = patch_line {
                extended_headers = true;
            }

            match patch_line {
                Garbage(line) => {
                    if want_header {
                        header = &self.input[startpos..self.pos];
                    } else {
			let endpos = self.pos;
                        if let Ok(HunkHeader { .. }) = self.rewind(linestart).take_hunk_header() {
                            self.warnings.push(format!("Possibly ignored hunk: {}", String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(line))));
                        }
                        if memchr::memchr(b'\n', line).is_none() {
                            self.warnings.push("Patch unexpectedly ends in the middle of a line.".to_string());
                        }
			self.rewind(endpos);
                    }
                }

                EndOfPatch => {
                    // We have reached end of file without any hunks. It
                    // could be still valid patch that only renames a file or
                    // changes permissions... So lets check for that.
                    return if extended_headers {
                        metadata.build_hunkless_filepatch().ok_or(
                            MissingFilenameForHunk(&self.input[linestart..]))
                            .map(|filepatch| (header, filepatch))
                    } else {
                        Err(NoMatch)
                    };
                }

                Metadata(MetadataLine::GitDiffSeparator(old_filename, new_filename)) => {
                    // No more header lines after the first non-garbage line
                    want_header = false;

                    // Check if it is a valid patch (see above).
                    if extended_headers {
                        if let Some(filepatch) = metadata.build_hunkless_filepatch() {
                            // We don't want to consume the GitDiffSeparator
                            self.rewind(linestart);
                            return Ok((header, filepatch));
                        }
                    }

                    // Otherwise it just means that everything that may have
                    // looked like metadata until now was just garbage.
                    header = &self.input[startpos..linestart];

                    // Reset metadata.
                    metadata = FilePatchMetadata::default();
                    metadata.old_filename = Some(old_filename);
                    metadata.new_filename = Some(new_filename);
                    state = MetadataState::GitDiff;
                }
                Metadata(PlusFilename(filename)) => {
                    metadata.new_filename = Some(filename);
                }
                Metadata(MinusFilename(filename)) => {
                    metadata.old_filename = Some(filename);
                }

                GitMetadata(Index(old_hash, new_hash, opt_mode)) => {
                    metadata.old_hash = Some(old_hash);
                    metadata.new_hash = Some(new_hash);
                    if let Some(mode) = opt_mode {
                        metadata.old_permissions = permissions_from_mode(mode);
                    }
                }

                GitMetadata(RenameFrom) => {
                    metadata.rename_from = true;
                }
                GitMetadata(RenameTo) => {
                    metadata.rename_to = true;
                }

                GitMetadata(OldMode(mode)) |
                GitMetadata(DeletedFileMode(mode)) => {
                    metadata.old_permissions = permissions_from_mode(mode);
                }
                GitMetadata(NewMode(mode)) |
                GitMetadata(NewFileMode(mode)) => {
                    metadata.new_permissions = permissions_from_mode(mode);
                }

                GitMetadata(GitBinaryPatch) => {
                    metadata.binary = true;
                }

                GitMetadata(_) => {
                    // Other metadata lines are ignored for now.
                    // TODO: Implement some of them...
                }
            }
        }

        // Read the hunks!
        let errloc = self.remain();
        let content = if metadata.binary {
            let forward = self.take_binary_hunk()?;
            let hdrpos = self.pos;
            let reverse = if let Ok(header) = self.take_binary_hunk_header() {
                Some(self.take_binary_hunk_body(header, hdrpos)?)
            } else {
                self.rewind(hdrpos);
                None
            };
            PatchContent::GitBinary{forward, reverse}
        } else {
            let hunks = self.take_hunks()?;
            PatchContent::Text{ hunks }
        };

        // We can make our filepatch
        let filepatch = metadata.build_filepatch(content).ok_or(
            MissingFilenameForHunk(errloc)
        )?;

        Ok((header, filepatch))
    }
}

#[derive(Debug, Default)]
struct FilePatchMetadata<'a> {
    old_filename: Option<Filename<'a>>,
    new_filename: Option<Filename<'a>>,
    rename_from: bool,
    rename_to: bool,
    old_permissions: Option<Permissions>,
    new_permissions: Option<Permissions>,
    old_hash: Option<&'a [u8]>,
    new_hash: Option<&'a [u8]>,
    binary: bool,
}

fn recognize_content_kind(content: &PatchContent) -> FilePatchKind {
    // Check if the patch source or target is a zero-length file.
    if let PatchContent::Text{ hunks } = content {
        if hunks.len() == 1 {
            let only_hunk = &hunks[0];

            if only_hunk.suffix_context == 0 && only_hunk.prefix_context == 0 {
                if only_hunk.add.content.is_empty() &&
                  !only_hunk.remove.content.is_empty()
                {
                    return FilePatchKind::Delete;
                }

                if !only_hunk.add.content.is_empty() &&
                  only_hunk.remove.content.is_empty()
                {
                    return FilePatchKind::Create;
                }
            }
        }
    }

    // Then it is modifying type
    FilePatchKind::Modify
}

impl<'a> FilePatchMetadata<'a> {
    pub fn have_filename(&self) -> bool {
        self.old_filename.is_some() || self.new_filename.is_some()
    }

    /// This function will return `None` if some necessary metadata is missing
    pub fn build_filepatch(self, content: PatchContent<'a>) -> Option<FilePatch<'a>> {
        let builder = FilePatchBuilder::default();

        // Set the kind
        let builder = builder.kind(recognize_content_kind(&content));

        // Set the filenames
        let has_old_filename = matches!(self.old_filename, Some(Filename::Real(_)));
        let has_new_filename = matches!(self.new_filename, Some(Filename::Real(_)));

        let builder = if self.rename_from && self.rename_to {
            // If it is renaming patch, we must have both filenames
            if !has_old_filename || !has_new_filename {
                return None;
            }

            builder.is_rename(true)
        } else {
            // If it is non-renaming patch, we must have at least one filename
            if !has_old_filename && !has_new_filename {
                return None;
            }

            builder
        };

        // Move out the filenames
        let old_filename = match self.old_filename {
            Some(Filename::Real(old_filename)) => Some(old_filename),
            _ => None,
        };
        let new_filename = match self.new_filename {
            Some(Filename::Real(new_filename)) => Some(new_filename),
            _ => None,
        };

        let builder = builder
            .old_filename(old_filename)
            .new_filename(new_filename)

            // Set the permissions
            .old_permissions(self.old_permissions)
            .new_permissions(self.new_permissions)

            // Set file hashes
            .old_hash(self.old_hash)
            .new_hash(self.new_hash)

            // Set the content
            .content(content);

        // Build
        Some(builder.build().unwrap()) // NOTE(unwrap): It would be our bug if we didn't provide all necessary values.
    }

    /// This function will return `None` if some necessary metadata is missing
    pub fn build_hunkless_filepatch(self) -> Option<FilePatch<'a>> {
        self.build_filepatch(PatchContent::default())
    }
}

pub fn parse_patch<'a>(bytes: &'a [u8], arena: &'a ByteArena, strip: usize) -> Result<Patch<'a>, ParseError> {
    let mut parser = InputParser::new(bytes, arena);

    let mut wants_header = true;
    let mut header = &bytes[..0];
    let mut file_patches = Vec::<FilePatch>::new();

    loop {
        // Parse one filepatch at time. If it is the first one, ask it to give us its header as well.
        let (filepatch_header, mut filepatch) = match parser.take_filepatch(wants_header) {
            // We got one
            Ok(header_and_filepatch) => header_and_filepatch,

            // No more filepatches...
            Err(NoMatch) => break,

            // Actual error
            Err(err) => {
                return Err(ParseError::from(err));
            }
        };

        // Complain if file type changes
        if let (Some(old_permissions), Some(new_permissions)) = (filepatch.old_permissions(), filepatch.new_permissions()) {
            let old_mode = old_permissions.mode();
            let new_mode = new_permissions.mode();
            if (old_mode ^ new_mode) & 0o170000 != 0 {
                return Err(ParseError::BadModeChange(old_mode, new_mode));
            }
        }

        if wants_header {
            // We take header from the first FilePatch and then we don't want any more
            header = filepatch_header;
            wants_header = false;
        }

        filepatch.strip(strip);
        file_patches.push(filepatch);
    }

    Ok(Patch {
        header,
        file_patches,
        warnings: parser.warnings,
    })
}


#[cfg(test)]
macro_rules! assert_parsed {
    ( $parse_func:ident, $input:expr, $result:expr ) => {
        assert_parsed!($parse_func, $input, $result, b"")
    };
    ( $parse_func:ident, $input:expr, $result:expr, $remain:expr ) => {
        {
            let arena = ByteArena::new();
            let mut parser = InputParser::new($input.as_ref(), &arena);
            let result = parser.$parse_func();
            let remain = parser.remain();
            assert_eq!(result.as_ref(), Ok(&$result), "parse result mismatch");
            assert_eq!(remain, &$remain[..], "parse remainder mismatch");
        }
    };
}

#[cfg(test)]
macro_rules! assert_garbage {
    ( $parse_func:ident, $input:expr) => {
        assert_parsed!($parse_func, $input, Garbage($input))
    };
}

#[cfg(test)]
macro_rules! assert_no_match {
    ( $parse_func:ident, $input:expr ) => {
        {
            let arena = ByteArena::new();
            let mut parser = InputParser::new($input.as_ref(), &arena);
            let ret = parser.$parse_func();
            assert_eq!(ret, Err(ErrorBuilder::NoMatch));
        }
    };
}

#[cfg(test)]
macro_rules! assert_parse_error {
    ( $parse_func:ident, $input:expr, $error:expr ) => {
        {
            let arena = ByteArena::new();
            let mut parser = InputParser::new($input.as_ref(), &arena);
            let ret = parser.$parse_func();
            match ret {
                Err(error) => {
                    assert_eq!(ParseError::from(error), $error);
                }

                _ => {
                    panic!("Parsing {:?}, got unexpected return: {:?}", $input, ret);
                }
            }
        }
    };
}

#[cfg(test)]
macro_rules! assert_lines_eq {
    ( $input:expr, $lines:expr ) => {
        {
            for (line, expect) in $input.split(|&c| c == b'\n').zip($lines) {
                assert_eq!(line, expect.as_bytes());
            }
        }
    };
}

/// Shortcut to make slice from byte string literal
#[cfg(test)]
macro_rules! s { ( $byte_string:expr ) => { &$byte_string[..] } }

#[cfg(test)]
#[test]
fn test_parse_oct3() {
    // Valid numbers
    assert_parsed!(take_oct3, b"123", 0o123);
    assert_parsed!(take_oct3, b"3456", 0o345, b"6");

    // Various invalid sequences
    assert_no_match!(take_oct3, b"");
    assert_no_match!(take_oct3, b"4");
    assert_no_match!(take_oct3, b"x");
    assert_no_match!(take_oct3, b"1");
    assert_no_match!(take_oct3, b"18");
    assert_no_match!(take_oct3, b"1x");
    assert_no_match!(take_oct3, b"12");
    assert_no_match!(take_oct3, b"128");
    assert_no_match!(take_oct3, b"12x");
}

#[cfg(test)]
#[test]
fn test_parse_c_string() {
    macro_rules! assert_bad_sequence {
        ($input:expr, $sequence:expr) => {
            assert_parse_error!(take_c_string, $input,
                                ParseError::BadSequence($sequence.to_string()));
        }
    }

    // Valid escapes
    assert_parsed!(take_c_string, b"\"BEL: \\a\"", b"BEL: \x07".to_vec());
    assert_parsed!(take_c_string, b"\"BS: \\b\"", b"BS: \x08".to_vec());
    assert_parsed!(take_c_string, b"\"HT: \\t\"", b"HT: \x09".to_vec());
    assert_parsed!(take_c_string, b"\"LF: \\n\"", b"LF: \x0a".to_vec());
    assert_parsed!(take_c_string, b"\"VT: \\v\"", b"VT: \x0b".to_vec());
    assert_parsed!(take_c_string, b"\"FF: \\f\"", b"FF: \x0c".to_vec());
    assert_parsed!(take_c_string, b"\"CR: \\r\"", b"CR: \x0d".to_vec());
    assert_parsed!(take_c_string, b"\"\\\\ (backslash)\"", b"\\ (backslash)".to_vec());
    assert_parsed!(take_c_string, b"\"\\\" (quote)\"", b"\" (quote)".to_vec());

    assert_parsed!(take_c_string, b"\"\\141\\142\\143\"", b"abc".to_vec());
    assert_parsed!(take_c_string, b"\"\\201\"", b"\x81".to_vec());

    // Invalid escapes
    assert_bad_sequence!(b"\"Unknown \\! escape\"", "\\!");
    assert_bad_sequence!(b"\"Unterminated \\", "\\");
    assert_bad_sequence!(b"\"One-digit octal: \\1.\"", "\\1.");
    assert_bad_sequence!(b"\"One-digit octal at end: \\1", "\\1");
    assert_bad_sequence!(b"\"Two-digit octal: \\12.\"", "\\12.");
    assert_bad_sequence!(b"\"Two-digit octal at end: \\12", "\\12");
    assert_bad_sequence!(b"\"Too big octal: \\666.\"", "\\6");

    // Unterminated strings
    let text = b"\"Sudden newline\n";
    assert_parse_error!(take_c_string, text,
                        ParseError::UnexpectedEndOfLine("\"Sudden newline".to_string()));

    assert_parse_error!(take_c_string, b"\"End of file",
                        ParseError::UnexpectedEndOfFile);

    // Unquoted string
    assert_no_match!(take_c_string, b"no quote at the beginning");
}

#[cfg(test)]
#[test]
fn test_parse_filename() {
    macro_rules! assert_path {
        ($input:expr, $result:expr) => {
            assert_path!($input, $result, b"");
        };
        ($input:expr, $result:expr, $remain:expr) => {
            assert_parsed!(take_filename, $input, Filename::Real(Cow::Owned(PathBuf::from($result))), $remain);
        };
    }

    assert_path!(b"aaa", "aaa");
    assert_path!(b"      aaa", "aaa");
    assert_path!(b"aaa\nbbb", "aaa", b"\nbbb");
    assert_path!(b"aaa time", "aaa", b" time");

    assert_path!(b"\"aaa\"", "aaa");
    assert_path!(b"      \"aaa\"", "aaa");
    assert_path!(b"\"aa aa\"", "aa aa");
    assert_path!(b"\"aa\\\"aa\"", "aa\"aa");
    assert_path!(b"\"aa\\\\aa\"", "aa\\aa");
    assert_path!(b"\"aa\\naa\"", "aa\naa");

    assert_path!(b"\"aa\\142aa\"", "aabaa");

    // Invalid quoted filenames
    assert_path!(b"\"Unterminated quotes", "\"Unterminated", b" quotes");
    assert_path!(b"\"Sudden newline\n", "\"Sudden", b" newline\n");
    assert_path!(b"\"\\999 (quoted)\"", "\"\\999", b" (quoted)\"");

    assert_parsed!(take_filename, b"/dev/null", Filename::DevNull);
    assert_parsed!(take_filename, b"\"/dev/null\"", Filename::DevNull);

    assert_no_match!(take_filename, b"  \n");
}

#[cfg(test)]
#[test]
fn test_parse_mode() {
    macro_rules! assert_bad_mode(
        ($mode:expr) => {
            let mode = $mode;
            assert_parse_error!(
                take_mode, mode.as_bytes(),
                ParseError::BadMode(mode.to_string()));
        };
    );

    assert_parsed!(take_mode, b"123456", 0o123456);
    assert_parsed!(take_mode, b"012345", 0o12345);
    assert_parsed!(take_mode, b"   123456", 0o123456);
    assert_parsed!(take_mode, b"   012345", 0o12345);

    assert_parsed!(take_mode, b"100755", 0o100755);
    assert_parsed!(take_mode, b"100644", 0o100644);

    assert_no_match!(take_mode, b"");
    assert_no_match!(take_mode, b"x");

    assert_bad_mode!("100aaa");
    assert_bad_mode!("1");
    assert_bad_mode!("10000000");
    assert_bad_mode!("1000000000000000000000000000");

    // Report only the mode, not the rest of the line
    assert_parse_error!(
        take_mode, b"100abc, more input here",
                ParseError::BadMode("100abc".to_string()));
}

#[cfg(test)]
#[test]
fn test_parse_metadata_line() {
    use self::MetadataLine::*;

    // All of them in basic form
    assert_parsed!(take_metadata_line, b"diff --git aaa bbb\n", GitDiffSeparator(Filename::Real(Cow::Owned(PathBuf::from("aaa"))), Filename::Real(Cow::Owned(PathBuf::from("bbb")))));

    assert_parsed!(take_metadata_line, b"--- aaa\n", MinusFilename(Filename::Real(Cow::Owned(PathBuf::from("aaa")))));
    assert_parsed!(take_metadata_line, b"+++ aaa\n", PlusFilename(Filename::Real(Cow::Owned(PathBuf::from("aaa")))));

    // Filename with date
    assert_parsed!(take_metadata_line, b"--- a/bla/ble.c	2013-09-23 18:41:09.000000000 -0400\n", MinusFilename(Filename::Real(Cow::Owned(PathBuf::from("a/bla/ble.c")))));

}

#[cfg(test)]
#[test]
fn test_parse_git_hash() {
    // A shortened SHA1
    let hash = b"3505ee3";
    assert_parsed!(take_git_hash, hash, s!(hash));

    // A full SHA1 (of an empty file)
    let hash = b"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
    assert_parsed!(take_git_hash, hash, s!(hash));

    // An oversized SHA1 (GNU patch does not check maximum length)
    let hash = b"0123456789abcdef0123456789abcdef0123456789abcdef";
    assert_parsed!(take_git_hash, hash, s!(hash));

    // An HASH terminated by a non-hex character
    assert_parsed!(take_git_hash, b"123456:other", s!(b"123456"), s!(b":other"));

    // Invalid sequences
    assert_parse_error!(take_git_hash, b"",
                        ParseError::BadHash("".to_string()));

    assert_parse_error!(take_git_hash, b" \t 123456",
                        ParseError::BadHash("".to_string()));

    assert_parse_error!(take_git_hash, b"non-hex",
                        ParseError::BadHash("non".to_string()));
}

#[cfg(test)]
#[test]
fn test_parse_git_metadata_line() {
    use self::GitMetadataLine::*;

    // All of them in basic form
    assert_parsed!(take_git_metadata_line, b"index 123456789ab..fecdba98765\n", Index(b"123456789ab", b"fecdba98765", None));
    assert_parsed!(take_git_metadata_line, b"index 123456789ab..fecdba98765 100644\n", Index(b"123456789ab", b"fecdba98765", Some(0o100644)));

    assert_parsed!(take_git_metadata_line, b"old mode 100644\n",         OldMode(0o100644));
    assert_parsed!(take_git_metadata_line, b"new mode 100644\n",         NewMode(0o100644));
    assert_parsed!(take_git_metadata_line, b"deleted file mode 100644\n", DeletedFileMode(0o100644));
    assert_parsed!(take_git_metadata_line, b"new file mode 100644\n",    NewFileMode(0o100644));

    assert_parsed!(take_git_metadata_line, b"rename from blabla\n", RenameFrom);
    assert_parsed!(take_git_metadata_line, b"rename to blabla\n", RenameTo);

    assert_parsed!(take_git_metadata_line, b"copy from blabla\n", CopyFrom);
    assert_parsed!(take_git_metadata_line, b"copy to blabla\n", CopyTo);

    assert_parsed!(take_git_metadata_line, b"GIT binary patch\n", GitBinaryPatch);
    assert_no_match!(take_git_metadata_line, b"GIT binary patch ???\n");

    // Random garbage
    assert_no_match!(take_git_metadata_line, b"Bla ble bli.\n");
}

#[cfg(test)]
#[test]
fn test_parse_patch_line() {
    use self::PatchLine::*;
    use self::MetadataLine::*;

    assert_parsed!(take_patch_line, b"diff --git aaa bbb\n", Metadata(GitDiffSeparator(Filename::Real(Cow::Owned(PathBuf::from("aaa"))), Filename::Real(Cow::Owned(PathBuf::from("bbb"))))));
    assert_parsed!(take_patch_line, b"--- aaa\n", Metadata(MinusFilename(Filename::Real(Cow::Owned(PathBuf::from("aaa"))))));
    assert_parsed!(take_patch_line, b"+++ bbb\n", Metadata(PlusFilename(Filename::Real(Cow::Owned(PathBuf::from("bbb"))))));

    assert_garbage!(take_patch_line, b"Bla ble bli.\n");

    assert_garbage!(take_patch_line, b"index 0123456789a..fedcba98765 100644\n");

    assert_garbage!(take_patch_line, b"old mode 100644\n");
    assert_garbage!(take_patch_line, b"new mode 100755\n");
    assert_garbage!(take_patch_line, b"deleted file mode 100644\n");
    assert_garbage!(take_patch_line, b"new file mode 100644\n");

    assert_garbage!(take_patch_line, b"rename from oldname\n");
    assert_garbage!(take_patch_line, b"rename to newname\n");
    assert_garbage!(take_patch_line, b"copy from oldname\n");
    assert_garbage!(take_patch_line, b"copy to newname\n");
    assert_garbage!(take_patch_line, b"GIT binary patch\n");

    assert_parsed!(take_patch_line, b"", EndOfPatch);

    assert_garbage!(take_patch_line, b"No newline at EOF");
}

#[cfg(test)]
#[test]
fn test_parse_git_patch_line() {
    use self::PatchLine::*;
    use self::MetadataLine::*;
    use self::GitMetadataLine::*;

    assert_parsed!(take_git_patch_line, b"diff --git aaa bbb\n", Metadata(GitDiffSeparator(Filename::Real(Cow::Owned(PathBuf::from("aaa"))), Filename::Real(Cow::Owned(PathBuf::from("bbb"))))));
    assert_parsed!(take_git_patch_line, b"--- aaa\n", Metadata(MinusFilename(Filename::Real(Cow::Owned(PathBuf::from("aaa"))))));

    assert_garbage!(take_git_patch_line, b"Bla ble bli.\n");

    assert_parsed!(take_git_patch_line, b"index 0123456789a..fedcba98765 100644\n", GitMetadata(Index(b"0123456789a", b"fedcba98765", Some(0o100644))));

    assert_parsed!(take_git_patch_line, b"old mode 100644\n",          GitMetadata(OldMode(0o100644)));
    assert_parsed!(take_git_patch_line, b"new mode 100755\n",          GitMetadata(NewMode(0o100755)));
    assert_parsed!(take_git_patch_line, b"deleted file mode 100644\n", GitMetadata(DeletedFileMode(0o100644)));
    assert_parsed!(take_git_patch_line, b"new file mode 100644\n",     GitMetadata(NewFileMode(0o100644)));

    assert_parsed!(take_git_patch_line, b"rename from oldname\n", GitMetadata(RenameFrom));
    assert_parsed!(take_git_patch_line, b"rename to newname\n", GitMetadata(RenameTo));
    assert_parsed!(take_git_patch_line, b"copy from oldname\n", GitMetadata(CopyFrom));
    assert_parsed!(take_git_patch_line, b"copy to newname\n", GitMetadata(CopyTo));
    assert_parsed!(take_git_patch_line, b"GIT binary patch\n", GitMetadata(GitBinaryPatch));

    assert_parsed!(take_git_patch_line, b"", EndOfPatch);

    assert_garbage!(take_git_patch_line, b"No newline at EOF");
}

#[cfg(test)]
#[test]
fn test_parse_number_usize() {
    assert_parsed!(take_number_usize, b"0", 0);
    assert_parsed!(take_number_usize, b"1", 1);
    assert_parsed!(take_number_usize, b"123", 123);

    let num = "";
    assert_parse_error!(take_number_usize, num.as_bytes(),
                        ParseError::BadNumber(num.to_string()));

    let num = "xyz";
    assert_parse_error!(take_number_usize, num.as_bytes(),
                        ParseError::BadNumber(num.to_string()));

    let num = "123456789012345678901234567890";
    assert_parse_error!(take_number_usize, num.as_bytes(),
                        ParseError::NumberTooBig(num.to_string()));
}

#[cfg(test)]
#[test]
fn test_parse_hunk_line_and_count() {
    assert_parsed!(take_hunk_line_and_count, b"2", (2, 1));
    assert_parsed!(take_hunk_line_and_count, b"2,3", (2, 3));
    assert_parsed!(take_hunk_line_and_count, b"123,456", (123, 456));
}

#[cfg(test)]
#[test]
fn test_parse_hunk_header() {
    let h1 = HunkHeader {
        add_line: 3,
        add_count: 4,
        remove_line: 1,
        remove_count: 2,

        function: &b""[..],
    };

    assert_parsed!(take_hunk_header, b"@@ -1,2 +3,4 @@\n", h1);
    assert_parsed!(take_hunk_header, b"@@ -1,2 +3,4 @\n", h1);

    let h2 = HunkHeader {
        add_line: 6,
        add_count: 1,
        remove_line: 5,
        remove_count: 1,

        function: &b""[..],
    };

    assert_parsed!(take_hunk_header, b"@@ -5 +6 @@\n", h2);
    assert_parsed!(take_hunk_header, b"@@ -5 +6 @\n", h2);

    let h3 = HunkHeader {
        add_line: 3,
        add_count: 4,
        remove_line: 1,
        remove_count: 2,

        function: s!(b"function name"),
    };
    assert_parsed!(take_hunk_header, b"@@ -1,2 +3,4 @@ function name\n", h3);

    let h4 = HunkHeader {
        add_line: 3,
        add_count: 4,
        remove_line: 1,
        remove_count: 2,

        function: s!(b""),
    };
    assert_parsed!(take_hunk_header, b"@@ -1,2 +3,4 @@function name\n", h4);
    assert_parsed!(take_hunk_header, b"@@ -1,2 +3,4 @function name\n", h4);
    assert_parsed!(take_hunk_header, b"@@ -1,2 +3,4 @ function name\n", h4);

    // garbage with EOL
    assert_no_match!(take_hunk_header, b"\n");
    assert_no_match!(take_hunk_header, b"some garbage\n");

    // garbage without EOL
    assert_no_match!(take_hunk_header, b"");
    assert_no_match!(take_hunk_header, b"some garbage");

    assert_parse_error!(take_hunk_header, b"@@ - invalid\n",
                        ParseError::BadHunkHeader("@@ - invalid".to_string()));
}

#[cfg(test)]
#[test]
fn test_parse_hunk_line() {
    // Adding
    assert_parsed!(take_hunk_line, b"+\n",                 (HunkLineType::Add, s!(b"\n")));
    assert_parsed!(take_hunk_line, b"+aaa\n",              (HunkLineType::Add, s!(b"aaa\n")));
    assert_parsed!(take_hunk_line, b"+    bla ble bli;\n", (HunkLineType::Add, s!(b"    bla ble bli;\n")));

    // Removing
    assert_parsed!(take_hunk_line, b"-\n",                 (HunkLineType::Remove, s!(b"\n")));
    assert_parsed!(take_hunk_line, b"-aaa\n",              (HunkLineType::Remove, s!(b"aaa\n")));
    assert_parsed!(take_hunk_line, b"-    bla ble bli;\n", (HunkLineType::Remove, s!(b"    bla ble bli;\n")));

    // Context
    assert_parsed!(take_hunk_line, b" \n",                 (HunkLineType::Context, s!(b"\n")));
    assert_parsed!(take_hunk_line, b" aaa\n",              (HunkLineType::Context, s!(b"aaa\n")));
    assert_parsed!(take_hunk_line, b"     bla ble bli;\n", (HunkLineType::Context, s!(b"    bla ble bli;\n")));

    // No newline...
    assert_parsed!(take_hunk_line, b"+    bla ble bli;\n\\ No newline at end of file\n", (HunkLineType::Add,     s!(b"    bla ble bli;")));
    assert_parsed!(take_hunk_line, b"-    bla ble bli;\n\\ No newline at end of file\n", (HunkLineType::Remove,  s!(b"    bla ble bli;")));
    assert_parsed!(take_hunk_line, b"     bla ble bli;\n\\ No newline at end of file\n", (HunkLineType::Context, s!(b"    bla ble bli;")));

    // Localized newline...
    assert_parsed!(take_hunk_line, "     bla ble bli;\n\\ Chybí znak konce řádku na konci souboru\n".as_bytes(), (HunkLineType::Context, s!(b"    bla ble bli;")));

    // XXX: patch specialty: See comment in `hunk_line`.
    assert_parsed!(take_hunk_line, b"\t\n",                 (HunkLineType::Context, s!(b"\t\n")));
    assert_parsed!(take_hunk_line, b"\taaa\n",              (HunkLineType::Context, s!(b"\taaa\n")));
    assert_parsed!(take_hunk_line, b"\t\tbla ble bli;\n",   (HunkLineType::Context, s!(b"\t\tbla ble bli;\n")));

    // XXX: patch specialty: See comment in `hunk_line`.
    assert_parsed!(take_hunk_line, b"\n", (HunkLineType::Context, s!(b"\n")));

    // Bad line
    assert_parse_error!(take_hunk_line, b"wtf is this\n",
                        ParseError::BadLineInHunk("wtf is this".to_string()));
    assert_parse_error!(take_hunk_line, b"wtf",
                        ParseError::BadLineInHunk("wtf".to_string()));
}

#[cfg(test)]
#[test]
fn test_parse_hunk() {
    let arena = ByteArena::new();

    fn parse_hunk<'a>(input: &'a [u8], arena: &'a ByteArena) -> Result<(&'a [u8], TextHunk<'a>), ErrorBuilder<'a>> {
        let mut parser = InputParser::new(input, arena);
        parser.take_hunk().map(|result| (parser.remain(), result))
    }

    // Ok hunk
    let hunk_txt = br#"@@ -100,6 +110,7 @@ place
 aaa
 bbb
 ccc
-ddd
+eee
+fff
 ggg
 hhh
"#;

    let h = parse_hunk(hunk_txt, &arena).unwrap().1;
    assert_eq!(h.remove.target_line, 99);
    assert_eq!(h.add.target_line, 109);

    assert_eq!(&h.add.content[..], [b"aaa\n", b"bbb\n", b"ccc\n", b"eee\n", b"fff\n", b"ggg\n", b"hhh\n"]);
    assert_eq!(&h.remove.content[..], [b"aaa\n", b"bbb\n", b"ccc\n", b"ddd\n", b"ggg\n", b"hhh\n"]);

    assert_eq!(h.prefix_context, 3);
    assert_eq!(h.suffix_context, 2);

    assert_eq!(h.function, b"place");


    // Too short hunk
    let hunk_txt = br#"@@ -100,6 +110,7 @@ place
 aaa
 bbb
 ccc
"#;
    assert_parse_error!(take_hunk, hunk_txt,
                        ParseError::UnexpectedEndOfFile);


    // Bad line in hunk (nonsense)
    let hunk_txt = br#"@@ -100,6 +110,7 @@ place
 aaa
 bbb
 ccc
xxxxx
"#;
    assert_parse_error!(take_hunk, hunk_txt,
                        ParseError::BadLineInHunk("xxxxx".to_string()));


    // Bad line in hunk (unexpected '+', '-' or ' ')
    let hunk_txt = br#"@@ -100,3 +110,2 @@ place
 aaa
-bbb
-ccc
 ddd
"#;
    assert_parse_error!(take_hunk, hunk_txt,
                        ParseError::BadLineInHunk(" ddd".to_string()));

    // Invalid hunk header
    assert_parse_error!(take_hunk, b"@@ - invalid\n",
                        ParseError::BadHunkHeader("@@ - invalid".to_string()));
}

#[cfg(test)]
#[test]
fn test_parse_hunks() {
    let arena = ByteArena::new();

    fn parse_hunks<'a>(input: &'a [u8], arena: &'a ByteArena) -> Result<(&'a [u8], HunksVec<'a>), ErrorBuilder<'a>> {
        let mut parser = InputParser::new(input, arena);
        parser.take_hunks().map(|result| (parser.remain(), result))
    }

    let hunks_txt = br#"@@ -100,3 +110,3 @@ place1
 aaa
-bbb
+ccc
 ddd
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
Some other line...
Other content.
"#;

    let hs = parse_hunks(hunks_txt, &arena).unwrap().1;
    assert_eq!(hs.len(), 2);

    assert_eq!(hs[0].remove.target_line, 99);
    assert_eq!(hs[1].remove.target_line, 199);

    assert_eq!(hs[0].function, b"place1");
    assert_eq!(hs[1].function, b"place2");
}

#[cfg(test)]
#[test]
fn test_parse_binary_hunk_header() {
    use GitBinaryMethod::*;

    let h = GitBinaryHunkHeader {
        method: GitBinaryLiteral,
        length: 39,
    };

    assert_parsed!(take_binary_hunk_header, b"literal 39\n", h);
    assert_parsed!(take_binary_hunk_header, b"literal 39 random garbage\n", h);
    assert_parsed!(take_binary_hunk_header, b"literal 39all non-digits ignored\n", h);

    let h = GitBinaryHunkHeader {
        method: GitBinaryDelta,
        length: 524,
    };

    assert_parsed!(take_binary_hunk_header, b"delta 524\n", h);
    assert_parsed!(take_binary_hunk_header, b"delta 524 random garbage\n", h);
    assert_parsed!(take_binary_hunk_header, b"delta 524bla ble bli\n", h);

    // The end of line is mandatory
    assert_parse_error!(take_binary_hunk_header, b"literal 39",
                        ParseError::UnexpectedEndOfFile);
    assert_parse_error!(take_binary_hunk_header, b"delta 524",
                        ParseError::UnexpectedEndOfFile);
    assert_parse_error!(take_binary_hunk_header, b"unknown-method 40\n",
                        ParseError::UnsupportedMetadata(
                            "unknown-method 40".to_string()
                        ));
    assert_parse_error!(take_binary_hunk_header, b"\n",
                        ParseError::UnexpectedEndOfLine("".to_string()));
    assert_parse_error!(take_binary_hunk_header, b"",
                        ParseError::UnexpectedEndOfFile);
}

#[cfg(test)]
#[test]
fn test_parse_binary_hunk() {
    use GitBinaryMethod::*;

    let hunk_txt = br#"literal 14
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^

"#;
    let hunk_parsed = GitBinaryHunk {
        header: GitBinaryHunkHeader {
            method: GitBinaryLiteral,
            length: 14,
        },
        payload: s!(b"hello\x00\x01\x02world\n"),
        encoded: b"Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^\n\n",
    };
    assert_parsed!(take_binary_hunk, hunk_txt, hunk_parsed);

    // Missing final end of line
    let hunk_txt = br#"literal 14
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^
"#;
    let hunk_parsed = GitBinaryHunk {
        header: GitBinaryHunkHeader {
            method: GitBinaryLiteral,
            length: 14,
        },
        payload: s!(b"hello\x00\x01\x02world\n"),
        encoded: b"Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^\n",
    };
    assert_parsed!(take_binary_hunk, hunk_txt, hunk_parsed);

    // Missing both ends of line
    let hunk_txt = br#"literal 14
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^"#;
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::UnexpectedEndOfFile);

    // Line starting with an invalid byte length specification
    let hunk_txt = br#"literal 14
-wrong byte length
"#;
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadLineInHunk("-wrong byte length".to_string()));

    // Invalid base85 encoding
    let hunk_txt = br#"literal 14
Ax
"#;
    let Err(decode_err) = base85::decode(b"x") else {
        unreachable!("decode must fail")
    };
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadGitBinaryEncoding("Ax".to_string(), decode_err));

    let hunk_txt = br#"literal 14
E,.-xx
"#;
    let Err(decode_err) = base85::decode(b",.-xx") else { unreachable!("decode must fail") };
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadGitBinaryEncoding("E,.-xx".to_string(), decode_err));

    // Byte length too big
    let hunk_txt = br#"literal 14
z00000
"#;
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadLineInHunk("z00000".to_string()));

    // Byte length too small (4 filler bytes)
    let hunk_txt = br#"literal 14
D0000011111
"#;
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadLineInHunk("D0000011111".to_string()));

    // Corrupt compressed data header (invalid FCHECK)
    let hunk_txt = br#"literal 14
Vcmm5v&B@7UU}P%KFUm>b0stY>1WEt^
"#;
    let Err(decompress_err) = inflate::inflate_bytes_zlib(b"\x78\x02") else {
        unreachable!("inflate must fail");
    };
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadCompression("Vcmm5v&B@7UU}P%KFUm>b0stY>1WEt^".to_string(),
                                                   decompress_err));

    // Decompressed size greater than header size
    let hunk_txt = br#"literal 10
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^
"#;
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadGitBinaryLength("literal 10".to_string()));

    // Decompressed size less than header size
    let hunk_txt = br#"literal 50
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^
"#;
    assert_parse_error!(take_binary_hunk, hunk_txt,
                        ParseError::BadGitBinaryLength("literal 50".to_string()));
}

#[cfg(test)]
fn expect_text_hunks<'patch, 'arena>(file_patch: &'patch FilePatch<'arena>)
                                     -> &'patch HunksVec<'arena>
{
    if let PatchContent::Text { hunks } = &file_patch.content {
        hunks
    } else {
        panic!("Expected PatchContent::Text, got this:\n{:?}", file_patch.content);
    }
}

#[cfg(test)]
#[test]
fn test_parse_filepatch() {
    let arena = ByteArena::new();

    fn parse_filepatch<'a>(bytes: &'a [u8], arena: &'a ByteArena, want_header: bool)
        -> Result<(&'a [u8], FilePatch<'a>, Vec<String>), ErrorBuilder<'a>>
    {
        let mut parser = InputParser::new(bytes, arena);
        parser.take_filepatch(want_header).map(|result| (result.0, result.1, parser.warnings))
    }

    // Regular filepatch
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- filename1
+++ filename1
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
Some other line...
Other content.
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"mmm\n"));

    // Regular filepatch with a funny new name
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- filename1
+++ /dev/null
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
Some other line...
Other content.
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), None);
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"mmm\n"));

    // Creating filepatch
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- /dev/null
+++ filename1
@@ -0,0 +1,3 @@ place2
+aaa
+bbb
+ccc
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Create);
    assert_eq!(file_patch.old_filename(), None);
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(&hunks[0].add.content[..], [s!(b"aaa\n"), s!(b"bbb\n"), s!(b"ccc\n")]);


    // Creating filepatch without /dev/null
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- filename1
+++ filename1
@@ -0,0 +1,3 @@ place2
+aaa
+bbb
+ccc
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Create);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(&hunks[0].add.content[..], [s!(b"aaa\n"), s!(b"bbb\n"), s!(b"ccc\n")]);


    // Deleting filepatch
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- filename1
+++ /dev/null
@@ -1,3 +0,0 @@ place2
-aaa
-bbb
-ccc
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Delete);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), None);
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(&hunks[0].remove.content[..], [s!(b"aaa\n"), s!(b"bbb\n"), s!(b"ccc\n")]);


    // Deleting filepatch without /dev/null
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- filename1
+++ filename1
@@ -1,3 +0,0 @@ place2
-aaa
-bbb
-ccc
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Delete);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(&hunks[0].remove.content[..], [s!(b"aaa\n"), s!(b"bbb\n"), s!(b"ccc\n")]);


    // Renaming filepatch
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename2
rename from filename1
rename to filename2
--- filename1
+++ filename2
diff --git bla ble
--- bla
--- ble
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
Some other line...
Other content.
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename2"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 0);


    // Renaming filepatch at the end of file
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename2
rename from filename1
rename to filename2
--- filename1
+++ filename2
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename2"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 0);


    // Renaming filepatch without +++ ---, with hunk
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename2
rename from filename1
rename to filename2
@@ -200,3 +210,3 @@ place2
 aaa
-bbb
+ccc
 ddd
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename2"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);


    // Garbage that looks like metadata
    let filepatch_txt = br#"garbage1
+++ garbage2
garbage3
--- filename1
+++ filename1
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "+++ garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"mmm\n"));


    // Garbage that looks like metadata just before a diff --git line
    let filepatch_txt = br#"garbage1
garbage2
+++ garbage3
diff --git filename1 filename1
--- filename1
+++ filename1
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "+++ garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), None);
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"mmm\n"));


    // GIT binary patch using SHA-1
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git a/file.bin b/file.bin
index 4f6340ecfcf2c5a07a82cdf3bb1cb0998cb44a10..18a5131a2bb4ae812d9e7933e71690306c676487 100644
GIT binary patch
literal 39
ucmc~u&B@7UU}OsS5At!*P0mQnOHWPt|Bov-zbI89sj?)sSRo^|C=~z=iw;}>

literal 14
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^

"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("a/file.bin"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("b/file.bin"))));
    assert_eq!(file_patch.old_hash(), Some(s!(b"4f6340ecfcf2c5a07a82cdf3bb1cb0998cb44a10")));
    assert_eq!(file_patch.new_hash(), Some(s!(b"18a5131a2bb4ae812d9e7933e71690306c676487")));
    assert_eq!(file_patch.old_permissions(), Some(&Permissions::from_mode(0o100644)));
    assert_eq!(file_patch.new_permissions(), None);
    assert_eq!(file_patch.hunks().len(), 0);
    let PatchContent::GitBinary{ forward, reverse } = file_patch.content else {
        panic!("Expected PatchContent::GitBinary, got this:\n{:?}", file_patch.content);
    };
    assert_eq!(forward, GitBinaryHunk {
        header: GitBinaryHunkHeader {
            method: GitBinaryMethod::GitBinaryLiteral,
            length: 39,
        },
        payload: b"hello\x00\x01\x02WORLD-changed\xff\xfe\nmore bytes here",
        encoded: b"ucmc~u&B@7UU}OsS5At!*P0mQnOHWPt|Bov-zbI89sj?)sSRo^|C=~z=iw;}>\n\n",
    });
    assert_eq!(reverse, Some(GitBinaryHunk {
        header: GitBinaryHunkHeader {
            method: GitBinaryMethod::GitBinaryLiteral,
            length: 14,
        },
        payload: b"hello\x00\x01\x02world\n",
        encoded: b"Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^\n\n",
    }));

    // GIT binary patch using SHA-256
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git a/file.bin b/file.bin
index a19f34ed3fad533ee43bee64ab964095e2c7649e5c42c35b2cfca48f3f2cf1f3..ac1bbed09ed708d288c2a7a7cfc2e84038a724e686e2056a15a11b51577464e7 100644
GIT binary patch
literal 39
ucmc~u&B@7UU}OsS5At!*P0mQnOHWPt|Bov-zbI89sj?)sSRo^|C=~z=iw;}>

literal 14
Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^

"#;

    let (header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, true).unwrap();
    assert!(warnings.is_empty());

    assert_lines_eq!(header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("a/file.bin"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("b/file.bin"))));
    assert_eq!(file_patch.old_hash(), Some(s!(b"a19f34ed3fad533ee43bee64ab964095e2c7649e5c42c35b2cfca48f3f2cf1f3")));
    assert_eq!(file_patch.new_hash(), Some(s!(b"ac1bbed09ed708d288c2a7a7cfc2e84038a724e686e2056a15a11b51577464e7")));
    assert_eq!(file_patch.old_permissions(), Some(&Permissions::from_mode(0o100644)));
    assert_eq!(file_patch.new_permissions(), None);
    assert_eq!(file_patch.hunks().len(), 0);
    let PatchContent::GitBinary{ forward, reverse } = file_patch.content else {
        panic!("Expected PatchContent::GitBinary, got this:\n{:?}", file_patch.content);
    };
    assert_eq!(forward, GitBinaryHunk {
        header: GitBinaryHunkHeader {
            method: GitBinaryMethod::GitBinaryLiteral,
            length: 39,
        },
        payload: b"hello\x00\x01\x02WORLD-changed\xff\xfe\nmore bytes here",
        encoded: b"ucmc~u&B@7UU}OsS5At!*P0mQnOHWPt|Bov-zbI89sj?)sSRo^|C=~z=iw;}>\n\n",
    });
    assert_eq!(reverse, Some(GitBinaryHunk {
        header: GitBinaryHunkHeader {
            method: GitBinaryMethod::GitBinaryLiteral,
            length: 14,
        },
        payload: b"hello\x00\x01\x02world\n",
        encoded: b"Vcmc~u&B@7UU}P%KFUm>b0stY>1WEt^\n\n",
    }));

    // Missing filename
    let filepatch_txt = br#"garbage1
garbage2
garbage3
--- /dev/null
+++ /dev/null
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
"#;

    let ret = parse_filepatch(filepatch_txt, &arena, false);
    match ret {
        Err(error) => {
            assert_eq!(ParseError::from(error),
                       ParseError::MissingFilenameForHunk(
                           "@@ -200,3 +210,3 @@ place2".to_string()
                       ));
        }

        _ => {
            panic!("Got unexpected success when parsing patch with missing filenames!");
        }
    }
}

#[cfg(unix)]
#[cfg(test)]
#[test]
fn test_parse_filepatch_unix() {
    use std::os::unix::fs::PermissionsExt;

    let arena = ByteArena::new();

    fn parse_filepatch<'a>(bytes: &'a [u8], arena: &'a ByteArena, want_header: bool)
        -> Result<(&'a [u8], FilePatch<'a>, Vec<String>), ErrorBuilder<'a>>
    {
        let mut parser = InputParser::new(bytes, arena);
        parser.take_filepatch(want_header).map(|result| (result.0, result.1, parser.warnings))
    }

    // Symlink filepatch
    let filepatch_txt = br#"change symlink target
garbage
diff --git a/symlink1 b/symlink1
index 12a8d8a..3b7781e 120000
--- a/symlink1
+++ b/symlink1
@@ -1 +1 @@ place2
-target1
\ No newline at end of file
+target2
\ No newline at end of file
"#;

    let (_header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, false).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("a/symlink1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("b/symlink1"))));
    assert_eq!(file_patch.old_permissions(), Some(&Permissions::from_mode(0o120000)));
    assert_eq!(file_patch.new_permissions(), None);
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].remove.content[0], s!(b"target1"));
    assert_eq!(hunks[0].add.content[0], s!(b"target2"));

    // Mode changing filepatch
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename1
old mode 100644
new mode 100755
@@ -200,3 +210,3 @@ place2
 aaa
-bbb
+ccc
 ddd
"#;

    let (_header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, false).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), Some(&Permissions::from_mode(0o100644)));
    assert_eq!(file_patch.new_permissions(), Some(&Permissions::from_mode(0o100755)));
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 1);


    // Mode changing filepatch without hunks
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename1
old mode 100644
new mode 100755
diff --git filename2 filename2
--- filename2
+++ filename2
@@ -200,3 +210,3 @@ place2
 aaa
-bbb
+ccc
 ddd
"#;

    let (_header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, false).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), Some(&Permissions::from_mode(0o100644)));
    assert_eq!(file_patch.new_permissions(), Some(&Permissions::from_mode(0o100755)));
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 0);


    // Mode changing filepatch without hunks at the end of file
    let filepatch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename1
old mode 100644
new mode 100755
"#;

    let (_header, file_patch, warnings) = parse_filepatch(filepatch_txt, &arena, false).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(file_patch.kind(), FilePatchKind::Modify);
    assert_eq!(file_patch.old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patch.old_permissions(), Some(&Permissions::from_mode(0o100644)));
    assert_eq!(file_patch.new_permissions(), Some(&Permissions::from_mode(0o100755)));
    let hunks = expect_text_hunks(&file_patch);
    assert_eq!(hunks.len(), 0);
}

#[cfg(test)]
#[test]
fn test_parse_patch() {
    let arena = ByteArena::new();

    let patch_txt = br#"garbage1
garbage2
garbage3
--- filename1
+++ filename1
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
garbage4
garbage5
--- filename2
+++ filename2
@@ -200,3 +210,3 @@ place2
 aaa
-bbb
+ccc
 ddd
garbage6
garbage7
"#;

    let patch = parse_patch(patch_txt, &arena, 0).unwrap();

    assert!(patch.warnings.is_empty());

    assert_lines_eq!(patch.header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    let file_patches = patch.file_patches;

    assert_eq!(file_patches.len(), 2);

    assert_eq!(file_patches[0].old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patches[0].new_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    let hunks = expect_text_hunks(&file_patches[0]);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"mmm\n"));

    assert_eq!(file_patches[1].old_filename(), Some(&Cow::Owned(PathBuf::from("filename2"))));
    assert_eq!(file_patches[1].new_filename(), Some(&Cow::Owned(PathBuf::from("filename2"))));
    let hunks = expect_text_hunks(&file_patches[1]);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"aaa\n"));


    // Renaming filepatches, no +++ ---
    let patch_txt = br#"garbage1
garbage2
garbage3
diff --git filename1 filename2
rename from filename1
rename to filename2
diff --git filename3 filename4
rename from filename3
rename to filename4
diff --git filename5 filename6
rename from filename5
rename to filename6
@@ -200,3 +210,3 @@ place2
 aaa
-bbb
+ccc
 ddd
diff --git filename7 filename8
rename from filename7
rename to filename7
"#;

    let patch = parse_patch(patch_txt, &arena, 0).unwrap();

    assert!(patch.warnings.is_empty());

    assert_lines_eq!(patch.header, [
        "garbage1",
        "garbage2",
        "garbage3"]);

    let file_patches = patch.file_patches;

    assert_eq!(file_patches.len(), 4);

    assert_eq!(file_patches[0].old_filename(), Some(&Cow::Owned(PathBuf::from("filename1"))));
    assert_eq!(file_patches[0].new_filename(), Some(&Cow::Owned(PathBuf::from("filename2"))));
    let hunks = expect_text_hunks(&file_patches[0]);
    assert_eq!(hunks.len(), 0);

    assert_eq!(file_patches[1].old_filename(), Some(&Cow::Owned(PathBuf::from("filename3"))));
    assert_eq!(file_patches[1].new_filename(), Some(&Cow::Owned(PathBuf::from("filename4"))));
    let hunks = expect_text_hunks(&file_patches[1]);
    assert_eq!(hunks.len(), 0);

    assert_eq!(file_patches[2].old_filename(), Some(&Cow::Owned(PathBuf::from("filename5"))));
    assert_eq!(file_patches[2].new_filename(), Some(&Cow::Owned(PathBuf::from("filename6"))));
    let hunks = expect_text_hunks(&file_patches[2]);
    assert_eq!(hunks.len(), 1);

    assert_eq!(file_patches[3].old_filename(), Some(&Cow::Owned(PathBuf::from("filename7"))));
    assert_eq!(file_patches[3].new_filename(), Some(&Cow::Owned(PathBuf::from("filename8"))));
    let hunks = expect_text_hunks(&file_patches[3]);
    assert_eq!(hunks.len(), 0);

    let patch_txt = br#"Looks like git diff extended headers:
rename from old name is just garbage, no git
--- filename
+++ filename
@@ -100,2 +100,3 @@ place2
 aaa
+bbb
 ccc
"#;

    let patch = parse_patch(patch_txt, &arena, 0).unwrap();

    assert!(patch.warnings.is_empty());

    assert!(patch.warnings.is_empty());

    assert_lines_eq!(patch.header, [
        "Looks like git diff extended headers:",
        "rename from old name is just garbage, no git"]);

    let file_patches = patch.file_patches;

    assert_eq!(file_patches.len(), 1);

    assert_eq!(file_patches[0].old_filename(), Some(&Cow::Owned(PathBuf::from("filename"))));
    assert_eq!(file_patches[0].new_filename(), Some(&Cow::Owned(PathBuf::from("filename"))));
    let hunks = expect_text_hunks(&file_patches[0]);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].add.content[0], s!(b"aaa\n"));
    assert_eq!(hunks[0].add.content[1], s!(b"bbb\n"));
    assert_eq!(hunks[0].add.content[2], s!(b"ccc\n"));

    // Misleading garbage line
    let patch_txt = br#"The following is not a patch:
8<---
@@ -465,6 +465,9 @@ static int foo(void)
 		if (aaa)
 			continue;

+		if (bbb)
+			continue;
+
 		ccc(4);
 		ddd(5);

8<---

diff --git a/filename.c b/filename.c
index 0123456789ab..cdefedcba987 100644
--- a/filename.c
+++ b/filename.c
@@ -1879,7 +1879,11 @@ static int foo(void)
 	} else
 		ok = false;
 
-	bar(&err);
+	if (ok)
+		ok = bar(&err);
+
+	if (!ok)
+		return -err;
 
 	return 0;
 }
"#;

    let patch = parse_patch(patch_txt, &arena, 0).unwrap();

    assert!(patch.warnings.is_empty());

    assert_eq!(patch.header.iter().filter(|&&c| c == b'\n').count(), 14);

    // Trailing garbage with no newline at EOF
    let filepatch_txt = br#"garbage1
--- file.in
+++ file.out
@@ -200,3 +210,3 @@ place2
 mmm
-nnn
+ooo
 ppp
garbage with no EOL"#;

    let patch = parse_patch(filepatch_txt, &arena, 0).unwrap();
    assert!(patch.warnings.iter().fold(false, |found, item|
				       found || item.contains("unexpectedly ends")));

    // An extra line with a single space between hunks terminates the patch.
    // See issue #25
    let filepatch_txt = br#"garbage1
--- file.in
+++ file.out
@@ -100,3 +100,3 @@ place1
 bbb
-ccc
+ddd
 eee
 
@@ -200,3 +200,3 @@ place1
 mmm
-nnn
+ooo
 ppp
"#;

    let patch = parse_patch(filepatch_txt, &arena, 0).unwrap();
    assert!(patch.warnings.iter().fold(false, |found, item|
				       found || item.contains("ignored hunk")));

    // Attempts to change file type are rejected.
    let filepatch_txt = br#"garbage1
diff --git a/file b/file
old mode 100644
new mode 120000
index f525151..97fb028
--- a/file
+++ b/file
@@ -1,1 +1,1 @@ place1
- regular
+ symlink
\ No newline at end of file
"#;

    let patch = parse_patch(filepatch_txt, &arena, 1);
    match patch {
	Err(error) =>
	    assert_eq!(error, ParseError::BadModeChange(0o100644, 0o120000)),
        _ =>
            panic!("Unexpected return: {:?}", patch)
    }
}

#[cfg(test)]
#[cfg(feature = "bencher")]
mod tests {
    use super::*;
    use test::{Bencher, black_box};

    #[bench]
    fn bench_parse_big_patch(b: &mut Bencher) {
        let data = include_bytes!("../../../../testdata/big.patch");

        b.iter(|| {
            black_box(parse_patch(data, &arena, 1).unwrap());
        });
    }
}
