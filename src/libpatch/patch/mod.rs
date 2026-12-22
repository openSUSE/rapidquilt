// Licensed under the MIT license. See LICENSE.md

//! This module defines the structures representing a patch and algorithms for
//! applying them on `ModifiedFile`s.
//!
//! The hierarchy is:
//! Top: `Patch`              ... a single "blabla.patch" file
//!   Has many: `FilePatch`   ... a part of patch that changes single file
//!     Has many: `TextHunk`  ... a single hunk
//!       Has two: `HunkPart` ... one for content to be added, one to be removed
//!         Has many: `Line`  ... a line
//!
//! `Line` is an alias for `&[u8]`: The line is a slice of the raw patch file
//! content (passed as an argument to the parser).
//!
//! Hunks are not represented using remove-lines, add-lines and context-lines,
//! but only using remove-lines and add-lines. Every context-line is used as
//! remove-line and add-line.


use std::borrow::Cow;
use std::cmp::{max, min};
use std::fs;
use std::vec::Vec;
use std::path::Path;

use derive_builder::Builder;
use hex;
use itertools::Itertools;
use digest::Digest;
use sha1::Sha1;
use sha2::Sha256;

use crate::analysis::{Analysis, AnalysisSet, Note};
use crate::modified_file::ModifiedFile;
use crate::util::GitBlobHash;
use crate::util::git_delta::GitDelta;
use crate::util::byte_arena::ByteArena;
use crate::util::split_lines_with_endings;

pub mod unified;


type Line<'a> = &'a [u8];

type ContentVec<'a> = Vec<Line<'a>>;

/// This is part of hunk representing the lines to be added or removed together
/// with the target line.
#[derive(Clone, Debug)]
pub struct HunkPart<'a> {
    pub content: ContentVec<'a>,

    /// Numbered from zero.
    pub target_line: usize,
}

/// Represents the expected relative placement of the hunk.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum HunkPosition {
    /// The hunk must be placed at the start of the file.
    Start,

    /// The hunk must be placed at the end of the file.
    End,

    /// The hunk can be placed anywhere in the file based on the target line.
    Middle,
}

/// Represents single hunk from a patch
#[derive(Clone, Debug)]
pub struct TextHunk<'a> {
    /// Content to be removed from the file (including context)
    pub remove: HunkPart<'a>,
    /// Content to be added to the file (including context)
    pub add: HunkPart<'a>,

    /// How many lines at start of both `remove` and `add` are actually context
    /// lines. (Useful for fuzzy patching.)
    pub prefix_context: usize,
    /// How many lines at the end of both `remove` and `add` are actually context
    /// lines. (Useful for fuzzy patching.)
    pub suffix_context: usize,

    /// The string that follows the second "@@"
    /// Not necessarily a name of a function, but that's how it is called in diff.
    pub function: &'a [u8],
}

impl<'a> TextHunk<'a> {
    /// Create new hunk for given parameters.
    pub fn new(remove_line: usize, add_line: usize, function: &'a [u8]) -> Self {
        Self {
            remove: HunkPart {
                content: ContentVec::new(),
                target_line: remove_line,
            },

            add: HunkPart {
                content: ContentVec::new(),
                target_line: add_line,
            },

            prefix_context: 0,
            suffix_context: 0,

            function,
        }
    }

    /// Return the maximum fuzz that can be applied to this hunk. Applying more
    /// has no effect because there would be no more context lines to ignore.
    pub fn max_useable_fuzz(&self) -> usize {
        max(self.prefix_context, self.suffix_context)
    }

    pub fn view<'hunk>(&'hunk self, direction: PatchDirection, fuzz: usize)
           -> TextHunkView<'a, 'hunk>
    {
        TextHunkView::new(self, direction, fuzz)
    }
}

#[derive(Clone, Debug)]
pub struct TextHunkView<'a, 'hunk> {
    hunk: &'hunk TextHunk<'a>,

    fuzz: usize,
    prefix_fuzz: usize,
    suffix_fuzz: usize,

    direction: PatchDirection,
}

impl<'a, 'hunk> TextHunkView<'a, 'hunk> {
    pub fn new(hunk: &'hunk TextHunk<'a>, direction: PatchDirection, fuzz: usize) -> Self {
        // If the `prefix_context` and `suffix_context` are equal, then `fuzz` needs to be subtracted
        // from both of them equally. So `fuzz` just turns into `prefix_fuzz` and `suffix_fuzz`.
        //
        // If they are not equal, then `fuzz` needs to be subtracted from the bigger one of them and
        // then the smaller one will be shortened only if needed to match the (originally) bigger one.
        //
        // One way to imagine it is that the shorter context actually contains virtual "out-of-file"
        // lines that make him as long as the other context. The fuzz is eating away these virtual
        // lines same as the real in-file lines. If it eats all the "out-of-file" lines, then the
        // hunk is no longer tied to the start/end of file.

        let remaining_context = max(hunk.prefix_context, hunk.suffix_context).saturating_sub(fuzz);
        let prefix_fuzz = hunk.prefix_context.saturating_sub(remaining_context);
        let suffix_fuzz = hunk.suffix_context.saturating_sub(remaining_context);

        Self {
            hunk,
            fuzz,
            prefix_fuzz,
            suffix_fuzz,
            direction,
        }
    }

    fn remove_part(&self) -> &HunkPart<'a> {
        match self.direction {
            PatchDirection::Forward => &self.hunk.remove,
            PatchDirection::Revert => &self.hunk.add,
        }
    }

    fn add_part(&self) -> &HunkPart<'a> {
        match self.direction {
            PatchDirection::Forward => &self.hunk.add,
            PatchDirection::Revert => &self.hunk.remove,
        }
    }

    pub fn remove_content(&self) -> &[Line<'a>] {
        &self.remove_part().content[self.prefix_fuzz..(self.remove_part().content.len() - self.suffix_fuzz)]
    }
    pub fn remove_target_line(&self) -> usize { self.remove_part().target_line.saturating_add(self.prefix_fuzz) }

    pub fn add_content(&self) -> &[Line<'a>] {
        &self.add_part().content[self.prefix_fuzz..(self.add_part().content.len() - self.suffix_fuzz)]
    }
    pub fn add_target_line(&self) -> usize { self.add_part().target_line.saturating_add(self.prefix_fuzz) }

    pub fn prefix_context(&self) -> usize { self.hunk.prefix_context - self.prefix_fuzz }
    pub fn suffix_context(&self) -> usize { self.hunk.suffix_context - self.suffix_fuzz }

    pub fn position(&self) -> HunkPosition {
        // man patch: "Hunks with less prefix context than suffix context (after applying fuzz) must apply at the
        //             start of the file if their first line  number is 1. Hunks with more prefix context than suffix
        //             context (after applying fuzz) must apply at the end of the file."

        if self.prefix_context() < self.suffix_context() &&
            self.remove_part().target_line == 0
        {
            return HunkPosition::Start;
        }

        if self.prefix_context() > self.suffix_context() {
            return HunkPosition::End;
        }

        HunkPosition::Middle
    }

    pub fn function(&self) -> &'a [u8] { self.hunk.function }

    pub fn fuzz(&self) -> usize { self.fuzz }
}

/// Whether the `FilePatch` is creating, deleting or modifying existing file.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum FilePatchKind {
    Modify,
    Create,
    Delete,
}

impl FilePatchKind {
    pub fn opposite(self) -> Self {
        match self {
            Self::Create => Self::Delete,
            Self::Delete => Self::Create,
            _ => self,
        }
    }
}

/// Is the patch being applied forward = normally, or reverted.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum PatchDirection {
    Forward,
    Revert
}

impl PatchDirection {
    pub fn opposite(self) -> Self {
        match self {
            Self::Forward => Self::Revert,
            Self::Revert => Self::Forward,
        }
    }
}

/// The reason for hunk failure
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum HunkApplyFailureReason {
    NoMatchingLines,
    FileDoesNotExist,
    CreatingFileThatExists,
    DeletingFileThatDoesNotMatch,
    MisorderedHunks,
    MissingGitBinaryReverseHunk,
    BadGitHash,
    BadGitDelta,
}

/// The result of applying a `Hunk`.
#[derive(Debug)]
pub enum HunkApplyReport<'arena> {
    /// It was applied on given line, with given offset.
    Applied {
        /// Line on which the hunk was applied (in the original file).
        line: usize,

        /// The offset from the originally intended line to the line where it
        /// was applied. This value is informative, because the actual
	/// difference may not be representable as an isize.
        offset: isize,

        /// Fuzz with which this specific hunk was applied
        fuzz: usize,
    },

    /// A GIT binary patch was applied
    AppliedGitBinary {
        previous_content: ContentVec<'arena>,
    },

    /// It failed to apply.
    Failed(HunkApplyFailureReason),
}

/// Try to apply given `HunkView` onto the `ModifiedFile`.
/// This function does not really modify the modified_file, only returns report
/// describing if application is possible and where would it go.
///
/// `hunk`: the `HunkView` to apply
///
/// `modified_file`: the application is tried on this file
///
/// `target_line`: line where this hunk would be applied with zero offset
///
/// `movable`: can the hunk be applied elsewhere (i.e. with a non-zero offset)?
///
/// `min_modify_line`: first line that can be modified by a new hunk, i.e. first that is not modified by a previous hunk.
fn try_apply_hunk<'arena>(
    hunk_view: &TextHunkView,
    modified_file: &ModifiedFile<'arena>,
    target_line: usize,
    movable: bool,
    min_modify_line: usize)
    -> HunkApplyReport<'arena>
{
    // If the file doesn't exist, fail immediatelly
    if modified_file.deleted {
        return HunkApplyReport::Failed(HunkApplyFailureReason::FileDoesNotExist);
    }

    // Shortcuts
    let remove_content = hunk_view.remove_content();

    // If the hunk tries to remove more than the file has, reject it now.
    // So in the following code we can assume that it is smaller or equal.
    let Some(max_target) = modified_file.content.len().checked_sub(remove_content.len())
	else {
            return HunkApplyReport::Failed(HunkApplyFailureReason::NoMatchingLines);
	};

    // man patch (continuation):
    // "If that is not the correct place, patch scans both forwards and
    // backwards for a set of lines matching the context given in the hunk."
    let (min_line, max_line) =
	if movable {
	    (0, max_target)
	} else {
	    (target_line, target_line)
	};
    let backward_targets = (min_line..=min(target_line, max_target)).rev();
    let forward_targets = (target_line+1)..=max_line;

    // It is important that `backward_targets` go first!
    // The intended target line (zero offset) is part of `backward_targets`,
    // so that a positive offset in `forward_targets` (e.g. +5) is tried
    // before the corresponding negative offsets (e.g. -5).
    let Some(target_line) = backward_targets.interleave(forward_targets)
	.find(|&line| &modified_file.content[line..(line + remove_content.len())] == remove_content)
	else {
            return HunkApplyReport::Failed(HunkApplyFailureReason::NoMatchingLines);
        };

    // Check that we are not modifying frozen content
    if target_line.saturating_add(hunk_view.prefix_context()) < min_modify_line {
        return HunkApplyReport::Failed(HunkApplyFailureReason::MisorderedHunks);
    }

    // Offsets that cannot be represented as an isize are capped
    let orig_line = hunk_view.remove_target_line();
    let offset = if target_line >= orig_line {
	0isize.saturating_add_unsigned(target_line - orig_line)
    } else {
	0isize.saturating_sub_unsigned(orig_line - target_line)
    };

    // Report success
    HunkApplyReport::Applied {
        line: target_line.saturating_sub(hunk_view.prefix_fuzz),
        offset,
        fuzz: hunk_view.fuzz(),
    }
}

impl HunkApplyReport<'_> {
    // Apply a hunk to a modified_file according to the report
    // (i.e. commit the changes). Return the new line number
    // difference between the original file and the patched file.
    //
    // TODO: Do some more efficient than multiple `Vec::splice`s? The problem with multiple
    //       splices is that they move the tail of the file multiple times. Alternative is to
    //       generate new Vec and copy every Line at most once, but that seems to be even
    //       slower. Ideally we would need some in-place modification that moves every Line
    //       at most once. But I don't think it is possible in general case.
    pub fn commit<'a>(&self,
		      modified_file: &mut ModifiedFile<'a>,
		      hunk: &TextHunk<'a>,
		      direction: PatchDirection)
    {
	if let &HunkApplyReport::Applied { line, .. } = self {
            let (add, remove) = match direction {
                PatchDirection::Forward => (&hunk.add, &hunk.remove),
                PatchDirection::Revert  => (&hunk.remove, &hunk.add),
            };
	    let prefix_len = hunk.prefix_context;
	    let suffix_len = hunk.suffix_context;
	    let range = (line + prefix_len)..(line + remove.content.len() - suffix_len);
            let replace_with = &add.content[prefix_len..(add.content.len() - suffix_len)];
	    // Note: cloned just makes `&[u8]` out of `&&[u8]`, no real cloning here.
	    modified_file.content.splice(range, replace_with.iter().cloned());
	}
    }
}

// Parameters for applying a FilePatch
struct FilePatchApplyParams<'patch, 'arena> {
    byte_arena: &'arena ByteArena,
    direction: PatchDirection,
    max_fuzz: usize,
    analyses: &'patch AnalysisSet,
    fn_analysis_note: &'patch dyn Fn(&dyn Note, &FilePatch),
}

/// The result of patching file content
#[derive(Debug)]
pub enum ContentApplyReport<'arena> {
    Text {
        any_failed: bool,
        hunk_reports: Vec<HunkApplyReport<'arena>>,
    },
    GitBinary {
        report: HunkApplyReport<'arena>,
    }
}

impl ContentApplyReport<'_> {
    /// Create a report with single hunk that succeeded
    fn single_hunk_success(line: usize,
                           offset: isize,
                           fuzz: usize)
                           -> Self
    {
        Self::Text {
            hunk_reports: vec![HunkApplyReport::Applied {
                line, offset, fuzz,
            }],
            any_failed: false,
        }
    }

    /// Create a report with single hunk that failed
    fn single_hunk_failure(reason: HunkApplyFailureReason) -> Self {
        Self::Text {
            hunk_reports: vec![HunkApplyReport::Failed(reason)],
            any_failed: true,
        }
    }

    /// Create a GIT binary failure report
    fn git_binary_failure(reason: HunkApplyFailureReason) -> Self
    {
        Self::GitBinary {
            report: HunkApplyReport::Failed(reason),
        }
    }

    /// Get the reports for the individual hunks.
    pub fn hunk_reports(&self) -> &[HunkApplyReport<'_>] {
        match self {
            Self::Text{ hunk_reports, .. } => hunk_reports,
            Self::GitBinary{ report } => std::array::from_ref(report),
        }
    }

    /// Did the applying went ok? All hunks succeeded?
    pub fn ok(&self) -> bool {
        !self.failed()
    }

    /// Did the applying failed? Any hunk failed?
    pub fn failed(&self) -> bool {
        match self {
            &Self::Text{ any_failed, .. } => any_failed,
            Self::GitBinary{ report, .. } => matches!(report, HunkApplyReport::Failed(_)),
        }
    }
}

/// The result of applying a `FilePatch`
#[derive(Debug)]
pub struct FilePatchApplyReport<'arena> {
    content: ContentApplyReport<'arena>,
    direction: PatchDirection,
    max_fuzz: usize,
    previous_permissions: Option<fs::Permissions>,
}

impl FilePatchApplyReport<'_> {
    /// Did the applying went ok? All hunks succeeded?
    pub fn ok(&self) -> bool {
        self.content.ok()
    }

    /// Did the applying failed? Any hunk failed?
    pub fn failed(&self) -> bool {
        self.content.failed()
    }

    /// Get the reports for the individual hunks.
    pub fn hunk_reports(&self) -> &[HunkApplyReport<'_>] {
        self.content.hunk_reports()
    }

    /// Direction that was used to apply this patch
    pub fn direction(&self) -> PatchDirection {
        self.direction
    }

    /// Maximum allowed fuzz level used during the applying.
    pub fn max_fuzz(&self) -> usize { self.max_fuzz }
}

pub type HunksVec<'a> = Vec<TextHunk<'a>>;

#[derive(Clone, Debug, PartialEq)]
pub enum GitBinaryMethod {
    GitBinaryLiteral,
    GitBinaryDelta,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GitBinaryHunkHeader {
    method: GitBinaryMethod,
    length: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GitBinaryHunk<'arena> {
    header: GitBinaryHunkHeader,
    payload: &'arena [u8],
    encoded: &'arena [u8],
}

#[derive(Clone, Debug)]
pub enum PatchContent<'a> {
    Text {
        hunks: HunksVec<'a>,
    },
    GitBinary {
        forward: GitBinaryHunk<'a>,
        reverse: Option<GitBinaryHunk<'a>>,
    },
}

impl<'a> Default for PatchContent<'a> {
    fn default() -> Self {
        PatchContent::Text {
            hunks: HunksVec::default(),
        }
    }
}

/// This represents all changes done to single file.
#[derive(Builder, Clone, Debug)]
#[builder(pattern = "owned")] // The pattern = "owned" is important to prevent clone in the final build function!
pub struct FilePatch<'a> {
    /// Does it create, delete or modify a file?
    kind: FilePatchKind,

    /// The old filename (e.g. after --- line)
    /// It may be a `Path` wrapping a byte slice from the original patch file, or owned `PathBuf` if
    /// byte slice was not possible.
    #[builder(default)]
    old_filename: Option<Cow<'a, Path>>,

    /// The new filename (e.g. after +++ line)
    /// It may be a `Path` wrapping a byte slice from the original patch file, or owned `PathBuf` if
    /// byte slice was not possible.
    #[builder(default)]
    new_filename: Option<Cow<'a, Path>>,

    #[builder(default)]
    is_rename: bool,

    /// The old permissions, if any were mentioned in the patch
    #[builder(default)]
    old_permissions: Option<fs::Permissions>,

    /// The new permissions, if any were mentioned in the patch
    #[builder(default)]
    new_permissions: Option<fs::Permissions>,

    /// The old object hash, if this was a git-style patch
    #[builder(default)]
    old_hash: Option<&'a [u8]>,

    /// The new object hash, if this was a git-style patch
    #[builder(default)]
    new_hash: Option<&'a [u8]>,

    #[builder(default)]
    content: PatchContent<'a>,
}

impl<'a> FilePatch<'a> {
    pub fn kind(&self) -> FilePatchKind { self.kind }

    pub fn old_filename(&self) -> Option<&Cow<'a, Path>> { self.old_filename.as_ref() }
    pub fn new_filename(&self) -> Option<&Cow<'a, Path>> { self.new_filename.as_ref() }

    #[allow(dead_code)]
    pub fn is_rename(&self) -> bool { self.is_rename }

    #[allow(dead_code)]
    pub fn old_permissions(&self) -> Option<&fs::Permissions> { self.old_permissions.as_ref() }
    #[allow(dead_code)]
    pub fn new_permissions(&self) -> Option<&fs::Permissions> { self.new_permissions.as_ref() }

    pub fn old_hash(&self) -> Option<&[u8]> { self.old_hash }
    pub fn new_hash(&self) -> Option<&[u8]> { self.new_hash }

    pub fn hunks(&self) -> &[TextHunk<'a>] {
        use PatchContent::*;
        match &self.content {
            Text{ hunks } => hunks,
            GitBinary{ .. } => <&[TextHunk]>::default(),
        }
    }

    /// Strip the leading path from the filename and new_filename
    pub fn strip(&mut self, strip: usize) {
        fn strip_path(path: &mut Cow<Path>, strip: usize) {
            match path {
                // TODO: De-duplicate code in those two branches?
                Cow::Owned(pathbuf) => {
                    let mut components = pathbuf.components();
                    for _ in 0..strip { components.next(); }
                    *path = Cow::Owned(components.as_path().to_path_buf());
                }
                Cow::Borrowed(path_ref) => {
                    let mut components = path_ref.components();
                    for _ in 0..strip { components.next(); }
                    *path = Cow::Borrowed(components.as_path());
                }
            }

            // TODO: Handle error if it is too short!
        }

        if let Some(old_filename) = &mut self.old_filename {
            strip_path(old_filename, strip);
        }
        if let Some(new_filename) = &mut self.new_filename {
            strip_path(new_filename, strip);
        }
    }

    /// Return the maximum fuzz that can be applied to this file patch. Applying
    /// more has no effect because there would be no more context lines to ignore.
    pub fn max_useable_fuzz(&self) -> usize {
        use PatchContent::*;
        match &self.content {
            Text{ hunks } => hunks.iter().map(TextHunk::max_useable_fuzz).max().unwrap_or(0),
            GitBinary{ .. } => 0,
        }
    }

    // Return the kind of patch, taking direction into account
    pub fn directed_kind(&self, direction: PatchDirection) -> FilePatchKind {
        if direction == PatchDirection::Revert {
            self.kind.opposite()
        } else {
            self.kind
        }
    }

    fn pre_commit(&self,
                  params: &FilePatchApplyParams,
                  report: &mut FilePatchApplyReport,
                  modified_file: &mut ModifiedFile) {
        params.analyses.before_modifications(
            modified_file,
            self,
            params.direction,
            report,
            params.fn_analysis_note);

        // Determine the new file mode and record the previous one
        let change_permissions_to = match params.direction {
            PatchDirection::Forward => &self.new_permissions,
            PatchDirection::Revert => &self.old_permissions,
        };
        report.previous_permissions = match change_permissions_to {
            Some(permissions) =>
                modified_file.permissions.replace(permissions.clone()),

            None =>
                modified_file.permissions.clone(),
        };
    }

    fn post_commit(&self,
                   params: &FilePatchApplyParams,
                   report: &FilePatchApplyReport,
                   modified_file: &ModifiedFile) {
        params.analyses.after_modifications(
            modified_file,
            self,
            params.direction,
            report,
            params.fn_analysis_note);
    }

    // Commit the deletion flag of a modified_file.
    fn commit_deleted(&self,
                      modified_file: &mut ModifiedFile,
                      direction: PatchDirection)
    {
        let kind = self.directed_kind(direction);

        if kind == FilePatchKind::Create {
            modified_file.deleted = false;
        } else if kind == FilePatchKind::Delete {
            let target_filename = match direction {
                PatchDirection::Forward => &self.new_filename,
                PatchDirection::Revert => &self.old_filename,
            };
            if target_filename.is_none() {
                modified_file.deleted = true;
            }
        }
    }

    /// Apply (or revert - based on `direction`) this patch to the `modified_file` using the given `max_fuzz`.
    pub fn apply(&self,
                 modified_file: &mut ModifiedFile<'a>,
                 byte_arena: &'a ByteArena,
                 direction: PatchDirection,
                 max_fuzz: usize,
                 analyses: &AnalysisSet,
                 fn_analysis_note: &dyn Fn(&dyn Note, &FilePatch))
                 -> FilePatchApplyReport<'a>
    {
        let params = FilePatchApplyParams {
            byte_arena,
            direction,
            max_fuzz,
            analyses,
            fn_analysis_note,
        };

        // Call a type-specific function
        match &self.content {
            PatchContent::Text{ hunks } =>
                self.apply_text(modified_file, &params, hunks),

            PatchContent::GitBinary{ forward, reverse } =>
                self.apply_git_binary(modified_file, &params, forward, reverse),
        }
    }

    /// Apply this text patch on the file.
    fn apply_text(&self,
                  modified_file: &mut ModifiedFile<'a>,
                  params: &FilePatchApplyParams,
                  hunks: &HunksVec<'a>)
                  -> FilePatchApplyReport<'a>
    {
        let kind = self.directed_kind(params.direction);

        // Call the appropriate specialized function
        let content = match kind {
            FilePatchKind::Modify =>
                self.apply_modify(modified_file, params, hunks),

            FilePatchKind::Create =>
                self.apply_create(modified_file, params, hunks),

            FilePatchKind::Delete =>
                self.apply_delete(modified_file, params, hunks),
        };

        let mut report = FilePatchApplyReport {
            content,
            direction: params.direction,
            max_fuzz: params.max_fuzz,
            previous_permissions: None,
        };

        self.pre_commit(params, &mut report, modified_file);

        // Commit all changes to the file in reverse order to preserve line numbers.
        for (hunk, hunk_report) in hunks.iter().zip(report.hunk_reports().iter()).rev() {
            hunk_report.commit(modified_file, hunk, params.direction);
        }

        self.commit_deleted(modified_file, params.direction);

        self.post_commit(params, &report, modified_file);

        report
    }

    /// Apply this `FilePatchKind::Create` patch on the file.
    fn apply_create(&self,
                    modified_file: &ModifiedFile,
                    _params: &FilePatchApplyParams,
                    hunks: &[TextHunk])
                    -> ContentApplyReport<'a>
    {
        assert!(hunks.len() == 1);

        // If we are creating it, it must be empty.
        if !modified_file.content.is_empty() {
            return ContentApplyReport::single_hunk_failure(HunkApplyFailureReason::CreatingFileThatExists);
        }

        ContentApplyReport::single_hunk_success(0, 0, 0)
    }

    /// Apply this `FilePatchKind::Delete` patch on the file.
    fn apply_delete(&self,
                    modified_file: &ModifiedFile,
                    params: &FilePatchApplyParams,
                    hunks: &[TextHunk])
                    -> ContentApplyReport<'a>
    {
        assert!(hunks.len() == 1);

        let expected_content = match params.direction {
            PatchDirection::Forward => &hunks[0].remove.content,
            PatchDirection::Revert => &hunks[0].add.content,
        };

        // If we are deleting it, it must contain exactly what we want to remove.
        if expected_content != &modified_file.content {
            return ContentApplyReport::single_hunk_failure(HunkApplyFailureReason::DeletingFileThatDoesNotMatch);
        }

        ContentApplyReport::single_hunk_success(0, 0, 0)
    }

    /// Apply this `FilePatchKind::Modify` patch on the file.
    fn apply_modify(&self,
                    modified_file: &ModifiedFile<'a>,
                    params: &FilePatchApplyParams,
                    hunks: &[TextHunk])
                    -> ContentApplyReport<'a>
    {
        let mut hunk_reports = Vec::with_capacity(hunks.len());
        let mut any_failed = false;
        let mut last_hunk_offset = 0isize;

        // This adds artificial limitation on ordering of hunks to replicate the behavior of patch.
        // Patch prints the output lines while it is applying hunks, so no hunk can not modify a
        // line before the previous hunk. We don't have this limitation, but lets emulate it so we
        // don't accept more patches than patch. After all, if we accept hunks in arbitrary order,
        // it is not well defined if they should match against the file before or after
        // modifications from the previous hunks.
        let mut min_modify_line = 0;

        for hunk in hunks.iter() {
            let mut hunk_report: Option<HunkApplyReport> = None;

            // Consider fuzz 0 up to given maximum fuzz, but no more than what is useable for this hunk
            for current_fuzz in 0..=min(params.max_fuzz, hunk.max_useable_fuzz()) {
                // Attempt to apply the hunk at the right fuzz level...
                let hunk_view = &hunk.view(params.direction, current_fuzz);

		let remove_content = hunk_view.remove_content();
		let (target_line, movable) = match hunk_view.position() {
		    HunkPosition::Start =>
			(0, false),

		    // man patch:
		    // "As a first guess, [patch] takes the line number
		    // mentioned for the hunk, plus or minus any offset
		    // used in applying the previous hunk.."
		    HunkPosition::Middle =>
			(hunk_view.remove_target_line().saturating_add_signed(last_hunk_offset), true),

		    HunkPosition::End =>
			(modified_file.content.len() - remove_content.len(), false),
		};

                hunk_report = Some(try_apply_hunk(hunk_view, modified_file,
						  target_line, movable,
						  min_modify_line));

                // If it succeeded, we are done with this hunk, remember the last_hunk_offset
                // and min_modify_line, so we can use them for the next hunk and do not try
                // any more fuzz levels.
                if let Some(HunkApplyReport::Applied { line, offset, .. }) = hunk_report {
                    last_hunk_offset = offset;
                    min_modify_line = line + hunk_view.remove_part().content.len() - hunk.suffix_context;
                    break;
                }
            }
            let Some(hunk_report) = hunk_report else {
                unreachable!("No fuzz has been considered!");
            };
            if let HunkApplyReport::Failed(_) = hunk_report {
                any_failed = true;
            }
            hunk_reports.push(hunk_report);
        }

        ContentApplyReport::Text {
            hunk_reports,
            any_failed,
        }
    }

    fn apply_git_binary(&self,
                        modified_file: &mut ModifiedFile<'a>,
                        params: &FilePatchApplyParams<'_, 'a>,
                        forward: &GitBinaryHunk<'a>,
                        reverse: &Option<GitBinaryHunk<'a>>)
                        -> FilePatchApplyReport<'a>
    {
        let content = self.prepare_git_binary(modified_file, params, forward, reverse);
        let mut report = FilePatchApplyReport {
            content,
            direction: params.direction,
            max_fuzz: params.max_fuzz,
            previous_permissions: None,
        };

        self.pre_commit(params, &mut report, modified_file);
        if let ContentApplyReport::GitBinary {
            report: HunkApplyReport::AppliedGitBinary { ref mut previous_content }
        } = report.content {
            std::mem::swap(&mut modified_file.content, previous_content)
        }
        self.commit_deleted(modified_file, params.direction);
        self.post_commit(params, &report, modified_file);

        report
    }

    /// Prepare this GIT binary hunk for commit.
    fn prepare_git_binary(&self,
                          modified_file: &mut ModifiedFile,
                          params: &FilePatchApplyParams<'_, 'a>,
                          forward: &GitBinaryHunk<'a>,
                          reverse: &Option<GitBinaryHunk<'a>>)
                          -> ContentApplyReport<'a>
    {
        fn check_hash<T>(blob: &T, expect: &[u8]) -> bool
        where T: GitBlobHash + ?Sized
        {
            let hash = if expect.len() == 2 * Sha1::output_size() {
                hex::encode(blob.git_hash::<Sha1>())
            } else if expect.len() == 2 * Sha256::output_size() {
                hex::encode(blob.git_hash::<Sha256>())
            } else {
                return false;
            };
            hash.into_bytes().eq_ignore_ascii_case(expect)
        }

        let (Some(pre_hash), Some(post_hash), hunk) = (match params.direction {
            PatchDirection::Forward =>
                (self.old_hash, self.new_hash, Some(forward)),

            PatchDirection::Revert  =>
                (self.new_hash, self.old_hash, reverse.as_ref()),
        }) else {
            return ContentApplyReport::git_binary_failure(HunkApplyFailureReason::BadGitHash);
        };
        let Some(hunk) = hunk else {
            return ContentApplyReport::git_binary_failure(HunkApplyFailureReason::MissingGitBinaryReverseHunk);
        };

        let data = match hunk.header.method {
            GitBinaryMethod::GitBinaryLiteral =>
                hunk.payload,

            _ => {
                let Ok(delta) = GitDelta::new(hunk.payload) else {
                    return ContentApplyReport::git_binary_failure(HunkApplyFailureReason::BadGitDelta);
                };
                let data = params.byte_arena.alloc_bytes(delta.target_size());
                let mut preimage = Vec::new();
                if modified_file.write_to(&mut preimage).is_err() ||
                    delta.apply_into_slice(preimage.as_slice(), data).is_err() {
                    return ContentApplyReport::git_binary_failure(HunkApplyFailureReason::BadGitDelta);
                }
                data
            }
        };

        // Check preimage and postimage hashes
        if !check_hash(modified_file, pre_hash) ||
            !check_hash(data, post_hash) {
            return ContentApplyReport::git_binary_failure(HunkApplyFailureReason::BadGitHash);
        }

        // Abuse previous_content to pass new content to the commit stage
        ContentApplyReport::GitBinary {
            report: HunkApplyReport::AppliedGitBinary {
                previous_content: split_lines_with_endings(data).collect(),
            }
        }
    }

    /// Rollback the application (or the revertion - based on direction) of this patch from the `modified_file`
    /// using the information from the `apply_report`.
    pub fn rollback(&self,
                    modified_file: &mut ModifiedFile<'a>,
                    direction: PatchDirection,
                    apply_report: &FilePatchApplyReport<'a>)
    {
	let direction = direction.opposite();

        // Commit all changes in the opposite direction
        match &self.content {
            PatchContent::Text{ hunks } => {
                let ContentApplyReport::Text{ hunk_reports, .. } = &apply_report.content else {
                    panic!("FilePatchApplyReport does not match FilePatch");
                };
                assert!(hunks.len() == hunk_reports.len());

                for (hunk, hunk_report) in hunks.iter().zip(hunk_reports.iter()) {
                    hunk_report.commit(modified_file, hunk, direction);
                }
            }

            PatchContent::GitBinary{ .. } => {
                let ContentApplyReport::GitBinary{ report, .. } = &apply_report.content else {
                    panic!("FilePatchApplyReport does not match FilePatch");
                };
                if let HunkApplyReport::AppliedGitBinary{ previous_content } = report {
                    modified_file.content = previous_content.clone();
                }
            }
        }
        self.commit_deleted(modified_file, direction);

        // Restore the original file mode
        modified_file.permissions = apply_report.previous_permissions.clone();
    }
}

/// A single patch file
#[derive(Clone, Debug)]
pub struct Patch<'a> {
    /// All "garbage" lines preceding the first FilePatch.
    /// These lines include the final new line character.
    pub header: &'a [u8],

    /// All FilePatches included in the patch file
    pub file_patches: Vec<FilePatch<'a>>,

    /// Warnings from parser
    pub warnings: Vec<String>,
}
