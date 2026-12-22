// Licensed under the MIT license. See LICENSE.md

//! This module contains function to apply the patches sequentially in single thread.
//!
//! Patches are read, parsed and applied one by one.

use std::collections::HashSet;
use std::hash::BuildHasherDefault;

use anyhow::{Context, Error, Result};
use seahash;

use crate::apply::*;
use crate::apply::common::*;
use crate::apply::diagnostics::*;
use crate::arena::Arena;

use libpatch::analysis::{AnalysisSet, Note};
use libpatch::patch::{
    FilePatch,
    FilePatchApplyParams,
    PatchDirection,
};
use libpatch::patch::unified::parser::parse_patch;
use libpatch::ByteArena;

pub fn apply_patches(config: &ApplyConfig, arena: &dyn Arena, byte_arena: &ByteArena, analyses: &AnalysisSet)
    -> Result<ApplyResult> {
    let mut state = AppliedState::new(config, config.series_patches.len());

    let mut final_patch = 0;

    let mut failure_analysis = String::new();

    if config.verbosity >= Verbosity::Normal {
        println!("Applying {} patches single-threaded...", config.series_patches.len());
    }

    for (index, series_patch) in config.series_patches.iter().enumerate() {
        if config.verbosity >= Verbosity::Verbose {
            println!("Patch: {:?}", series_patch.filename);
        }

        let patch = arena.load_file(&config.patches_path.join(&series_patch.filename))
            .map_err(Error::from)
            .and_then(|data| parse_patch(data, byte_arena, series_patch.strip)
		      .map_err(Error::from))
            .with_context(|| ApplyError::PatchLoad { patch_filename: config.series_patches[index].filename.clone() })?;

	print_parser_warnings(config, &series_patch.filename, &patch);

        let mut any_report_failed = false;

        for text_file_patch in patch.file_patches {
            let fn_analysis_note = |note: &dyn Note, file_patch: &FilePatch| {
                // We ignore any error here because currently we don't have a way to propagate it out
                // of this callback. It's not so tragic, error here would most likely be IO error from
                // writing to terminal.
                let _ = print_analysis_note(&series_patch.filename, note, file_patch);
            };

            let params = FilePatchApplyParams {
                byte_arena,
                direction: PatchDirection::Forward,
                max_fuzz: config.fuzz,
                analyses,
                fn_analysis_note: &fn_analysis_note,
            };
            if !state.apply_one_file_patch(index,
                                           text_file_patch,
                                           arena,
                                           &params)?
            {
                any_report_failed = true;
            }
        }

        if any_report_failed {
            // Analyze failure, in case there was any
            analyze_patch_failure(config.verbosity, index, &state.applied_patches, &state.modified_files, byte_arena, &mut failure_analysis)?;

            if !config.dry_run {
                state.rollback_and_save_rej_files(index)?;
            }

            break;
        }

        final_patch = index + 1;
    }

    if !config.dry_run {
        if config.verbosity >= Verbosity::Normal {
            println!("Saving modified files...");
        }

        let mut directories_for_cleaning = HashSet::with_hasher(BuildHasherDefault::<seahash::SeaHasher>::default());
        state.modified_files.save(&mut directories_for_cleaning)?;
        clean_empty_directories(config.base_dir, directories_for_cleaning)?;

        if config.do_backups == ApplyConfigDoBackups::Always ||
          (config.do_backups == ApplyConfigDoBackups::OnFail &&
            final_patch != config.series_patches.len())
        {
            if config.verbosity >= Verbosity::Normal {
                println!("Saving quilt backup files ({})...", config.backup_count);
            }

            let down_to_index = match config.backup_count {
                ApplyConfigBackupCount::All => 0,
                ApplyConfigBackupCount::Last(n) => final_patch.saturating_sub(n),
            };

            state.rollback_and_save_backup_files(down_to_index)?;
        }
    }

    if final_patch != config.series_patches.len() {
        eprintln!("{} {} {}", "Patch".yellow(), config.series_patches[final_patch].filename.display(), "FAILED".bright_red().bold());
        eprint!("{}", failure_analysis);
    }

    if config.stats {
        println!("{}", arena.stats());
    }

    Ok(ApplyResult {
        applied_patches: final_patch,
        skipped_patches: config.series_patches.len() - final_patch,
    })
}
