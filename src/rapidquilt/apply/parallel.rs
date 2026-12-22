// Licensed under the MIT license. See LICENSE.md

//! This module contains function to apply the patches parallel.
//!
//! The algorithm is:
//!
//! # Step 1 - multi-threaded
//!
//! First all patches are read and parsed in parallel. This can be done easily
//! because reading and parsing of one patch has no effect on reading and parsing
//! other patches.
//!
//! # Step 2 - single-threaded
//!
//! Patches are checked for reading/parsing errors. The list of affected files
//! is extracted.
//!
//! The affected files are assigned to threads. The assignment ensures that:
//! 1) The files are roughly equally distributed.
//! 2) If a filename A was ever renamed to filename B, both of them must be
//!    processed by the same thread.
//! 3) Similarly, if a patch contains two different filenames A and B, even that
//!    it is not renaming, both A and B are assigned to the same thread (because
//!    whether A or B will be used is unknown at this moment).
//!
//! The `FilePatch`es are distributed to the threads based on the filenames
//! assigned to them.
//!
//! # Step 3 - multi-threaded
//!
//! The threads then each independently apply their `FilePatch`es to their files.
//! The affected files are loaded, then the `FilePatch` is applied.
//!
//! If any application fails, the thread terminates. At that point the others
//! may be ahead or behind. If they are ahead, they will also terminate
//! before applying the next patch. If they are behind, they continue until
//! they reach the same file (or until another `FilePatch` fails).
//! The first failed patch is known only when all threads terminate.
//!
//! # Step 4 - multi-threaded
//!
//! Each thread rolls back to the first failed patch. The result is then
//! saved to disk in parallel independently of each other.
//!
//! # Step 5 - single-threaded
//!
//! Collect results and print reports.


use std;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::{Context, Error, Result};
use seahash;
use rayon;
use rayon::iter::{
    IntoParallelRefIterator,
    ParallelDrainRange,
    ParallelIterator
};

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

/// This is tool that distributes filenames among threads. Currently it doesn't
/// do any overly smart planning, it just distributes them one by one as they
/// come. However, it makes sure that every pair of filenames that was renamed
/// from one to another will end up assigned to the same thread.
///
/// We must ensure that if we get e.g. renames A->B, C->D, B->C, then all filenames
/// A, B, C, D must be assigned to the same thread, no matter in what order we saw
/// the renames. To solve this, we use algorithm for finding connected components
/// in a graph. Every filename is a node of the graph and every rename A->B is an edge
/// between nodes A->B. In the end every connected component is then assigned to a
/// singe thread. Typically most components consist of a single node.
pub struct FilenameDistributor<T: Hash + Eq> {
    thread_count: usize,
    filename_to_index: HashMap<T, usize, BuildHasherDefault<seahash::SeaHasher>>,
    connected_components: Vec<usize>,
}

impl<T: Hash + Eq> FilenameDistributor<T> {
    /// Create new distributor that distributes into `thread_count`-amount of threads
    pub fn new(thread_count: usize) -> Self {
        Self {
            thread_count,
            filename_to_index: HashMap::with_hasher(BuildHasherDefault::<seahash::SeaHasher>::default()),
            connected_components: Vec::new(),
        }
    }

    /// Add new `filename` to the distributor and optionally a `new_filename` if it is going to be
    /// renamed. It is ok if both `filename` and `new_filename` was already added.
    pub fn add(&mut self, filename: T, new_filename: Option<T>) {
        // Check if we already saw the filename. If not, add it to filename_to_index and to self.connected_components as alone component.
        let next_index = self.connected_components.len();
        let filename_index = *self.filename_to_index.entry(filename).or_insert(next_index);
        if filename_index == next_index {
            self.connected_components.push(filename_index);
        }

        if let Some(new_filename) = new_filename {
            // It is a rename, so also find or add the new filename.
            let next_index = self.connected_components.len();
            let new_filename_index = *self.filename_to_index.entry(new_filename).or_insert(next_index);
            if new_filename_index == next_index {
                self.connected_components.push(new_filename_index);
            }

            // Now merge the connected components
            if filename_index < new_filename_index {
                let i = self.connected_components[new_filename_index];
                self.connected_components[i] = filename_index;
            } else {
                let i = self.connected_components[filename_index];
                self.connected_components[i] = new_filename_index;
            }
        }
    }

    /// Consume the distributor and produce a map from `filename` to thread index.
    pub fn build(mut self) -> HashMap<T, usize, BuildHasherDefault<seahash::SeaHasher>> {
        for i in 0..self.connected_components.len() {
            if self.connected_components[i] != i {
                self.connected_components[i] = self.connected_components[self.connected_components[i]];
            }
        }

        for index in self.filename_to_index.values_mut() {
            *index = self.connected_components[*index] % self.thread_count;
        }

        self.filename_to_index
    }
}

/// This function is executed by every thread during the "Step 3" phase - when
/// applying all patches in parallel.
///
/// `config`: The configuration of the task.
/// `arena`: This arena is used for loading files.
/// `thread_file_patches`: The `FilePatch`es for this thread and the indexes of the original patch files they came from.
/// `earliest_broken_patch_index`: Atomic variable for sharing the index of the earlier patch that failed to apply.
/// `analyses`: Set of analyses to run.
fn apply_worker<'arena, 'config>(
    config: &'config ApplyConfig,
    arena: &'arena dyn Arena,
    byte_arena: &'arena ByteArena,
    thread_file_patches: Vec<(usize, FilePatch<'arena>)>,
    earliest_broken_patch_index: &AtomicUsize,
    analyses: &AnalysisSet)
    -> Result<AppliedState<'arena, 'config>>
{
    let mut state = AppliedState::new(config, thread_file_patches.len());

    // First we go forward and apply patches until we apply all of them or get past the `earliest_broken_patch_index`
    for (index, text_file_patch) in thread_file_patches {
        if index > earliest_broken_patch_index.load(Ordering::Acquire) {
            // We are past the earliest broken patch. Time to stop applying.
            // Note that we DO WANT to apply the last broken patch itself, because
            // some hunks may fail to apply in this file as well, we want to get
            // the complete set of failed hunks for error message and '*.rej' files.
            break;
        }

        let fn_analysis_note = |note: &dyn Note, file_patch: &FilePatch| {
            // We ignore any error here because currently we don't have a way to propagate it out
            // of this callback. It's not so tragic, error here would most likely be IO error from
            // writing to terminal.
            let _ = print_analysis_note(&config.series_patches[index].filename, note, file_patch);
        };

        // Try to apply this one `FilePatch`
        let params = FilePatchApplyParams {
            byte_arena,
            direction: PatchDirection::Forward,
            max_fuzz: config.fuzz,
            analyses,
            fn_analysis_note: &fn_analysis_note,
        };
        match state.apply_one_file_patch(index,
                                         text_file_patch,
                                         arena,
                                         &params) {
            Ok(false) => {
                // Patch failed to apply...

                earliest_broken_patch_index.fetch_min(index, Ordering::AcqRel);

                // We continue applying because it is quite possible that we have more `FilePatch`es
                // from the same `Patch` in queue and we must attempt to apply them all before we
                // are done. (So we get complete "*.rej" files.)
            }
            Err(err) => {
                // There was some other error! Signal everyone and terminate.
                return Err(err);
            }
            _ => {
                // All good
            }
        }
    }

    Ok(state)
}

/// Shared state of all workers
struct SharedState {
    saving_modified: AtomicBool,
    saving_backup: AtomicBool,
}

/// Contains rendered report from the worker
#[derive(Default)]
struct WorkerReport {
    failure_analysis: String,
}

/// This function is executed by every thread during the "Step 4" phase - when
/// rolling back patches and saving files to disk.
///
/// `config`: The configuration of the task.
/// `arena`: This arena is used for loading files.
/// `shared`: State that is shared by all threads.
/// `thread_file_patches`: The `FilePatch`es for this thread and the indexes of the original patch files they came from.
/// `final_patch`: Index of the earliest patch that failed to apply.
/// `analyses`: Set of analyses to run.
fn save_files_worker(
    config: &ApplyConfig,
    shared: &SharedState,
    byte_arena: &ByteArena,
    mut state: AppliedState,
    final_patch: usize)
    -> Result<WorkerReport>
{
    // Rollback if there is anything to rollback
    while let Some(applied_patch) = state.applied_patches.last() {
        if applied_patch.index <= final_patch {
            break;
        }

        // NOTE(unwrap): It must be there, we must have loaded it when applying the patch.
        let file = state.modified_files.get_mut(applied_patch.final_filename.as_ref()).unwrap();
        applied_patch.file_patch.rollback(file, PatchDirection::Forward, &applied_patch.report);

        state.applied_patches.pop();
    };

    // Analyze failure, in case there was any
    let mut failure_analysis = String::new();
    analyze_patch_failure(config.verbosity, final_patch, &state.applied_patches, &state.modified_files, byte_arena, &mut failure_analysis)?;

    // If this is not dry-run, save all the results
    if !config.dry_run {
        // Rollback the last applied patch and generate .rej files if any
        state.rollback_and_save_rej_files(final_patch)?;

        if config.verbosity >= Verbosity::Normal &&
            shared.saving_modified.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            println!("Saving modified files...");
        }

        // Save all the files we modified
        let mut directories_for_cleaning = HashSet::with_hasher(BuildHasherDefault::<seahash::SeaHasher>::default());
        state.modified_files.save(&mut directories_for_cleaning)?;
        clean_empty_directories(config.base_dir, directories_for_cleaning)?;

        // Maybe save some backup files
        if config.do_backups == ApplyConfigDoBackups::Always ||
        (config.do_backups == ApplyConfigDoBackups::OnFail &&
            final_patch != config.series_patches.len())
        {
            if config.verbosity >= Verbosity::Normal &&
                shared.saving_backup.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                println!("Saving quilt backup files ({})...", config.backup_count);
            }

            let down_to_index = match config.backup_count {
                ApplyConfigBackupCount::All => 0,
                ApplyConfigBackupCount::Last(n) => final_patch.saturating_sub(n),
            };

            state.rollback_and_save_backup_files(down_to_index)?;
        }
    }

    Ok(WorkerReport {
        failure_analysis,
    })
}

/// Apply all patches from the `config` in parallel
pub fn apply_patches(config: &ApplyConfig, arena: &dyn Arena, byte_arena: &ByteArena, analyses: &AnalysisSet)
    -> Result<ApplyResult>
{
    let threads = rayon::current_num_threads();

    if config.verbosity >= Verbosity::Normal {
        println!("Applying {} patches using {} threads...", config.series_patches.len(), threads);
    }

    if config.verbosity >= Verbosity::Verbose {
        println!("Parsing patches...");
    }

    // Load all patches multi-threaded using rayon's parallel iterator.
    let mut text_patches: Vec<_> = config.series_patches.par_iter().map(|series_patch| -> Result<_> {
        if config.verbosity >= Verbosity::ExtraVerbose {
            // This will fight for stdout lock. But that's expected in ExtraVerbose mode...
            println!("Parsing patch: {:?}", series_patch.filename);
        }
        let raw_patch_data = arena.load_file(&config.patches_path.join(&series_patch.filename))?;
        let text_patch = parse_patch(raw_patch_data, byte_arena, series_patch.strip)?;
        Ok(text_patch)
    }).collect();

    if config.verbosity >= Verbosity::Verbose {
        println!("Scheduling files to threads...");
    }

    // Distribute the patches to queues for worker threads
    // Error checking later, here we'll look at the ok ones
    let mut filename_distributor = FilenameDistributor::<Cow<Path>>::new(threads);
    for text_patch in text_patches.iter().flatten() {
        for text_file_patch in &text_patch.file_patches {
            // This sucks, but the `FilePatch` may have different `old_filename` and `new_filename`
            // and we don't know which one will be used. It is decided based on which files
            // exist at the moment when the `FilePatch` will be applied. So for scheduling
            // purposes we act like if any `FilePatch` that has `old_filename != new_filename`
            // is renaming, so that both of them will be scheduled to the same thread.

            let (filename, rename_to_filename) = match (text_file_patch.old_filename(), text_file_patch.new_filename()) {
                // Only `old_filename` => use that.
                (Some(old_filename), None) => (old_filename, None),

                // Only `new_filename` => use that.
                (None, Some(new_filename)) => (new_filename, None),

                // `old_filename` and `new_filename` that are the same => use that.
                (Some(old_filename), Some(new_filename)) if old_filename == new_filename => (old_filename, None),

                // `old_filename` and `new_filename` => consider it a rename!
                (Some(old_filename), Some(new_filename)) => (old_filename, Some(new_filename)),

                // Neither!? Such patch should not come from parser.
                (None, None) => unreachable!(),
            };

            filename_distributor.add(filename.clone(), rename_to_filename.cloned()); // Note: clone/cloned is used on Cow, so most of the time it will be just copy of reference
        }
    }

    let filename_to_thread_id = filename_distributor.build();

    // Now use the filename->thread_id map to distribute the actual `FilePatch`es into queues (`Vec`s)
    // for each thread.
    let mut text_file_patches_per_thread: Vec<Vec<(usize, FilePatch)>> = vec![Vec::with_capacity(
        config.series_patches.len() / threads * 11 / 10 // Heuristic, we expect mostly equal distribution with max 10% extra per thread.
    ); threads];
    for (index, text_patch) in text_patches.drain(..).enumerate() {
        let mut text_patch = text_patch.with_context(|| ApplyError::PatchLoad { patch_filename: config.series_patches[index].filename.clone() })?;

	print_parser_warnings(config, &config.series_patches[index].filename, &text_patch);

        for text_file_patch in text_patch.file_patches.drain(..) {
            // Note that we can dispatch by `old_filename` or `new_filename`, we
            // made sure that both will be assigned to the same `thread_id`.
            let thread_id = filename_to_thread_id[text_file_patch.old_filename().or_else(|| text_file_patch.new_filename()).unwrap()];
            text_file_patches_per_thread[thread_id].push((index, text_file_patch));
        }
    }

    if config.verbosity >= Verbosity::Verbose {
        println!("Applying patches...");
    }

    // This is the earliest patch that was detected as broken. Note that this patch
    // **will be fully applied** by all threads and applying stops after that.
    // Only after that will all threads rollback to the patch before this one.
    // This is necessary to have complete set of ".rej" files.
    let earliest_broken_patch_index = &AtomicUsize::new(config.series_patches.len());

    // This will hold thread errors (hopefully none)
    let thread_errors: Mutex<Vec<Error>> = Mutex::new(Vec::new());
    let thread_errors_ref = &thread_errors;

    // This will hold per-thread successful applied states.
    let applied_states: Mutex<Vec<AppliedState>> = Mutex::new(Vec::with_capacity(threads));
    let applied_states_ref = &applied_states;

    // Run the applying threads
    text_file_patches_per_thread.par_drain(..).for_each(
        move |thread_file_patches| {
            let result = apply_worker(
                config,
                arena,
                byte_arena,
                thread_file_patches,
                earliest_broken_patch_index,
                analyses);

            // NOTE(unwrap): If a lock is poisoned, another thread panicked
            // while holding it. We may as well.
            match result {
                Ok(state) =>
                    applied_states_ref.lock().unwrap().push(state),
                Err(err) =>
                    thread_errors_ref.lock().unwrap().push(err),
            }
        });

    // NOTE(unwrap): If the lock is poisoned, another thread panicked.
    let mut applied_states = applied_states.into_inner().unwrap();

    // Where did we stop applying?
    let final_patch = earliest_broken_patch_index.load(Ordering::Acquire);

    // This will hold per-thread successful reports.
    let thread_reports: Mutex<Vec<WorkerReport>> = Mutex::new(Vec::with_capacity(applied_states.len()));
    let thread_reports_ref = &thread_reports;

    // Initialize state shared by all threads
    let shared = &SharedState {
        saving_modified: AtomicBool::new(false),
        saving_backup: AtomicBool::new(false),
    };

    // Run the saving threads
    applied_states.par_drain(..).for_each(
        move |state| {
            let result = save_files_worker(
                config,
                shared,
                byte_arena,
                state,
                final_patch);

            // NOTE(unwrap): If a lock is poisoned, another thread panicked.
            match result {
                Ok(report) =>
                    thread_reports_ref.lock().unwrap().push(report),
                Err(err) =>
                    thread_errors_ref.lock().unwrap().push(err),
            }
        });

    // NOTE(unwrap): If the lock is poisoned, another thread panicked.
    let mut thread_errors = thread_errors.into_inner().unwrap();

    // If there was error in any of the threads, return the first one out
    // TODO: Should we return all of them?
    if let Some(error) = thread_errors.drain(..).next() {
        return Err(error);
    }

    // Print out failure analysis if we didn't apply everything
    if final_patch != config.series_patches.len() {
        eprintln!("{} {} {}", "Patch".yellow(), config.series_patches[final_patch].filename.display(), "FAILED".bright_red().bold());

        // NOTE(unwrap): If the lock is poisoned, another thread panicked.
        let thread_reports = thread_reports.into_inner().unwrap();

        for result in thread_reports {
            eprint!("{}", result.failure_analysis);
        }
    }

    if config.stats {
        println!("{}", arena.stats());
    }

    Ok(ApplyResult {
        applied_patches: final_patch,
        skipped_patches: config.series_patches.len() - final_patch,
    })
}

