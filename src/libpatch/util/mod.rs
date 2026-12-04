// Licensed under the MIT license. See LICENSE.md

pub mod base85;

mod lines_with_endings;
mod search;

pub use self::lines_with_endings::*;
pub use self::search::Searcher;
