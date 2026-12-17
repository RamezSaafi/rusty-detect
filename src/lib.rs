//! A fast reimplementation of Yelp's `detect-secrets` scanner that reads and
//! writes the same baseline files.

#[macro_use]
pub mod terminal;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub mod audit;
pub mod baseline;
pub mod cli;
pub mod detectors;
pub mod files;
pub mod filters;
pub mod gibberish;
pub mod history;
pub mod ini;
pub mod pytext;
pub mod python;
pub mod sarif;
pub mod scan;
pub mod settings;
pub mod verify;
pub mod yaml;
