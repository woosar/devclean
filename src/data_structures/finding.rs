use std::path::PathBuf;

use crate::data_structures::{Advisory, Ecosystem};

/// An advisory that applies to one dependency of one project.
#[derive(Debug, Clone)]
pub struct Finding {
    pub project: PathBuf,
    pub ecosystem: Ecosystem,
    pub package: String,
    pub version: String,
    pub direct: bool,
    pub advisory: Advisory,
    pub fixed_in: Option<String>,
    /// `false` when only a manifest range's lowest version is affected.
    pub confirmed: bool,
    /// Manifest or lockfile the dependency was read from, relative to `project` when inside it.
    pub source: String,
}
