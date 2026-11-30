use crate::data_structures::Ecosystem;

/// How reliable a dependency's version is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpecKind {
    /// Resolved (lockfile) or pinned to exactly one version.
    Exact,
    /// A manifest range, checked at the lowest version it allows.
    RangeFloor,
    /// No usable version (missing, git, path, workspace, ...).
    Unchecked,
}

impl SpecKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SpecKind::Exact => "exact",
            SpecKind::RangeFloor => "range",
            SpecKind::Unchecked => "unchecked",
        }
    }

    pub fn parse(text: &str) -> Self {
        match text {
            "exact" => SpecKind::Exact,
            "range" => SpecKind::RangeFloor,
            _ => SpecKind::Unchecked,
        }
    }
}

/// One package a project depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    /// The version that gets checked; empty when `spec` is `Unchecked`.
    pub version: String,
    pub spec: SpecKind,
    /// Declared by the project itself rather than pulled in by another package.
    pub direct: bool,
    /// What the manifest or lockfile said, e.g. `^1.2` or `1.2.3`.
    pub requirement: String,
    /// File the dependency was read from.
    pub source: String,
}
