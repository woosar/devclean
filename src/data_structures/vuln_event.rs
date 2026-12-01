use std::path::PathBuf;

use crate::data_structures::{Finding, ProjectStatus};

/// Messages streamed from the dependency-scan thread to the UI.
pub enum VulnEvent {
    /// Discovery or checking moved on to `current`.
    Progress { phase: &'static str, current: PathBuf },
    /// Discovery finished with this many projects.
    Discovered(usize),
    /// Unique package versions to check, and how many of them the store already knew.
    Packages { total: usize, cached: usize },
    ProjectDone(ProjectStatus, Vec<Finding>),
    /// The combined VULNERABILITIES.md was written to this path in the scan root.
    ReportWritten(PathBuf),
    /// `error` is set when lookups failed, so results may be incomplete.
    Finished { cancelled: bool, error: Option<String> },
}
