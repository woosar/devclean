use std::path::PathBuf;

use ratatui::style::Color;

use crate::data_structures::{Language, Severity};

/// Outcome of the last dependency scan of a project, worst first in `Ord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VulnStatus {
    Vulnerable,
    Possibly,
    Incomplete,
    Unscanned,
    Safe,
}

impl VulnStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VulnStatus::Vulnerable => "vulnerable",
            VulnStatus::Possibly => "possibly",
            VulnStatus::Incomplete => "incomplete",
            VulnStatus::Unscanned => "unscanned",
            VulnStatus::Safe => "safe",
        }
    }

    pub fn parse(text: &str) -> Self {
        match text {
            "vulnerable" => VulnStatus::Vulnerable,
            "possibly" => VulnStatus::Possibly,
            "incomplete" => VulnStatus::Incomplete,
            "safe" => VulnStatus::Safe,
            _ => VulnStatus::Unscanned,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            VulnStatus::Vulnerable => "vulnerable",
            VulnStatus::Possibly => "possibly affected",
            VulnStatus::Incomplete => "incomplete",
            VulnStatus::Unscanned => "not scanned",
            VulnStatus::Safe => "no known vulns",
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            VulnStatus::Vulnerable => "▲",
            VulnStatus::Possibly => "◇",
            VulnStatus::Incomplete | VulnStatus::Unscanned => "?",
            VulnStatus::Safe => "✔",
        }
    }

    pub fn color(self) -> Color {
        match self {
            VulnStatus::Vulnerable => Severity::High.color(),
            VulnStatus::Possibly => Severity::Moderate.color(),
            VulnStatus::Incomplete => Color::Rgb(150, 155, 170),
            VulnStatus::Unscanned => Color::Rgb(90, 95, 110),
            VulnStatus::Safe => Color::Rgb(110, 231, 183),
        }
    }
}

/// Where a project's dependency versions came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Coverage {
    /// Every ecosystem had a lockfile (or fully pinned requirements).
    Exact,
    /// At least one ecosystem fell back to manifest declarations.
    Partial,
    /// Nothing could be read.
    None,
}

impl Coverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Coverage::Exact => "exact",
            Coverage::Partial => "partial",
            Coverage::None => "none",
        }
    }

    pub fn parse(text: &str) -> Self {
        match text {
            "exact" => Coverage::Exact,
            "partial" => Coverage::Partial,
            _ => Coverage::None,
        }
    }
}

/// A known project as kept in the store: the project map plus its last scan results.
#[derive(Debug, Clone)]
pub struct ProjectStatus {
    pub path: PathBuf,
    pub languages: Vec<Language>,
    pub status: VulnStatus,
    pub coverage: Coverage,
    pub dep_count: usize,
    /// Confirmed findings.
    pub vuln_count: usize,
    /// Findings that only affect the lowest version a manifest range allows.
    pub possible_count: usize,
    pub max_severity: Option<Severity>,
    /// Unix seconds of the last dependency scan.
    pub scanned_at: Option<i64>,
    /// Reclaimable bytes found by the last relic scan.
    pub relic_bytes: Option<u64>,
    /// Something the user should know, e.g. a VULNERABILITIES.md that was left alone.
    pub note: Option<String>,
}

impl ProjectStatus {
    pub fn unscanned(path: PathBuf, languages: Vec<Language>) -> Self {
        Self {
            path,
            languages,
            status: VulnStatus::Unscanned,
            coverage: Coverage::None,
            dep_count: 0,
            vuln_count: 0,
            possible_count: 0,
            max_severity: None,
            scanned_at: None,
            relic_bytes: None,
            note: None,
        }
    }
}
