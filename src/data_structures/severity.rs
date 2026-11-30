use ratatui::style::Color;

/// Advisory severity, ordered so that `Critical` is the largest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Unknown,
    Low,
    Moderate,
    High,
    Critical,
}

impl Severity {
    /// Highest first, for grouping in reports.
    pub const DESCENDING: [Severity; 5] =
        [Severity::Critical, Severity::High, Severity::Moderate, Severity::Low, Severity::Unknown];

    pub fn name(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Moderate => "Moderate",
            Severity::Low => "Low",
            Severity::Unknown => "Unknown",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Moderate => "MED",
            Severity::Low => "LOW",
            Severity::Unknown => "?",
        }
    }

    pub fn color(self) -> Color {
        match self {
            Severity::Critical => Color::Rgb(239, 68, 68),
            Severity::High => Color::Rgb(249, 115, 22),
            Severity::Moderate => Color::Rgb(251, 191, 36),
            Severity::Low => Color::Rgb(96, 165, 250),
            Severity::Unknown => Color::Rgb(150, 155, 170),
        }
    }

    /// GHSA / OSV labels (`LOW`, `MODERATE`, `MEDIUM`, `HIGH`, `CRITICAL`), any case.
    pub fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "moderate" | "medium" => Severity::Moderate,
            "low" => Severity::Low,
            _ => Severity::Unknown,
        }
    }

    /// CVSS v3 qualitative rating of a base score.
    pub fn from_score(score: f64) -> Self {
        match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Moderate,
            s if s > 0.0 => Severity::Low,
            _ => Severity::Unknown,
        }
    }
}
