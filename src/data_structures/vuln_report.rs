use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use crate::data_structures::{Finding, ProjectStatus, Severity, VulnStatus};

/// Dependency-scan results below one folder: live from a running scan, or loaded from the store.
pub struct VulnReport {
    pub root: PathBuf,
    /// Confirmed first, then by severity, highest first.
    pub findings: Vec<Finding>,
    pub projects: Vec<ProjectStatus>,
    /// Projects found during discovery; `None` for reports loaded from the store.
    pub discovered: Option<usize>,
    pub packages_total: usize,
    pub packages_cached: usize,
    pub cancelled: bool,
    pub error: Option<String>,
    started: Instant,
    elapsed: Option<Duration>,
}

impl VulnReport {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            findings: Vec::new(),
            projects: Vec::new(),
            discovered: Some(0),
            packages_total: 0,
            packages_cached: 0,
            cancelled: false,
            error: None,
            started: Instant::now(),
            elapsed: None,
        }
    }

    /// A finished report built from stored results.
    pub fn stored(root: PathBuf, results: Vec<(ProjectStatus, Vec<Finding>)>) -> Self {
        let mut report = Self::new(root);
        report.discovered = None;
        for (status, findings) in results {
            report.add_project(status, findings);
        }
        report.elapsed = Some(Duration::ZERO);
        report
    }

    pub fn add_project(&mut self, status: ProjectStatus, findings: Vec<Finding>) {
        self.projects.retain(|p| p.path != status.path);
        self.projects.push(status);
        self.findings.extend(findings);
        self.findings.sort_by(|a, b| {
            b.confirmed
                .cmp(&a.confirmed)
                .then(b.advisory.severity.cmp(&a.advisory.severity))
                .then_with(|| a.project.cmp(&b.project))
                .then_with(|| a.package.cmp(&b.package))
        });
    }

    pub fn finish(&mut self, cancelled: bool, error: Option<String>) {
        self.cancelled = cancelled;
        self.error = error;
        self.elapsed = Some(self.started.elapsed());
    }

    pub fn running(&self) -> bool {
        self.elapsed.is_none()
    }

    pub fn elapsed(&self) -> Duration {
        self.elapsed.unwrap_or_else(|| self.started.elapsed())
    }

    pub fn count_status(&self, status: VulnStatus) -> usize {
        self.projects.iter().filter(|p| p.status == status).count()
    }

    pub fn confirmed_count(&self) -> usize {
        self.findings.iter().filter(|f| f.confirmed).count()
    }

    /// `(confirmed, possible)` findings of one severity.
    pub fn severity_counts(&self, severity: Severity) -> (usize, usize) {
        self.findings
            .iter()
            .filter(|f| f.advisory.severity == severity)
            .fold((0, 0), |(c, p), f| if f.confirmed { (c + 1, p) } else { (c, p + 1) })
    }

    pub fn cached_ratio(&self) -> Option<f64> {
        (self.packages_total > 0).then(|| self.packages_cached as f64 / self.packages_total as f64)
    }
}
