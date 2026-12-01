use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool, mpsc::Receiver},
};

use crate::data_structures::VulnEvent;

/// A dependency scan running on a background thread.
pub struct VulnJob {
    pub rx: Receiver<VulnEvent>,
    pub cancel: Arc<AtomicBool>,
    pub phase: &'static str,
    pub current: PathBuf,
    /// Set once the scan wrote its VULNERABILITIES.md.
    pub report_file: Option<PathBuf>,
}

impl VulnJob {
    pub fn new(rx: Receiver<VulnEvent>, cancel: Arc<AtomicBool>, root: PathBuf) -> Self {
        Self { rx, cancel, phase: "finding projects", current: root, report_file: None }
    }
}
