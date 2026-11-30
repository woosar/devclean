use std::path::PathBuf;

/// Messages streamed from the cleaner thread to the UI.
pub enum CleanEvent {
    Working(PathBuf),
    /// Bytes deleted from the current relic since the last report.
    Freed(u64),
    Removed { path: PathBuf, bytes: u64 },
    Failed { path: PathBuf, bytes: u64, error: String },
    Finished { cancelled: bool },
}
