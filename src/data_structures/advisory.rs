use crate::data_structures::Severity;

/// A published vulnerability (OSV record).
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    /// CVE / GHSA / RUSTSEC identifiers for the same issue.
    pub aliases: Vec<String>,
    pub summary: String,
    pub details: String,
    pub severity: Severity,
    /// CVSS v3 base score when the record carries a vector.
    pub score: Option<f64>,
    pub published: String,
    pub modified: String,
    pub references: Vec<String>,
    pub withdrawn: bool,
}

impl Advisory {
    /// The identifier people recognise first: a CVE, then a GHSA, then the OSV id.
    pub fn display_id(&self) -> &str {
        let find = |prefix: &str| self.aliases.iter().find(|a| a.starts_with(prefix));
        find("CVE-").or_else(|| find("GHSA-")).map_or(self.id.as_str(), String::as_str)
    }

    pub fn url(&self) -> String {
        format!("https://osv.dev/vulnerability/{}", self.id)
    }
}
