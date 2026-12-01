use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::data_structures::{
    Advisory, Coverage, Dependency, Ecosystem, Finding, Language, ProjectStatus, Severity, SpecKind, VulnStatus,
};

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS projects (
    path             TEXT PRIMARY KEY,
    languages        TEXT NOT NULL DEFAULT '',
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL,
    relic_bytes      INTEGER,
    relic_scanned_at INTEGER,
    vuln_status      TEXT NOT NULL DEFAULT 'unscanned',
    vuln_scanned_at  INTEGER,
    coverage         TEXT NOT NULL DEFAULT 'none',
    dep_count        INTEGER NOT NULL DEFAULT 0,
    vuln_count       INTEGER NOT NULL DEFAULT 0,
    possible_count   INTEGER NOT NULL DEFAULT 0,
    max_severity     TEXT,
    note             TEXT
);
CREATE TABLE IF NOT EXISTS project_deps (
    project_path TEXT NOT NULL,
    ecosystem    TEXT NOT NULL,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL,
    spec         TEXT NOT NULL,
    direct       INTEGER NOT NULL,
    requirement  TEXT NOT NULL,
    source       TEXT NOT NULL,
    PRIMARY KEY (project_path, ecosystem, name, version, spec)
);
CREATE INDEX IF NOT EXISTS project_deps_package ON project_deps (ecosystem, name, version);
CREATE TABLE IF NOT EXISTS package_checks (
    ecosystem  TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    TEXT NOT NULL,
    checked_at INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS package_vulns (
    ecosystem TEXT NOT NULL,
    name      TEXT NOT NULL,
    version   TEXT NOT NULL,
    vuln_id   TEXT NOT NULL,
    fixed_in  TEXT,
    PRIMARY KEY (ecosystem, name, version, vuln_id)
);
CREATE TABLE IF NOT EXISTS advisories (
    id         TEXT PRIMARY KEY,
    aliases    TEXT NOT NULL,
    summary    TEXT NOT NULL,
    details    TEXT NOT NULL,
    severity   TEXT NOT NULL,
    score      REAL,
    published  TEXT NOT NULL,
    modified   TEXT NOT NULL,
    refs       TEXT NOT NULL,
    withdrawn  INTEGER NOT NULL,
    affected   TEXT NOT NULL,
    fetched_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ui_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

/// SQLite database holding the project map, scan results and the advisory cache.
pub struct Store {
    conn: Connection,
    /// `None` for in-memory test databases.
    path: Option<PathBuf>,
}

/// A stored advisory's bookkeeping: `(fetched_at, withdrawn, affected JSON)`.
pub type AdvisoryMeta = (i64, bool, String);

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        Self::init(conn, Some(path.to_path_buf()))
    }

    #[cfg(test)]
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?, None)
    }

    fn init(conn: Connection, path: Option<PathBuf>) -> rusqlite::Result<Self> {
        conn.busy_timeout(Duration::from_secs(10))?;
        // Lets the scan thread write while the UI reads.
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < SCHEMA_VERSION {
            conn.execute_batch(SCHEMA)?;
            conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        }
        Ok(Self { conn, path })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    // ------------------------------------------------------------ project map

    /// Record that a project exists (first time or again).
    pub fn touch_project(&self, path: &Path, languages: &[Language], now: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO projects (path, languages, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(path) DO UPDATE SET languages = excluded.languages, last_seen = excluded.last_seen",
            params![path_key(path), languages_text(languages), now],
        )?;
        Ok(())
    }

    /// Store the reclaimable size a relic scan found for each project.
    pub fn record_relics(&mut self, projects: &[(PathBuf, Vec<Language>, u64)], now: i64) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        for (path, languages, bytes) in projects {
            tx.execute(
                "INSERT INTO projects (path, languages, first_seen, last_seen, relic_bytes, relic_scanned_at)
                 VALUES (?1, ?2, ?3, ?3, ?4, ?3)
                 ON CONFLICT(path) DO UPDATE SET
                    languages = CASE WHEN excluded.languages = '' THEN languages ELSE excluded.languages END,
                    last_seen = excluded.last_seen, relic_bytes = excluded.relic_bytes,
                    relic_scanned_at = excluded.relic_scanned_at",
                params![path_key(path), languages_text(languages), now, *bytes as i64],
            )?;
        }
        tx.commit()
    }

    pub fn save_status(&self, status: &ProjectStatus, now: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO projects (path, languages, first_seen, last_seen, vuln_status, vuln_scanned_at, coverage,
                                   dep_count, vuln_count, possible_count, max_severity, note)
             VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(path) DO UPDATE SET
                languages = excluded.languages, last_seen = excluded.last_seen,
                vuln_status = excluded.vuln_status, vuln_scanned_at = excluded.vuln_scanned_at,
                coverage = excluded.coverage, dep_count = excluded.dep_count, vuln_count = excluded.vuln_count,
                possible_count = excluded.possible_count, max_severity = excluded.max_severity, note = excluded.note",
            params![
                path_key(&status.path),
                languages_text(&status.languages),
                now,
                status.status.as_str(),
                status.scanned_at,
                status.coverage.as_str(),
                status.dep_count as i64,
                status.vuln_count as i64,
                status.possible_count as i64,
                status.max_severity.map(|s| s.name().to_ascii_lowercase()),
                status.note,
            ],
        )?;
        Ok(())
    }

    pub fn projects(&self) -> rusqlite::Result<Vec<ProjectStatus>> {
        let mut statement = self.conn.prepare(
            "SELECT path, languages, vuln_status, coverage, dep_count, vuln_count, possible_count, max_severity,
                    vuln_scanned_at, relic_bytes, note
             FROM projects ORDER BY path",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(ProjectStatus {
                path: PathBuf::from(row.get::<_, String>(0)?),
                languages: row.get::<_, String>(1)?.split(',').filter_map(Language::from_tag).collect(),
                status: VulnStatus::parse(&row.get::<_, String>(2)?),
                coverage: Coverage::parse(&row.get::<_, String>(3)?),
                dep_count: row.get::<_, i64>(4)? as usize,
                vuln_count: row.get::<_, i64>(5)? as usize,
                possible_count: row.get::<_, i64>(6)? as usize,
                max_severity: row.get::<_, Option<String>>(7)?.map(|s| Severity::from_label(&s)),
                scanned_at: row.get(8)?,
                relic_bytes: row.get::<_, Option<i64>>(9)?.map(|b| b as u64),
                note: row.get(10)?,
            })
        })?;
        rows.collect()
    }

    pub fn forget_project(&mut self, path: &Path) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM project_deps WHERE project_path = ?1", [path_key(path)])?;
        tx.execute("DELETE FROM projects WHERE path = ?1", [path_key(path)])?;
        tx.commit()
    }

    // ------------------------------------------------------------ dependencies

    pub fn replace_project_deps(&mut self, project: &Path, deps: &[Dependency]) -> rusqlite::Result<()> {
        let key = path_key(project);
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM project_deps WHERE project_path = ?1", [&key])?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO project_deps (project_path, ecosystem, name, version, spec, direct, requirement, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT DO UPDATE SET direct = max(direct, excluded.direct)",
            )?;
            for dep in deps {
                insert.execute(params![
                    key,
                    dep.ecosystem.osv_name(),
                    dep.name,
                    dep.version,
                    dep.spec.as_str(),
                    dep.direct,
                    dep.requirement,
                    dep.source,
                ])?;
            }
        }
        tx.commit()
    }

    /// Advisories that hit any checked dependency of `project`, from the cache.
    pub fn project_findings(&self, project: &Path) -> rusqlite::Result<Vec<Finding>> {
        let mut statement = self.conn.prepare(
            "SELECT d.ecosystem, d.name, d.version, d.spec, d.direct, v.fixed_in,
                    a.id, a.aliases, a.summary, a.details, a.severity, a.score, a.published, a.modified, a.refs,
                    d.source
             FROM project_deps d
             JOIN package_vulns v ON v.ecosystem = d.ecosystem AND v.name = d.name AND v.version = d.version
             JOIN advisories a ON a.id = v.vuln_id
             WHERE d.project_path = ?1 AND d.spec != 'unchecked' AND a.withdrawn = 0",
        )?;
        let rows = statement.query_map([path_key(project)], |row| {
            let ecosystem: String = row.get(0)?;
            Ok((ecosystem, row_finding(project, row)?))
        })?;
        let mut findings = Vec::new();
        for row in rows {
            let (ecosystem, mut finding) = row?;
            let Some(ecosystem) = Ecosystem::from_osv(&ecosystem) else { continue };
            finding.ecosystem = ecosystem;
            findings.push(finding);
        }
        Ok(findings)
    }

    // ------------------------------------------------------------ advisory cache

    /// `true` when this package version was looked up at or after `since`.
    pub fn checked_since(&self, ecosystem: Ecosystem, name: &str, version: &str, since: i64) -> rusqlite::Result<bool> {
        let checked: Option<i64> = self
            .conn
            .query_row(
                "SELECT checked_at FROM package_checks WHERE ecosystem = ?1 AND name = ?2 AND version = ?3",
                params![ecosystem.osv_name(), name, version],
                |r| r.get(0),
            )
            .optional()?;
        Ok(checked.is_some_and(|at| at >= since))
    }

    /// Replace what is known about one package version with a fresh lookup result.
    pub fn record_check(
        &mut self,
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
        vulns: &[(String, Option<String>)],
        now: i64,
    ) -> rusqlite::Result<()> {
        let eco = ecosystem.osv_name();
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM package_vulns WHERE ecosystem = ?1 AND name = ?2 AND version = ?3",
            params![eco, name, version],
        )?;
        for (id, fixed) in vulns {
            tx.execute(
                "INSERT OR REPLACE INTO package_vulns (ecosystem, name, version, vuln_id, fixed_in)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![eco, name, version, id, fixed],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO package_checks (ecosystem, name, version, checked_at) VALUES (?1, ?2, ?3, ?4)",
            params![eco, name, version, now],
        )?;
        tx.commit()
    }

    pub fn advisory_meta(&self, id: &str) -> rusqlite::Result<Option<AdvisoryMeta>> {
        self.conn
            .query_row("SELECT fetched_at, withdrawn, affected FROM advisories WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()
    }

    pub fn save_advisory(&self, advisory: &Advisory, affected: &str, now: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO advisories
                (id, aliases, summary, details, severity, score, published, modified, refs, withdrawn, affected, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                advisory.id,
                json_list(&advisory.aliases),
                advisory.summary,
                advisory.details,
                advisory.severity.name().to_ascii_lowercase(),
                advisory.score,
                advisory.published,
                advisory.modified,
                json_list(&advisory.references),
                advisory.withdrawn,
                affected,
                now,
            ],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------ ui state

    pub fn state(&self, key: &str) -> Option<String> {
        self.conn.query_row("SELECT value FROM ui_state WHERE key = ?1", [key], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn set_state(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO ui_state (key, value) VALUES (?1, ?2)", params![key, value])?;
        Ok(())
    }

    pub fn state_paths(&self, key: &str) -> Vec<PathBuf> {
        self.state(key)
            .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
            .unwrap_or_default()
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }

    pub fn set_state_paths(&self, key: &str, paths: &[PathBuf]) -> rusqlite::Result<()> {
        let list: Vec<String> = paths.iter().map(|p| path_key(p)).collect();
        self.set_state(key, &json_list(&list))
    }
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn languages_text(languages: &[Language]) -> String {
    languages.iter().map(|l| l.tag()).collect::<Vec<_>>().join(",")
}

fn json_list(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

fn parse_list(text: &str) -> Vec<String> {
    serde_json::from_str(text).unwrap_or_default()
}

/// Columns 1.. of the `project_findings` query; the ecosystem is filled in by the caller.
fn row_finding(project: &Path, row: &Row) -> rusqlite::Result<Finding> {
    Ok(Finding {
        project: project.to_path_buf(),
        ecosystem: Ecosystem::CratesIo,
        package: row.get(1)?,
        version: row.get(2)?,
        confirmed: SpecKind::parse(&row.get::<_, String>(3)?) == SpecKind::Exact,
        direct: row.get(4)?,
        fixed_in: row.get(5)?,
        advisory: Advisory {
            id: row.get(6)?,
            aliases: parse_list(&row.get::<_, String>(7)?),
            summary: row.get(8)?,
            details: row.get(9)?,
            severity: Severity::from_label(&row.get::<_, String>(10)?),
            score: row.get(11)?,
            published: row.get(12)?,
            modified: row.get(13)?,
            references: parse_list(&row.get::<_, String>(14)?),
            withdrawn: false,
        },
        source: row.get(15)?,
    })
}
