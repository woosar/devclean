use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, TryRecvError},
    },
    time::{Duration, Instant},
};

use ratatui::{
    DefaultTerminal,
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    widgets::TableState,
};

use crate::{
    data_structures::{
        CleanEvent, CleanJob, Language, Platform, ProjectStatus, Root, RootKind, ScanEvent, ScanJob, ScanReport, Store,
        Tree, VulnEvent, VulnJob, VulnReport, VulnStatus,
    },
    helpers,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Tree,
    /// The lower-right list: relics or vulnerabilities, depending on [`Panel`].
    List,
}

/// What the lower-right panel shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Relics,
    Vulns,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Confirm,
    GoTo(String),
    Help,
    /// The project map, filtered by the typed text.
    Projects(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Good,
    Warn,
}

pub struct App {
    pub platform: Platform,
    pub tree: Tree,
    pub focus: Focus,
    pub mode: Mode,
    pub panel: Panel,
    pub report: Option<ScanReport>,
    pub scan: Option<ScanJob>,
    pub clean: Option<CleanJob>,
    pub vulns: Option<VulnReport>,
    pub vuln_job: Option<VulnJob>,
    pub relic_state: TableState,
    pub vuln_state: TableState,
    pub project_state: TableState,
    pub banner: Option<(String, Tone, Instant)>,
    /// `(total, free)` bytes per root path; `None` when the query failed.
    pub disk: HashMap<PathBuf, Option<(u64, u64)>>,
    /// Every project the store knows, by path.
    pub known: HashMap<PathBuf, ProjectStatus>,
    pub tick: usize,
    store: Option<Store>,
    quit: bool,
}

const PAGE: isize = 15;

impl App {
    pub fn new(start: Option<PathBuf>) -> Self {
        let platform = Platform::detect();
        let mut tree = Tree::new(helpers::discover_roots(&platform));
        let (store, store_error) = match helpers::database_path().map(|p| Store::open(&p)) {
            Some(Ok(store)) => (Some(store), None),
            Some(Err(e)) => (None, Some(format!("Database unavailable ({e}): results won't be kept"))),
            None => (None, None),
        };
        let known: HashMap<PathBuf, ProjectStatus> = store
            .as_ref()
            .and_then(|s| s.projects().ok())
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.path.clone(), p))
            .collect();

        if let Some(store) = &store {
            if store.state("show_hidden").as_deref() == Some("1") {
                tree.toggle_hidden();
            }
            for path in store.state_paths("pinned").into_iter().filter(|p| p.is_dir()) {
                tree.pin(Root {
                    label: path.display().to_string(),
                    path,
                    kind: RootKind::Pinned,
                    fs_type: None,
                    volume: None,
                });
            }
        }
        let saved = store.as_ref().and_then(|s| Some((s.state_paths("expanded"), PathBuf::from(s.state("selected")?))));
        match (start, saved) {
            (Some(path), _) => {
                tree.reveal(&helpers::resolve_input_path(&path.to_string_lossy()));
            }
            (None, Some((expanded, selected))) => tree.restore(&expanded, Some(&selected)),
            (None, None) => {
                if let Ok(path) = std::env::current_dir() {
                    tree.reveal(&path);
                }
            }
        }

        let mut app = Self {
            platform,
            tree,
            focus: Focus::Tree,
            mode: Mode::Normal,
            panel: Panel::Relics,
            report: None,
            scan: None,
            clean: None,
            vulns: None,
            vuln_job: None,
            relic_state: TableState::default(),
            vuln_state: TableState::default(),
            project_state: TableState::default(),
            banner: None,
            disk: HashMap::new(),
            known,
            tick: 0,
            store,
            quit: false,
        };
        if let Some(error) = store_error {
            app.notify(error, Tone::Warn);
        }
        app.refresh_disk();
        app
    }

    pub fn run(mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        while !self.quit {
            self.pump_scan();
            self.pump_clean();
            self.pump_vulns();
            terminal.draw(|frame| helpers::draw(frame, &mut self))?;
            if event::poll(Duration::from_millis(80))?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                self.on_key(key);
            }
            self.tick = self.tick.wrapping_add(1);
        }
        let jobs = [self.scan.as_ref().map(|j| &j.cancel), self.clean.as_ref().map(|j| &j.cancel)];
        for cancel in jobs.into_iter().flatten().chain(self.vuln_job.as_ref().map(|j| &j.cancel)) {
            cancel.store(true, Ordering::Relaxed);
        }
        self.save_state();
        Ok(())
    }

    fn notify(&mut self, message: impl Into<String>, tone: Tone) {
        self.banner = Some((message.into(), tone, Instant::now()));
    }

    fn refresh_disk(&mut self) {
        let Some(node) = self.tree.selected() else { return };
        let Some(root) = self.tree.volume_for(&node.path) else { return };
        let path = root.path.clone();
        self.disk.entry(path).or_insert_with_key(|p| helpers::disk_space(p));
    }

    /// Remember the explorer layout for the next start.
    fn save_state(&self) {
        let Some(store) = &self.store else { return };
        let _ = store.set_state_paths("expanded", &self.tree.expanded_paths());
        let _ = store.set_state_paths("pinned", &self.tree.pinned_paths());
        let _ = store.set_state("show_hidden", if self.tree.show_hidden { "1" } else { "0" });
        if let Some(node) = self.tree.selected() {
            let _ = store.set_state("selected", &node.path.to_string_lossy());
        }
    }

    /// Known projects matching `filter` (case-insensitive path substring), worst status first.
    pub fn project_rows(&self, filter: &str) -> Vec<&ProjectStatus> {
        let filter = filter.to_lowercase();
        let mut rows: Vec<&ProjectStatus> = self
            .known
            .values()
            .filter(|p| filter.is_empty() || p.path.to_string_lossy().to_lowercase().contains(&filter))
            .collect();
        rows.sort_by(|a, b| {
            a.status.cmp(&b.status).then(b.max_severity.cmp(&a.max_severity)).then_with(|| a.path.cmp(&b.path))
        });
        rows
    }

    // ---------------------------------------------------------------- input

    fn on_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if let Some(job) = &self.clean {
            if key.code == KeyCode::Esc {
                job.cancel.store(true, Ordering::Relaxed);
                self.notify("Stopping after the current relic…", Tone::Warn);
            }
            return;
        }
        match self.mode {
            Mode::Help => self.mode = Mode::Normal,
            Mode::Confirm => match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                    self.mode = Mode::Normal;
                    self.start_clean();
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N' | 'q') => self.mode = Mode::Normal,
                _ => {}
            },
            Mode::GoTo(_) => self.on_goto_key(key),
            Mode::Projects(_) => self.on_projects_key(key),
            Mode::Normal => self.on_normal_key(key),
        }
        self.refresh_disk();
    }

    fn on_goto_key(&mut self, key: KeyEvent) {
        let Mode::GoTo(input) = &mut self.mode else { return };
        match key.code {
            KeyCode::Esc => self.mode = Mode::Normal,
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Tab => {
                if let Some(completed) = helpers::complete_path(input) {
                    *input = completed;
                }
            }
            KeyCode::Char(c) => input.push(c),
            KeyCode::Enter => {
                let path = helpers::resolve_input_path(input);
                self.mode = Mode::Normal;
                self.go_to(path);
            }
            _ => {}
        }
    }

    fn open_projects(&mut self) {
        // Forget projects whose folder is gone.
        let missing: Vec<PathBuf> = self.known.keys().filter(|p| !p.is_dir()).cloned().collect();
        for path in missing {
            self.forget(&path);
        }
        if self.known.is_empty() {
            self.notify("No projects known yet — scan a folder with s or v", Tone::Info);
            return;
        }
        self.project_state.select(Some(0));
        self.mode = Mode::Projects(String::new());
    }

    fn forget(&mut self, path: &Path) {
        self.known.remove(path);
        if let Some(store) = &mut self.store {
            let _ = store.forget_project(path);
        }
    }

    fn on_projects_key(&mut self, key: KeyEvent) {
        let Mode::Projects(filter) = &self.mode else { return };
        let rows: Vec<PathBuf> = self.project_rows(filter).into_iter().map(|p| p.path.clone()).collect();
        let current = self.project_state.selected().unwrap_or(0).min(rows.len().saturating_sub(1));
        let step = |delta: isize| (current as isize + delta).clamp(0, rows.len().max(1) as isize - 1) as usize;
        match key.code {
            KeyCode::Esc => self.mode = Mode::Normal,
            KeyCode::Up => self.project_state.select(Some(step(-1))),
            KeyCode::Down => self.project_state.select(Some(step(1))),
            KeyCode::PageUp => self.project_state.select(Some(step(-PAGE))),
            KeyCode::PageDown => self.project_state.select(Some(step(PAGE))),
            KeyCode::Enter => {
                if let Some(path) = rows.get(current).cloned() {
                    self.mode = Mode::Normal;
                    self.go_to(path);
                }
            }
            KeyCode::Delete => {
                if let Some(path) = rows.get(current).cloned() {
                    self.forget(&path);
                    self.notify(format!("Forgot {}", path.display()), Tone::Info);
                }
            }
            KeyCode::Backspace => {
                if let Mode::Projects(filter) = &mut self.mode {
                    filter.pop();
                }
                self.project_state.select(Some(0));
            }
            KeyCode::Char(c) => {
                if let Mode::Projects(filter) = &mut self.mode {
                    filter.push(c);
                }
                self.project_state.select(Some(0));
            }
            _ => {}
        }
    }

    fn go_to(&mut self, path: PathBuf) {
        if !path.is_dir() {
            self.notify(format!("No such directory: {}", path.display()), Tone::Warn);
            return;
        }
        if !self.tree.reveal(&path) {
            self.tree.pin(Root {
                label: path.display().to_string(),
                path: path.clone(),
                kind: RootKind::Pinned,
                fs_type: None,
                volume: None,
            });
            self.tree.reveal(&path);
            self.notify(format!("Pinned {} as a new root", path.display()), Tone::Info);
        }
        self.focus = Focus::Tree;
    }

    fn on_normal_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc => {
                let jobs = [self.scan.as_ref().map(|j| &j.cancel), self.vuln_job.as_ref().map(|j| &j.cancel)];
                for cancel in jobs.into_iter().flatten() {
                    cancel.store(true, Ordering::Relaxed);
                }
            }
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('/' | 'g') => {
                let mut prefill = self.tree.selected().map(|n| n.path.display().to_string()).unwrap_or_default();
                if !prefill.ends_with(std::path::MAIN_SEPARATOR) {
                    prefill.push(std::path::MAIN_SEPARATOR);
                }
                self.mode = Mode::GoTo(prefill);
            }
            KeyCode::Char('s') => self.start_scan(false),
            KeyCode::Char('c') => self.request_clean(),
            KeyCode::Char('v') => self.start_vuln_scan(false),
            KeyCode::Char('V') => self.start_vuln_scan(true),
            KeyCode::Char('x') => self.export_fix_plan(),
            KeyCode::Char('b') => self.toggle_panel(),
            KeyCode::Char('p') => self.open_projects(),
            KeyCode::Char('.') => {
                self.tree.toggle_hidden();
                let state = if self.tree.show_hidden { "shown" } else { "hidden" };
                self.notify(format!("Hidden folders {state}"), Tone::Info);
            }
            KeyCode::Char('r') => {
                self.tree.rebuild();
                self.disk.clear();
            }
            KeyCode::Tab | KeyCode::BackTab => self.toggle_focus(),
            _ => match (self.focus, self.panel) {
                (Focus::Tree, _) => self.on_tree_key(key),
                (Focus::List, Panel::Relics) => self.on_relic_key(key),
                (Focus::List, Panel::Vulns) => self.on_vuln_key(key),
            },
        }
    }

    fn list_len(&self) -> usize {
        match self.panel {
            Panel::Relics => self.report.as_ref().map_or(0, |r| r.relics.len()),
            Panel::Vulns => self.vulns.as_ref().map_or(0, |r| r.findings.len()),
        }
    }

    fn toggle_focus(&mut self) {
        let has_rows = self.list_len() > 0;
        let state = match self.panel {
            Panel::Relics => &mut self.relic_state,
            Panel::Vulns => &mut self.vuln_state,
        };
        self.focus = match self.focus {
            Focus::Tree if has_rows => {
                if state.selected().is_none() {
                    state.select(Some(0));
                }
                Focus::List
            }
            _ => Focus::Tree,
        };
    }

    /// Switch the lower-right panel. Showing vulnerabilities without a running scan loads
    /// the stored results for the selected folder.
    fn toggle_panel(&mut self) {
        self.panel = match self.panel {
            Panel::Relics => Panel::Vulns,
            Panel::Vulns => Panel::Relics,
        };
        if self.panel == Panel::Vulns && self.vuln_job.is_none() {
            self.load_stored_vulns();
        }
        if self.list_len() == 0 {
            self.focus = Focus::Tree;
        }
    }

    fn load_stored_vulns(&mut self) {
        let (Some(store), Some(node)) = (&self.store, self.tree.selected()) else { return };
        let root = node.path.clone();
        if self.vulns.as_ref().is_some_and(|r| r.root == root) {
            return;
        }
        let mut results = Vec::new();
        for status in self.known.values().filter(|p| p.scanned_at.is_some() && helpers::path_starts_with(&p.path, &root)) {
            let findings = store.project_findings(&status.path).unwrap_or_default();
            results.push((status.clone(), findings));
        }
        let count = results.len();
        self.vulns = Some(VulnReport::stored(root, results));
        self.vuln_state.select(None);
        if count == 0 {
            self.notify("No stored dependency scans below this folder — press v", Tone::Info);
        }
    }

    fn on_tree_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.tree.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.tree.move_by(1),
            KeyCode::PageUp => self.tree.move_by(-PAGE),
            KeyCode::PageDown => self.tree.move_by(PAGE),
            KeyCode::Home => self.tree.select_first(),
            KeyCode::End => self.tree.select_last(),
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter => self.tree.right(),
            KeyCode::Left | KeyCode::Char('h') => self.tree.left(),
            KeyCode::Backspace => self.tree.select_parent(),
            _ => {}
        }
    }

    /// Cursor movement shared by both lists; returns the selected row after the key.
    fn move_in_list(state: &mut TableState, len: usize, key: &KeyEvent) -> Option<usize> {
        let current = state.selected().unwrap_or(0).min(len - 1);
        let step = |delta: isize| (current as isize + delta).clamp(0, len as isize - 1) as usize;
        let next = match key.code {
            KeyCode::Up | KeyCode::Char('k') => step(-1),
            KeyCode::Down | KeyCode::Char('j') => step(1),
            KeyCode::PageUp => step(-PAGE),
            KeyCode::PageDown => step(PAGE),
            KeyCode::Home => 0,
            KeyCode::End => len - 1,
            _ => return None,
        };
        state.select(Some(next));
        Some(next)
    }

    fn on_relic_key(&mut self, key: KeyEvent) {
        let Some(report) = &mut self.report else { return };
        let len = report.relics.len();
        if len == 0 {
            self.focus = Focus::Tree;
            return;
        }
        if Self::move_in_list(&mut self.relic_state, len, &key).is_some() {
            return;
        }
        let current = self.relic_state.selected().unwrap_or(0).min(len - 1);
        match key.code {
            KeyCode::Char(' ') => {
                report.toggle(current);
                self.relic_state.select(Some((current + 1).min(len - 1)));
            }
            KeyCode::Char('a') => report.toggle_all(),
            KeyCode::Left | KeyCode::Char('h') => self.focus = Focus::Tree,
            KeyCode::Enter => {
                let path = report.relics[current].path.clone();
                self.go_to(path);
            }
            _ => {}
        }
    }

    fn on_vuln_key(&mut self, key: KeyEvent) {
        let len = self.list_len();
        if len == 0 {
            self.focus = Focus::Tree;
            return;
        }
        if Self::move_in_list(&mut self.vuln_state, len, &key).is_some() {
            return;
        }
        let current = self.vuln_state.selected().unwrap_or(0).min(len - 1);
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => self.focus = Focus::Tree,
            KeyCode::Enter => {
                if let Some(path) = self.vulns.as_ref().map(|r| r.findings[current].project.clone()) {
                    self.go_to(path);
                }
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------------- scan

    fn start_scan(&mut self, then_clean: bool) {
        if self.clean.is_some() {
            return;
        }
        let Some(node) = self.tree.selected() else { return };
        let root = node.path.clone();
        if let Some(job) = self.scan.take() {
            job.cancel.store(true, Ordering::Relaxed);
        }
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        helpers::spawn_scan(root.clone(), self.tree.root_paths(), cancel.clone(), tx);
        self.scan = Some(ScanJob::new(rx, cancel, root.clone(), then_clean));
        self.report = Some(ScanReport::new(root));
        self.relic_state.select(None);
        self.panel = Panel::Relics;
        self.focus = Focus::Tree;
    }

    fn pump_scan(&mut self) {
        let (Some(job), Some(report)) = (&mut self.scan, &mut self.report) else { return };
        let mut finished = None;
        // Measuring re-sorts relics; keep the cursor on the same relic, not the same row.
        let selected = self.relic_state.selected().and_then(|i| report.relics.get(i)).map(|r| r.path.clone());
        loop {
            match job.rx.try_recv() {
                Ok(ScanEvent::Progress { dirs, current }) => {
                    // The measuring thread reports `dirs: 0`.
                    report.dirs_scanned = report.dirs_scanned.max(dirs);
                    job.current = current;
                }
                Ok(ScanEvent::Project { path, languages }) => report.projects.push((path, languages)),
                Ok(ScanEvent::Relic(relic)) => report.insert_relic(relic),
                Ok(ScanEvent::Measured { path, bytes, files }) => report.apply_measure(&path, bytes, files),
                Ok(ScanEvent::Finished { dirs, cancelled }) => {
                    report.dirs_scanned = dirs;
                    finished = Some(cancelled);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    finished.get_or_insert(true);
                    break;
                }
            }
        }
        match selected.and_then(|path| report.relics.iter().position(|r| r.path == path)) {
            Some(index) => self.relic_state.select(Some(index)),
            None if !report.relics.is_empty() => self.relic_state.select(Some(0)),
            None => {}
        }
        let Some(cancelled) = finished else { return };

        report.finish(cancelled);
        let then_clean = job.then_clean && !cancelled;
        let (count, bytes, selected) = (report.relics.len(), report.bytes(None), report.selected_count());
        let summary = format!(
            "Scanned {} dirs in {} · {} relics · {}",
            helpers::human_count(report.dirs_scanned),
            helpers::human_duration(report.elapsed()),
            count,
            helpers::human_bytes(bytes)
        );
        self.scan = None;
        self.save_relic_totals(cancelled);

        if cancelled {
            self.notify("Scan cancelled — showing partial results", Tone::Warn);
        } else if then_clean && selected > 0 {
            self.mode = Mode::Confirm;
        } else if then_clean {
            self.notify("✨ Spotless — nothing to clean here", Tone::Good);
        } else {
            self.notify(summary, Tone::Info);
        }
    }

    /// Add the report's projects to the project map, with their reclaimable size unless the scan
    /// was cut short (then the sizes would be incomplete).
    fn save_relic_totals(&mut self, cancelled: bool) {
        let Some(report) = &self.report else { return };
        let mut projects: HashMap<PathBuf, (Vec<Language>, u64)> =
            report.projects.iter().map(|(path, languages)| (path.clone(), (languages.clone(), 0))).collect();
        for relic in &report.relics {
            let entry = projects.entry(relic.project.clone()).or_insert_with(|| (vec![relic.language], 0));
            entry.1 += relic.bytes;
        }
        let now = helpers::now_secs();
        for (path, (languages, bytes)) in &projects {
            let known = self.known.entry(path.clone()).or_insert_with(|| ProjectStatus::unscanned(path.clone(), Vec::new()));
            if !languages.is_empty() {
                known.languages = languages.clone();
            }
            if !cancelled {
                known.relic_bytes = Some(*bytes);
            }
        }
        let Some(store) = &mut self.store else { return };
        if cancelled {
            for (path, (languages, _)) in &projects {
                let _ = store.touch_project(path, languages, now);
            }
        } else {
            let rows: Vec<(PathBuf, Vec<Language>, u64)> =
                projects.into_iter().map(|(path, (languages, bytes))| (path, languages, bytes)).collect();
            let _ = store.record_relics(&rows, now);
        }
    }

    // ---------------------------------------------------------------- vulnerabilities

    fn start_vuln_scan(&mut self, force: bool) {
        let Some(db_path) = self.store.as_ref().and_then(|s| s.path()).map(Path::to_path_buf) else {
            self.notify("No database: the dependency scan needs one to cache results", Tone::Warn);
            return;
        };
        let Some(node) = self.tree.selected() else { return };
        let root = node.path.clone();
        if let Some(job) = self.vuln_job.take() {
            job.cancel.store(true, Ordering::Relaxed);
        }
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        helpers::spawn_vuln_scan(root.clone(), self.tree.root_paths(), db_path, force, cancel.clone(), tx);
        self.vuln_job = Some(VulnJob::new(rx, cancel, root.clone()));
        self.vulns = Some(VulnReport::new(root));
        self.vuln_state.select(None);
        self.panel = Panel::Vulns;
        self.focus = Focus::Tree;
        if force {
            self.notify("Ignoring the cache: every package is looked up again", Tone::Info);
        }
    }

    fn pump_vulns(&mut self) {
        let Self { vuln_job: Some(job), vulns: Some(report), known, vuln_state, .. } = self else { return };
        let mut finished = None;
        loop {
            match job.rx.try_recv() {
                Ok(VulnEvent::Progress { phase, current }) => {
                    job.phase = phase;
                    job.current = current;
                }
                Ok(VulnEvent::Discovered(count)) => report.discovered = Some(count),
                Ok(VulnEvent::Packages { total, cached }) => {
                    report.packages_total = total;
                    report.packages_cached = cached;
                }
                Ok(VulnEvent::ProjectDone(mut status, findings)) => {
                    status.relic_bytes = known.get(&status.path).and_then(|k| k.relic_bytes);
                    known.insert(status.path.clone(), status.clone());
                    report.add_project(status, findings);
                }
                Ok(VulnEvent::ReportWritten(path)) => job.report_file = Some(path),
                Ok(VulnEvent::Finished { cancelled, error }) => finished = Some((cancelled, error)),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    finished.get_or_insert((true, None));
                    break;
                }
            }
        }
        if vuln_state.selected().is_none() && !report.findings.is_empty() {
            vuln_state.select(Some(0));
        }
        let Some((cancelled, error)) = finished else { return };

        report.finish(cancelled, error.clone());
        let projects = report.projects.len();
        let vulnerable = report.count_status(VulnStatus::Vulnerable);
        let findings = report.confirmed_count();
        let cached = report.cached_ratio().map_or(String::new(), |r| format!(" · {:.0}% cached", r * 100.0));
        let notes = report.projects.iter().filter(|p| p.note.is_some()).count();
        let written =
            job.report_file.as_ref().map_or(String::new(), |path| format!(" · report: {}", path.display()));
        self.vuln_job = None;

        if cancelled {
            self.notify("Dependency scan cancelled — showing partial results", Tone::Warn);
        } else if let Some(error) = error {
            self.notify(format!("Incomplete: {error}{written}"), Tone::Warn);
        } else if vulnerable > 0 {
            self.notify(
                format!("{vulnerable} of {projects} projects vulnerable · {findings} findings{cached}{written}"),
                Tone::Warn,
            );
        } else if notes > 0 {
            self.notify(format!("{projects} projects checked · {notes} with notes (see p){cached}{written}"), Tone::Warn);
        } else {
            self.notify(format!("✔ {projects} projects checked · no known vulnerabilities{cached}{written}"), Tone::Good);
        }
    }

    /// Write FIX_PLAN.md for the dependency scan shown in the Vulnerabilities panel.
    fn export_fix_plan(&mut self) {
        let (message, tone) = match &self.vulns {
            Some(report) if self.panel == Panel::Vulns && report.running() => {
                ("Wait for the dependency scan to finish, then press x".to_string(), Tone::Info)
            }
            Some(report) if self.panel == Panel::Vulns && !report.projects.is_empty() => {
                if report.findings.is_empty() {
                    ("Nothing to fix: no known vulnerabilities in this scan".to_string(), Tone::Good)
                } else {
                    match helpers::write_fix_plan(report) {
                        Ok((path, packages)) => {
                            (format!("Fix plan written to {} · {packages} packages", path.display()), Tone::Good)
                        }
                        Err(e) => (e, Tone::Warn),
                    }
                }
            }
            _ => ("Run or show a dependency scan first (v / b)".to_string(), Tone::Info),
        };
        self.notify(message, tone);
    }

    // ---------------------------------------------------------------- clean

    fn request_clean(&mut self) {
        let Some(node) = self.tree.selected() else { return };
        if let Some(job) = &mut self.scan {
            job.then_clean = true;
            self.notify("Clean dialog opens when the scan finishes", Tone::Info);
            return;
        }
        let fresh = self.report.as_ref().filter(|r| r.root == node.path && !r.running() && !r.cancelled);
        match fresh {
            Some(report) if report.selected_count() > 0 => self.mode = Mode::Confirm,
            Some(report) if report.relics.is_empty() => self.notify("✨ Spotless — nothing to clean here", Tone::Good),
            Some(_) => self.notify("Nothing marked — press Tab, then Space or a to mark relics", Tone::Warn),
            None => self.start_scan(true),
        }
    }

    fn start_clean(&mut self) {
        let Some(report) = &self.report else { return };
        let targets: Vec<(PathBuf, u64)> =
            report.relics.iter().filter(|r| r.selected).map(|r| (r.path.clone(), r.bytes)).collect();
        if targets.is_empty() {
            return;
        }
        let total_bytes = targets.iter().map(|(_, b)| b).sum();
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.clean = Some(CleanJob::new(rx, cancel.clone(), targets.len(), total_bytes));
        helpers::spawn_clean(targets, cancel, tx);
    }

    fn pump_clean(&mut self) {
        let Some(job) = &mut self.clean else { return };
        let mut finished = None;
        loop {
            match job.rx.try_recv() {
                Ok(CleanEvent::Working(path)) => {
                    job.current = path;
                    job.current_freed = 0;
                }
                Ok(CleanEvent::Freed(bytes)) => {
                    job.freed += bytes;
                    job.done_bytes += bytes;
                    job.current_freed += bytes;
                }
                Ok(CleanEvent::Removed { path, bytes }) => {
                    job.done += 1;
                    // Top up to the measured size so the bar lands on the relic's full share.
                    job.done_bytes += bytes.saturating_sub(job.current_freed);
                    if let Some(report) = &mut self.report {
                        report.remove_relic(&path);
                    }
                }
                Ok(CleanEvent::Failed { path, bytes, error }) => {
                    job.done += 1;
                    job.done_bytes += bytes.saturating_sub(job.current_freed);
                    job.failed += 1;
                    if let Some(report) = &mut self.report {
                        report.mark_failed(&path, error);
                    }
                }
                Ok(CleanEvent::Finished { cancelled }) => finished = Some(cancelled),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    finished.get_or_insert(true);
                    break;
                }
            }
        }
        let Some(cancelled) = finished else { return };

        let (removed, failed, freed, took) = (job.done - job.failed, job.failed, job.freed, job.started.elapsed());
        self.clean = None;
        // What is left in the report is what is still on disk.
        self.save_relic_totals(false);
        self.tree.rebuild();
        self.disk.clear();
        self.refresh_disk();
        let remaining = self.report.as_ref().map_or(0, |r| r.relics.len());
        self.relic_state.select(remaining.checked_sub(1).map(|last| self.relic_state.selected().unwrap_or(0).min(last)));
        if remaining == 0 && self.panel == Panel::Relics {
            self.focus = Focus::Tree;
        }

        let freed = helpers::human_bytes(freed);
        let took = helpers::human_duration(took);
        match (failed, cancelled) {
            (_, true) => self.notify(format!("Stopped · freed {freed} · {removed} relics removed"), Tone::Warn),
            (0, false) => self.notify(format!("✔ Freed {freed} · {removed} relics removed in {took}"), Tone::Good),
            _ => self.notify(
                format!("Freed {freed} · {removed} removed · {failed} failed (files in use?)"),
                Tone::Warn,
            ),
        }
    }
}
