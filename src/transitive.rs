//! Vulnerable transitive JavaScript packages: find them in the lockfile and
//! update them within the ranges the project already declares.
//!
//! The outdated scan only lists direct dependencies. A package pulled in by
//! another one (vite through vitest, for example) is fixed by asking the
//! package manager to re-resolve it inside the existing ranges
//! (`pnpm update --no-save`, `npm update --no-save`). No manifest may change:
//! if one does, every protected file is restored and the update fails.

use crate::config::Config;
use crate::models::{Ecosystem, VulnerabilityInfo};
use crate::security::{SecurityChecker, OSV_QUERY, OSV_QUERY_BATCH};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Manager {
    Npm,
    Pnpm,
}

/// Where the shared lockfile lives and how to drive it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub manager: Manager,
    /// Directory the package manager runs in (the pnpm workspace root for a
    /// member, since the lockfile is shared).
    pub root: PathBuf,
    pub lockfile: PathBuf,
    pub workspace: bool,
}

pub fn detect(dir: &Path) -> Option<Project> {
    use crate::adapters::js_ts::{pnpm_layout, PnpmLayout};
    match pnpm_layout(dir) {
        Some(PnpmLayout::Root) => return Some(pnpm_project(dir, true)),
        Some(PnpmLayout::Member(root)) => return Some(pnpm_project(&root, true)),
        None => {}
    }
    if dir.join("pnpm-lock.yaml").is_file() {
        return Some(pnpm_project(dir, false));
    }
    let lockfile = dir.join("package-lock.json");
    lockfile.is_file().then(|| Project {
        manager: Manager::Npm,
        root: dir.to_path_buf(),
        lockfile,
        workspace: false,
    })
}

fn pnpm_project(root: &Path, workspace: bool) -> Project {
    Project {
        manager: Manager::Pnpm,
        root: root.to_path_buf(),
        lockfile: root.join("pnpm-lock.yaml"),
        workspace,
    }
}

/// Every resolved package version in a lockfile, which of them are direct
/// dependencies of a project manifest, and who depends on each version.
#[derive(Debug, Default)]
pub struct LockGraph {
    pub versions: BTreeMap<String, BTreeSet<String>>,
    pub direct: BTreeSet<(String, String)>,
    /// (name, version) -> names of the packages (or `.`/importer paths for
    /// the project itself) that resolve to it.
    pub dependents: HashMap<(String, String), BTreeSet<String>>,
}

impl LockGraph {
    pub fn read(project: &Project) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(&project.lockfile)?;
        match project.manager {
            Manager::Pnpm => Ok(parse_pnpm(&text)),
            Manager::Npm => parse_npm(&text),
        }
    }

    /// Versions that only appear through other packages.
    pub fn transitive(&self) -> Vec<(String, String)> {
        self.versions
            .iter()
            .flat_map(|(name, versions)| versions.iter().map(move |v| (name.clone(), v.clone())))
            .filter(|key| !self.direct.contains(key))
            .collect()
    }

    fn add(&mut self, name: &str, version: &str) {
        self.versions
            .entry(name.to_string())
            .or_default()
            .insert(version.to_string());
    }

    fn depend(&mut self, name: &str, version: &str, dependent: &str) {
        self.dependents
            .entry((name.to_string(), version.to_string()))
            .or_default()
            .insert(dependent.to_string());
    }
}

/// `name@1.2.3(peer@1)` or `/name@1.2.3` (older lockfiles) to its parts.
fn split_pnpm_key(key: &str) -> Option<(String, String)> {
    let key = key.trim_start_matches('/');
    let key = key.split('(').next()?;
    let at = key.rfind('@').filter(|&at| at > 0)?;
    let version = plain_version(&key[at + 1..])?;
    Some((key[..at].to_string(), version))
}

/// A registry version, without pnpm's peer suffixes; `link:`, `file:` and
/// git references are local or unversioned and are skipped.
fn plain_version(value: &str) -> Option<String> {
    let value = value.split('(').next()?.split('_').next()?.trim();
    semver::Version::parse(value)
        .is_ok()
        .then(|| value.to_string())
}

fn unquote(value: &str) -> &str {
    value.trim().trim_matches(|c| c == '\'' || c == '"')
}

/// Line-based reader for the pnpm v6-v9 lockfile shape. pnpm 11+ may prepend
/// a document for its own runtime; the project is the last document with
/// `importers:` (or the whole file for single-project v6 lockfiles).
fn parse_pnpm(text: &str) -> LockGraph {
    let documents: Vec<&str> = text.split("\n---\n").collect();
    let document = documents
        .iter()
        .rev()
        .find(|doc| doc.lines().any(|line| line == "importers:"))
        .copied()
        .unwrap_or(text);

    let mut graph = LockGraph::default();
    let mut section = "";
    let mut importer = String::from(".");
    let mut in_dependency_list = false;
    let mut pending_direct: Option<String> = None;
    let mut snapshot: Option<String> = None;
    for line in document.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let content = line.trim();
        if indent == 0 {
            section = content.trim_end_matches(':');
            in_dependency_list = false;
            snapshot = None;
            continue;
        }
        match section {
            "importers" | "dependencies" | "devDependencies" | "optionalDependencies" => {
                // v6 single-project lockfiles list the direct dependencies at
                // the top level instead of under an importer.
                // Under an importer: name at column 6, its fields at 8.
                let base = if section == "importers" { 4 } else { 0 };
                if section == "importers" && indent == 2 {
                    importer = unquote(content.trim_end_matches(':')).to_string();
                    in_dependency_list = false;
                } else if section == "importers" && indent == 4 {
                    in_dependency_list = matches!(
                        content,
                        "dependencies:" | "devDependencies:" | "optionalDependencies:"
                    );
                } else if (in_dependency_list || section != "importers") && indent == base + 2 {
                    if let Some(name) = content.strip_suffix(':') {
                        pending_direct = Some(unquote(name).to_string());
                    } else if let Some((name, value)) = content.split_once(": ") {
                        // v5 style: `name: 1.2.3`
                        let name = unquote(name).to_string();
                        record_direct(&mut graph, &importer, &name, unquote(value));
                    }
                } else if indent == base + 4 {
                    if let (Some(name), Some(value)) =
                        (pending_direct.as_ref(), content.strip_prefix("version: "))
                    {
                        let name = name.clone();
                        record_direct(&mut graph, &importer, &name, unquote(value));
                        pending_direct = None;
                    }
                }
            }
            "packages" | "snapshots" if indent == 2 => {
                snapshot = None;
                if let Some((name, version)) =
                    split_pnpm_key(unquote(content.trim_end_matches(':')))
                {
                    graph.add(&name, &version);
                    snapshot = Some(name);
                }
            }
            "packages" | "snapshots" if indent == 4 => {
                in_dependency_list = matches!(content, "dependencies:" | "optionalDependencies:");
            }
            "packages" | "snapshots" if indent == 6 && in_dependency_list => {
                let (Some(parent), Some((name, value))) =
                    (snapshot.as_ref(), content.split_once(':'))
                else {
                    continue;
                };
                let name = unquote(name);
                let value = unquote(value);
                let resolved = plain_version(value)
                    .map(|version| (name.to_string(), version))
                    .or_else(|| split_pnpm_key(value));
                if let Some((name, version)) = resolved {
                    let parent = parent.clone();
                    graph.depend(&name, &version, &parent);
                }
            }
            _ => {}
        }
    }
    graph
}

fn record_direct(graph: &mut LockGraph, importer: &str, name: &str, value: &str) {
    // An alias (`vite: npm:rolldown-vite@7`) resolves to `rolldown-vite@7.3.1`.
    let resolved = plain_version(value)
        .map(|version| (name.to_string(), version))
        .or_else(|| split_pnpm_key(value));
    if let Some((name, version)) = resolved {
        graph.add(&name, &version);
        graph.depend(&name, &version, importer);
        graph.direct.insert((name, version));
    }
}

const NPM_SECTIONS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

fn parse_npm(text: &str) -> anyhow::Result<LockGraph> {
    let lock: serde_json::Value = serde_json::from_str(text)?;
    let packages = lock
        .get("packages")
        .and_then(|p| p.as_object())
        .ok_or_else(|| {
            anyhow::anyhow!("package-lock.json without a packages map (lockfileVersion 1)")
        })?;
    let mut graph = LockGraph::default();
    let name_at = |key: &str, entry: &serde_json::Value| -> Option<String> {
        let tail = key.rsplit_once("node_modules/")?.1;
        Some(
            entry
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or(tail)
                .to_string(),
        )
    };
    let mut resolved: HashMap<&str, (String, String)> = HashMap::new();
    for (key, entry) in packages {
        if !key.contains("node_modules/") || entry.get("link").is_some() {
            continue;
        }
        let (Some(name), Some(version)) = (
            name_at(key, entry),
            entry
                .get("version")
                .and_then(|v| v.as_str())
                .and_then(plain_version),
        ) else {
            continue;
        };
        graph.add(&name, &version);
        resolved.insert(key.as_str(), (name, version));
    }
    // Resolve each declared dependency the way Node does: the nearest
    // node_modules folder walking up from the dependent.
    for (key, entry) in packages {
        let importer = !key.contains("node_modules/");
        let label = if key.is_empty() {
            ".".to_string()
        } else if importer {
            key.clone()
        } else {
            match resolved.get(key.as_str()) {
                Some((name, _)) => name.clone(),
                None => continue,
            }
        };
        for section in NPM_SECTIONS
            .iter()
            .chain(std::iter::once(&"peerDependencies"))
        {
            let Some(deps) = entry.get(*section).and_then(|d| d.as_object()) else {
                continue;
            };
            for dep in deps.keys() {
                let mut base = key.as_str();
                let found = loop {
                    let candidate = if base.is_empty() {
                        format!("node_modules/{dep}")
                    } else {
                        format!("{base}/node_modules/{dep}")
                    };
                    if let Some(hit) = resolved.get(candidate.as_str()) {
                        break Some(hit.clone());
                    }
                    if base.is_empty() {
                        break None;
                    }
                    base = match base.rfind("/node_modules/") {
                        Some(at) => &base[..at],
                        None => "",
                    };
                };
                if let Some((name, version)) = found {
                    graph.depend(&name, &version, &label);
                    if importer && *section != "peerDependencies" {
                        graph.direct.insert((name, version));
                    }
                }
            }
        }
    }
    Ok(graph)
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub name: String,
    pub version: String,
    pub dependents: Vec<String>,
    pub vulnerabilities: Vec<VulnerabilityInfo>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub checked: usize,
    pub issues: Vec<String>,
}

/// Screens every transitive version with one OSV batch request per 1000
/// packages, then fetches details for the hits.
pub async fn scan(dir: &Path, config: &Config) -> Scan {
    scan_at(dir, config, OSV_QUERY_BATCH, OSV_QUERY).await
}

pub(crate) async fn scan_at(dir: &Path, config: &Config, batch_url: &str, query_url: &str) -> Scan {
    let mut scan = Scan::default();
    let Some(project) = detect(dir) else {
        return scan;
    };
    let graph = match LockGraph::read(&project) {
        Ok(graph) => graph,
        Err(error) => {
            scan.issues
                .push(format!("{}: {error}", project.lockfile.display()));
            return scan;
        }
    };
    let candidates: Vec<(String, String)> = graph
        .transitive()
        .into_iter()
        .filter(|(name, _)| !config.is_package_ignored(name))
        .collect();
    scan.checked = candidates.len();
    if candidates.is_empty() {
        return scan;
    }
    let checker = SecurityChecker::new_with_config(config.osv_timeout_secs(), None);
    let hits = match checker
        .osv_batch_hits(
            batch_url,
            &candidates,
            Ecosystem::Npm,
            std::time::Duration::from_secs(config.osv_timeout_secs().saturating_mul(4)),
        )
        .await
    {
        Ok(hits) => hits,
        Err(error) => {
            scan.issues.push(format!("{error:#}"));
            return scan;
        }
    };
    for ((name, version), hit) in candidates.into_iter().zip(hits) {
        if !hit {
            continue;
        }
        let vulnerabilities = match checker
            .check_osv_at(query_url, &name, &version, Ecosystem::Npm)
            .await
        {
            Ok(vulns) => vulns,
            Err(error) => {
                scan.issues.push(format!("{name}@{version}: {error:#}"));
                continue;
            }
        };
        let vulnerabilities: Vec<VulnerabilityInfo> = vulnerabilities
            .into_iter()
            .filter(|v| !config.is_vulnerability_ignored(&v.id))
            .collect();
        if vulnerabilities.is_empty() {
            continue;
        }
        let dependents = graph
            .dependents
            .get(&(name.clone(), version.clone()))
            .map(|d| d.iter().cloned().collect())
            .unwrap_or_default();
        scan.findings.push(Finding {
            name,
            version,
            dependents,
            vulnerabilities,
        });
    }
    scan
}

/// Minimum release age to pass pnpm when block_too_fresh is on: the longer of
/// `very_recent_days` and the policy pnpm would apply anyway.
fn pnpm_release_age_minutes(config: &Config, project_minutes: i64) -> Option<i64> {
    if !config.block_too_fresh() {
        return None;
    }
    let configured = config.very_recent_days().max(0).saturating_mul(24 * 60);
    Some(configured.max(project_minutes)).filter(|&minutes| minutes > 0)
}

/// The command that re-resolves `package` inside the declared ranges.
pub fn update_command(project: &Project, package: &str, config: &Config) -> (String, Vec<String>) {
    match project.manager {
        Manager::Pnpm => {
            // pnpm applies the project's minimumReleaseAge on its own; with
            // block_too_fresh the update also skips releases newer than
            // `very_recent_days`, keeping the longer of the two ages.
            let mut args = vec!["update".to_string(), "--no-save".to_string()];
            if project.workspace {
                args.push("--recursive".to_string());
            }
            let project_minutes =
                crate::adapters::release_age::ReleaseAgePolicy::for_project(&project.root)
                    .map_or(0, |policy| policy.minutes);
            if let Some(minutes) = pnpm_release_age_minutes(config, project_minutes) {
                args.push(format!("--config.minimum-release-age={minutes}"));
            }
            args.push(package.to_string());
            ("pnpm".to_string(), args)
        }
        Manager::Npm => {
            let mut args = vec![
                "update".to_string(),
                package.to_string(),
                "--no-save".to_string(),
                "--no-audit".to_string(),
                "--no-fund".to_string(),
            ];
            if config.block_too_fresh() {
                // npm has no release-age policy; --before keeps versions
                // published in the last `very_recent_days` out.
                let cutoff = time::OffsetDateTime::now_utc()
                    - time::Duration::days(config.very_recent_days().max(0));
                if let Ok(date) = cutoff.format(&time::format_description::well_known::Rfc3339) {
                    args.push(format!("--before={date}"));
                }
            }
            ("npm".to_string(), args)
        }
    }
}

/// Files the update may touch. Manifests must come back byte for byte; the
/// lockfile is expected to change.
fn protected_files(project: &Project) -> Vec<PathBuf> {
    let mut files = vec![project.lockfile.clone()];
    if project.manager == Manager::Pnpm {
        files.push(project.root.join("pnpm-workspace.yaml"));
    }
    files.extend(manifests(&project.root));
    files
}

fn manifests(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let manifest = dir.join("package.json");
        if manifest.is_file() {
            found.push(manifest);
        }
        if depth >= 6 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "node_modules" || name.starts_with('.') {
                continue;
            }
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    found.sort();
    found
}

struct Snapshot(Vec<(PathBuf, Option<Vec<u8>>)>);

impl Snapshot {
    /// Only a missing file is recorded as absent (and removed on restore if
    /// the update creates it); any other read error aborts, since restoring
    /// would otherwise delete a file that exists.
    fn take(files: Vec<PathBuf>) -> std::io::Result<Self> {
        let mut entries = Vec::with_capacity(files.len());
        for path in files {
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(std::io::Error::new(
                        error.kind(),
                        format!("{}: {error}", path.display()),
                    ))
                }
            };
            entries.push((path, bytes));
        }
        Ok(Snapshot(entries))
    }

    /// Manifests (everything but the lockfile) that differ now.
    fn changed_manifests(&self, lockfile: &Path) -> Vec<PathBuf> {
        self.0
            .iter()
            .filter(|(path, _)| path != lockfile)
            .filter(|(path, before)| std::fs::read(path).ok() != *before)
            .map(|(path, _)| path.clone())
            .collect()
    }

    fn restore(&self) -> std::io::Result<()> {
        for (path, bytes) in &self.0 {
            match bytes {
                Some(bytes) => std::fs::write(path, bytes)?,
                None if path.exists() => std::fs::remove_file(path)?,
                None => {}
            }
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct UpdateReport {
    pub package: String,
    pub manager: Manager,
    pub command: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// Versions still installed that OSV reports as vulnerable, with who
    /// pulls them in: these need a newer version of a dependent.
    pub remaining: Vec<Finding>,
    pub issues: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    NotInstalled(String),
    #[error("{0}")]
    Failed(String),
}

/// Re-resolves `package` within the declared ranges, restoring the lockfile
/// and manifests if the command fails or any manifest changes.
pub async fn update(
    dir: &Path,
    package: &str,
    config: &Config,
    log: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> Result<UpdateReport, UpdateError> {
    update_at(dir, package, config, log, OSV_QUERY).await
}

pub(crate) async fn update_at(
    dir: &Path,
    package: &str,
    config: &Config,
    log: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    query_url: &str,
) -> Result<UpdateReport, UpdateError> {
    use crate::i18n::tf;
    // Same guard as direct upgrades: never run a package manager in a
    // system directory, including the workspace root a member points to.
    let unsafe_path = |path: &Path| {
        UpdateError::Unsupported(tf("transitive_unsafe_path", &[&path.display().to_string()]))
    };
    if !crate::app::is_safe_path(dir) {
        return Err(unsafe_path(dir));
    }
    let project = detect(dir).ok_or_else(|| {
        UpdateError::Unsupported(tf("transitive_unsupported", &[&dir.display().to_string()]))
    })?;
    if !crate::app::is_safe_path(&project.root) {
        return Err(unsafe_path(&project.root));
    }
    // A workspace that was never installed has no lockfile to re-resolve, and
    // `pnpm update` would create one. The scan reports it as incomplete.
    if !project.lockfile.is_file() {
        return Err(UpdateError::Unsupported(tf(
            "transitive_unsupported",
            &[&project.root.display().to_string()],
        )));
    }
    // pnpm before 10.16 has no minimumReleaseAge and ignores the setting, so
    // block_too_fresh could not be honoured.
    if project.manager == Manager::Pnpm && config.block_too_fresh() {
        if let Some(version) = crate::adapters::release_age::pinned_pnpm_version(&project.root)
            .filter(|v| *v < semver::Version::new(10, 16, 0))
        {
            return Err(UpdateError::Unsupported(tf(
                "transitive_release_age_unsupported",
                &[&version.to_string()],
            )));
        }
    }
    let read = |project: &Project| {
        LockGraph::read(project).map_err(|error| UpdateError::Failed(error.to_string()))
    };
    let before = read(&project)?
        .versions
        .get(package)
        .map(|v| v.iter().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    if before.is_empty() {
        return Err(UpdateError::NotInstalled(tf(
            "transitive_not_installed",
            &[package],
        )));
    }
    let (program, args) = update_command(&project, package, config);
    let command = std::iter::once(program.clone())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    let snapshot = Snapshot::take(protected_files(&project))
        .map_err(|error| UpdateError::Failed(error.to_string()))?;
    let result = crate::app::run_upgrade_process(&program, args, &project.root, log).await;
    let changed = snapshot.changed_manifests(&project.lockfile);
    if result.is_err() || !changed.is_empty() {
        let reason = match result {
            Err(error) => error,
            Ok(()) => tf(
                "transitive_manifest_changed",
                &[&changed
                    .iter()
                    .map(|p| {
                        p.strip_prefix(&project.root)
                            .unwrap_or(p)
                            .display()
                            .to_string()
                    })
                    .collect::<Vec<_>>()
                    .join(", ")],
            ),
        };
        return Err(UpdateError::Failed(match snapshot.restore() {
            Ok(()) => tf("transitive_restored", &[&reason]),
            Err(error) => tf("backup_restore_failed", &[&reason, &error.to_string()]),
        }));
    }
    let graph = read(&project)?;
    let after: Vec<String> = graph
        .versions
        .get(package)
        .map(|v| v.iter().cloned().collect())
        .unwrap_or_default();
    let checker = SecurityChecker::new_with_config(config.osv_timeout_secs(), None);
    let mut remaining = Vec::new();
    let mut issues = Vec::new();
    for version in &after {
        match checker
            .check_osv_at(query_url, package, version, Ecosystem::Npm)
            .await
        {
            Ok(vulns) => {
                let vulns: Vec<VulnerabilityInfo> = vulns
                    .into_iter()
                    .filter(|v| !config.is_vulnerability_ignored(&v.id))
                    .collect();
                if !vulns.is_empty() {
                    remaining.push(Finding {
                        name: package.to_string(),
                        version: version.clone(),
                        dependents: graph
                            .dependents
                            .get(&(package.to_string(), version.clone()))
                            .map(|d| d.iter().cloned().collect())
                            .unwrap_or_default(),
                        vulnerabilities: vulns,
                    });
                }
            }
            Err(error) => issues.push(format!("{package}@{version}: {error:#}")),
        }
    }
    Ok(UpdateReport {
        package: package.to_string(),
        manager: project.manager,
        command,
        before,
        after,
        remaining,
        issues,
    })
}

/// `tucupi update --transitive <package> [dir] [--format json]`. Exit codes:
/// 0 nothing vulnerable remains, 2 vulnerable versions remain (they need a
/// newer dependent), 3 the check was incomplete, 1 the update failed.
pub async fn run_cli(args: &[String]) -> u8 {
    use crate::i18n::{t, tf};
    let mut transitive = false;
    let mut json = false;
    let mut package = None;
    let mut dir = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--transitive" => transitive = true,
            "--format" if iter.next().map(String::as_str) == Some("json") => json = true,
            value if !value.starts_with('-') && package.is_none() => {
                package = Some(value.to_string())
            }
            value if !value.starts_with('-') && dir.is_none() => dir = Some(PathBuf::from(value)),
            _ => {
                eprintln!("{}", t("transitive_usage"));
                return 1;
            }
        }
    }
    let (true, Some(package)) = (transitive, package) else {
        eprintln!("{}", t("transitive_usage"));
        return 1;
    };
    let dir = dir.unwrap_or_else(|| PathBuf::from("."));
    let dir = match dir.canonicalize() {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("{}: {error}", dir.display());
            return 1;
        }
    };
    let config = match Config::load_from_dir(&dir).await {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let printer = tokio::spawn(async move {
        while let Some(line) = line_rx.recv().await {
            eprintln!("  {line}");
        }
    });
    let result = update(&dir, &package, &config, Some(line_tx)).await;
    let _ = printer.await;
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"status": "failed", "error": error.to_string()})
                );
            } else {
                eprintln!("{error}");
            }
            return 1;
        }
    };
    let code = if !report.issues.is_empty() {
        3
    } else if !report.remaining.is_empty() {
        2
    } else {
        0
    };
    if json {
        let status = ["ok", "", "vulnerable", "incomplete"][code as usize];
        let mut value = serde_json::to_value(&report).unwrap_or_default();
        value["status"] = serde_json::json!(status);
        println!("{value}");
        return code;
    }
    println!("{}", tf("transitive_command", &[&report.command]));
    println!(
        "{}",
        tf(
            "transitive_versions",
            &[
                &report.package,
                &report.before.join(", "),
                &report.after.join(", ")
            ]
        )
    );
    for finding in &report.remaining {
        let ids: Vec<&str> = finding
            .vulnerabilities
            .iter()
            .map(|v| v.id.as_str())
            .collect();
        println!(
            "{}",
            tf(
                "transitive_remaining",
                &[
                    &format!("{}@{}", finding.name, finding.version),
                    &ids.join(", "),
                    &finding.dependents.join(", ")
                ]
            )
        );
    }
    for issue in &report.issues {
        println!("{}", tf("transitive_issue", &[issue]));
    }
    println!(
        "{}",
        t(if report.remaining.is_empty() {
            "transitive_done"
        } else {
            "transitive_done_remaining"
        })
    );
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNPM_WORKSPACE_LOCK: &str = r#"---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
packages:
  '@pnpm/exe@12.11.2':
    resolution: {integrity: sha512-x}
snapshots:
  '@pnpm/exe@12.11.2': {}
---
lockfileVersion: "9.0"

importers:

  .:
    devDependencies:
      "@playwright/test":
        specifier: 1.58.2
        version: 1.58.2
      vite:
        specifier: npm:rolldown-vite@latest
        version: rolldown-vite@7.3.1(@types/node@24.10.13)
  apps/web:
    dependencies:
      core:
        specifier: workspace:*
        version: link:../../packages/core
      vitest:
        specifier: ^2.1.0
        version: 2.1.9(@types/node@24.10.13)

packages:

  "@playwright/test@1.58.2":
    resolution: {integrity: sha512-a}
  "@vitest/mocker@2.1.9":
    resolution: {integrity: sha512-e}
  rolldown-vite@7.3.1:
    resolution: {integrity: sha512-b}
  vite@5.4.21:
    resolution: {integrity: sha512-c}
    peerDependencies:
      terser: ^5.4.0
  vitest@2.1.9:
    resolution: {integrity: sha512-d}

snapshots:

  "@playwright/test@1.58.2": {}

  rolldown-vite@7.3.1(@types/node@24.10.13): {}

  vite@5.4.21(@types/node@24.10.13):
    optionalDependencies:
      fsevents: 2.3.3

  vitest@2.1.9(@types/node@24.10.13):
    dependencies:
      "@vitest/mocker": 2.1.9(vite@5.4.21(@types/node@24.10.13))
      vite: 5.4.21(@types/node@24.10.13)
"#;

    #[test]
    fn pnpm_workspace_lock_separates_direct_from_transitive() {
        let graph = parse_pnpm(PNPM_WORKSPACE_LOCK);
        // The runtime document pnpm 11 prepends is not the project.
        assert!(!graph.versions.contains_key("@pnpm/exe"));
        assert!(graph
            .direct
            .contains(&("rolldown-vite".into(), "7.3.1".into())));
        assert!(graph.direct.contains(&("vitest".into(), "2.1.9".into())));
        assert!(graph
            .direct
            .contains(&("@playwright/test".into(), "1.58.2".into())));
        assert!(
            !graph.versions.contains_key("core"),
            "workspace links are local"
        );
        let transitive = graph.transitive();
        assert!(transitive.contains(&("vite".into(), "5.4.21".into())));
        assert!(transitive.contains(&("@vitest/mocker".into(), "2.1.9".into())));
        assert!(!transitive.contains(&("vitest".into(), "2.1.9".into())));
        assert_eq!(
            graph.dependents[&("vite".into(), "5.4.21".into())],
            BTreeSet::from(["vitest".to_string()])
        );
        assert_eq!(
            graph.dependents[&("vitest".into(), "2.1.9".into())],
            BTreeSet::from(["apps/web".to_string()])
        );
    }

    #[test]
    fn pnpm_v6_single_project_lock_is_read() {
        let lock = "lockfileVersion: '6.0'\n\ndevDependencies:\n  vitest:\n    specifier: ^1.0.0\n    version: 1.6.0\n\npackages:\n\n  /vite@5.0.0:\n    resolution: {integrity: sha512-a}\n\n  /vitest@1.6.0:\n    resolution: {integrity: sha512-b}\n    dependencies:\n      vite: 5.0.0\n";
        let graph = parse_pnpm(lock);
        assert!(graph.direct.contains(&("vitest".into(), "1.6.0".into())));
        assert_eq!(
            graph.transitive(),
            [("vite".to_string(), "5.0.0".to_string())]
        );
        assert_eq!(
            graph.dependents[&("vite".into(), "5.0.0".into())],
            BTreeSet::from(["vitest".to_string()])
        );
    }

    #[test]
    fn npm_lock_resolves_nested_copies_like_node() {
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{"devDependencies":{"vitest":"^3","vite":"npm:rolldown-vite@7"}},
            "node_modules/vite":{"name":"rolldown-vite","version":"7.3.1"},
            "node_modules/vitest":{"version":"3.2.4","dependencies":{"vite":"^5 || ^6 || ^7"}},
            "node_modules/@nightwatch/vue":{"version":"3.1.2","dependencies":{"vite":"^4"}},
            "node_modules/@nightwatch/vue/node_modules/vite":{"version":"4.5.14"},
            "node_modules/local":{"resolved":"packages/local","link":true}
        }}"#;
        let graph = parse_npm(lock).unwrap();
        assert!(graph
            .direct
            .contains(&("rolldown-vite".into(), "7.3.1".into())));
        assert!(graph.direct.contains(&("vitest".into(), "3.2.4".into())));
        let transitive = graph.transitive();
        assert!(transitive.contains(&("vite".into(), "4.5.14".into())));
        assert!(transitive.contains(&("@nightwatch/vue".into(), "3.1.2".into())));
        assert!(!graph.versions.contains_key("local"));
        assert_eq!(
            graph.dependents[&("vite".into(), "4.5.14".into())],
            BTreeSet::from(["@nightwatch/vue".to_string()])
        );
        // vitest gets the hoisted copy, which is the aliased rolldown-vite.
        assert!(graph.dependents[&("rolldown-vite".into(), "7.3.1".into())].contains("vitest"));
    }

    #[test]
    fn npm_lockfile_v1_is_reported() {
        assert!(parse_npm(r#"{"lockfileVersion":1,"dependencies":{}}"#).is_err());
    }

    #[test]
    fn detect_prefers_the_pnpm_workspace_root() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(root.join("pnpm-workspace.yaml"), "packages:\n  - web\n").unwrap();
        std::fs::write(root.join("pnpm-lock.yaml"), "").unwrap();
        std::fs::create_dir(root.join("web")).unwrap();
        std::fs::write(root.join("web/package.json"), "{}").unwrap();
        let project = detect(&root.join("web")).unwrap();
        assert_eq!(project.manager, Manager::Pnpm);
        assert_eq!(project.root, root);
        assert!(project.workspace);
        let (program, args) = update_command(&project, "vite", &Config::default());
        assert_eq!(program, "pnpm");
        assert_eq!(args, ["update", "--no-save", "--recursive", "vite"]);

        let npm = tempfile::tempdir().unwrap();
        assert!(detect(npm.path()).is_none());
        std::fs::write(npm.path().join("package-lock.json"), "{}").unwrap();
        assert_eq!(detect(npm.path()).unwrap().manager, Manager::Npm);
    }

    #[tokio::test]
    async fn update_refuses_a_pnpm_workspace_without_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("pnpm-workspace.yaml"), "packages:\n  - web\n").unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        std::fs::create_dir(root.join("web")).unwrap();
        std::fs::write(root.join("web/package.json"), "{}").unwrap();
        // Still a pnpm project, so the scan can report the missing lockfile.
        assert_eq!(detect(root).unwrap().manager, Manager::Pnpm);
        let error = update_at(root, "vite", &Config::default(), None, "")
            .await
            .unwrap_err();
        assert!(matches!(error, UpdateError::Unsupported(_)));
        assert!(!root.join("pnpm-lock.yaml").exists());
    }

    #[tokio::test]
    async fn update_refuses_block_too_fresh_on_pnpm_without_release_age() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"packageManager":"pnpm@9.15.0"}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("pnpm-lock.yaml"), "").unwrap();
        let mut config = Config::default();
        config.security.block_too_fresh = Some(true);
        let error = update_at(dir.path(), "vite", &config, None, "")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("9.15.0"), "{error}");
    }

    #[test]
    fn pnpm_release_age_keeps_the_longer_policy() {
        let mut config = Config::default();
        assert_eq!(pnpm_release_age_minutes(&config, 10_080), None);
        config.security.block_too_fresh = Some(true);
        config.security.very_recent_days = Some(3);
        assert_eq!(pnpm_release_age_minutes(&config, 0), Some(4320));
        assert_eq!(pnpm_release_age_minutes(&config, 1440), Some(4320));
        assert_eq!(pnpm_release_age_minutes(&config, 10_080), Some(10_080));
        config.security.very_recent_days = Some(0);
        assert_eq!(pnpm_release_age_minutes(&config, 0), None);
    }

    #[test]
    fn pnpm_update_keeps_fresh_releases_out_when_policy_asks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pnpm-lock.yaml"), "").unwrap();
        let project = detect(dir.path()).unwrap();
        let mut config = Config::default();
        let (_, args) = update_command(&project, "vite", &config);
        assert!(!args.iter().any(|a| a.starts_with("--config.")));
        config.security.block_too_fresh = Some(true);
        config.security.very_recent_days = Some(3);
        let (_, args) = update_command(&project, "vite", &config);
        let minutes: i64 = args
            .iter()
            .find_map(|a| a.strip_prefix("--config.minimum-release-age="))
            .unwrap()
            .parse()
            .unwrap();
        // A longer project or global minimumReleaseAge may raise it.
        assert!(minutes >= 3 * 24 * 60);
        assert_eq!(args.last().unwrap(), "vite");
    }

    #[tokio::test]
    async fn update_refuses_system_directories() {
        let error = update_at(Path::new("/usr/bin"), "vite", &Config::default(), None, "")
            .await
            .unwrap_err();
        assert!(matches!(error, UpdateError::Unsupported(_)));
        assert!(error.to_string().contains("/usr/bin"));
    }

    #[test]
    fn snapshot_refuses_files_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where a manifest is expected cannot be read, but it
        // exists: treating it as absent would delete it on restore.
        std::fs::create_dir(dir.path().join("package.json")).unwrap();
        assert!(Snapshot::take(vec![dir.path().join("package.json")]).is_err());
        let missing = dir.path().join("pnpm-workspace.yaml");
        let snapshot = Snapshot::take(vec![missing.clone()]).unwrap();
        std::fs::write(&missing, "created").unwrap();
        snapshot.restore().unwrap();
        assert!(!missing.exists());
    }

    #[test]
    fn npm_update_keeps_fresh_releases_out_when_policy_asks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        let project = detect(dir.path()).unwrap();
        let mut config = Config::default();
        let (_, args) = update_command(&project, "vite", &config);
        assert_eq!(
            args,
            ["update", "vite", "--no-save", "--no-audit", "--no-fund"]
        );
        config.security.block_too_fresh = Some(true);
        let (_, args) = update_command(&project, "vite", &config);
        assert!(args.last().unwrap().starts_with("--before="));
    }

    #[test]
    fn snapshot_detects_manifest_changes_and_restores_everything() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("apps/web/node_modules/x")).unwrap();
        std::fs::write(root.join("apps/web/package.json"), "{\"a\":1}").unwrap();
        std::fs::write(root.join("apps/web/node_modules/x/package.json"), "{}").unwrap();
        std::fs::write(root.join("pnpm-lock.yaml"), "old").unwrap();
        let project = pnpm_project(root, true);
        let files = protected_files(&project);
        assert!(files.contains(&root.join("apps/web/package.json")));
        assert!(!files
            .iter()
            .any(|f| f.to_string_lossy().contains("node_modules")));
        let snapshot = Snapshot::take(files).unwrap();
        std::fs::write(root.join("pnpm-lock.yaml"), "new").unwrap();
        assert!(snapshot.changed_manifests(&project.lockfile).is_empty());
        std::fs::write(root.join("apps/web/package.json"), "{\"a\":2}").unwrap();
        std::fs::write(root.join("pnpm-workspace.yaml"), "created").unwrap();
        assert_eq!(
            snapshot.changed_manifests(&project.lockfile),
            [
                root.join("pnpm-workspace.yaml"),
                root.join("apps/web/package.json")
            ]
        );
        snapshot.restore().unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
            "old"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("apps/web/package.json")).unwrap(),
            "{\"a\":1}"
        );
        assert!(!root.join("pnpm-workspace.yaml").exists());
    }

    /// Answers each request on `listener` with the next body, in order.
    async fn serve(listener: tokio::net::TcpListener, bodies: Vec<&'static str>) -> Vec<String> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let mut requests = Vec::new();
        for body in bodies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut data = vec![0; length];
            reader.read_exact(&mut data).await.unwrap();
            requests.push(String::from_utf8(data).unwrap());
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
        requests
    }

    #[tokio::test]
    async fn scan_batches_transitives_and_details_only_the_hits() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{
                "":{"devDependencies":{"vitest":"^3"}},
                "node_modules/vitest":{"version":"3.2.4","dependencies":{"vite":"^7","tinypool":"^1"}},
                "node_modules/vite":{"version":"7.1.2"},
                "node_modules/tinypool":{"version":"1.1.1"}
            }}"#,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        // Candidates are sorted: tinypool, then vite.
        let server = tokio::spawn(serve(
            listener,
            vec![
                r#"{"results":[{},{"vulns":[{"id":"GHSA-vite"}]}]}"#,
                r#"{"vulns":[{"id":"GHSA-vite","summary":"dev server"},{"id":"GHSA-ignored"}]}"#,
            ],
        ));
        let mut config = Config::default();
        config.security.ignored_vulnerabilities =
            Some(std::collections::HashSet::from(
                ["GHSA-ignored".to_string()],
            ));
        let scan = scan_at(dir.path(), &config, &url, &url).await;
        let requests = server.await.unwrap();
        assert!(scan.issues.is_empty(), "{:?}", scan.issues);
        assert_eq!(scan.checked, 2);
        let batch: serde_json::Value = serde_json::from_str(&requests[0]).unwrap();
        assert_eq!(batch["queries"].as_array().unwrap().len(), 2);
        assert_eq!(batch["queries"][1]["package"]["name"], "vite");
        assert!(
            !requests[0].contains("vitest"),
            "direct dependencies are not screened here"
        );
        assert_eq!(scan.findings.len(), 1);
        let finding = &scan.findings[0];
        assert_eq!(
            (finding.name.as_str(), finding.version.as_str()),
            ("vite", "7.1.2")
        );
        assert_eq!(finding.dependents, ["vitest"]);
        assert_eq!(finding.vulnerabilities.len(), 1);
    }
}
