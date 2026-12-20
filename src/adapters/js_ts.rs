use crate::i18n::tf;
use crate::models::Ecosystem;
use anyhow::Result;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PNPM_WORKSPACE: &str = "pnpm-workspace.yaml";
const PNPM_LOCK: &str = "pnpm-lock.yaml";
/// Lockfiles that make a directory an independent project of another manager.
const OTHER_LOCKS: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
];

/// Where a directory sits in a pnpm workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PnpmLayout {
    /// The directory holds `pnpm-workspace.yaml`. pnpm refuses `add` here
    /// without `--workspace-root` once the workspace has members.
    Root,
    /// The directory has no lockfile of its own and belongs to the workspace
    /// rooted at the given path, which holds the shared `pnpm-lock.yaml`.
    Member(PathBuf),
}

/// Detects a pnpm workspace around `dir`. The search for a workspace root
/// stops at the repository boundary (a directory containing `.git`), and a
/// directory with a lockfile of another manager is never treated as part of
/// a pnpm workspace.
pub fn pnpm_layout(dir: &Path) -> Option<PnpmLayout> {
    if OTHER_LOCKS.iter().any(|f| dir.join(f).exists()) {
        return None;
    }
    if dir.join(PNPM_WORKSPACE).is_file() {
        return Some(PnpmLayout::Root);
    }
    if dir.join(PNPM_LOCK).exists() || dir.join(".git").exists() {
        return None;
    }
    let mut current = dir.parent();
    while let Some(candidate) = current {
        if candidate.join(PNPM_WORKSPACE).is_file() && candidate.join(PNPM_LOCK).is_file() {
            // A package.json under the root but outside its `packages`
            // patterns is not a workspace project: pnpm rejects `add` there.
            return is_workspace_member(candidate, dir)
                .then(|| PnpmLayout::Member(candidate.to_path_buf()));
        }
        if candidate.join(".git").exists() {
            return None;
        }
        current = candidate.parent();
    }
    None
}

/// Whether `dir` matches the `packages` patterns of the workspace rooted at
/// `root`. A workspace file without a `packages` key has no members besides
/// the root; one whose list this reader cannot understand keeps every
/// directory under the root as a member, as before patterns were read.
fn is_workspace_member(root: &Path, dir: &Path) -> bool {
    let Ok(rel) = dir.strip_prefix(root) else {
        return false;
    };
    let Some(rel) = rel
        .components()
        .map(|c| c.as_os_str().to_str())
        .collect::<Option<Vec<&str>>>()
    else {
        return true;
    };
    let rel = rel.join("/");
    let Ok(text) = std::fs::read_to_string(root.join(PNPM_WORKSPACE)) else {
        return true;
    };
    let Some(patterns) = workspace_patterns(&text) else {
        return true;
    };
    // pnpm also takes micromatch extglobs, which globset would read literally.
    let extglob = |p: &String| ["+(", "@(", "!(", "?(", "*("].iter().any(|m| p.contains(m));
    if patterns.iter().any(extglob) {
        return true;
    }
    let build = |negated: bool| {
        let mut set = globset::GlobSetBuilder::new();
        for pattern in &patterns {
            let selected = if negated {
                pattern.strip_prefix('!')
            } else {
                (!pattern.starts_with('!')).then_some(pattern.as_str())
            };
            let Some(pattern) = selected else {
                continue;
            };
            let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
            let glob = globset::GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()
                .ok()?;
            set.add(glob);
        }
        set.build().ok()
    };
    match (build(false), build(true)) {
        (Some(include), Some(exclude)) => include.is_match(&rel) && !exclude.is_match(&rel),
        _ => true,
    }
}

/// Reads the `packages` list of a `pnpm-workspace.yaml`. `Some(vec![])`
/// means there is no `packages` key; `None` means the file is not valid YAML
/// or `packages` is not a list of strings.
fn workspace_patterns(text: &str) -> Option<Vec<String>> {
    let docs = yaml_rust2::YamlLoader::load_from_str(text).ok()?;
    let Some(doc) = docs.first() else {
        return Some(Vec::new());
    };
    match &doc["packages"] {
        yaml_rust2::Yaml::BadValue | yaml_rust2::Yaml::Null => Some(Vec::new()),
        yaml_rust2::Yaml::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => None,
    }
}

#[derive(Deserialize, Debug)]
struct PackageJson {
    #[serde(default)]
    dependencies: HashMap<String, String>,
    #[serde(rename = "devDependencies", default)]
    dev_dependencies: HashMap<String, String>,
}

#[derive(Deserialize, Debug)]
struct DenoJson {
    #[serde(default)]
    imports: HashMap<String, String>,
}

pub struct JsTsAdapter {
    client: Client,
}

impl JsTsAdapter {
    pub fn try_new() -> Result<Self> {
        let client = Client::builder().timeout(Duration::from_secs(3)).build()?;
        Ok(Self { client })
    }

    pub async fn check_outdated(&self, dir: &Path) -> Result<super::ScanReport> {
        self.check_outdated_at(dir, "https://registry.npmjs.org")
            .await
    }

    async fn check_outdated_at(&self, dir: &Path, registry: &str) -> Result<super::ScanReport> {
        let mut requirements = HashMap::new();
        let mut report = super::ScanReport::default();
        let mut candidates = Vec::new();
        let mut aliases = Vec::new();
        let npm_lock = read_lock(
            dir,
            &["npm-shrinkwrap.json", "package-lock.json"],
            &mut report.issues,
        )
        .await;
        let deno_lock = read_lock(dir, &["deno.lock"], &mut report.issues).await;
        let modules_lock = ["pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"]
            .iter()
            .any(|f| dir.join(f).is_file())
            || matches!(pnpm_layout(dir), Some(PnpmLayout::Member(_)));
        for filename in ["package.json", "deno.json", "deno.jsonc"] {
            let content = match tokio::fs::read_to_string(dir.join(filename)).await {
                Ok(content) => content,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    report.issues.push(format!("{filename}: {error}"));
                    continue;
                }
            };
            let result = if filename == "package.json" {
                serde_json::from_str::<PackageJson>(&content)
                    .map(|package| {
                        requirements.extend(package.dependencies);
                        requirements.extend(package.dev_dependencies);
                    })
                    .map_err(anyhow::Error::from)
            } else {
                parse_deno(&content, filename, &mut requirements, &mut report.issues)
            };
            if let Err(error) = result {
                report.issues.push(format!("{filename}: {error}"));
            }
            for (name, requirement) in requirements.drain() {
                if filename == "package.json" {
                    if let Some(target) = npm_alias(&name, &requirement) {
                        let resolved = installed_version(
                            dir,
                            &name,
                            modules_lock,
                            npm_lock.as_ref(),
                            &mut report.issues,
                        )
                        .await;
                        let spec = resolved.unwrap_or_else(|| target.version.clone());
                        aliases.push(AliasLookup {
                            name,
                            requirement,
                            package: target.name,
                            spec,
                        });
                        continue;
                    }
                }
                if !registry_name(&name) || requirement.contains(':') || requirement.contains('/') {
                    report
                        .issues
                        .push(format!("{filename}: unsupported package source for {name}"));
                    continue;
                }
                let resolved = if filename != "package.json" {
                    deno_lock
                        .as_ref()
                        .and_then(|doc| {
                            doc.get("specifiers")?
                                .get(format!("npm:{name}@{requirement}"))?
                                .as_str()
                        })
                        .map(str::to_owned)
                } else {
                    installed_version(
                        dir,
                        &name,
                        modules_lock,
                        npm_lock.as_ref(),
                        &mut report.issues,
                    )
                    .await
                };
                candidates.push(super::registry::Candidate {
                    name,
                    resolved,
                    declaration: crate::models::Declaration {
                        requirement,
                        manifest: filename.into(),
                        inherited: false,
                    },
                    replaces_alias: false,
                });
            }
            if filename != "package.json" {
                break;
            }
        }
        self.check_aliases(registry, aliases, &mut candidates, &mut report)
            .await;
        super::registry::check(
            &self.client,
            registry,
            Ecosystem::Npm,
            candidates,
            super::release_age::ReleaseAgePolicy::for_project(dir).as_ref(),
            &mut report,
        )
        .await;
        Ok(report)
    }
}

/// An `npm:` alias whose target is checked for deprecation.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct AliasLookup {
    /// Name declared in package.json.
    name: String,
    requirement: String,
    /// The aliased package.
    package: String,
    /// Installed version, or the declared version or range.
    spec: String,
}

/// The version an alias stands for and its deprecation message, if any.
type Deprecation = (String, Option<String>);

impl JsTsAdapter {
    /// Asks the registry whether each aliased package is deprecated, at most
    /// `MAX_REQUESTS` at a time, as the registry check does; a lookup that has
    /// to read a package document can take a while. A deprecated alias
    /// becomes a replacement candidate.
    async fn check_aliases(
        &self,
        registry: &str,
        mut aliases: Vec<AliasLookup>,
        candidates: &mut Vec<super::registry::Candidate>,
        report: &mut super::ScanReport,
    ) {
        const FILENAME: &str = "package.json";
        aliases.sort();
        let mut results: Vec<Option<Result<Deprecation>>> =
            (0..aliases.len()).map(|_| None).collect();
        let mut pending = aliases.iter().enumerate();
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            while tasks.len() < super::registry::MAX_REQUESTS {
                let Some((index, alias)) = pending.next() else {
                    break;
                };
                let (client, registry, package, spec) = (
                    self.client.clone(),
                    registry.to_owned(),
                    alias.package.clone(),
                    alias.spec.clone(),
                );
                tasks.spawn(async move {
                    (
                        index,
                        deprecation(&client, &registry, &package, &spec).await,
                    )
                });
            }
            let Some(joined) = tasks.join_next().await else {
                break;
            };
            // A task that panicked has no index; its alias stays without a
            // result and is reported by name below.
            if let Ok((index, result)) = joined {
                results[index] = Some(result);
            }
        }
        for (alias, result) in aliases.into_iter().zip(results) {
            let AliasLookup {
                name,
                requirement,
                package,
                ..
            } = alias;
            match result {
                Some(Ok((version, Some(message)))) => {
                    report.notices.push(tf(
                        "deprecated_alias",
                        &[&name, &package, &version, &message],
                    ));
                    candidates.push(super::registry::Candidate {
                        resolved: Some(format!("{package}@{version}")),
                        name,
                        declaration: crate::models::Declaration {
                            requirement,
                            manifest: FILENAME.into(),
                            inherited: false,
                        },
                        replaces_alias: true,
                    });
                }
                Some(Ok((_, None))) => report
                    .issues
                    .push(format!("{FILENAME}: unsupported package source for {name}")),
                Some(Err(error)) => report
                    .issues
                    .push(format!("{package} ({FILENAME}): {error:#}")),
                None => report.issues.push(format!(
                    "{package} ({FILENAME}): the deprecation lookup did not finish"
                )),
            }
        }
    }
}

async fn read_lock(
    dir: &Path,
    names: &[&str],
    issues: &mut Vec<String>,
) -> Option<serde_json::Value> {
    for name in names {
        let path = dir.join(name);
        match tokio::fs::read(&path).await {
            Ok(content) => match serde_json::from_slice(&content) {
                Ok(value) => return Some(value),
                Err(e) => issues.push(format!("{}: {e}", path.display())),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => issues.push(format!("{}: {e}", path.display())),
        }
        break;
    }
    None
}

/// Version of `name` installed in `node_modules` (pnpm, yarn, bun) or
/// recorded in the npm lockfile.
async fn installed_version(
    dir: &Path,
    name: &str,
    modules_lock: bool,
    npm_lock: Option<&serde_json::Value>,
    issues: &mut Vec<String>,
) -> Option<String> {
    if modules_lock {
        let installed = format!("node_modules/{name}/package.json");
        read_lock(dir, &[&installed], issues)
            .await
            .and_then(|doc| doc.get("version")?.as_str().map(str::to_owned))
    } else {
        npm_lock
            .and_then(|doc| npm_locked_version(doc, name))
            .map(str::to_owned)
    }
}

/// Package and version (or range, or dist-tag) of an `npm:` specifier.
#[derive(Debug, PartialEq, Eq)]
struct NpmSpec {
    name: String,
    version: String,
}

fn split_npm_spec(value: &str) -> Option<NpmSpec> {
    let start = if value.starts_with('@') {
        value.find('/')? + 1
    } else {
        0
    };
    let end = value[start..].find('/').map_or(value.len(), |n| start + n);
    let at = value[start..end].find('@').map(|n| start + n);
    Some(NpmSpec {
        name: value[..at.unwrap_or(end)].to_string(),
        version: at.map_or("latest", |n| &value[n + 1..end]).to_string(),
    })
}

/// The package a `package.json` entry aliases (`"vite": "npm:rolldown-vite@7"`),
/// when it is a different registry package.
fn npm_alias(name: &str, requirement: &str) -> Option<NpmSpec> {
    let target = split_npm_spec(requirement.strip_prefix("npm:")?)?;
    (target.name != name && registry_name(name) && registry_name(&target.name)).then_some(target)
}

/// The version `spec` stands for and the registry's deprecation message for
/// it, if any. `spec` is the installed version when known, otherwise what the
/// alias declares. The registry answers `/<name>/<version or tag>` directly;
/// when it does not know the spec (a range), the package document gives the
/// highest release in range.
async fn deprecation(
    client: &Client,
    registry: &str,
    name: &str,
    spec: &str,
) -> Result<Deprecation> {
    let message = |doc: &serde_json::Value| {
        doc.get("deprecated")
            .and_then(|d| d.as_str())
            .filter(|d| !d.is_empty())
            .map(str::to_owned)
    };
    let url = |segment: Option<&str>| -> Result<reqwest::Url> {
        let mut url = reqwest::Url::parse(registry)?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| anyhow::anyhow!("registry URL cannot be a base"))?;
            segments.push(name);
            if let Some(segment) = segment {
                segments.push(segment);
            }
        }
        Ok(url)
    };
    // npm accepts a leading `v` on a version (`v1.2.3`).
    let exact = semver::Version::parse(spec.strip_prefix('v').unwrap_or(spec))
        .ok()
        .map(|v| v.to_string());
    let response = client
        .get(url(Some(exact.as_deref().unwrap_or(spec)))?)
        .send()
        .await?;
    if exact.is_some() || response.status() != reqwest::StatusCode::NOT_FOUND {
        let body: serde_json::Value = response.error_for_status()?.json().await?;
        let version = body
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or(exact)
            .unwrap_or_else(|| spec.to_owned());
        return Ok((version, message(&body)));
    }
    // Package documents can be large (and a private registry may ignore the
    // abbreviated format), so this gets the packument timeout.
    let body: serde_json::Value = client
        .get(url(None)?)
        .timeout(super::registry::PACKUMENT_TIMEOUT)
        .header(
            reqwest::header::ACCEPT,
            "application/vnd.npm.install-v1+json",
        )
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let versions = body
        .get("versions")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow::anyhow!("registry document without versions"))?;
    let (version, doc) = versions
        .iter()
        .filter_map(|(v, doc)| Some((semver::Version::parse(v).ok()?, doc)))
        // Pre-releases match only a range that names one, as in npm.
        .filter(|(v, _)| npm_range_matches(spec, v))
        .max_by(|a, b| a.0.cmp(&b.0))
        .ok_or_else(|| anyhow::anyhow!("no release of {name} matches {spec}"))?;
    Ok((version.to_string(), message(doc)))
}

/// Whether `version` satisfies an npm range: `^7`, `7.x`, `7.1`, `>=7 <8`,
/// `1.0.0 - 2.0.0` and alternatives joined by `||`. A form this reader does
/// not understand matches nothing.
fn npm_range_matches(range: &str, version: &semver::Version) -> bool {
    // One npm comparator in the `semver` crate's syntax. A bare partial
    // version is an x-range in npm (`7.1` is 7.1.x) but a caret in the crate,
    // so it gets `=`, which the crate reads as the x-range. npm also accepts
    // a `v` before any version.
    let comparator = |token: &str| {
        let split = token
            .find(|c: char| !matches!(c, '<' | '>' | '=' | '^' | '~'))
            .unwrap_or(token.len());
        let (operator, version) = token.split_at(split);
        // `~>` is npm's alternative spelling of `~`.
        let operator = if operator == "~>" { "~" } else { operator };
        let version = version.strip_prefix('v').unwrap_or(version);
        // Only the numeric core can hold a wildcard: `1.0.0-next.1` is exact.
        let core = version.split(['-', '+']).next().unwrap_or(version);
        let wildcard =
            core.is_empty() || core.split('.').any(|part| matches!(part, "x" | "X" | "*"));
        if operator.is_empty()
            && core
                .split('.')
                .next()
                .is_some_and(|major| matches!(major, "" | "x" | "X" | "*"))
        {
            // `x`, `x.x`, `*.x`: any version.
            "*".to_string()
        } else if operator.is_empty() && !wildcard {
            format!("={version}")
        } else {
            format!("{operator}{version}")
        }
    };
    range.split("||").any(|alternative| {
        let alternative = alternative.trim();
        let comparators: Vec<String> = match alternative.split_once(" - ") {
            Some((low, high)) => vec![
                comparator(&format!(">={}", low.trim())),
                comparator(&format!("<={}", high.trim())),
            ],
            None => {
                let mut tokens = Vec::new();
                let mut operator = String::new();
                for token in alternative.split_whitespace() {
                    if token
                        .chars()
                        .all(|c| matches!(c, '<' | '>' | '=' | '^' | '~'))
                    {
                        operator.push_str(token);
                    } else {
                        tokens.push(comparator(&(std::mem::take(&mut operator) + token)));
                    }
                }
                // An operator with no version (`^`, `>=1 <`) is malformed.
                if !operator.is_empty() {
                    return false;
                }
                tokens
            }
        };
        // Only an empty alternative means any version, as `*` does.
        let joined = if comparators.is_empty() {
            "*".to_string()
        } else {
            comparators.join(", ")
        };
        semver::VersionReq::parse(&joined).is_ok_and(|req| req.matches(version))
    })
}

fn registry_name(name: &str) -> bool {
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with(['.', '-'])
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
    };
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, pkg)| valid(scope) && valid(pkg)),
        None => valid(name),
    }
}

fn npm_locked_version<'a>(lock: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    lock.get("packages")
        .and_then(|p| p.get(format!("node_modules/{name}")))
        .or_else(|| lock.get("dependencies")?.get(name))?
        .get("version")?
        .as_str()
}

fn parse_deno(
    content: &str,
    filename: &str,
    deps: &mut HashMap<String, String>,
    issues: &mut Vec<String>,
) -> Result<()> {
    let parsed: DenoJson = if filename.ends_with(".jsonc") {
        jsonc_parser::parse_to_serde_value(content, &Default::default())?
    } else {
        serde_json::from_str(content)?
    };
    for spec in parsed.imports.into_values() {
        if spec.starts_with("jsr:") {
            issues.push(format!("{spec}: unsupported JSR registry"));
            continue;
        }
        if let Some(value) = spec.strip_prefix("npm:") {
            let Some(NpmSpec { name, version }) = split_npm_spec(value) else {
                issues.push(format!("Invalid package: {spec}"));
                continue;
            };
            deps.insert(name, version);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_lock_resolves_the_direct_install_not_a_nested_copy() {
        let lock = serde_json::json!({"packages":{
            "":{"dependencies":{"dep":"^1.2.0"}},
            "node_modules/dep":{"version":"1.9.0"},
            "node_modules/other/node_modules/dep":{"version":"0.9.0"}
        }});
        assert_eq!(npm_locked_version(&lock, "dep"), Some("1.9.0"));
        assert_eq!(npm_locked_version(&lock, "missing"), None);
    }

    #[test]
    fn pnpm_layout_finds_root_and_members_inside_the_repository() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(root.join(PNPM_WORKSPACE), "packages:\n  - 'apps/*'\n").unwrap();
        std::fs::write(root.join(PNPM_LOCK), "").unwrap();
        let member = root.join("apps/web");
        std::fs::create_dir_all(&member).unwrap();
        assert_eq!(pnpm_layout(root), Some(PnpmLayout::Root));
        assert_eq!(
            pnpm_layout(&member),
            Some(PnpmLayout::Member(root.to_path_buf()))
        );

        // A package.json outside the `packages` patterns is not a member.
        let outside = root.join("scripts/release");
        std::fs::create_dir_all(&outside).unwrap();
        assert_eq!(pnpm_layout(&outside), None);

        // A nested project with its own npm lockfile is independent.
        let npm = root.join("tools");
        std::fs::create_dir(&npm).unwrap();
        std::fs::write(npm.join("package-lock.json"), "{}").unwrap();
        assert_eq!(pnpm_layout(&npm), None);

        // A nested repository stops the search.
        let nested = root.join("vendor/other");
        std::fs::create_dir_all(nested.join(".git")).unwrap();
        assert_eq!(pnpm_layout(&nested), None);
    }

    #[test]
    fn workspace_membership_follows_the_packages_patterns() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(
            root.join(PNPM_WORKSPACE),
            "# shared\npackages:\n  - 'apps/*'\n  - \"packages/**\"\n  - '!**/fixtures/**'\n\nallowBuilds:\n  esbuild: false\n",
        )
        .unwrap();
        std::fs::write(root.join(PNPM_LOCK), "").unwrap();
        let member = |rel: &str| {
            let dir = root.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            pnpm_layout(&dir) == Some(PnpmLayout::Member(root.to_path_buf()))
        };
        assert!(member("apps/web"));
        assert!(!member("apps/web/src"));
        assert!(member("packages/ui"));
        assert!(member("packages/tools/cli"));
        assert!(!member("packages/ui/fixtures/demo"));
        assert!(!member("examples/demo"));

        assert_eq!(
            workspace_patterns("packages: ['a/*', \"b\"]\n"),
            Some(vec!["a/*".to_string(), "b".to_string()])
        );
        assert_eq!(
            workspace_patterns("packages: [\n  'apps/*',\n  'libs/*'\n  ]\n"),
            Some(vec!["apps/*".to_string(), "libs/*".to_string()])
        );
        // js-yaml (pnpm) also takes a closing bracket in column 0; this
        // parser rejects it, which keeps the previous member behaviour.
        assert_eq!(workspace_patterns("packages: [\n  'apps/*'\n]\n"), None);
        assert_eq!(
            workspace_patterns("allowBuilds:\n  esbuild: true\n"),
            Some(vec![])
        );
        assert_eq!(
            workspace_patterns("packages: [\n  'apps/*', # apps\n  'libs/*'\n  ]\n"),
            Some(vec!["apps/*".to_string(), "libs/*".to_string()])
        );
        assert_eq!(workspace_patterns("packages: apps/*\n"), None);
    }

    #[test]
    fn workspace_membership_supports_braces_classes_and_unknown_forms() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(root.join(PNPM_LOCK), "").unwrap();
        let member = |rel: &str| {
            let dir = root.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            pnpm_layout(&dir) == Some(PnpmLayout::Member(root.to_path_buf()))
        };
        std::fs::write(
            root.join(PNPM_WORKSPACE),
            "packages: ['{apps,libs}/*', 'web-[0-9]']\n",
        )
        .unwrap();
        assert!(member("apps/web"));
        assert!(member("libs/ui"));
        assert!(member("web-1"));
        assert!(!member("web-x"));
        assert!(!member("docs/site"));

        // Extglobs, which globset does not read, keep the old behaviour.
        std::fs::write(root.join(PNPM_WORKSPACE), "packages: ['tools/+(a|b)']\n").unwrap();
        assert!(member("docs/site"));

        // A value this reader does not understand keeps the old behaviour.
        std::fs::write(root.join(PNPM_WORKSPACE), "packages: apps/*\n").unwrap();
        assert!(member("docs/site"));

        // No packages key: the root is the only project.
        std::fs::write(root.join(PNPM_WORKSPACE), "allowBuilds: {}\n").unwrap();
        assert!(!member("apps/web"));
    }

    #[test]
    fn pnpm_layout_ignores_workspaces_beyond_the_repository() {
        let outer = tempfile::tempdir().unwrap();
        std::fs::write(outer.path().join(PNPM_WORKSPACE), "packages: []\n").unwrap();
        std::fs::write(outer.path().join(PNPM_LOCK), "").unwrap();
        let repo = outer.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir(repo.join("web")).unwrap();
        assert_eq!(pnpm_layout(&repo.join("web")), None);

        // An ancestor workspace without a lockfile is not adopted either.
        let bare = tempfile::tempdir().unwrap();
        std::fs::create_dir(bare.path().join(".git")).unwrap();
        std::fs::write(bare.path().join(PNPM_WORKSPACE), "packages: []\n").unwrap();
        std::fs::create_dir(bare.path().join("web")).unwrap();
        assert_eq!(pnpm_layout(&bare.path().join("web")), None);
    }

    #[test]
    fn npm_alias_only_matches_another_registry_package() {
        assert_eq!(
            npm_alias("vite", "npm:rolldown-vite@latest"),
            Some(NpmSpec {
                name: "rolldown-vite".into(),
                version: "latest".into()
            })
        );
        assert_eq!(
            npm_alias("pkg", "npm:@scope/pkg@^1.2"),
            Some(NpmSpec {
                name: "@scope/pkg".into(),
                version: "^1.2".into()
            })
        );
        assert_eq!(
            npm_alias("lodash", "npm:lodash-es"),
            Some(NpmSpec {
                name: "lodash-es".into(),
                version: "latest".into()
            })
        );
        // Same package through npm: is not an alias; other sources are not npm.
        assert_eq!(npm_alias("vite", "npm:vite@8"), None);
        assert_eq!(npm_alias("vite", "^8.0.0"), None);
        assert_eq!(npm_alias("vite", "github:vitejs/vite"), None);
    }

    /// Answers `count` GET requests, choosing each body by request path.
    async fn serve_paths(
        listener: tokio::net::TcpListener,
        routes: HashMap<&'static str, &'static str>,
        count: usize,
    ) -> Vec<String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let mut paths = Vec::new();
        for _ in 0..count {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut request_line = String::new();
            reader.read_line(&mut request_line).await.unwrap();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let path = request_line.split(' ').nth(1).unwrap().to_string();
            let (status, body) = routes
                .get(path.as_str())
                .map_or(("404 Not Found", "{}"), |body| ("200 OK", *body));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            paths.push(path);
        }
        paths
    }

    /// The fake registry listens on 127.0.0.1; a configured HTTP proxy must
    /// not intercept it.
    fn local_adapter() -> JsTsAdapter {
        JsTsAdapter {
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn unresolved_alias_range_reports_the_release_it_stands_for() {
        let dir = tempfile::tempdir().unwrap();
        // No lockfile and no node_modules: only the declared range is known,
        // written with npm's optional `v`.
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"devDependencies":{"vite":"npm:rolldown-vite@v7","old":"npm:old-lib@v1-lts"}}"#,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let registry = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(serve_paths(
            listener,
            HashMap::from([
                (
                    "/rolldown-vite",
                    r#"{"versions":{"7.2.0":{"deprecated":"old"},"7.3.1":{"deprecated":"Migrate to Vite 8."},"8.0.0-beta.1":{},"6.0.0":{}}}"#,
                ),
                ("/vite/latest", r#"{"version":"8.4.4"}"#),
                (
                    "/old-lib/v1-lts",
                    r#"{"version":"1.4.0","deprecated":"Use old-lib 2."}"#,
                ),
                ("/old/latest", r#"{"version":"3.0.0"}"#),
            ]),
            5,
        ));
        let report = local_adapter()
            .check_outdated_at(dir.path(), &registry)
            .await
            .unwrap();
        let mut paths = server.await.unwrap();
        paths.sort();
        assert_eq!(
            paths,
            [
                "/old-lib/v1-lts",
                "/old/latest",
                "/rolldown-vite",
                "/rolldown-vite/v7",
                "/vite/latest"
            ]
        );
        assert_eq!(report.notices.len(), 2, "{report:?}");
        let notices = report.notices.join("\n");
        assert!(notices.contains("rolldown-vite@7.3.1"), "{report:?}");
        // The registry resolves a tag itself, whatever it looks like; only
        // the range (unknown to /<name>/<spec>) needed the package document.
        assert!(notices.contains("old-lib@1.4.0"), "{report:?}");
        let vite = report
            .dependencies
            .iter()
            .find(|d| d.name == "vite")
            .unwrap();
        assert_eq!(vite.current_version, "rolldown-vite@7.3.1");
    }

    #[test]
    fn npm_ranges_match_like_npm() {
        let v = |s: &str| semver::Version::parse(s).unwrap();
        for (range, version, expected) in [
            ("^7", "7.3.1", true),
            ("7", "7.9.0", true),
            ("7.x", "7.0.1", true),
            ("~7.1", "7.2.0", false),
            (">=7 <8", "7.5.0", true),
            (">= 7 < 8", "8.0.0", false),
            ("1.0.0 - 2.0.0", "2.0.0", true),
            ("^6 || ^7", "7.0.0", true),
            ("*", "1.2.3", true),
            ("^7", "8.0.0", false),
            ("^7", "7.4.0-beta.1", false),
            ("^8.0.0-beta.1", "8.0.0-beta.2", true),
            ("7.1", "7.1.9", true),
            ("7.1", "7.2.0", false),
            ("1.2.3", "1.2.4", false),
            (">=v7 <v8", "7.1.0", true),
            ("^v7", "7.1.0", true),
            ("1.0.0 - v2.0", "2.0.5", true),
            ("1.0.0 - 2.0", "2.1.0", false),
            ("1.0.0-next.1 || 0.9.0", "1.9.0", false),
            ("1.0.0-next.1 || 0.9.0", "1.0.0-next.1", true),
            ("~>1.2", "1.2.5", true),
            ("~>1.2", "1.3.0", false),
            ("^", "1.0.0", false),
            (">=1 <", "1.0.0", false),
            ("", "1.0.0", true),
            ("x.x", "3.1.0", true),
            ("*.x", "3.1.0", true),
        ] {
            assert_eq!(
                npm_range_matches(range, &v(version)),
                expected,
                "{range} {version}"
            );
        }
    }

    #[tokio::test]
    async fn deprecated_alias_is_offered_as_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"devDependencies":{"vite":"npm:rolldown-vite@latest","pad":"npm:left-pad@1"}}"#,
        )
        .unwrap();
        // An npm project: pnpm projects get pnpm's default release-age policy.
        std::fs::write(
            root.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{
                "node_modules/vite":{"name":"rolldown-vite","version":"7.3.1"},
                "node_modules/pad":{"name":"left-pad","version":"1.3.0"}
            }}"#,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let registry = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(serve_paths(
            listener,
            HashMap::from([
                (
                    "/rolldown-vite/7.3.1",
                    r#"{"version":"7.3.1","deprecated":"Migrate to Vite 8."}"#,
                ),
                ("/left-pad/1.3.0", r#"{"version":"1.3.0"}"#),
                ("/vite/latest", r#"{"version":"8.4.4"}"#),
            ]),
            3,
        ));
        let adapter = local_adapter();
        let report = adapter.check_outdated_at(root, &registry).await.unwrap();
        let mut paths = server.await.unwrap();
        paths.sort();
        assert_eq!(
            paths,
            ["/left-pad/1.3.0", "/rolldown-vite/7.3.1", "/vite/latest"]
        );

        assert_eq!(report.dependencies.len(), 1, "{report:?}");
        let vite = &report.dependencies[0];
        assert_eq!(vite.name, "vite");
        assert_eq!(vite.current_version, "rolldown-vite@7.3.1");
        assert_eq!(vite.latest_version, "8.4.4");
        assert_eq!(
            vite.declaration.as_ref().unwrap().requirement,
            "npm:rolldown-vite@latest"
        );
        assert_eq!(report.notices.len(), 1);
        assert!(report.notices[0].contains("rolldown-vite@7.3.1"));
        assert!(report.notices[0].contains("Migrate to Vite 8."));
        // A maintained alias stays unsupported, as before.
        assert_eq!(
            report.issues,
            ["package.json: unsupported package source for pad"]
        );
    }

    #[test]
    fn deno_keeps_urls_scopes_and_registry_identity() {
        let mut deps = HashMap::new();
        let mut issues = Vec::new();
        parse_deno(
            r#"{ "imports": {
            "remote": "https://example.invalid/module.ts", // an actual comment
            "alias": "npm:@scope/pkg@1.2.3/subpath",
            "unsupported": "jsr:@scope/pkg@2",
        }}"#,
            "deno.jsonc",
            &mut deps,
            &mut issues,
        )
        .unwrap();
        assert_eq!(deps, HashMap::from([("@scope/pkg".into(), "1.2.3".into())]));
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("jsr:@scope/pkg@2"));
    }
}
