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
            return Some(PnpmLayout::Member(candidate.to_path_buf()));
        }
        if candidate.join(".git").exists() {
            return None;
        }
        current = candidate.parent();
    }
    None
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
        let mut requirements = HashMap::new();
        let mut report = super::ScanReport::default();
        let mut candidates = Vec::new();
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
                } else if modules_lock {
                    let installed = format!("node_modules/{name}/package.json");
                    read_lock(dir, &[&installed], &mut report.issues)
                        .await
                        .and_then(|doc| doc.get("version")?.as_str().map(str::to_owned))
                } else {
                    npm_lock
                        .as_ref()
                        .and_then(|doc| npm_locked_version(doc, &name))
                        .map(str::to_owned)
                };
                candidates.push(super::registry::Candidate {
                    name,
                    resolved,
                    declaration: crate::models::Declaration {
                        requirement,
                        manifest: filename.into(),
                        inherited: false,
                    },
                });
            }
            if filename != "package.json" {
                break;
            }
        }
        super::registry::check(
            &self.client,
            "https://registry.npmjs.org",
            Ecosystem::Npm,
            candidates,
            super::release_age::ReleaseAgePolicy::for_project(dir).as_ref(),
            &mut report,
        )
        .await;
        Ok(report)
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
            let start = if value.starts_with('@') {
                let Some(slash) = value.find('/') else {
                    issues.push(format!("Invalid package: {spec}"));
                    continue;
                };
                slash + 1
            } else {
                0
            };
            let end = value[start..].find('/').map_or(value.len(), |n| start + n);
            let at = value[start..end].find('@').map(|n| start + n);
            let name = &value[..at.unwrap_or(end)];
            let version = at.map_or("latest", |n| &value[n + 1..end]);
            deps.insert(name.to_string(), version.to_string());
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
