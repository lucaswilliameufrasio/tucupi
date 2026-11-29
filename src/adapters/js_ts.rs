use crate::models::Ecosystem;
use anyhow::Result;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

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
            .any(|f| dir.join(f).is_file());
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
