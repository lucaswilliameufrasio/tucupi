use crate::models::Ecosystem;
use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

#[derive(Deserialize, Debug)]
struct CargoToml {
    workspace: Option<toml::Table>,
    #[serde(default)]
    dependencies: HashMap<String, toml::Value>,
    #[serde(rename = "dev-dependencies", default)]
    dev_dependencies: HashMap<String, toml::Value>,
    #[serde(rename = "build-dependencies", default)]
    build_dependencies: HashMap<String, toml::Value>,
}

pub struct CargoAdapter {
    client: Client,
}

impl CargoAdapter {
    pub fn try_new() -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(3))
            .user_agent("tucupi/0.1.0 (contact@example.com)")
            .build()?;
        Ok(Self { client })
    }

    pub async fn check_outdated(&self, dir: &Path) -> Result<super::ScanReport> {
        self.check_outdated_from_registry(dir, "https://crates.io/api/v1/crates")
            .await
    }

    async fn check_outdated_from_registry(
        &self,
        dir: &Path,
        registry: &str,
    ) -> Result<super::ScanReport> {
        let cargo_toml_path = dir.join("Cargo.toml");
        if !cargo_toml_path.exists() {
            return Ok(super::ScanReport::default());
        }

        let content = tokio::fs::read_to_string(&cargo_toml_path)
            .await
            .context("Failed to read Cargo.toml")?;

        let parsed: CargoToml = toml::from_str(&content).context("Failed to parse Cargo.toml")?;

        let mut deps_to_check = HashMap::new();

        let mut extract = |map: HashMap<String, toml::Value>| {
            for (name, val) in map {
                if let Some(ver_str) = val.as_str() {
                    deps_to_check.insert(name, ver_str.to_string());
                } else if let Some(table) = val.as_table() {
                    if let Some(ver_val) = table.get("version") {
                        if let Some(ver_str) = ver_val.as_str() {
                            deps_to_check.insert(name, ver_str.to_string());
                        }
                    }
                }
            }
        };

        extract(parsed.dependencies);
        extract(parsed.dev_dependencies);
        extract(parsed.build_dependencies);

        let mut report = super::ScanReport::default();
        let lockpath = dir.join("Cargo.lock");
        let lock = match tokio::fs::read_to_string(lockpath).await {
            Ok(content) => match content.parse::<toml::Table>() {
                Ok(table) => Some(table),
                Err(_) => {
                    report.issues.push("Cargo.lock: invalid TOML".into());
                    None
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                report.issues.push(format!("Cargo.lock: {error}"));
                None
            }
        };
        let candidates = if parsed.workspace.is_some() {
            workspace_candidates(dir, lock.as_ref()).await?
        } else {
            deps_to_check
                .into_iter()
                .map(|(name, requirement)| {
                    let resolved = locked_version(lock.as_ref(), &name, &requirement);
                    super::registry::Candidate {
                        name,
                        resolved,
                        declaration: crate::models::Declaration {
                            manifest: "Cargo.toml".into(),
                            inherited: false,
                            requirement,
                        },
                        replaces_alias: false,
                    }
                })
                .collect()
        };
        super::registry::check(
            &self.client,
            registry,
            Ecosystem::Cargo,
            candidates,
            None,
            &mut report,
        )
        .await;
        Ok(report)
    }
}

async fn workspace_candidates(
    dir: &Path,
    lock: Option<&toml::Table>,
) -> Result<Vec<super::registry::Candidate>> {
    #[derive(Deserialize)]
    struct Metadata {
        packages: Vec<Member>,
    }
    #[derive(Deserialize)]
    struct Member {
        manifest_path: std::path::PathBuf,
        dependencies: Vec<Declared>,
    }
    #[derive(Deserialize)]
    struct Declared {
        name: String,
        rename: Option<String>,
        kind: Option<String>,
        target: Option<String>,
        req: String,
        source: Option<String>,
        registry: Option<String>,
    }
    // Cargo expands member globs, exclusions and inherited requirements
    // without resolving or fetching the dependency graph.
    let output = tokio::process::Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(dir)
        .output()
        .await?;
    anyhow::ensure!(output.status.success(), "cargo metadata: {}", output.status);
    let metadata: Metadata = serde_json::from_slice(&output.stdout)?;
    let root = dir.canonicalize()?;
    let mut candidates = Vec::new();
    for member in metadata.packages {
        let contents = tokio::fs::read_to_string(&member.manifest_path)
            .await?
            .parse::<toml::Table>()?;
        let manifest = member
            .manifest_path
            .canonicalize()?
            .strip_prefix(&root)?
            .display()
            .to_string();
        for dep in member.dependencies {
            if dep.registry.is_some()
                || dep.source.as_deref()
                    != Some("registry+https://github.com/rust-lang/crates.io-index")
            {
                continue;
            }
            let section = match dep.kind.as_deref() {
                Some("build") => "build-dependencies",
                Some("dev") => "dev-dependencies",
                _ => "dependencies",
            };
            let table = match &dep.target {
                Some(target) => contents
                    .get("target")
                    .and_then(|t| t.get(target))
                    .and_then(|t| t.get(section)),
                None => contents.get(section),
            };
            let inherited = table
                .and_then(|t| t.get(dep.rename.as_ref().unwrap_or(&dep.name)))
                .and_then(|d| d.get("workspace"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            candidates.push(super::registry::Candidate {
                resolved: locked_version(lock, &dep.name, &dep.req),
                name: dep.name,
                declaration: crate::models::Declaration {
                    manifest: manifest.clone(),
                    requirement: dep.req,
                    inherited,
                },
                replaces_alias: false,
            });
        }
    }
    Ok(candidates)
}

fn locked_version(lock: Option<&toml::Table>, name: &str, requirement: &str) -> Option<String> {
    let req = semver::VersionReq::parse(requirement).ok()?;
    let mut matches = lock?
        .get("package")?
        .as_array()?
        .iter()
        .filter(|p| {
            p.get("name").and_then(|n| n.as_str()) == Some(name)
                && p.get("source")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| s == "registry+https://github.com/rust-lang/crates.io-index")
        })
        .filter_map(|p| p.get("version")?.as_str())
        .filter(|v| semver::Version::parse(v).is_ok_and(|v| req.matches(&v)));
    let version = matches.next()?;
    matches.next().is_none().then(|| version.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn virtual_workspace_resolves_inherited_requirement_and_member_path() {
        let root = tempfile::tempdir().unwrap();
        let member = root.path().join("members/app");
        std::fs::create_dir_all(member.join("src")).unwrap();
        std::fs::write(member.join("src/lib.rs"), "").unwrap();
        std::fs::write(root.path().join("Cargo.toml"), "[workspace]\nmembers=['members/*']\nresolver='2'\n[workspace.dependencies]\nserde='1.2'\n").unwrap();
        std::fs::write(member.join("Cargo.toml"), "[package]\nname='member'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nserde.workspace=true\n").unwrap();
        let lock:toml::Table="[[package]]\nname='serde'\nversion='1.9.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n".parse().unwrap();
        let results = workspace_candidates(root.path(), Some(&lock))
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].resolved.as_deref(), Some("1.9.0"));
        assert_eq!(results[0].name, "serde");
        assert!(results[0].declaration.inherited);
        assert_eq!(
            Path::new(&results[0].declaration.manifest),
            Path::new("members/app/Cargo.toml")
        );
        assert!(!root.path().join("Cargo.lock").exists());
    }

    #[tokio::test]
    async fn test_cargo_adapter_outdated() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("Cargo.toml"),
            r#"
[dependencies]
outdated = "^1.0.0"
current = "2.0.0"
missing = "1.0.0"
[dev-dependencies]
dev = { version = "~1.0.0" }
[build-dependencies]
build = "=1.0.0"
"#,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut seen = std::collections::HashSet::new();
            for _ in 0..5 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&chunk[..n]);
                    assert!(request.len() <= 8192);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = std::str::from_utf8(&request).unwrap();
                let target = request
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap();
                assert!(seen.insert(target.to_string()));
                let (status, body) = match target {
                    "/api/v1/crates/outdated" => ("200 OK", r#"{"crate":{"max_version":"1.2.0"}}"#),
                    "/api/v1/crates/current" => ("200 OK", r#"{"crate":{"max_version":"2.0.0"}}"#),
                    "/api/v1/crates/dev" => ("200 OK", r#"{"crate":{"max_version":"1.3.0"}}"#),
                    "/api/v1/crates/build" => ("200 OK", r#"{"crate":{"max_version":"1.1.0"}}"#),
                    "/api/v1/crates/missing" => ("404 Not Found", "{}"),
                    _ => panic!("unexpected synthetic request"),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            seen
        });
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let adapter = CargoAdapter { client };
        let outdated = adapter
            .check_outdated_from_registry(project.path(), &format!("http://{addr}/api/v1/crates"))
            .await
            .unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 5);
        assert_eq!(outdated.issues.len(), 1);
        assert!(outdated.issues[0].contains("missing"));
        let actual: std::collections::HashSet<_> = outdated
            .dependencies
            .iter()
            .map(|dep| {
                (
                    dep.name.as_str(),
                    dep.declaration.as_ref().unwrap().requirement.as_str(),
                    dep.latest_version.as_str(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            std::collections::HashSet::from([
                ("outdated", "^1.0.0", "1.2.0"),
                ("dev", "~1.0.0", "1.3.0"),
                ("build", "=1.0.0", "1.1.0")
            ])
        );
    }
}
