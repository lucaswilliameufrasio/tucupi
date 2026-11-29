use super::ScanReport;
use crate::models::{Dependency, Ecosystem};
use anyhow::{Context, Result};
use reqwest::Client;
use semver::Version;
use tokio::task::JoinSet;

const MAX_REQUESTS: usize = 8;

pub(super) struct Candidate {
    pub name: String,
    pub declaration: crate::models::Declaration,
    pub resolved: Option<String>,
}

async fn query(client: Client, url: reqwest::Url, ecosystem: Ecosystem) -> Result<String> {
    static CARGO_LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_REQUESTS);
    static NPM_LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_REQUESTS);
    let limit = if ecosystem == Ecosystem::Cargo {
        &CARGO_LIMIT
    } else {
        &NPM_LIMIT
    };
    let _permit = limit.acquire().await?;
    let body: serde_json::Value = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let key = if ecosystem == Ecosystem::Cargo {
        "/crate/max_version"
    } else {
        "/version"
    };
    let latest = body
        .pointer(key)
        .and_then(|v| v.as_str())
        .context("missing registry version")?;
    Version::parse(latest)?;
    Ok(latest.to_owned())
}

pub(super) async fn check(
    client: &Client,
    registry: &str,
    ecosystem: Ecosystem,
    requirements: Vec<Candidate>,
    report: &mut ScanReport,
) {
    let mut pending = requirements.into_iter();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < MAX_REQUESTS {
            let Some(candidate) = pending.next() else {
                break;
            };
            let mut url = reqwest::Url::parse(registry).expect("fixed registry URL");
            {
                let mut path = url.path_segments_mut().expect("HTTP registry");
                path.push(&candidate.name);
                if ecosystem == Ecosystem::Npm {
                    path.push("latest");
                }
            }
            let client = client.clone();
            tasks.spawn(async move {
                let result = query(client, url, ecosystem).await;
                (candidate, result)
            });
        }
        match tasks.join_next().await {
            None => break,
            Some(Err(e)) => report.issues.push(format!("{}: {e}", ecosystem.as_str())),
            Some(Ok((candidate, Err(e)))) => report.issues.push(format!(
                "{} ({}): {e:#}",
                candidate.name, candidate.declaration.manifest
            )),
            Some(Ok((candidate, Ok(latest)))) => {
                let raw = candidate.resolved.as_deref().unwrap_or_else(|| {
                    candidate
                        .declaration
                        .requirement
                        .trim_start_matches(['^', '~', '='])
                });
                if Version::parse(raw).is_ok_and(|v| Version::parse(&latest).is_ok_and(|l| l <= v))
                {
                    continue;
                }
                report.dependencies.push(Dependency {
                    name: candidate.name,
                    current_version: candidate.resolved.unwrap_or_else(|| "?".into()),
                    latest_version: latest,
                    ecosystem,
                    declaration: Some(candidate.declaration),
                    is_global: false,
                    origin: None,
                });
            }
        }
    }
}
