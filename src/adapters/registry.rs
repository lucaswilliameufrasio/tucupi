use super::release_age::{choose, Choice, ReleaseAgePolicy};
use super::ScanReport;
use crate::i18n::tf;
use crate::models::{Dependency, Ecosystem};
use anyhow::{Context, Result};
use reqwest::Client;
use semver::Version;
use std::collections::HashMap;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::task::JoinSet;

const MAX_REQUESTS: usize = 8;
/// Full npm packuments can be tens of megabytes (vite's is ~40 MB).
const PACKUMENT_TIMEOUT: Duration = Duration::from_secs(60);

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

fn package_url(registry: &str, name: &str) -> reqwest::Url {
    let mut url = reqwest::Url::parse(registry).expect("fixed registry URL");
    url.path_segments_mut().expect("HTTP registry").push(name);
    url
}

/// Applies the release-age policy to an outdated npm dependency. A HEAD request
/// first: the packument's Last-Modified is never earlier than its newest
/// release, so an old enough date settles it without downloading the packument.
async fn release_age_choice(
    client: &Client,
    registry: &str,
    name: &str,
    current: Option<&str>,
    latest: &str,
    policy: &ReleaseAgePolicy,
) -> Result<(Choice, Option<OffsetDateTime>)> {
    if policy.excluded(name, Some(latest)) {
        return Ok((Choice::Latest, None));
    }
    let cutoff = policy.cutoff(OffsetDateTime::now_utc());
    let url = package_url(registry, name);
    let head = client.head(url.clone()).send().await?.error_for_status()?;
    let modified = head
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date);
    if modified.is_some_and(|m| m <= cutoff) {
        return Ok((Choice::Latest, None));
    }
    let body: serde_json::Value = client
        .get(url)
        .timeout(PACKUMENT_TIMEOUT)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let published: HashMap<String, OffsetDateTime> = body
        .get("time")
        .and_then(|t| t.as_object())
        .map(|times| {
            times
                .iter()
                .filter_map(|(version, at)| {
                    let at = OffsetDateTime::parse(
                        at.as_str()?,
                        &time::format_description::well_known::Rfc3339,
                    )
                    .ok()?;
                    Some((version.clone(), at))
                })
                .collect()
        })
        .unwrap_or_default();
    let versions: Vec<String> = body
        .get("versions")
        .and_then(|v| v.as_object())
        .map(|v| v.keys().cloned().collect())
        .unwrap_or_default();
    let latest_published = published.get(latest).copied();
    Ok((
        choose(policy, name, current, latest, &published, &versions, cutoff),
        latest_published,
    ))
}

fn parse_http_date(value: &str) -> Option<OffsetDateTime> {
    let normalized = value.trim().replace(" GMT", " +0000");
    OffsetDateTime::parse(&normalized, &time::format_description::well_known::Rfc2822).ok()
}

enum Outcome {
    UpToDate,
    /// Version to offer, with a notice when it is not the latest.
    Offer(String, Option<String>),
    HeldBack(String),
}

pub(super) async fn check(
    client: &Client,
    registry: &str,
    ecosystem: Ecosystem,
    requirements: Vec<Candidate>,
    policy: Option<&ReleaseAgePolicy>,
    report: &mut ScanReport,
) {
    let mut pending = requirements.into_iter();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < MAX_REQUESTS {
            let Some(candidate) = pending.next() else {
                break;
            };
            let mut url = package_url(registry, &candidate.name);
            if ecosystem == Ecosystem::Npm {
                url.path_segments_mut()
                    .expect("HTTP registry")
                    .push("latest");
            }
            let client = client.clone();
            let registry = registry.to_owned();
            let policy = policy.cloned();
            tasks.spawn(async move {
                let result = async {
                    let latest = query(client.clone(), url, ecosystem).await?;
                    let raw = candidate.resolved.clone().unwrap_or_else(|| {
                        candidate
                            .declaration
                            .requirement
                            .trim_start_matches(['^', '~', '='])
                            .to_owned()
                    });
                    if Version::parse(&raw)
                        .is_ok_and(|v| Version::parse(&latest).is_ok_and(|l| l <= v))
                    {
                        return Ok(Outcome::UpToDate);
                    }
                    let Some(policy) = policy else {
                        return Ok(Outcome::Offer(latest, None));
                    };
                    let (choice, published) = release_age_choice(
                        &client,
                        &registry,
                        &candidate.name,
                        candidate.resolved.as_deref(),
                        &latest,
                        &policy,
                    )
                    .await
                    .with_context(|| format!("release age of {latest}"))?;
                    let since = published
                        .map(|p| {
                            let minutes = (OffsetDateTime::now_utc() - p).whole_minutes().max(0);
                            format!("{}h{:02}", minutes / 60, minutes % 60)
                        })
                        .unwrap_or_else(|| "?".into());
                    let minutes = policy.minutes.to_string();
                    Ok::<_, anyhow::Error>(match choice {
                        Choice::Latest => Outcome::Offer(latest, None),
                        Choice::Older(version) => {
                            let note = tf(
                                "release_age_older",
                                &[&candidate.name, &latest, &since, &minutes, &version],
                            );
                            Outcome::Offer(version, Some(note))
                        }
                        Choice::HeldBack => Outcome::HeldBack(tf(
                            "release_age_held",
                            &[&candidate.name, &latest, &since, &minutes],
                        )),
                    })
                }
                .await;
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
            Some(Ok((_, Ok(Outcome::UpToDate)))) => {}
            Some(Ok((_, Ok(Outcome::HeldBack(note))))) => report.notices.push(note),
            Some(Ok((candidate, Ok(Outcome::Offer(version, note))))) => {
                report.notices.extend(note);
                report.dependencies.push(Dependency {
                    name: candidate.name,
                    current_version: candidate.resolved.unwrap_or_else(|| "?".into()),
                    latest_version: version,
                    ecosystem,
                    declaration: Some(candidate.declaration),
                    is_global: false,
                    origin: None,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates_parse_as_utc() {
        assert_eq!(
            parse_http_date("Tue, 15 Dec 2026 11:32:46 GMT"),
            Some(
                OffsetDateTime::parse(
                    "2026-12-15T11:32:46Z",
                    &time::format_description::well_known::Rfc3339
                )
                .unwrap()
            )
        );
        assert_eq!(parse_http_date("not a date"), None);
    }
}
