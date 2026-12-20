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

pub(super) const MAX_REQUESTS: usize = 8;
/// Full npm packuments can be tens of megabytes (vite's is ~40 MB).
pub(super) const PACKUMENT_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct Candidate {
    pub name: String,
    pub declaration: crate::models::Declaration,
    pub resolved: Option<String>,
    /// The declaration is an alias to another, deprecated package
    /// (`"vite": "npm:rolldown-vite@7"`), and `resolved` names that package
    /// (`rolldown-vite@7.3.1`). Installing `name` replaces the alias, so it is
    /// offered whatever version the alias resolved to.
    pub replaces_alias: bool,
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
    // The HEAD request is only a shortcut: a registry that rejects HEAD, rate
    // limits it or times out falls through to the packument.
    let modified = match client.head(url.clone()).send().await {
        Ok(head) if head.status().is_success() => head
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date),
        _ => None,
    };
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

/// The lowest version an npm requirement admits (`^1.2.0`, `>=1 <2`,
/// `1.x`, `1.0.0 - 2.0.0`, alternatives joined by `||`), or `None` when some
/// alternative has no lower bound.
fn requirement_floor(requirement: &str) -> Option<Version> {
    let bound = |token: &str| {
        let token = token.trim_start_matches(['>', '=', '^', '~', 'v']);
        let mut parts: Vec<&str> = token
            .split('.')
            .map(|p| if matches!(p, "x" | "X" | "*") { "0" } else { p })
            .collect();
        if parts.first().is_none_or(|p| p.is_empty()) {
            return None;
        }
        parts.resize(3.max(parts.len()), "0");
        Version::parse(&parts.join(".")).ok()
    };
    requirement
        .split("||")
        .map(|alternative| {
            let alternative = alternative.split(" - ").next().unwrap_or(alternative);
            // `>= 1.0.0` is one comparator: glue a bare operator to its version.
            let mut tokens: Vec<String> = Vec::new();
            let mut operator = String::new();
            for token in alternative.split_whitespace() {
                if token
                    .chars()
                    .all(|c| matches!(c, '<' | '>' | '=' | '^' | '~'))
                {
                    operator.push_str(token);
                } else {
                    tokens.push(std::mem::take(&mut operator) + token);
                }
            }
            tokens
                .iter()
                .filter(|token| {
                    !token.starts_with('<') && !matches!(token.as_str(), "*" | "x" | "X")
                })
                .filter_map(|token| bound(token))
                .max()
        })
        .collect::<Option<Vec<Version>>>()?
        .into_iter()
        .min()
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
                    if !candidate.replaces_alias
                        && Version::parse(&raw)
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
                        // Without a resolved version the declared minimum is
                        // the floor: never offer something below it. Replacing
                        // an alias switches packages, so neither applies.
                        candidate
                            .resolved
                            .clone()
                            .or_else(|| {
                                requirement_floor(&candidate.declaration.requirement)
                                    .map(|v| v.to_string())
                            })
                            .filter(|_| !candidate.replaces_alias)
                            .as_deref(),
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
    use crate::adapters::release_age::PolicyInputs;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn requirement_floor_reads_npm_ranges() {
        let floor = |r: &str| requirement_floor(r).map(|v| v.to_string());
        assert_eq!(floor("^8.4.0").as_deref(), Some("8.4.0"));
        assert_eq!(floor(">=1.0.0").as_deref(), Some("1.0.0"));
        assert_eq!(floor(">=1.0.0 <2.0.0").as_deref(), Some("1.0.0"));
        assert_eq!(floor("1.x").as_deref(), Some("1.0.0"));
        assert_eq!(floor("~2.3").as_deref(), Some("2.3.0"));
        assert_eq!(floor("1.2.0 - 2.0.0").as_deref(), Some("1.2.0"));
        assert_eq!(floor("^2.0.0 || ^1.4.0").as_deref(), Some("1.4.0"));
        assert_eq!(floor(">= 1.0.0 < 2.0.0").as_deref(), Some("1.0.0"));
        assert_eq!(floor("< 2.0.0"), None);
        assert_eq!(floor("*"), None);
        assert_eq!(floor("<2.0.0"), None);
        assert_eq!(floor("latest"), None);
    }

    #[tokio::test]
    async fn release_age_choice_survives_a_registry_that_rejects_head() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let now = OffsetDateTime::now_utc();
        let at = |days: i64| {
            (now - time::Duration::days(days))
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        };
        let packument = format!(
            r#"{{"versions":{{"1.0.0":{{}},"1.1.0":{{}},"2.0.0":{{}}}},"time":{{"1.0.0":"{}","1.1.0":"{}","2.0.0":"{}"}}}}"#,
            at(30),
            at(20),
            at(0)
        );
        let server = tokio::spawn(async move {
            let mut methods = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&chunk[..n]);
                }
                let method = String::from_utf8_lossy(&request)
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .to_string();
                let (status, body) = if method == "HEAD" {
                    ("405 Method Not Allowed", String::new())
                } else {
                    ("200 OK", packument.clone())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                methods.push(method);
            }
            methods
        });
        let client = Client::builder().no_proxy().build().unwrap();
        let policy = ReleaseAgePolicy::resolve(PolicyInputs {
            project_yaml: Some("minimumReleaseAge: 1440\n".into()),
            ..Default::default()
        })
        .unwrap();
        let (choice, _) = release_age_choice(
            &client,
            &format!("http://{addr}/"),
            "pkg",
            Some("1.0.0"),
            "2.0.0",
            &policy,
        )
        .await
        .unwrap();
        assert_eq!(choice, Choice::Older("1.1.0".into()));
        assert_eq!(server.await.unwrap(), ["HEAD", "GET"]);
    }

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
