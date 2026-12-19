use crate::{
    adapters,
    config::Config,
    models::FreshnessInfo,
    secrets,
    security::{AuditFailure, SecurityChecker},
};
use serde_json::json;
use std::path::Path;

/// Read-only local update and security-policy check. Incomplete evidence takes
/// precedence in the exit status; known policy blocks are retained in JSON.
pub async fn run(dir: &Path) -> (u8, serde_json::Value) {
    let config = match Config::load_from_dir(dir).await {
        Ok(config) => config,
        Err(error) => {
            return (
                3,
                json!({"status":"incomplete","issues":[error.to_string()],"dependencies":[],"blocked":[],"findings":[]}),
            )
        }
    };
    let mut scan = adapters::check_all_outdated(dir).await;
    let checker = SecurityChecker::new_with_config(
        config.osv_timeout_secs(),
        secrets::environment_fallback(),
    );
    let mut findings = Vec::new();
    let mut blocked = Vec::new();
    for dep in &scan.dependencies {
        if config.block_too_fresh() {
            match checker
                .check_freshness(
                    &dep.name,
                    &dep.latest_version,
                    dep.ecosystem,
                    config.very_recent_days(),
                    config.freshness_threshold_days(),
                )
                .await
            {
                FreshnessInfo::VeryRecent(_) => {
                    blocked.push(json!({"dependency":dep,"reason":"too_fresh"}))
                }
                FreshnessInfo::Unavailable => scan
                    .issues
                    .push(format!("{}: release age unavailable", dep.name)),
                _ => {}
            }
        }
        if config.is_package_ignored(&dep.name) {
            continue;
        }
        let vulnerabilities = match checker
            .check_vulnerability(&dep.name, &dep.latest_version, dep.ecosystem)
            .await
        {
            Ok(vulns) => vulns,
            Err(error) => {
                let failure = AuditFailure::from(error);
                scan.issues
                    .push(format!("{}: {}", dep.name, failure.message));
                failure.findings
            }
        };
        for vuln in vulnerabilities {
            if config.is_vulnerability_ignored(&vuln.id) {
                continue;
            }
            if config.block_vulnerable() {
                blocked.push(json!({"dependency":dep,"reason":vuln.id}));
            }
            findings.push(json!({"dependency":dep,"vulnerability":vuln}));
        }
    }
    let transitive = crate::transitive::scan(dir, &config).await;
    scan.issues.extend(transitive.issues.iter().cloned());
    let (code, status) = if !scan.issues.is_empty() {
        (3, "incomplete")
    } else if !blocked.is_empty() {
        (2, "blocked")
    } else {
        (0, "ok")
    };
    (
        code,
        json!({"status":status,"dependencies":scan.dependencies,"issues":scan.issues,"notices":scan.notices,"findings":findings,"blocked":blocked,"transitive":{"checked":transitive.checked,"findings":transitive.findings}}),
    )
}
