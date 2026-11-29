use crate::models::{Dependency, Ecosystem};
use anyhow::Result;
use serde_json::Value;
use std::path::Path;
use tokio::process::Command;

pub(crate) fn pip_command(dir: &Path) -> (String, Vec<String>) {
    let environment = dir.join(".venv");
    if environment.exists() {
        let python = environment.join(if cfg!(windows) {
            "Scripts/python.exe"
        } else {
            "bin/python"
        });
        return (
            python.to_string_lossy().into_owned(),
            vec!["-I".into(), "-m".into(), "pip".into()],
        );
    }
    (
        (if cfg!(windows) { "pip" } else { "pip3" }).into(),
        Vec::new(),
    )
}

pub struct PythonAdapter;

impl PythonAdapter {
    pub fn try_new() -> Result<Self> {
        Ok(Self)
    }

    pub async fn check_outdated(&self, dir: &Path) -> Result<super::ScanReport> {
        let has_pyproject = dir.join("pyproject.toml").exists();
        let has_requirements = dir.join("requirements.txt").exists();

        if !has_pyproject && !has_requirements {
            return Ok(super::ScanReport::default());
        }

        let (program, args) = pip_command(dir);
        let output = Command::new(program)
            .args(args)
            .args(["list", "--outdated", "--format=json"])
            .current_dir(dir)
            .output()
            .await?;
        anyhow::ensure!(output.status.success(), "pip list: {}", output.status);
        let parsed_json: Value = serde_json::from_slice(&output.stdout)?;
        let packages = parsed_json
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("unexpected pip list response"))?;
        let mut report = super::ScanReport::default();
        if !output.stderr.is_empty() {
            report
                .issues
                .push("pip list emitted diagnostics; index results may be incomplete".into());
        }
        for (index, package) in packages.iter().enumerate() {
            let (Some(name), Some(version), Some(latest)) = (
                package["name"].as_str(),
                package["version"].as_str(),
                package["latest_version"].as_str(),
            ) else {
                report
                    .issues
                    .push(format!("pip list: invalid package record {}", index + 1));
                continue;
            };
            if version != latest {
                report.dependencies.push(Dependency {
                    name: name.into(),
                    current_version: version.into(),
                    latest_version: latest.into(),
                    ecosystem: Ecosystem::Python,
                    declaration: None,
                    is_global: false,
                    origin: None,
                });
            }
        }
        Ok(report)
    }
}
