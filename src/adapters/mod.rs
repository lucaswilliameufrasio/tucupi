pub mod cargo;
pub mod dart;
pub mod elixir;
pub mod global;
pub mod go;
pub mod homebrew;
pub mod js_ts;
pub mod mise;
pub mod pacman;
pub mod php;
pub mod python;
mod registry;
pub mod release_age;
pub mod ruby;

use crate::models::Dependency;
use std::path::Path;

#[derive(Default, Debug, serde::Serialize)]
pub struct ScanReport {
    pub dependencies: Vec<Dependency>,
    pub issues: Vec<String>,
    /// Informational findings that do not make the scan incomplete, such as
    /// releases held back by pnpm's minimumReleaseAge.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
}

impl ScanReport {
    fn merge(&mut self, label: &str, result: anyhow::Result<Self>) {
        match result {
            Ok(part) => {
                self.dependencies.extend(part.dependencies);
                self.issues.extend(part.issues);
                self.notices.extend(part.notices);
            }
            Err(error) => self.issues.push(format!("{label}: {error:#}")),
        }
    }
}

impl From<Vec<Dependency>> for ScanReport {
    fn from(dependencies: Vec<Dependency>) -> Self {
        Self {
            dependencies,
            issues: Vec::new(),
            notices: Vec::new(),
        }
    }
}

pub async fn check_all_outdated(dir: &Path) -> ScanReport {
    let results = tokio::join!(
        async { cargo::CargoAdapter::try_new()?.check_outdated(dir).await },
        async { js_ts::JsTsAdapter::try_new()?.check_outdated(dir).await },
        async { python::PythonAdapter::try_new()?.check_outdated(dir).await },
        async {
            go::GoAdapter::try_new()?
                .check_outdated(dir)
                .await
                .map(ScanReport::from)
        },
        async {
            dart::DartAdapter::try_new()?
                .check_outdated(dir)
                .await
                .map(ScanReport::from)
        },
        async {
            elixir::ElixirAdapter::try_new()?
                .check_outdated(dir)
                .await
                .map(ScanReport::from)
        },
        async {
            php::PhpAdapter::try_new()?
                .check_outdated(dir)
                .await
                .map(ScanReport::from)
        },
        async {
            ruby::RubyAdapter::try_new()?
                .check_outdated(dir)
                .await
                .map(ScanReport::from)
        },
    );
    let mut report = ScanReport::default();
    report.merge("Cargo", results.0);
    report.merge("JS", results.1);
    report.merge("Python", results.2);
    report.merge("Go", results.3);
    report.merge("Dart", results.4);
    report.merge("Elixir", results.5);
    report.merge("PHP", results.6);
    report.merge("Ruby", results.7);
    report
        .dependencies
        .sort_by(|a, b| (a.ecosystem.as_str(), &a.name).cmp(&(b.ecosystem.as_str(), &b.name)));
    report.issues.sort();
    report
}

pub async fn check_global_outdated() -> Vec<Dependency> {
    let global = global::GlobalAdapter::try_new();
    let pacman = pacman::PacmanAdapter::try_new();
    let mise = mise::MiseAdapter::try_new();
    let homebrew = homebrew::HomebrewAdapter::try_new();

    let (global_res, pacman_res, mise_res, homebrew_res) = tokio::join!(
        async {
            match global {
                Ok(ref adapter) => adapter.check_outdated().await.unwrap_or_default(),
                Err(_) => Vec::new(),
            }
        },
        async {
            match pacman {
                Ok(ref adapter) => adapter
                    .check_outdated(&std::path::PathBuf::from("/"))
                    .await
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            }
        },
        async {
            match mise {
                Ok(ref adapter) => adapter
                    .check_outdated(&std::path::PathBuf::from("/"))
                    .await
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            }
        },
        async {
            match homebrew {
                Ok(ref adapter) => adapter
                    .check_outdated(&std::path::PathBuf::from("/"))
                    .await
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            }
        }
    );

    let mut all_deps = Vec::new();
    all_deps.extend(global_res);
    all_deps.extend(pacman_res);
    all_deps.extend(mise_res);
    all_deps.extend(homebrew_res);
    all_deps
}
