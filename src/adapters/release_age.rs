//! pnpm `minimumReleaseAge` support.
//!
//! Upgrading with an explicit `pnpm add name@<latest>` makes pnpm accept a
//! release younger than its minimum release age: with the built-in (non-strict)
//! default it silently records the version in `minimumReleaseAgeExclude`. To
//! keep the project's supply-chain policy, the npm scan resolves the policy pnpm
//! would apply and offers the newest release that already satisfies it.
//!
//! Sources, highest precedence first: environment, the project's
//! `pnpm-workspace.yaml` (at the workspace root), the global `config.yaml`, then
//! pnpm's default for the version the project pins (1440 minutes since pnpm 11,
//! off before). An unknown pnpm version is treated as current.

use super::js_ts::{pnpm_layout, PnpmLayout};
use semver::Version;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

pub const DEFAULT_MINUTES: i64 = 1440;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Environment,
    Project,
    Global,
    Default,
}

#[derive(Debug, Clone)]
pub struct ReleaseAgePolicy {
    pub minutes: i64,
    pub source: Source,
    excludes: Vec<String>,
    /// pnpm's `referenceTime`, when configured.
    reference_time: Option<OffsetDateTime>,
}

/// Raw configuration found for one project, kept separate from the file system
/// so the precedence rules can be tested.
#[derive(Debug, Default)]
pub struct PolicyInputs {
    pub env_minutes: Option<String>,
    pub env_reference_time: Option<String>,
    pub project_yaml: Option<String>,
    pub global_yaml: Option<String>,
    /// `.npmrc` `minimum-release-age`, read by pnpm 10 only.
    pub npmrc_minutes: Option<String>,
    pub pnpm_version: Option<Version>,
}

impl ReleaseAgePolicy {
    /// Policy for a pnpm project in `dir`, or `None` when `dir` is not managed
    /// by pnpm or the policy is off.
    pub fn for_project(dir: &Path) -> Option<Self> {
        let root = match pnpm_layout(dir) {
            Some(PnpmLayout::Member(root)) => root,
            Some(PnpmLayout::Root) => dir.to_path_buf(),
            None if dir.join("pnpm-lock.yaml").is_file() => dir.to_path_buf(),
            None => return None,
        };
        let read = |path: PathBuf| std::fs::read_to_string(path).ok();
        let env = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
        let inputs = PolicyInputs {
            env_minutes: env("PNPM_CONFIG_MINIMUM_RELEASE_AGE")
                .or_else(|| env("pnpm_config_minimum_release_age"))
                .or_else(|| env("npm_config_minimum_release_age")),
            env_reference_time: env("PNPM_CONFIG_REFERENCE_TIME"),
            project_yaml: read(root.join("pnpm-workspace.yaml")),
            global_yaml: global_config_path().and_then(read),
            npmrc_minutes: read(root.join(".npmrc")).and_then(|c| npmrc_value(&c)),
            pnpm_version: pinned_pnpm_version(dir).or_else(|| pinned_pnpm_version(&root)),
        };
        Self::resolve(inputs)
    }

    pub fn resolve(inputs: PolicyInputs) -> Option<Self> {
        if inputs
            .pnpm_version
            .as_ref()
            .is_some_and(|v| *v < Version::new(10, 16, 0))
        {
            return None;
        }
        let modern = inputs.pnpm_version.as_ref().is_none_or(|v| v.major >= 11);
        let project = inputs.project_yaml.as_deref().map(parse_top_level);
        let global = inputs.global_yaml.as_deref().map(parse_top_level);
        let scalar =
            |doc: &Option<HashMap<String, Yaml>>, key: &str| match doc.as_ref()?.get(key)? {
                Yaml::Scalar(value) => Some(value.clone()),
                Yaml::List(_) => None,
            };
        // An explicit value that cannot be read keeps the default rather than
        // silently turning the policy off.
        let parse = |value: String| value.trim().parse::<i64>().ok();
        let (minutes, source) = if let Some(v) = inputs.env_minutes.and_then(parse) {
            (v, Source::Environment)
        } else if let Some(v) = scalar(&project, "minimumReleaseAge").and_then(parse) {
            (v, Source::Project)
        } else if let Some(v) = (!modern)
            .then_some(inputs.npmrc_minutes)
            .flatten()
            .and_then(parse)
        {
            (v, Source::Project)
        } else if let Some(v) = scalar(&global, "minimumReleaseAge").and_then(parse) {
            (v, Source::Global)
        } else if modern {
            (DEFAULT_MINUTES, Source::Default)
        } else {
            return None;
        };
        if minutes <= 0 {
            return None;
        }
        let mut excludes = Vec::new();
        for doc in [&project, &global].into_iter().flatten() {
            if let Some(Yaml::List(items)) = doc.get("minimumReleaseAgeExclude") {
                excludes.extend(items.iter().cloned());
            }
        }
        let reference_time = inputs
            .env_reference_time
            .or_else(|| scalar(&project, "referenceTime"))
            .and_then(|v| {
                OffsetDateTime::parse(v.trim(), &time::format_description::well_known::Rfc3339).ok()
            });
        Some(Self {
            minutes,
            source,
            excludes,
            reference_time,
        })
    }

    /// Releases published after this instant are too young.
    pub fn cutoff(&self, now: OffsetDateTime) -> OffsetDateTime {
        self.reference_time.unwrap_or(now) - time::Duration::minutes(self.minutes)
    }

    /// Whether `minimumReleaseAgeExclude` exempts `name` (at `version`, when
    /// given). Negated patterns (`!name`) win over positive entries.
    pub fn excluded(&self, name: &str, version: Option<&str>) -> bool {
        let mut hit = false;
        for entry in &self.excludes {
            if let Some(negated) = entry.strip_prefix('!') {
                if glob(negated, name) {
                    return false;
                }
                continue;
            }
            let (pattern, versions) = split_versioned(entry);
            if !glob(pattern, name) {
                continue;
            }
            match versions {
                None => hit = true,
                Some(list) => {
                    let wanted = version.map(|v| v.split('+').next().unwrap_or(v));
                    if wanted.is_some_and(|w| {
                        list.split("||")
                            .any(|v| v.trim().split('+').next() == Some(w))
                    }) {
                        hit = true;
                    }
                }
            }
        }
        hit
    }
}

/// What to offer for a dependency under the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// The latest release is old enough (or exempt).
    Latest,
    /// The latest is too young; this older release is the newest that is not.
    Older(String),
    /// No release newer than the current one is old enough yet.
    HeldBack,
}

/// Picks the newest release at most `latest`, newer than `current`, that was
/// published before `cutoff` or is exempt. `published` maps versions to their
/// publish time; versions without one are skipped unless the registry dated
/// none at all (pnpm's `minimumReleaseAgeIgnoreMissingTime` default).
pub fn choose(
    policy: &ReleaseAgePolicy,
    name: &str,
    current: Option<&str>,
    latest: &str,
    published: &HashMap<String, OffsetDateTime>,
    versions: &[String],
    cutoff: OffsetDateTime,
) -> Choice {
    let Ok(latest_v) = Version::parse(latest) else {
        return Choice::Latest;
    };
    let mature = |v: &str| {
        policy.excluded(name, Some(v))
            || published.is_empty()
            || published.get(v).is_some_and(|t| *t <= cutoff)
    };
    if mature(latest) {
        return Choice::Latest;
    }
    let floor = current.and_then(|c| Version::parse(c).ok());
    let best = versions
        .iter()
        .filter_map(|v| Version::parse(v).ok().map(|parsed| (parsed, v)))
        .filter(|(v, _)| v.pre.is_empty() || !latest_v.pre.is_empty())
        .filter(|(v, _)| *v < latest_v && floor.as_ref().is_none_or(|f| v > f))
        .filter(|(_, raw)| mature(raw))
        .max_by(|a, b| a.0.cmp(&b.0));
    match best {
        Some((_, raw)) => Choice::Older(raw.clone()),
        None => Choice::HeldBack,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Yaml {
    Scalar(String),
    List(Vec<String>),
}

/// Reads the top-level scalars and string lists of a YAML mapping, which is all
/// the release-age settings need. Nested mappings are ignored.
fn parse_top_level(content: &str) -> HashMap<String, Yaml> {
    let mut out = HashMap::new();
    let mut open_list: Option<(String, Vec<String>)> = None;
    for raw in content.lines() {
        let line = strip_comment(raw);
        if line.trim().is_empty() {
            continue;
        }
        let indented = line.starts_with([' ', '\t']);
        if indented {
            if let Some((_, items)) = open_list.as_mut() {
                if let Some(item) = line.trim().strip_prefix('-') {
                    items.push(unquote(item.trim()));
                }
            }
            continue;
        }
        if let Some((key, items)) = open_list.take() {
            out.insert(key, Yaml::List(items));
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = unquote(key.trim());
        let value = value.trim();
        if value.is_empty() {
            open_list = Some((key, Vec::new()));
        } else if let Some(flow) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            let items = flow
                .split(',')
                .map(|i| unquote(i.trim()))
                .filter(|i| !i.is_empty())
                .collect();
            out.insert(key, Yaml::List(items));
        } else {
            out.insert(key, Yaml::Scalar(unquote(value)));
        }
    }
    if let Some((key, items)) = open_list {
        out.insert(key, Yaml::List(items));
    }
    out
}

fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '#') if i == 0 || line[..i].ends_with([' ', '\t']) => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(value: &str) -> String {
    let v = value.trim();
    for q in ['\'', '"'] {
        if v.len() >= 2 && v.starts_with(q) && v.ends_with(q) {
            return v[1..v.len() - 1].to_string();
        }
    }
    v.to_string()
}

fn npmrc_value(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "minimum-release-age").then(|| value.trim().to_string())
    })
}

/// `name@1.0.0 || 2.0.0` → (`name`, Some(versions)); the first character is
/// skipped so a scope's leading `@` is not taken as the separator.
fn split_versioned(entry: &str) -> (&str, Option<&str>) {
    match entry.get(1..).and_then(|rest| rest.find('@')) {
        Some(at) => (&entry[..at + 1], Some(&entry[at + 2..])),
        None => (entry, None),
    }
}

/// `*` matches any run of characters and `?` one character.
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

pub(crate) fn pinned_pnpm_version(dir: &Path) -> Option<Version> {
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("package.json")).ok()?).ok()?;
    let spec = manifest
        .get("packageManager")
        .and_then(|v| v.as_str())
        .and_then(|v| v.strip_prefix("pnpm@"))
        .map(str::to_owned)
        .or_else(|| {
            let pm = manifest.pointer("/devEngines/packageManager")?;
            (pm.get("name")?.as_str()? == "pnpm")
                .then(|| pm.get("version")?.as_str().map(str::to_owned))
                .flatten()
        })?;
    let spec = spec
        .split('+')
        .next()?
        .trim_start_matches(['^', '~', '=', 'v']);
    Version::parse(spec).ok()
}

fn global_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("pnpm").join("config.yaml"));
    }
    if cfg!(windows) {
        return std::env::var_os("LOCALAPPDATA").map(|d| {
            PathBuf::from(d)
                .join("pnpm")
                .join("config")
                .join("config.yaml")
        });
    }
    let home = PathBuf::from(std::env::var_os("HOME")?);
    Some(if cfg!(target_os = "macos") {
        home.join("Library/Preferences/pnpm/config.yaml")
    } else {
        home.join(".config/pnpm/config.yaml")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    fn policy(project_yaml: &str) -> ReleaseAgePolicy {
        ReleaseAgePolicy::resolve(PolicyInputs {
            project_yaml: Some(project_yaml.into()),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn default_follows_the_pinned_pnpm_version() {
        let with = |v: &str| {
            ReleaseAgePolicy::resolve(PolicyInputs {
                pnpm_version: Some(Version::parse(v).unwrap()),
                ..Default::default()
            })
        };
        assert_eq!(with("12.15.0").unwrap().minutes, 1440);
        assert_eq!(with("11.0.0").unwrap().source, Source::Default);
        assert!(with("10.20.0").is_none(), "off by default before pnpm 11");
        // An unknown version is treated as current pnpm.
        let unknown = ReleaseAgePolicy::resolve(PolicyInputs::default()).unwrap();
        assert_eq!(unknown.minutes, 1440);
    }

    #[test]
    fn explicit_settings_follow_pnpm_precedence() {
        let resolved = ReleaseAgePolicy::resolve(PolicyInputs {
            env_minutes: Some("60".into()),
            project_yaml: Some("minimumReleaseAge: 4320\n".into()),
            global_yaml: Some("minimumReleaseAge: 10\n".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (resolved.minutes, resolved.source),
            (60, Source::Environment)
        );
        let resolved = ReleaseAgePolicy::resolve(PolicyInputs {
            project_yaml: Some(
                "allowBuilds:\n  esbuild: true\nminimumReleaseAge: 4320 # 3 days\n".into(),
            ),
            global_yaml: Some("minimumReleaseAge: 10\n".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!((resolved.minutes, resolved.source), (4320, Source::Project));
        let resolved = ReleaseAgePolicy::resolve(PolicyInputs {
            global_yaml: Some("minimumReleaseAge: 10\n".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!((resolved.minutes, resolved.source), (10, Source::Global));
        // pnpm 10 reads .npmrc and has no default; zero turns the policy off.
        let v10 = |npmrc: &str| {
            ReleaseAgePolicy::resolve(PolicyInputs {
                npmrc_minutes: Some(npmrc.into()),
                pnpm_version: Some(Version::new(10, 18, 0)),
                ..Default::default()
            })
        };
        assert_eq!(v10("120").unwrap().minutes, 120);
        assert!(policy_off("minimumReleaseAge: 0\n"));
        assert!(ReleaseAgePolicy::resolve(PolicyInputs {
            pnpm_version: Some(Version::new(10, 15, 0)),
            project_yaml: Some("minimumReleaseAge: 1440\n".into()),
            ..Default::default()
        })
        .is_none());
    }

    fn policy_off(yaml: &str) -> bool {
        ReleaseAgePolicy::resolve(PolicyInputs {
            project_yaml: Some(yaml.into()),
            ..Default::default()
        })
        .is_none()
    }

    #[test]
    fn excludes_match_names_patterns_versions_and_negations() {
        let p = policy(
            "minimumReleaseAgeExclude:\n  - webpack\n  - '@myorg/*'\n  - vite@8.3.2 || 8.4.4\n  - \"@scope/tool@1.0.0\"\n  - '!@myorg/untrusted'\n",
        );
        assert!(p.excluded("webpack", Some("5.0.0")));
        assert!(p.excluded("@myorg/lib", None));
        assert!(!p.excluded("@myorg/untrusted", Some("1.0.0")));
        assert!(p.excluded("vite", Some("8.4.4")));
        assert!(p.excluded("vite", Some("8.3.2+build.1")));
        assert!(!p.excluded("vite", Some("8.4.3")));
        assert!(p.excluded("@scope/tool", Some("1.0.0")));
        assert!(!p.excluded("@scope/tool", Some("1.0.1")));
        assert!(!p.excluded("react", Some("19.0.0")));
        let flow = policy("minimumReleaseAgeExclude: [react, 'vue']\n");
        assert!(flow.excluded("vue", None));
    }

    #[test]
    fn reference_time_replaces_now() {
        let p = policy("referenceTime: \"2026-11-01T00:00:00Z\"\n");
        assert_eq!(
            p.cutoff(at("2026-12-15T00:00:00Z")),
            at("2026-10-31T00:00:00Z")
        );
    }

    #[test]
    fn choose_offers_the_newest_mature_release() {
        let p = policy("");
        let now = at("2026-12-15T16:00:00Z");
        let cutoff = p.cutoff(now);
        let published: HashMap<String, OffsetDateTime> = [
            ("8.3.5", "2026-10-01T00:00:00Z"),
            ("8.4.2", "2026-12-08T08:00:00Z"),
            ("8.4.3", "2026-12-14T09:25:00Z"),
            ("8.4.4", "2026-12-15T11:32:00Z"),
            ("9.0.0-beta.1", "2026-12-01T00:00:00Z"),
        ]
        .into_iter()
        .map(|(v, t)| (v.to_string(), at(t)))
        .collect();
        let versions: Vec<String> = published.keys().cloned().collect();
        let pick = |current: &str, latest: &str| {
            choose(
                &p,
                "vite",
                Some(current),
                latest,
                &published,
                &versions,
                cutoff,
            )
        };
        assert_eq!(pick("8.3.5", "8.4.4"), Choice::Older("8.4.3".into()));
        assert_eq!(pick("8.3.5", "8.4.3"), Choice::Latest);
        assert_eq!(pick("8.4.3", "8.4.4"), Choice::HeldBack);
        // Prereleases are never offered for a stable latest.
        assert_eq!(pick("8.4.3", "8.4.4"), Choice::HeldBack);

        let exempt = policy("minimumReleaseAgeExclude:\n  - vite@8.4.4\n");
        assert_eq!(
            choose(
                &exempt,
                "vite",
                Some("8.3.5"),
                "8.4.4",
                &published,
                &versions,
                cutoff
            ),
            Choice::Latest
        );
        // A registry without publish times does not block (pnpm's default).
        assert_eq!(
            choose(
                &p,
                "vite",
                Some("8.3.5"),
                "8.4.4",
                &HashMap::new(),
                &versions,
                cutoff
            ),
            Choice::Latest
        );
    }

    #[test]
    fn project_policy_reads_the_workspace_root_and_pinned_version() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - web\nminimumReleaseAge: 2880\n",
        )
        .unwrap();
        std::fs::write(root.join("pnpm-lock.yaml"), "").unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"packageManager":"pnpm@12.15.0+sha512.abc"}"#,
        )
        .unwrap();
        std::fs::create_dir(root.join("web")).unwrap();
        std::fs::write(root.join("web/package.json"), "{}").unwrap();
        let p = ReleaseAgePolicy::for_project(&root.join("web")).unwrap();
        assert_eq!((p.minutes, p.source), (2880, Source::Project));
        assert_eq!(pinned_pnpm_version(root), Some(Version::new(12, 15, 0)));

        let npm = tempfile::tempdir().unwrap();
        std::fs::write(npm.path().join("package-lock.json"), "{}").unwrap();
        assert!(ReleaseAgePolicy::for_project(npm.path()).is_none());
    }
}
