# 🍵 Tucupi

> A concurrent dependency checker and upgrader with built-in security auditing.

Tucupi scans your local project dependencies and globally installed packages across multiple ecosystems, checks the OSV.dev vulnerability database for target versions, and either safely upgrades or warns/blocks based on your local security policy.

## 🚀 Getting Started

Install from source with [Rust](https://rustup.rs/) (CI tests Rust 1.100.1), then scan the current project:

```sh
cargo install --git https://github.com/lucaswilliameufrasio/tucupi
tucupi .
```

The table lists update candidates. `?` means the resolved version is unknown. An incomplete scan names failed checks; an empty table in that state does not mean every package is current. Press `l` for scan diagnostics and upgrade logs, or `?` for controls.

| Command | Purpose |
| --- | --- |
| `tucupi /path/to/project` | Open the project in the TUI |
| `tucupi --interactive` | Select several upgrades in a batch |
| `tucupi --global` | Open the global packages tab |
| `tucupi check --format json /path/to/project` | Check local update candidates against project policy without opening a terminal or applying upgrades |
| `tucupi update --transitive vite /path/to/project` | Update a vulnerable transitive JavaScript package within the ranges the project already declares |

The CI report contains `status`, `dependencies`, `findings`, `blocked`, `issues`, and `transitive`. Exit **0** means the check completed without a policy block (updates or advisory findings may exist); **2** means blocked; **3** means incomplete, retaining known blocks in `blocked`. Invocation errors exit **1**. For authenticated NVD requests, the headless command reads `TUCUPI_NVD_API_KEY` from the CI environment.


### Vulnerable transitive packages

The update table lists direct dependencies only. For npm and pnpm projects,
Tucupi also reads every version in the lockfile, screens the transitive ones
against OSV in one batch request per 1000 packages, and reports who pulls each
vulnerable version in (`transitive.findings` in the CI report, with
`transitive.checked`).

`tucupi update --transitive <package> [directory]` asks the package manager to
re-resolve that package inside the existing ranges: `pnpm update --no-save`
(with `--recursive` in a workspace, run at the workspace root) or
`npm update --no-save`. pnpm applies its `minimumReleaseAge`. When
`block_too_fresh` is enabled, Tucupi also keeps releases newer than
`very_recent_days` out: pnpm gets `--config.minimum-release-age` with the
longer of the two ages (a project pinned to pnpm older than 10.16, which has
no release-age setting, is refused), and npm gets `--before`. Only the lockfile may
change: if any `package.json` or `pnpm-workspace.yaml` changes, or the command
fails, the lockfile and manifests are restored. The command then rechecks the
installed versions and names those still vulnerable with their dependents,
since the fix needs a newer version of a dependent. Exit **0** means nothing
vulnerable remains, **2** that vulnerable versions remain, **3** that the
recheck was incomplete, and **1** that the update failed. `--format json`
prints the report as JSON.

In the TUI, the screening runs in the background after each local scan; the
bottom bar shows `t: N vulnerable transitive packages`. Press `t` to list them
with their advisories and dependents, and `Enter` to run the same update for
the selected package through the upgrade queue, with its output in the logs
(`l`).
Alternatively, install with `cargo binstall tucupi`. To update from source, repeat the install command and verify with `tucupi --version`. Optional [review providers](docs/review-provider-status.md) have [separate prerequisites and experiments](docs/review-experiments.md). For Homebrew baseline lookup, `GITHUB_TOKEN` raises the GitHub API rate limit. On Arch/CachyOS, run `sudo -v` before root-requiring upgrades.

## 🤔 Why "Tucupi"?

In the Amazon region of Pará (Brazil), **tucupi** is a yellow broth extracted from the root of wild manioc. In its raw state, it contains hydrocyanic acid and is extremely **toxic**. To be used in northern cuisine (such as *Pato no Tucupi* or *Tacacá*), it must be **boiled for hours** to eliminate the poison.

This is the perfect metaphor for dependency management:
- Outdated/unmanaged dependencies can be "toxic" (contain severe vulnerabilities).
- **Tucupi** acts as the boiling and purification process: it checks dependencies, audits vulnerabilities against the OSV.dev database concurrently, and only allows upgrades when dependencies are fully verified — or under explicit policy override.

## ✨ Features

- **Multi-Ecosystem Support (8 ecosystems):**
  - **Rust (Cargo)**: reads `Cargo.toml` and uses `Cargo.lock` for unambiguous resolved versions. At workspace roots, offline Cargo metadata identifies member manifests and expands inherited requirements. Member-manifest updates are scan-only.
  - **Go (Modules)**: runs `go list -u -m -json all`.
  - **Dart (Pub)**: runs `dart pub outdated --json`.
  - **Elixir (Hex)**: runs `mix hex.outdated`.
  - **Node/Bun/Deno/Pnpm/Yarn (NPM Registry)**: reads `package.json` or `deno.json(c)` and queries npm. npm and Deno lockfiles supply resolved versions; pnpm, Yarn and Bun use installed `node_modules` metadata when available; unsupported JSR imports appear in scan diagnostics.
    - **pnpm workspaces**: from the workspace root tucupi runs `pnpm add --workspace-root`; from a member package it runs `pnpm add` there, which updates the shared root lockfile. Rollback also restores the root `package.json`, `pnpm-lock.yaml` and `pnpm-workspace.yaml`.
    - **pnpm `minimumReleaseAge`**: tucupi offers the newest release pnpm would accept under the project's policy instead of the registry's latest, because an explicit `pnpm add name@version` would otherwise add the version to `minimumReleaseAgeExclude`. The policy comes from the environment, the workspace's `pnpm-workspace.yaml`, the global pnpm `config.yaml`, or pnpm's default for the pinned version (1440 minutes since pnpm 11). `minimumReleaseAgeExclude` and `referenceTime` are honoured. A held-back latest is reported as a scan notice, not as an incomplete scan.
    - **Aliases (`"vite": "npm:rolldown-vite@7"`)**: an alias to a package the registry marks as deprecated is offered as an update of the alias name, with the deprecation message as a scan notice. Installing `vite@<latest>` replaces the alias with the real package. Aliases to maintained packages stay out of the list and appear in scan diagnostics as an unsupported source.
  - **PHP (Composer)**: runs `composer outdated --format=json`.
  - **Ruby (Bundler)**: runs `bundle outdated --parseable`.
  - **Python (pip)**: uses the project `.venv` interpreter for discovery, preview and upgrade when available; otherwise uses pip from PATH.

- **Global Packages & System Tools:**
  - npm/pnpm/bun global packages, cargo installed tools.
  - **Arch Linux**: paru/pacman (official + AUR packages).
  - **mise** (version manager): detects and upgrades outdated tools.

- **Security Auditing (OSV.dev):**
  - Asynchronously queries the Open Source Vulnerabilities database.
  - Blocks upgrades to vulnerable versions when `block_vulnerable = true` in config.
  - Shows a warning modal with CVE/GHSA IDs, allows force upgrade if policy permits.

- **Interactive Batch Mode (`--interactive`):**
  - npm-check-style multi-select checklist using Space/arrows.
  - Three-state selection: `[ ]` skip → `[✓]` safe upgrade → `[⚡]` force upgrade.
  - Runs all selected upgrades and shows a final report.
  - JavaScript packages of the same project are installed together in one
    command (`npm install a@x b@y`, `pnpm add a@x b@y`) after every item passes
    its checks, so coupled packages, such as a Vite plugin and Vite, are
    resolved as a set. If npm still refuses with `ERESOLVE` because packages
    already in the tree peer on the old versions, tucupi restores the backup and
    retries once: it runs `npm uninstall` for the selected packages and for the
    direct dependencies that peer on them, then installs them again in their
    original sections. Those direct dependencies are reinstalled at the version
    already locked, so only their declared range narrows (`^2.0.0` becomes
    `^2.70.3`). It never uses `--force` or `--legacy-peer-deps`.

Before an upgrade, Tucupi warns that indirect package changes are not fully
audited and asks for confirmation. Both interfaces show Homebrew's
`brew upgrade --dry-run`, npm's `npm install --dry-run --ignore-scripts`, and
Composer's `require --dry-run --no-scripts --no-plugins` output where available.
For mise, the preview uses the same `upgrade --bump` target with `--dry-run`;
it is advisory and does not audit indirectly affected tools or packages.
For Dart, `dart pub add --dry-run --no-precompile` reports dependency changes
without applying them or precompiling executables; actual resolution and
precompilation can differ at upgrade time.
For packages identified as official Arch repository packages, `pacman -S
--print` shows a partial package list without installing. Tucupi actually runs
`paru` for upgrades; its behavior, removals, conflicts, and script effects may
not be represented. AUR and unknown-origin packages have no pacman preview.
Arch Linux does not support partial system upgrades.
Python pip uses `install --dry-run --only-binary=:all:`: it cannot preview
packages without compatible wheels and may report no preview in that case. The
real installation is not restricted to wheels, so its resolution can differ.
Other managers currently have no preview. These previews are advisory: resolution,
plugins, or lifecycle scripts can change the actual outcome,
and Homebrew may repair additional packages during execution. For pip, Tucupi reads the wheel-only dry-run installation report and checks each reported package/version against OSV before confirmation. Known findings respect `block_vulnerable`; incomplete lookups respect `require_online`. A truncated or unavailable plan remains advisory. Other managers’ indirect changes are not automatically audited.
Preview output capture retains at most 64,000 bytes per output stream and
displays at most 16,000 characters, with a warning when output is truncated.
This bounds retained output, not the package manager's own resource use or
its child processes. Truncated previews still require confirmation.
In particular, pnpm, Yarn, Bun and Deno upgrades are not previewed by npm as a
substitute. Bun's documented `add --dry-run` behavior has varied across versions
([1.4.4 fixed creation of `package.json`](https://bun.com/blog/bun-v1.4.4));
Tucupi does not yet verify a safe installed version. A missing preview always
retains the incomplete-analysis warning and confirmation.
Cargo, Go, Mix and Bundler upgrades currently have no impact preview. Cargo's
[`add --dry-run`](https://doc.rust-lang.org/cargo/commands/cargo-add.html) documents
not writing the manifest, but does not establish a full preview of the subsequent
dependency resolution. [`mix deps.update`](https://hexdocs.pm/mix/Mix.Tasks.Deps.Update.html)
does not document an equivalent dry run. These unavailable previews must not be
interpreted as an empty set of changes.

- **Security-only Check Mode:**
  - Press `c` to audit a dependency without upgrading.

- **Concurrent Execution:**
  - All network requests and upgrade processes run concurrently via `tokio`.
  - Adapter scanning runs in parallel via `tokio::join!`.

- **Package Source Review (AUR PKGBUILD + Homebrew formulae/casks):**
  - Before upgrading an AUR package or a Homebrew formula/cask, tucupi diffs
    the package definition against the version you already have installed
    (AUR: paru clone cache; Homebrew: the tap commit matching the installed
    version via the GitHub API).
  - Version bumps and checksum noise are stripped, so only real code changes
    remain. Known-bad patterns from supply-chain campaigns (e.g. the June 2026
    Atomic Arch IoCs `atomic-lockfile`/`js-digest`) are a hard block.
  - The residual diff (plus `.install` scripts / `post_install` blocks) can be
    sent to a configured supported model for a `safe / review / block` verdict.
    Configure a direct API provider with `a` in the main TUI, or in project
    configuration as described below. The default OpenCode CLI integration is
    disabled; reviews that need an unavailable provider remain inconclusive.
    Verdicts are cached for 6 hours per package version.
  - Pure version bumps (empty residual, no scanner hits) skip the LLM call
    entirely — the fast path costs nothing.
  - Block verdicts are fail-closed (force selection never overrides them);
    inconclusive verdicts require explicit force confirmation.
  - Upgrades that require root (`pacman`/`paru`) fail fast when sudo
    credentials are not cached (`sudo -v`) instead of hanging the TUI.

- **Configurable Security Policy (`tucupi.toml`):**
  - Place a `tucupi.toml` in your project root to enforce policies.
  - `block_vulnerable`: block upgrades to vulnerable versions.
  - `ignored_packages`: skip security checks for specific packages.
  - `ignored_vulnerabilities`: ignore specific CVEs/GHSAs.

- **Internationalization:**
  - Auto-detects `pt-BR` or `en` from `LANG`/`LC_ALL` environment variables.

## ⌨️ TUI Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `?` | Open the scrollable commands panel |
| `Tab` | Toggle Local/Global packages tab |
| `↑` / `↓` | Navigate dependency list |
| `Space` | Cycle the focused row: unselected, safe upgrade, forced upgrade |
| `r` | Re-scan dependencies |
| `u` | Upgrade selected rows using their safe/forced state; upgrades the focused row when none are selected |
| `f` | Force upgrade selected rows; force upgrades the focused row when none are selected |
| `c` | Audit selected rows without upgrading; audits the focused row when none are selected |
| `l` | Open upgrade logs popup (`y` copies the active log) |
| `t` | List vulnerable transitive packages; `Enter` updates the selected one within the declared ranges |
| `k` | Set NVD API key (masked input, stored in the system keychain) |
| `K` | Remove the stored NVD API key |
| `Esc` / `Enter` | Close modal dialogs |
| `q` | Quit |

### Interactive Batch Mode Shortcuts

| Key | Action |
|-----|--------|
| `↑` / `↓` | Navigate list |
| `Space` | Cycle selection: `[ ]` → `[✓]` → `[⚡]` |
| `Enter` | Execute all selected upgrades |
| `q` | Quit |

## 📂 Security Policy (`tucupi.toml`)

The config file is loaded from the **directory where you launch tucupi** (the target
directory): `./tucupi.toml` next to your project for local scans, or e.g. `~/tucupi.toml`
if you always launch `tucupi -g` from your home. No file at all is a valid setup — every
key below has a safe default.

### Reference — every `[security]` key

| Key | Type | Default | Effect |
|---|---|---|---|
| `block_vulnerable` | bool | `false` | Block upgrades when the **target** version has active CVEs/GHSAs (OSV.dev + NVD). Without it, vulnerabilities are shown as warnings only. |
| `require_online` | bool | `true` | Block upgrades when the security audit cannot reach OSV.dev/NVD. With `false`, audit failures allow upgrades (or ask for force). |
| `require_provenance` | bool | `true` | Official pacman packages must have GPG signature validation (`Validated By` != None). AUR is unaffected. |
| `aur_enabled` | bool | `false` | **AUR upgrades are blocked by default.** Set `true` to allow them (they then pass through the source review gate). |
| `confirm_global` | bool | `true` | Ask for confirmation before every global package upgrade. |
| `ignored_packages` | string list | `[]` | Skip security checks for these package names. |
| `ignored_vulnerabilities` | string list | `[]` | Ignore specific CVE/GHSA ids (e.g. mitigated internally). |
| `osv_timeout_secs` | u64 | `5` | HTTP timeout for OSV.dev/NVD requests. |
| `pre_scan_security` | bool | `true` | Run background vulnerability, freshness, and provenance checks for eligible dependencies after scanning. `false` disables these automatic checks, not explicit audits or upgrade-time checks. |
| `freshness_threshold_days` | i64 | `7` | Days after publication before a release is considered "mature" (informational). |
| `block_too_fresh` | bool | `false` | Block upgrades to releases published less than `very_recent_days` ago. |
| `very_recent_days` | i64 | `3` | The "too fresh" window used by `block_too_fresh`. |
| `pkgbuild_review` | bool | `true` | **Package source review gate** for AUR PKGBUILDs and Homebrew formulae/casks: residual diff + deterministic scan + LLM verdict before upgrade. |
| `review_provider` | string | `"opencode"` | Direct API providers: `openrouter`, `openai`, `anthropic`, `deepseek`, `zai`, `kimi`; `apple` uses on-device macOS review. The `codex`, `opencode`, and `claude` CLIs remain disabled. Unknown or unavailable providers are inconclusive. |
| `codex_auth_mode` | `"chatgpt"` or `"api_key"` | unset | Reserved selection for the disabled Codex integration. It stores no credential, does not authenticate or start Codex, and does not authorize API charges. Unknown values remain invalid. |

| `review_model` | string | provider-specific | Direct API providers require an explicit model ID supported by the selected provider and account. Apple always uses `system`. |
| `review_llm` | bool | `true` | `false` = source review runs deterministic scan only (no API calls; inconclusive results require manual review). |

The `[security]` fields `codex_api_key` and `openai_api_key` are not supported:
their presence causes configuration loading to fail rather than silently ignoring
an inline credential. This does not detect other field names, erase values from
an existing file, or provide Codex credential storage; never put secrets in
`tucupi.toml`.

Configuration files are limited to 1 MiB. Larger files are rejected rather
than parsed partially; reduce the file size before retrying.

### Example

```toml
[security]
# Vulnerabilities
block_vulnerable = true
require_online = true
ignored_packages = ["legacy-package"]
ignored_vulnerabilities = ["GHSA-xxxx-yyyy-zzzz", "CVE-2026-1234"]

# Freshness
block_too_fresh = true
very_recent_days = 3
freshness_threshold_days = 7

# AUR & global packages
aur_enabled = true
require_provenance = true
confirm_global = true

# Package source review
pkgbuild_review = true
review_model = "openai/gpt-5.6-luna"
review_llm = true
```

### 🔑 Secrets: NVD API key in the system keychain

The NVD API key (raises NVD rate limits; OSV.dev remains the primary source) is
**never stored in `tucupi.toml`** — that file is meant to be committed and
shared. Secrets live in the OS keychain (macOS Keychain, Linux Secret Service,
Windows Credential Manager):

```bash
tucupi config set-nvd-key     # hidden prompt; nothing is echoed
tucupi config status          # shows configured/not configured and the source (never the value)
tucupi config remove-nvd-key  # removes the stored key
```

Inside the TUI, `k` opens a masked input to save the key and `K` removes it.
Both the TUI and the batch mode resolve the key from the keychain automatically
on every audit.

The `TUCUPI_NVD_API_KEY` environment variable exists only as a fallback for CI
and headless environments where no keychain is available — it is not recommended
for local use, since environment variables leak easily (shell history, process
inspection, CI logs).

## 🔧 Development

### Build

```bash
cargo build --release
```

### Run tests

```bash
cargo test
```

### Code quality

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
```

## 🏗️ Architecture

```
src/
├── main.rs           Entry point, CLI arg parsing, mode routing
├── lib.rs            Library crate exporting all modules
├── app.rs            Application state machine, upgrade orchestration
├── batch.rs          Interactive batch mode (--interactive)
├── ui.rs             TUI rendering (ratatui)
├── config.rs         tucupi.toml parser
├── models.rs         Core types (Ecosystem, Dependency, Vulnerability)
├── security.rs       OSV.dev vulnerability checker
├── transitive.rs     Vulnerable transitive npm/pnpm packages (scan and update)
├── review.rs         Package source review (residual diff + scan + LLM)
├── i18n.rs           Internationalization (pt-BR / en)
└── adapters/         Ecosystem-specific outdated checkers
    ├── cargo.rs, go.rs, dart.rs, elixir.rs, js_ts.rs
    ├── php.rs, ruby.rs, python.rs, pacman.rs, mise.rs
    └── global.rs     npm/pnpm/bun/cargo global packages
```

## Verify Release Checksums

Each GitHub Release includes `tucupi` binary and a `.sha256` checksum file:

```bash
sha256sum -c tucupi-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz.sha256
```

macOS:

```bash
shasum -a 256 -c tucupi-vX.Y.Z-x86_64-apple-darwin.tar.gz.sha256
```

## Release Process

- Changelog: [CHANGELOG.md](./CHANGELOG.md)
- Architecture docs: [docs/architecture.md](./docs/architecture.md)
- Security policy: [SECURITY.md](./SECURITY.md)

### Before releasing a new version

Run `cargo about init` to regenerate the `about.toml` with the correct list of
accepted third-party licenses based on the current dependency tree:

```bash
cargo about init
```

Commit any changes to `about.toml` before tagging the release.
