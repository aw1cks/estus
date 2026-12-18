# Continuous integration

Use this guide to see which checks GitHub runs and where to change them. Edit `nix/ci.nix`, not the generated workflow files.

## Regenerate workflows

From the checkout root:

```sh
nix run .#generate-workflows
```

Include the changes under `.github/workflows/` in your PR. `nix flake check` checks that the generated files match, and runs [zizmor](https://docs.zizmor.sh/) on them (`checks.zizmor`, offline, configured in `.github/zizmor.yml`). A zizmor finding fails the check: fix the workflow in `nix/ci.nix`, or, if the finding does not apply, add a scoped ignore to `.github/zizmor.yml` with the reason next to it.

### Action pins and Renovate

Pin every action in the `let` block of `nix/ci.nix` to a full commit SHA, with its release tag in a comment:

```nix
checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"; # v7.0.1
```

Generation copies that tag onto each `uses:` line of the generated workflows (`nix/annotate-action-pins.py`), because the YAML is generated through JSON, which has no comments; a pin without one fails generation. [Renovate](https://docs.renovatebot.com/) (`renovate.json`) proposes updates weekly. Hosted Renovate can't run Nix, so it updates both copies itself in one branch: its GitHub Actions support updates the generated `uses:` lines, and a regex rule updates the matching pin in `nix/ci.nix`. If the two ever disagree, `checks.workflows` fails the pull request. A grouping rule that applies to the GitHub Actions manager alone would split the two copies into different branches, so give such rules both managers (`github-actions` and `custom.regex`). Check a change to `renovate.json` with `nix shell nixpkgs#renovate -c renovate-config-validator --strict`, and see what it would propose with `renovate --platform=local --dry-run=lookup`, with a GitHub token in `RENOVATE_GITHUB_COM_TOKEN`.

## What runs on GitHub

The SSH baseline workflow splits its work by platform. A `lint` job runs the checks that give the same answer everywhere once, on Linux x86-64: formatting, Clippy, the MSRV, advisories, licenses, docs, spelling and the workflows (`.#ci-checks.lint`; every flake check not in `.#ci-checks.platform` lands there). A test job per platform (`tests-linux-x86_64`, `tests-linux-arm64`, `tests-macos-arm64`) builds that platform's checks (`.#ci-checks.platform`: the package, the tests (built once, in the dev profile; the acceptance apps reuse them), the wheel, the Home Manager module, and Clippy on macOS), then runs the packaged acceptance suites. The container step runs only on Linux. The `native-windows-x86_64` job runs without Nix: it installs the flake's rustc and the MSRV with rustup, runs clippy on every target and builds with the MSRV. The fuzz workflow runs on Linux x86-64.

The SSH baseline workflow runs on every pull request and every push to `main`. A push to a branch other than `main` does not run it; open a pull request. Each push to `main` runs in its own concurrency group, so every commit gets a result and runs of consecutive pushes overlap. A pull request's runs share one group, so a new push to the PR cancels the previous run. The fuzz workflow runs only on pull requests that change `src/`, `fuzz/`, `Cargo.toml` or `Cargo.lock`, and weekly.

A repository ruleset requires `ssh-baseline-linux` and `ssh-baseline-linux-arm64` to pass before a pull request can merge into `main`; branches don't need to be up to date with `main` first. Each is a small gate job that passes only if `lint` and that platform's test job did; on a release-please branch it stands for `release-check` instead. `tests-macos-arm64` is not required, because GitHub's macOS arm64 runners are sometimes unavailable for long enough that GitHub cancels the queued job. The required checks are tied to the GitHub Actions app, so a status set by anything else doesn't satisfy them.

GitHub sometimes fails to run a job at all, most often a macOS arm64 job that never gets a runner. SSH baseline, Binary cache, Release artifacts and Publish end with a retry job that asks the jobs API whether any job of the run failed or was cancelled, and if so dispatches **CI retry** (`ci-retry.yml`, run from `main`). That waits for the run to finish, reads each failed job's annotations, and re-runs the failed jobs only if every one of them failed because GitHub didn't run it: the job was never acquired by a runner, or the runner lost contact or shut down. A job that ran and failed, timed out or was cancelled by a newer push is left alone, and a run gets at most three attempts. `scripts/ci-retry.sh` makes the decision; `RUN_ID=<run> GH_REPO=aw1cks/estus DRY_RUN=1 scripts/ci-retry.sh` shows what it would do for any run. Inside the jobs, the smoke tests retry container package installs up to three times and print the last attempt's output if they all fail.

**Binary cache** (`binary-cache.yml`) runs each time SSH baseline passes on a push to `main`, and pushes that commit's packages from each baseline platform to the `https://aw1cks-estus.cachix.org` binary cache. It is not part of SSH baseline, so a cache job that never gets a runner cannot fail the run that Release Please and the release check wait for.

Three more workflows handle releases. **Release artifacts** (`release-artifacts.yml`) builds and tests the release binaries and wheels; it runs on pull requests that touch the release files, on demand, and as the first stage of publishing. **Release Please** (`release-please.yml`) runs each time SSH baseline passes on a push to `main`, and keeps the release pull request up to date. The release pull request doesn't run the suite: its `release-check` job checks that the branch changes only the version and the release notes, and that the `main` commit it was cut from passed SSH baseline. **Publish** (`publish.yml`) builds and publishes, and only for an unpublished release on a `v*` tag on `main` whose commit passed SSH baseline. Anything `GITHUB_TOKEN` creates, a pull request or a tag, triggers no workflows, so Release Please dispatches **SSH baseline** (just the release check) on the release branch, and **Publish** on the new tag. See [Releasing](release.md).

Two workflows report to GitHub code scanning, so findings show on the changed lines of a pull request and in the repository's Security tab. **Code scanning** (`code-scanning.yml`) runs on pull requests, on pushes to `main` and weekly. It uploads zizmor's findings with the online audits, which need the network and so can't run inside `nix flake check`: impostor commits, known-vulnerable actions, ref confusion and stale pins. It also uploads every clippy finding as SARIF. The blocking zizmor and clippy gates stay in `nix flake check`. **Scorecard** (`scorecard.yml`) runs the OpenSSF Scorecard on pushes to `main` and weekly, and publishes the result for the README badge. Publishing only works while that workflow keeps to Scorecard's rules: no workflow-level env, defaults or write permissions, and only Scorecard's approved actions in its job. CodeQL runs from GitHub's default setup, which is configured in the repository settings rather than in a workflow file.

**Coverage** (`coverage.yml`) runs on pull requests and pushes to `main` and reports to [Codecov](https://app.codecov.io/gh/aw1cks/estus), which comments on each pull request; neither its status nor the job blocks merging. `nix build .#coverage` runs the network-free Rust tests under `cargo llvm-cov` and nextest's `ci` profile (`.config/nextest.toml`) and writes `lcov.info` and `junit.xml`, uploaded under the `unit` flag. The JUnit report feeds Codecov's test analytics: the profile retries a failing test twice, so a test that passes on a retry shows up there as flaky. The SSH, stdio and acceptance suites run outside that build, so the coverage figure is a floor. The build uses rust-overlay's stable toolchain with `llvm-tools-preview` rather than nixpkgs' rustc, whose instrumented build scripts crash. Windows-only code is compiled out of that run, so a second job runs the unit tests that cover it (`ssh::windows`, `server::admission`) on a Windows runner, with the same nextest profile and the flake's rustc from rustup, and uploads them under the `windows` flag; the rest of the unit suite is not portable to Windows yet. On pushes to `main`, the same workflow builds the release binary from scratch with `cargo build --timings` (`nix build .#build-timings`): the job summary lists the slowest crates, and the `build-timings` artifact holds cargo's full timeline.

| Layer | What it covers |
| --- | --- |
| Flake checks | Default native build, the tests built once in the dev profile with the network-free ones run by nextest, MSRV `cargo check` of every target, wheel build, formatting, Clippy, RustSec advisory checks, dependency bans, licenses and sources, documentation links, spelling, Python bootstrap and static checks, generated workflow consistency. CI splits them into `.#ci-checks.lint` and `.#ci-checks.platform`; `nix flake check` runs all of them |
| Packaged native | Loopback SSH/SFTP, controller scripts, `doctor`, and progress notifications |
| Packaged bundle | Bundle build, inspection, digest and module execution checks |
| Linux containers | The SSH/SFTP/sudo baseline against the native fixture |
| Python distributions | Installed wheel acceptance and source archive round-trip on each SSH baseline platform |
| Fuzzing | Build and replay committed corpora on relevant PRs; time-bounded mutation campaigns on scheduled and manual runs |
| Release artifacts | Builds every release binary, wheel and the sdist, checks the glibc floor and static linkage, installs each in a distribution container or on macOS, and dry-runs the crate publish |
| Code scanning | zizmor (with online audits) and clippy findings as SARIF on pull requests, weekly zizmor re-audit; OpenSSF Scorecard; CodeQL default setup |
| Coverage | Line coverage and test results of the network-free Rust tests in Codecov; build timings on `main` |

## What to run yourself

The wheel and sdist tests opt out of ordinary `cargo test` and are not part of `nix flake check` beyond the wheel build. Hosted CI explicitly runs both acceptance apps afterward. It tests Python 3.14 by default, not every supported launcher version. Use [acceptance](acceptance.md) to check other interpreters, the full catalog guest suites or the sample workflows; hosted CI does not run those guest and workflow suites.
