{ inputs, ... }:
{
  perSystem = { config, pkgs, lib, estusBuild, estusDev, ... }:
    let
      # Latest stable releases, pinned to their full commit IDs.
      checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"; # v7.0.1
      lixInstaller = "samueldr/lix-gha-installer-action@a0fee77b2a98bb7c5c0ed7ae6d6ad4903dbdad0d"; # v2026-06-15
      nixCache = "nix-community/cache-nix-action@7df957e333c1e5da7721f60227dbba6d06080569"; # v7.0.2
      cachixAction = "cachix/cachix-action@38b082610b782e7e93e209c35fd730d399dee866"; # v17
      # Keep in sync with `nixConfig` in flake.nix.
      binaryCache = "aw1cks-estus";
      # One SSH baseline test job per platform. Each `required` name is the
      # repository's required check for that platform; a small gate job carries
      # it, so that it can also stand for the lint job (or, on a release branch,
      # the release check).
      baselineRunners = [
        {
          id = "tests-linux";
          name = "tests-linux-x86_64";
          runner = "ubuntu-26.04";
          required = "ssh-baseline-linux";
        }
        {
          id = "tests-linux-arm64";
          name = "tests-linux-arm64";
          runner = "ubuntu-26.04-arm";
          required = "ssh-baseline-linux-arm64";
        }
        {
          id = "tests-macos";
          name = "tests-macos-arm64";
          runner = "macos-26";
          # GitHub's macOS arm64 runners are sometimes unavailable for long
          # enough that a queued job is cancelled, so this one is advisory on
          # pull requests.
          advisory = true;
        }
      ];
      uploadArtifact = "actions/upload-artifact@50769540e7f4bd5e21e526ee35c689e35e0d6874"; # v4.4.0
      installAction = "taiki-e/install-action@073e1fd0bc889c9aee68dbaaa927cde1b5653a83"; # v2.90.11
      setupWsl = "Vampire/setup-wsl@4c48163d9f981914dd8caa0fc335fe19cca5bff4"; # v7.2.0
      setupUv = "astral-sh/setup-uv@1db35dd8eee11c5894872e0b383ae6c406cf738d"; # v10.4.0
      cachePrefix = "nix-\${{ runner.os }}-\${{ runner.arch }}-";
      releasePlease = "googleapis/release-please-action@45996ed1f6d02564a971a2fa1b5860e934307cf7"; # v5.0.0
      downloadArtifact = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"; # v8.0.2
      pypiPublish = "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086"; # v1.14.3
      cratesIoAuth = "rust-lang/crates-io-auth-action@3268eb413133e2960fa4ae0e963ca76380c54cd9"; # v1.0.6
      uploadSarif = "github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934"; # v4.39.5
      scorecardAction = "ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5"; # v2.6.0
      attest = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"; # v4.2.2
      codecov = "codecov/codecov-action@303a32d7a59b442fa8d48b6a1cc6825c09c847a5"; # v7.1.1
      # None starts with cachePrefix: the SSH baseline tests restore, and purge,
      # any key with that prefix.
      coverageCachePrefix = "nix-coverage-\${{ runner.os }}-\${{ runner.arch }}-";
      fuzzCachePrefix = "nix-fuzz-\${{ runner.os }}-\${{ runner.arch }}-";
      lintCachePrefix = "nix-lint-\${{ runner.os }}-\${{ runner.arch }}-";
      # The store cache for jobs that build the Rust code. Each job family has
      # its own prefix, so none restores, or purges, another's store. Only main
      # saves: a pull request's cache is readable only by later runs of that
      # same pull request, and pull requests already restore main's. Saving
      # them filled the 10 GB cache quota and evicted main's. A job that saves
      # ends with trimStore.
      rustStoreCache = prefix: {
        uses = nixCache;
        "with" = {
          # Rust changes must refresh immutable caches, not just Nix changes.
          primary-key = prefix + "\${{ hashFiles('**/*.nix', '**/flake.lock', '**/Cargo.toml', '**/Cargo.lock', '**/*.rs') }}";
          restore-prefixes-first-match = prefix;
          save = onMain;
          purge = onMain;
          purge-prefixes = prefix;
          purge-created = 0;
          purge-primary-key = "never";
        };
      };
      # For jobs that reuse another job's cache and never write one.
      restoreStoreCache = prefix: lib.recursiveUpdate (rustStoreCache prefix) {
        "with" = {
          save = false;
          purge = false;
        };
      };
      onMain = "\${{ github.ref == 'refs/heads/main' }}";
      # Before main saves a store cache, delete everything but the named
      # ci-store-roots entry: what is slow to rebuild and isn't in a binary
      # cache. cache-nix-action's own size limit never applies: it measures the
      # store with a `nix path-info` flag Lix doesn't have, reads 0 bytes and
      # so saved the whole store, over 3 GB compressed
      # (nix-community/cache-nix-action#293).
      trimStore = roots: {
        name = "Trim the store to what the next run reuses";
        "if" = "github.ref == 'refs/heads/main'";
        run = ''
          nix build --no-update-lock-file --out-link "$RUNNER_TEMP/store-roots" .#ci-store-roots.${roots}
          nix store gc
        '';
      };
      # Every target a release ships: one SBOM attestation each. Publish checks
      # this against the SBOMs `release.py sbom` actually wrote.
      releaseTargets = [
        "x86_64-unknown-linux-gnu"
        "aarch64-unknown-linux-gnu"
        "x86_64-unknown-linux-musl"
        "aarch64-unknown-linux-musl"
        "aarch64-apple-darwin"
        "x86_64-pc-windows-msvc"
      ];
      # A fork's token can't write security events, and fork PRs must not get one.
      sameRepository = "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository";
      # Checkout and Nix: the start of every job that uses Nix. Release jobs use
      # this alone: they never run on main, so a store cache would never be
      # saved for them, and they fetch from the binary caches instead.
      nixInstall = [
        {
          uses = checkout;
          "with".persist-credentials = false;
        }
        {
          uses = lixInstaller;
          "with" = {
            github_access_token = "\${{ secrets.GITHUB_TOKEN }}";
            # Lix's .links optimisation conflicts with store-cache restore.
            extra_nix_config = "auto-optimise-store = false\n";
          };
        }
      ];
      releaseShell = "nix develop --no-update-lock-file .#release --command";
      # macOS jobs are advisory on pull requests.
      prCheck = "github.event_name == 'pull_request'";
      warnMacosPr = condition: {
        name = "Report advisory macOS failure";
        "if" = "failure() && ${condition}";
        run = ''echo "::warning::The macOS PR check failed. See the failed step above."'';
      };
      # A release-please branch: the release pull request, or a check that
      # release-please.yml dispatched on its branch.
      releaseBranch = "startsWith(github.head_ref || github.ref_name, 'release-please--')";
      # A platform's SSH baseline test job: the platform's own checks
      # (`.#ci-checks.platform`), then the packaged acceptance suites.
      baselineTests = r: {
        name = r.name;
        "if" = "\${{ !${releaseBranch} }}";
        runs-on = r.runner;
        # A run with a cold Nix store takes 35-40 minutes; leave room for a
        # slow runner rather than failing on the clock.
        timeout-minutes = 75;
        permissions = {
          contents = "read";
          # cache-nix-action needs this for same-ref cache purging.
          actions = "write";
        };
        steps = nixInstall ++ [
          (rustStoreCache cachePrefix)
          {
            name = "Run the platform's checks";
            run = "nix build -L --no-update-lock-file --no-link --keep-going .#ci-checks.platform";
          }
          {
            name = "Run packaged native and controller acceptance";
            run = ''
              runtime=$(mktemp -d "$HOME/.estus-native.XXXXXXXX")
              trap 'rm -rf -- "$runtime"' EXIT
              export XDG_RUNTIME_DIR="$runtime"
              nix run -L --no-update-lock-file .#ssh-native
            '' + lib.optionalString (lib.hasPrefix "macos" r.runner) ''
              # The Darwin build sandbox hides the process table, so `tests`
              # skips these there; on Linux they ran in `tests`.
              nix run -L --no-update-lock-file .#controller-scripts
            '' + ''
              nix run -L --no-update-lock-file .#doctor-acceptance
              nix run -L --no-update-lock-file .#progress-acceptance
              nix run -L --no-update-lock-file .#wheel-acceptance
              nix run -L --no-update-lock-file .#sdist-acceptance
            '';
          }
          {
            name = "Run packaged bundle acceptance";
            shell = "bash";
            run = ''
              nix run -L --no-update-lock-file .#bundle-acceptance
            '';
          }
        ]
        ++ lib.optional (lib.hasPrefix "ubuntu" r.runner) {
          name = "Run packaged Linux acceptance";
          env.DOCKER_HOST = "unix:///var/run/docker.sock";
          run = ''
            nix run -L --no-update-lock-file .#ci
          '';
        }
        ++ lib.optional (r.advisory or false) (warnMacosPr prCheck)
        ++ [ (trimStore "baseline") ];
      } // lib.optionalAttrs (r.advisory or false) {
        continue-on-error = "\${{ ${prCheck} }}";
      };
      requiredRunners = lib.filter (r: r ? required) baselineRunners;
      # The required check for a platform: the lint job and that platform's
      # tests, or on a release branch the release check. A job the gate waits
      # on is skipped, never failed, when it doesn't apply.
      requiredGate = r: {
        name = r.required;
        needs = [ "lint" "release-check" r.id ];
        "if" = "\${{ !cancelled() }}";
        runs-on = "ubuntu-26.04";
        timeout-minutes = 5;
        permissions = { };
        steps = [
          {
            name = "Require the jobs this check stands for";
            env = {
              NEEDS = "\${{ toJSON(needs) }}";
              RELEASE = "\${{ ${releaseBranch} }}";
            };
            run = ''
              if [ "$RELEASE" = true ]; then jobs='["release-check"]'; else jobs='["lint", "${r.id}"]'; fi
              if ! jq -e --argjson jobs "$jobs" '[.[$jobs[]].result] | all(. == "success")' <<<"$NEEDS" >/dev/null; then
                echo "::error::${gateFailure}: $(jq -rc --argjson jobs "$jobs" 'with_entries(select(.key | IN($jobs[]))) | map_values(.result)' <<<"$NEEDS")"
                exit 1
              fi
            '';
          }
        ];
      };
      # ci-retry.sh recognises a gate's failure by this text: it follows from
      # another job's failure, so it says nothing about the infrastructure.
      gateFailure = "A job this check stands for did not succeed";
      # The last job of a workflow that GitHub sometimes fails to run (macOS
      # runners in particular). Once every job it waits on has finished, it asks
      # the jobs API whether any job of this attempt failed or was cancelled,
      # and if so asks ci-retry.yml, from main, to look at this run once it has
      # finished; a run cannot re-run itself while it is in progress. ci-retry
      # only re-runs jobs that GitHub never ran or whose runner died. The API
      # decides rather than needs.*.result: on a push to main whose macOS job
      # was never acquired by a runner, a test of needs.*.result skipped this
      # job. A run that GITHUB_TOKEN started (a dispatch) fires no workflow_run
      # event, so ci-retry.yml cannot listen for runs finishing instead.
      retryDispatch = { needs, condition ? "true" }: {
        name = "Request a retry of infrastructure failures";
        inherit needs;
        "if" = "\${{ always() && (${sameRepository}) && ${condition} }}";
        runs-on = "ubuntu-26.04";
        timeout-minutes = 5;
        permissions.actions = "write";
        steps = [
          {
            name = "Dispatch ci-retry.yml if a job of this run failed";
            env = {
              GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
              GH_REPO = "\${{ github.repository }}";
              RUN_ID = "\${{ github.run_id }}";
              RUN_ATTEMPT = "\${{ github.run_attempt }}";
            };
            run = ''
              failed=$(gh api --paginate "repos/$GH_REPO/actions/runs/$RUN_ID/attempts/$RUN_ATTEMPT/jobs" \
                --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "cancelled" or .conclusion == "timed_out") | .name')
              if [ -z "$failed" ]; then
                echo "no failed jobs"
                exit 0
              fi
              echo "failed or cancelled:"
              echo "$failed"
              gh workflow run ci-retry.yml --ref main -f run_id="$RUN_ID"
            '';
          }
        ];
      };
      windowsRust = pkgs.rustc.version;
      windowsMsrv = (lib.importTOML ../Cargo.toml).package.rust-version;
      # Windows jobs run without Nix, so the versions the release dev shell pins
      # are installed by hand.
      windowsRustInstall = {
        name = "Install Rust ${windowsRust}";
        run = "rustup toolchain install ${windowsRust} --profile minimal";
      };
      windowsUvInstall = {
        name = "Install uv ${pkgs.uv.version}";
        uses = setupUv;
        "with" = {
          version = pkgs.uv.version;
          # Release jobs never restore a cache; see nixInstall.
          enable-cache = false;
        };
      };
      # A Debian WSL2 distribution with sshd and Python: the Linux target that
      # scripts/windows-e2e.sh starts for tests/windows_e2e.rs.
      wslTargetInstall = {
        name = "Install the WSL2 target";
        uses = setupWsl;
        "with" = {
          distribution = "Debian-13";
          wsl-version = 2;
          set-as-default = true;
          use-cache = false;
          additional-packages = "openssh-server python3";
        };
      };
      # Coverage and the JUnit report of one test run to Codecov, under `flag`.
      # The runs report failing tests instead of failing, so their results reach
      # Codecov; failOnJunit fails the job afterwards.
      codecovUploads = { flag, lcov, junit }: map (upload: {
        name = "Upload ${upload.what} to Codecov";
        "if" = "\${{ !cancelled() && steps.reports.outcome == 'success' }}";
        uses = codecov;
        "with" = upload.settings // {
          disable_search = true;
          fail_ci_if_error = true;
          # A fork's pull request gets no OIDC token; Codecov takes
          # tokenless uploads from forks of public repositories.
          use_oidc = "\${{ ${sameRepository} }}";
        };
      }) [
        {
          what = "coverage";
          settings = {
            files = lcov;
            flags = flag;
          };
        }
        {
          what = "test results";
          settings = {
            files = junit;
            flags = flag;
            report_type = "test_results";
          };
        }
      ];
      failOnJunit = { python, junit }: {
        name = "Fail if any test failed";
        run = ''
          ${python} - ${junit} <<'EOF'
          import sys
          import xml.etree.ElementTree as ET
          suites = ET.parse(sys.argv[1]).getroot()
          failed = int(suites.get("failures", 0)) + int(suites.get("errors", 0))
          print(f"{suites.get('tests')} tests, {failed} failed")
          sys.exit(1 if failed else 0)
          EOF
        '';
      };
      workflows = {
        "ssh-baseline.yml" = {
          name = "SSH baseline";
          on = {
            pull_request = { };
            push.branches = [ "main" ];
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          concurrency = {
            # Every push to main gets its own group, so each commit is tested and
            # none is cancelled or skipped while another run is queued. Pull
            # requests and manual runs still share one group per ref, and a newer
            # run supersedes the older one.
            group = "\${{ github.workflow }}-\${{ github.event_name == 'push' && github.sha || github.ref }}";
            cancel-in-progress = "\${{ github.event_name != 'push' }}";
          };
          jobs = {
            # Checks that give the same answer on every platform, once, on
            # Linux x86-64: formatting, clippy, the MSRV, advisories, licenses,
            # docs, spelling and the workflows (`.#ci-checks.lint`).
            lint = {
              name = "lint";
              "if" = "\${{ !${releaseBranch} }}";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 45;
              permissions = {
                contents = "read";
                # cache-nix-action needs this for same-ref cache purging.
                actions = "write";
              };
              steps = nixInstall ++ [
                (rustStoreCache lintCachePrefix)
                {
                  name = "Run the platform-independent checks";
                  run = "nix build -L --no-update-lock-file --no-link --keep-going .#ci-checks.lint";
                }
                {
                  # Every output still evaluates, not just the checks above.
                  # After them, not before: with --no-build, Lix only computes
                  # the store path of the dev partition's flake (nix/dev)
                  # without copying it there, and then fails because the path
                  # doesn't exist. The build above has copied it.
                  name = "Evaluate the flake";
                  run = "nix flake check --no-build --no-update-lock-file";
                }
                (trimStore "lint")
              ];
            };
            # The release pull request, instead of the suite. Its branch is the
            # main commit it was cut from plus release-please's version bump, so
            # check exactly that: the base passed the suite on main, and the
            # branch changes nothing but the version and the release notes.
            # Merging it runs the full suite on main, and publish.yml publishes
            # only a tag whose commit passed it.
            release-check = {
              name = "release-check";
              "if" = "\${{ ${releaseBranch} }}";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 5;
              permissions = {
                contents = "read";
                actions = "read";
              };
              steps = [
                {
                  uses = checkout;
                  "with" = {
                    persist-credentials = false;
                    fetch-depth = 0;
                  };
                }
                {
                  id = "diff";
                  name = "Require a version bump and release notes only";
                  run = ''
                    set -euo pipefail
                    base=$(git merge-base origin/main HEAD)
                    echo "base=$base" >> "$GITHUB_OUTPUT"
                    others=$(git diff --name-only "$base" HEAD | grep -vxF \
                      -e CHANGELOG.md -e .github/release-please-manifest.json \
                      -e Cargo.toml -e Cargo.lock -e pyproject.toml | paste -sd ' ' - || true)
                    if [ -n "$others" ]; then
                      echo "::error::The release branch changes more than the release files: $others"
                      exit 1
                    fi
                    # Each manifest, with the crate's own version masked, must
                    # be unchanged.
                    mask() {
                      case "$1" in
                        Cargo.lock) sed '/^name = "estus-mcp"$/{n;s/^version = .*/version = ?/;}' ;;
                        *) sed '0,/^version = /s/^version = .*/version = ?/' ;;
                      esac
                    }
                    for file in Cargo.toml Cargo.lock pyproject.toml; do
                      if ! cmp -s <(git show "$base:$file" | mask "$file") <(git show "HEAD:$file" | mask "$file"); then
                        echo "::error::$file changes more than the crate's version."
                        exit 1
                      fi
                    done
                  '';
                }
                {
                  name = "Require the base to have passed the suite on main";
                  env = {
                    GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                    GH_REPO = "\${{ github.repository }}";
                    BASE = "\${{ steps.diff.outputs.base }}";
                  };
                  run = ''
                    set -euo pipefail
                    passed=$(gh api "repos/$GH_REPO/actions/workflows/ssh-baseline.yml/runs?head_sha=$BASE&event=push&status=success" --jq .total_count)
                    if [ "$passed" -eq 0 ]; then
                      echo "::error::$BASE has no successful SSH baseline run on main. release-please.yml runs this check again after the next one."
                      exit 1
                    fi
                  '';
                }
              ];
            };
            # No Nix on Windows: rustup installs the flake's rustc, so clippy's
            # lints match checks.clippy, and the MSRV, because checks.msrv checks
            # only Unix and so never sees cfg(windows) code. Not a required
            # check. Its unit tests run, with coverage, in coverage.yml.
            windows = {
              name = "native-windows-x86_64";
              "if" = "\${{ !${releaseBranch} }}";
              runs-on = "windows-2025";
              timeout-minutes = 45;
              permissions.contents = "read";
              defaults.run.shell = "bash";
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                {
                  name = "Install Rust ${windowsRust} and ${windowsMsrv}";
                  run = ''
                    rustup toolchain install ${windowsRust} --profile minimal --component clippy
                    rustup toolchain install ${windowsMsrv} --profile minimal
                  '';
                }
                {
                  name = "Run clippy";
                  run = "cargo +${windowsRust} clippy --locked --all-targets -- -D warnings";
                }
                {
                  name = "Build with the MSRV";
                  run = "cargo +${windowsMsrv} check --locked --all-targets";
                }
              ];
            };
            retry = retryDispatch {
              needs = [ "lint" "release-check" "windows" ]
                ++ map (r: r.id) baselineRunners
                ++ map (r: r.required) requiredRunners;
            };
          }
          // lib.listToAttrs (map (r: lib.nameValuePair r.id (baselineTests r)) baselineRunners)
          // lib.listToAttrs (map (r: lib.nameValuePair r.required (requiredGate r)) requiredRunners);
        };
        # Pushes the packages to the binary cache once SSH baseline has passed
        # on a push to main. It is its own workflow so that a cache job GitHub
        # never runs (a macOS runner that never comes) cannot fail SSH baseline:
        # Release Please and the release pull request's check both wait for a
        # successful SSH baseline run.
        "binary-cache.yml" = {
          name = "Binary cache";
          on.workflow_run = {
            workflows = [ "SSH baseline" ];
            types = [ "completed" ];
            branches = [ "main" ];
          };
          permissions.contents = "read";
          jobs = {
            # The token lives in an environment restricted to main (Settings >
            # Environments > binary-cache > Deployment branches); a workflow_run
            # run belongs to main. No pull-request run, and no other job, can
            # read it. A miss in the Actions cache rebuilds the packages.
            cache = {
              # Only a successful run for a push to this repository's main; the
              # branch filter alone would also match a fork's branch named
              # main. It checks out the commit that passed, which is on main.
              "if" = "github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push' && github.event.workflow_run.head_repository.full_name == github.repository";
              runs-on = "\${{ matrix.runner }}";
              strategy = {
                fail-fast = false;
                matrix.include = map (r: { inherit (r) runner; }) baselineRunners;
              };
              timeout-minutes = 75;
              environment = "binary-cache";
              permissions.contents = "read";
              steps = [
                {
                  uses = checkout;
                  "with" = {
                    persist-credentials = false;
                    ref = "\${{ github.event.workflow_run.head_sha }}";
                  };
                }
              ]
              ++ lib.tail nixInstall
              ++ [
                {
                  # Installs the cachix client. CI itself neither pulls from the
                  # cache nor pushes every build result.
                  uses = cachixAction;
                  "with" = {
                    name = binaryCache;
                    skipPush = true;
                    skipAddingSubstituter = true;
                  };
                }
                # Reuse the store the test job saved; this job never writes the
                # cache.
                (restoreStoreCache cachePrefix)
                {
                  name = "Push packages to the binary cache";
                  env.CACHIX_AUTH_TOKEN = "\${{ secrets.CACHIX_AUTH_TOKEN }}";
                  run = ''
                    nix build -L --no-update-lock-file --no-link --print-out-paths \
                      .#default .#automation .#skills | cachix push ${binaryCache}
                  '';
                }
              ];
            };
            retry = retryDispatch {
              needs = [ "cache" ];
              condition = "needs.cache.result != 'skipped'";
            };
          };
        };
        # Windows' own ssh.exe and estus.exe against a Linux target, through the
        # tests/windows_e2e.rs suite. Service containers need a Linux runner, so
        # the target is a WSL2 distribution on the same Windows runner, reached
        # on localhost (scripts/windows-e2e.sh). Not a required check.
        "ssh-windows-e2e.yml" = {
          name = "SSH Windows e2e";
          on = {
            pull_request = { };
            push.branches = [ "main" ];
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          concurrency = {
            group = "\${{ github.workflow }}-\${{ github.ref }}";
            cancel-in-progress = true;
          };
          jobs.e2e = {
            name = "ssh-wsl2-windows-x86_64";
            runs-on = "windows-2025";
            timeout-minutes = 45;
            permissions.contents = "read";
            defaults.run.shell = "bash";
            steps = [
              {
                uses = checkout;
                "with".persist-credentials = false;
              }
              wslTargetInstall
              windowsRustInstall
              {
                name = "Build the suite";
                run = "cargo +${windowsRust} test --locked --test windows_e2e --no-run";
              }
              {
                name = "Run the suite against the target";
                run = "bash scripts/windows-e2e.sh cargo +${windowsRust} test --locked --test windows_e2e -- --ignored --test-threads=1";
              }
            ];
          };
        };
        "cache-cleanup.yml" = {
          name = "Cache Cleanup";
          # pull_request_target would give fork PRs a write token too, but it runs
          # with the base repository's privileges on fork-triggered events, which
          # zizmor rightly treats as unsafe. Same-repo PRs clean up here; caches
          # from fork PRs age out under GitHub's 7-day eviction.
          on.pull_request.types = [ "closed" ];
          # Nothing at the workflow level; only the cleanup job may delete caches.
          permissions = { };
          jobs.cleanup = {
            "if" = "github.event.pull_request.head.repo.full_name == github.repository";
            name = "Cleanup PR caches";
            runs-on = "ubuntu-26.04";
            permissions.actions = "write";
            timeout-minutes = 5;
            steps = [
              {
                name = "Delete PR-scoped caches";
                env = {
                  GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                  REPO = "\${{ github.repository }}";
                  PR_REF = "refs/pull/\${{ github.event.pull_request.number }}/merge";
                };
                run = ''
                  for prefix in nix- lix-installer-; do
                    gh cache list \
                      --repo "$REPO" --ref "$PR_REF" \
                      --key "$prefix" --limit 10000 \
                      --json key --jq '.[].key' |
                      while read -r key; do
                        [ -n "$key" ] || continue
                        gh cache delete "$key" --repo "$REPO" --ref "$PR_REF"
                      done
                  done
                '';
              }
            ];
          };
        };
        "fuzz-corpus.yml" = {
          name = "Fuzz corpus";
          on = {
            pull_request.paths = [
              "src/**"
              "fuzz/**"
              "Cargo.toml"
              "Cargo.lock"
            ];
            schedule = [
              { cron = "17 4 * * 1"; }
            ];
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          jobs.fuzz = {
            name = "Build fuzzers and replay committed corpora";
            runs-on = "ubuntu-26.04";
            timeout-minutes = 30;
            permissions = {
              contents = "read";
              actions = "write";
            };
            steps = nixInstall ++ [
              (rustStoreCache fuzzCachePrefix)
              {
                name = "Build fuzz targets";
                run = "nix develop --no-update-lock-file .#fuzz --command cargo fuzz build";
              }
              {
                name = "Replay committed seed corpora";
                shell = "bash";
                run = ''
                  set -euo pipefail
                  for target in wire_budget file_encoding filename_metadata binding_schema command_encoding; do
                    echo "::group::$target"
                    nix develop --no-update-lock-file .#fuzz --command cargo fuzz run "$target" "fuzz/corpus/$target" -- -runs=0
                    echo "::endgroup::"
                  done
                '';
              }
            ];
          };
          # Time-boxed mutation campaigns: one lane per target, corpus written to
          # the ignored generated-corpus dir, crash artifacts uploaded on failure.
          # The -runs=0 replay above stays the committed-corpus gate.
          jobs.mutate = {
            name = "\${{ matrix.target }}";
            "if" = "github.event_name != 'pull_request'";
            runs-on = "ubuntu-26.04";
            timeout-minutes = 45;
            strategy = {
              fail-fast = false;
              matrix.target = [
                "wire_budget"
                "file_encoding"
                "filename_metadata"
                "binding_schema"
                "command_encoding"
              ];
            };
            permissions = {
              contents = "read";
              actions = "write";
            };
            steps = nixInstall ++ [
              (rustStoreCache fuzzCachePrefix)
              {
                name = "Build fuzz targets";
                run = "nix develop --no-update-lock-file .#fuzz --command cargo fuzz build";
              }
              {
                name = "Time-boxed mutation campaign";
                shell = "bash";
                "env".TARGET = "\${{ matrix.target }}";
                run = ''
                  set -euo pipefail
                  nix develop --no-update-lock-file .#fuzz --command cargo fuzz run "$TARGET" "fuzz/generated-corpus/$TARGET" "fuzz/corpus/$TARGET" -- -max_total_time=300 -max_len=16384 -rss_limit_mb=1024 -timeout=10
                '';
              }
              {
                "if" = "failure()";
                uses = uploadArtifact;
                "with".name = "fuzz-crashes-\${{ matrix.target }}";
                "with".path = "fuzz/artifacts/\${{ matrix.target }}";
                "with".if-no-files-found = "ignore";
              }
            ];
          };
        };
        # Builds every release artifact and tests it where it is meant to run. It
        # runs on pull requests that touch the release machinery, on demand, and
        # as the first stage of a release.
        "release-artifacts.yml" = {
          name = "Release artifacts";
          on = {
            pull_request.paths = [
              "scripts/release.py"
              "nix/flake/release.nix"
              "nix/ci.nix"
              "flake.lock"
              # The release dev shell's Rust toolchain comes from rust-overlay.
              "nix/dev/flake.lock"
              "setup.py"
              "pyproject.toml"
              "MANIFEST.in"
              "build.rs"
              "Cargo.toml"
              "Cargo.lock"
              ".github/workflows/release*.yml"
              # The wheel's launcher, and the suite the Windows smoke test runs.
              "python/**"
              "tests/windows_e2e.rs"
              "scripts/windows-e2e.sh"
            ];
            workflow_dispatch = { };
            workflow_call = { };
          };
          permissions.contents = "read";
          jobs = {
            build-linux = {
              name = "Build Linux binaries, wheels and sdist";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 60;
              permissions.contents = "read";
              steps = nixInstall ++ [
                {
                  name = "Build binaries (glibc 2.34 floor and static musl, x86_64 and aarch64)";
                  run = "${releaseShell} python3 scripts/release.py binaries --out dist";
                }
                {
                  name = "Build wheels";
                  run = "${releaseShell} python3 scripts/release.py wheels --out dist";
                }
                {
                  name = "Build the source distribution";
                  run = "${releaseShell} python3 scripts/release.py sdist --out dist";
                }
                {
                  # Every target's, macOS included: they come from Cargo.lock and
                  # the target's cfg, not from a build.
                  name = "Write an SBOM per release target";
                  run = "${releaseShell} python3 scripts/release.py sbom --out dist";
                }
                {
                  name = "Check that the crate packages and builds";
                  run = "${releaseShell} cargo publish --dry-run --locked";
                }
                {
                  uses = uploadArtifact;
                  "with" = {
                    name = "release-linux";
                    path = "dist";
                    if-no-files-found = "error";
                    retention-days = 14;
                  };
                }
              ];
            };
            build-macos = {
              continue-on-error = "\${{ ${prCheck} }}";
              name = "Build macOS binary and wheel";
              runs-on = "macos-26";
              timeout-minutes = 45;
              permissions.contents = "read";
              steps = nixInstall ++ [
                {
                  name = "Build binary";
                  run = "${releaseShell} python3 scripts/release.py binaries --out dist";
                }
                {
                  name = "Build wheel";
                  run = "${releaseShell} python3 scripts/release.py wheels --out dist";
                }
                {
                  uses = uploadArtifact;
                  "with" = {
                    name = "release-macos";
                    path = "dist";
                    if-no-files-found = "error";
                    retention-days = 14;
                  };
                }
                (warnMacosPr prCheck)
              ];
            };
            # Each architecture is tested on a runner of its own kind, so nothing
            # runs under emulation.
            smoke-linux = {
              name = "Smoke test Linux (\${{ matrix.arch }})";
              needs = "build-linux";
              runs-on = "\${{ matrix.runner }}";
              timeout-minutes = 30;
              strategy = {
                fail-fast = false;
                matrix.include = [
                  {
                    arch = "x86_64";
                    runner = "ubuntu-26.04";
                  }
                  {
                    arch = "aarch64";
                    runner = "ubuntu-26.04-arm";
                  }
                ];
              };
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                {
                  uses = downloadArtifact;
                  "with" = {
                    name = "release-linux";
                    path = "dist";
                  };
                }
                {
                  name = "Install and run the artifacts in distribution containers";
                  run = "python3 scripts/release.py smoke dist --mode docker";
                }
              ];
            };
            smoke-macos = {
              continue-on-error = "\${{ ${prCheck} }}";
              name = "Smoke test macOS";
              needs = "build-macos";
              runs-on = "macos-26";
              timeout-minutes = 30;
              permissions.contents = "read";
              steps = nixInstall ++ [
                {
                  uses = downloadArtifact;
                  "with" = {
                    name = "release-macos";
                    path = "dist";
                  };
                }
                {
                  name = "Install and run the artifacts";
                  run = "${releaseShell} python3 scripts/release.py smoke dist --mode native";
                }
                (warnMacosPr prCheck)
              ];
            };
            # No Nix on Windows: the job installs the release shell's rustc and
            # uv versions itself, and restores no cache, like every release build.
            build-windows = {
              name = "Build Windows binary and wheel";
              runs-on = "windows-2025";
              timeout-minutes = 45;
              permissions.contents = "read";
              defaults.run.shell = "bash";
              env.RUSTUP_TOOLCHAIN = windowsRust;
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                windowsRustInstall
                windowsUvInstall
                {
                  name = "Build binary";
                  run = "python scripts/release.py binaries --out dist --target-dir target/windows-release";
                }
                {
                  # The same target directory: the wheel reuses the binary's build.
                  name = "Build wheel";
                  run = "python scripts/release.py wheels --out dist --target-dir target/windows-release";
                }
                {
                  uses = uploadArtifact;
                  "with" = {
                    name = "release-windows";
                    path = "dist";
                    if-no-files-found = "error";
                    retention-days = 14;
                  };
                }
              ];
            };
            smoke-windows = {
              name = "Smoke test Windows";
              needs = "build-windows";
              runs-on = "windows-2025";
              timeout-minutes = 45;
              permissions.contents = "read";
              defaults.run.shell = "bash";
              env.RUSTUP_TOOLCHAIN = windowsRust;
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                {
                  uses = downloadArtifact;
                  "with" = {
                    name = "release-windows";
                    path = "dist";
                  };
                }
                windowsUvInstall
                {
                  # Both console-script wrappers, uv's and pip's, and that
                  # estus.exe exits when its launcher is killed.
                  name = "Install and run the artifacts";
                  run = "python scripts/release.py smoke dist";
                }
                wslTargetInstall
                windowsRustInstall
                {
                  name = "Run the Windows end-to-end suite against the release binary";
                  run = ''
                    python -m zipfile -e dist/estus-x86_64-pc-windows-msvc.zip release
                    ESTUS_E2E_ESTUS="$(cygpath -w "$PWD/release/estus-x86_64-pc-windows-msvc/bin/estus.exe")" \
                      bash scripts/windows-e2e.sh cargo test --locked --test windows_e2e -- --ignored --test-threads=1
                  '';
                }
              ];
            };
            # Only for this workflow's own runs. When publish.yml calls it, the
            # caller's retry job covers the whole run.
            retry = retryDispatch {
              needs = [ "build-linux" "build-macos" "build-windows" "smoke-linux" "smoke-macos" "smoke-windows" ];
              condition = "github.workflow == 'Release artifacts'";
            };
          };
        };
        # release-please keeps a release pull request up to date. When that is
        # merged it tags a draft release, and this workflow hands the tag to
        # publish.yml. Nothing here builds or publishes. It runs once the SSH
        # baseline suite has passed on a push to main, not on the push itself.
        # It still reads main as it is then, which can be a newer commit than
        # the one that passed; the release pull request's check and publish.yml
        # each require their own commit to have passed.
        "release-please.yml" = {
          name = "Release Please";
          on = {
            workflow_run = {
              workflows = [ "SSH baseline" ];
              types = [ "completed" ];
              branches = [ "main" ];
            };
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          # Never run two at once, so two runs cannot race over the release
          # pull request.
          concurrency = {
            group = "release";
            cancel-in-progress = false;
          };
          jobs.release-please = {
            name = "Release pull request";
            # Only a successful run for a push to this repository's main. The
            # branch filter alone would also match a fork's branch named main.
            # Nothing from the triggering run is checked out or downloaded.
            "if" = "github.event_name == 'workflow_dispatch' || (github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push' && github.event.workflow_run.head_repository.full_name == github.repository)";
            runs-on = "ubuntu-26.04";
            timeout-minutes = 10;
            permissions = {
              contents = "write";
              pull-requests = "write";
              issues = "write";
              actions = "write";
            };
            steps = [
              {
                id = "release";
                uses = releasePlease;
                "with" = {
                  config-file = ".github/release-please-config.json";
                  manifest-file = ".github/release-please-manifest.json";
                };
              }
              {
                # A pull request made with GITHUB_TOKEN triggers no workflows,
                # whatever permissions the token has. A dispatch is the
                # exception, so ask for the release check explicitly; it
                # attaches to the branch head, which is what the pull request
                # shows. Every time, not only when the branch changed: the
                # check requires the branch's base to have passed the suite,
                # and that may have just happened.
                name = "Check the release pull request";
                env = {
                  GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                  GH_REPO = "\${{ github.repository }}";
                };
                run = ''
                  gh pr list --state open --label "autorelease: pending" --json headRefName --jq '.[].headRefName' |
                    while read -r branch; do
                      gh workflow run ssh-baseline.yml --ref "$branch"
                    done
                '';
              }
              {
                # The tag was created with GITHUB_TOKEN too, so it starts no
                # workflow (checked: neither a tag push nor a published release
                # does). Dispatch publish.yml on the tag itself instead: it then
                # runs against the tag's commit, and its environments see a tag.
                name = "Start publishing";
                "if" = "steps.release.outputs.release_created == 'true'";
                env = {
                  GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                  GH_REPO = "\${{ github.repository }}";
                  TAG = "\${{ steps.release.outputs.tag_name }}";
                };
                run = ''gh workflow run publish.yml --ref "$TAG"'';
              }
            ];
          };
        };
        # Builds, tests and publishes one release. It only runs on a tag, and only
        # for a draft release whose tag is on main, which is what release-please
        # leaves behind. The release is taken out of draft last, once every
        # channel has succeeded, so nobody sees a release with missing files.
        "publish.yml" = {
          name = "Publish";
          on = {
            # release-please.yml dispatches this on the new tag. A tag pushed by
            # a person, or by release-please with a personal token, starts it
            # directly; the checks below still require a draft release.
            push.tags = [ "v*" ];
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          # Never cancel a publish that may be partway through.
          concurrency = {
            group = "publish-\${{ github.ref }}";
            cancel-in-progress = false;
          };
          jobs = {
            verify = {
              name = "Check the release";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 5;
              permissions = {
                # GitHub lists draft releases only to users with push access.
                contents = "write";
                actions = "read";
              };
              steps = [
                {
                  name = "Require an unpublished release on a tag on main that passed the suite";
                  env = {
                    GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                    GH_REPO = "\${{ github.repository }}";
                    REF_TYPE = "\${{ github.ref_type }}";
                    TAG = "\${{ github.ref_name }}";
                    SHA = "\${{ github.sha }}";
                  };
                  run = ''
                    set -euo pipefail
                    if [ "$REF_TYPE" != tag ]; then
                      echo "::error::Run this on a release tag, not a branch."
                      exit 1
                    fi
                    case "$TAG" in
                      v[0-9]*) ;;
                      *) echo "::error::$TAG is not a version tag."; exit 1 ;;
                    esac
                    draft=$(gh api "repos/$GH_REPO/releases" --paginate \
                      --jq ".[] | select(.tag_name == \"$TAG\") | .draft")
                    if [ "$draft" != true ]; then
                      echo "::error::There is no draft release for $TAG; only an unpublished release can be published."
                      exit 1
                    fi
                    status=$(gh api "repos/$GH_REPO/compare/main...$SHA" --jq .status)
                    case "$status" in
                      identical|behind) ;;
                      *) echo "::error::$TAG is not on main."; exit 1 ;;
                    esac
                    # The suite on main, for this commit. release-please.yml only
                    # runs after a successful run, but not necessarily one for
                    # the commit it tags.
                    passed=$(gh api "repos/$GH_REPO/actions/workflows/ssh-baseline.yml/runs?head_sha=$SHA&event=push&status=success" --jq .total_count)
                    if [ "$passed" -eq 0 ]; then
                      echo "::error::$SHA has no successful SSH baseline run on main. Publish again once it has: gh workflow run publish.yml --ref $TAG"
                      exit 1
                    fi
                  '';
                }
              ];
            };
            artifacts = {
              name = "Artifacts";
              needs = "verify";
              uses = "./.github/workflows/release-artifacts.yml";
              permissions = {
                contents = "read";
                actions = "write";
              };
            };
            publish-github = {
              name = "GitHub release assets";
              needs = "artifacts";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 15;
              permissions = {
                contents = "write";
                # Sigstore signing and the attestations API.
                id-token = "write";
                attestations = "write";
              };
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                {
                  uses = downloadArtifact;
                  "with" = {
                    pattern = "release-*";
                    merge-multiple = true;
                    path = "dist";
                  };
                }
                {
                  name = "Write checksums";
                  run = "python3 scripts/release.py checksums dist";
                }
                # Attest before anything is attached: if this fails, the draft
                # release is untouched and the run can simply be re-run.
                {
                  name = "Attest build provenance for every asset";
                  uses = attest;
                  "with".subject-path = "dist/*";
                }
                {
                  name = "List the files each SBOM describes";
                  run = "python3 scripts/release.py sbom-subjects dist --out sbom-subjects --expect ${lib.concatStringsSep " " releaseTargets}";
                }
              ]
              ++ map (target: {
                name = "Attest the ${target} SBOM";
                uses = attest;
                "with" = {
                  sbom-path = "dist/estus-${target}.cdx.json";
                  subject-checksums = "sbom-subjects/${target}.sha256";
                };
              }) releaseTargets
              ++ [
                {
                  name = "Attach everything to the draft release";
                  env = {
                    GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                    GH_REPO = "\${{ github.repository }}";
                    TAG = "\${{ github.ref_name }}";
                  };
                  run = ''gh release upload "$TAG" dist/* --clobber'';
                }
              ];
            };
            publish-pypi = {
              name = "PyPI";
              needs = "artifacts";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 15;
              # Trusted publishing: PyPI trusts this workflow and environment, so
              # there is no token to store.
              environment = "pypi";
              permissions = {
                contents = "read";
                id-token = "write";
              };
              steps = [
                {
                  uses = downloadArtifact;
                  "with" = {
                    pattern = "release-*";
                    merge-multiple = true;
                    path = "all";
                  };
                }
                {
                  # The binary tarballs are not Python distributions.
                  name = "Select the wheels and the sdist";
                  env.TAG = "\${{ github.ref_name }}";
                  run = ''
                    version="''${TAG#v}"
                    mkdir pypi
                    cp all/*.whl "all/estus-$version.tar.gz" pypi/
                    ls -l pypi
                  '';
                }
                {
                  uses = pypiPublish;
                  "with".packages-dir = "pypi";
                }
              ];
            };
            publish-crates = {
              name = "crates.io";
              needs = "artifacts";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 30;
              environment = "crates-io";
              # Trusted publishing: crates.io trusts this workflow and
              # environment, and the job exchanges its OIDC token for a
              # short-lived crates.io token. No secret is stored.
              permissions = {
                contents = "read";
                id-token = "write";
              };
              steps = nixInstall ++ [
                {
                  # Fetch the toolchain before asking for a token, so the
                  # short-lived token is only alive for the publish itself.
                  name = "Prepare the release shell";
                  run = "${releaseShell} cargo --version";
                }
                {
                  id = "auth";
                  # Exchanges the job's OIDC token for a crates.io token, and
                  # revokes it again when the job ends.
                  uses = cratesIoAuth;
                }
                {
                  name = "Publish the crate";
                  env.CARGO_REGISTRY_TOKEN = "\${{ steps.auth.outputs.token }}";
                  run = "${releaseShell} cargo publish --locked";
                }
              ];
            };
            finalize = {
              name = "Publish the release";
              needs = [ "publish-github" "publish-pypi" "publish-crates" ];
              runs-on = "ubuntu-26.04";
              timeout-minutes = 5;
              permissions.contents = "write";
              steps = [
                {
                  name = "Take the release out of draft";
                  env = {
                    GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                    GH_REPO = "\${{ github.repository }}";
                    TAG = "\${{ github.ref_name }}";
                  };
                  run = ''gh release edit "$TAG" --draft=false'';
                }
              ];
            };
            refresh-badges = {
              name = "Refresh README version badges";
              needs = "finalize";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 5;
              continue-on-error = true;
              permissions.contents = "read";
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                {
                  name = "Purge the crates.io and PyPI badges from Camo";
                  run = "python3 scripts/purge-release-badges.py";
                }
              ];
            };
            retry = retryDispatch {
              needs = [ "verify" "artifacts" "publish-github" "publish-pypi" "publish-crates" "finalize" ];
            };
          };
        };
        # Line coverage and test results of the network-free Rust tests, for
        # Codecov, and on main a from-scratch `cargo build --timings`. Neither
        # gates merging: the tests' gate is `nix flake check` in SSH baseline.
        "coverage.yml" = {
          name = "Coverage";
          on = {
            pull_request = { };
            push.branches = [ "main" ];
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          concurrency = {
            group = "\${{ github.workflow }}-\${{ github.ref }}";
            cancel-in-progress = true;
          };
          jobs = {
            coverage = {
              name = "Coverage and test results";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 45;
              permissions = {
                contents = "read";
                # Codecov authenticates the uploads with an OIDC token.
                id-token = "write";
                # cache-nix-action needs this for same-ref cache purging.
                actions = "write";
              };
              steps = nixInstall ++ [
                (rustStoreCache coverageCachePrefix)
                {
                  id = "reports";
                  name = "Run the tests with coverage";
                  run = "nix build -L --no-update-lock-file .#coverage --out-link coverage";
                }
              ]
              ++ codecovUploads {
                flag = "unit";
                lcov = "coverage/lcov.info";
                junit = "coverage/junit.xml";
              }
              ++ [
                (failOnJunit { python = "python3"; junit = "coverage/junit.xml"; })
                (trimStore "coverage")
              ];
            };
            # Windows-only code is compiled out of the Linux run above. No Nix
            # on Windows, so rustup and prebuilt cargo-llvm-cov and nextest run
            # the unit tests that cover Windows code, with the same nextest
            # profile. The rest of the unit suite is not portable yet.
            windows = {
              name = "Windows coverage and test results";
              runs-on = "windows-2025";
              timeout-minutes = 45;
              permissions = {
                contents = "read";
                id-token = "write";
              };
              defaults.run.shell = "bash";
              steps = [
                {
                  uses = checkout;
                  "with".persist-credentials = false;
                }
                {
                  name = "Install Rust ${windowsRust}";
                  run = "rustup toolchain install ${windowsRust} --profile minimal --component llvm-tools-preview";
                }
                {
                  uses = installAction;
                  "with".tool = "cargo-llvm-cov,cargo-nextest";
                }
                {
                  id = "reports";
                  name = "Run the Windows unit tests with coverage";
                  run = ''
                    cargo +${windowsRust} llvm-cov nextest --locked --lib --profile ci \
                      --ignore-run-fail --lcov --output-path lcov.info \
                      -E 'test(/^(ssh::windows|server::admission)::/)'
                  '';
                }
              ]
              ++ codecovUploads {
                flag = "windows";
                lcov = "lcov.info";
                junit = "target/nextest/ci/junit.xml";
              }
              ++ [ (failOnJunit { python = "python"; junit = "target/nextest/ci/junit.xml"; }) ];
            };
            build-timings = {
              name = "Build timings";
              # From scratch, dependencies included: worth it once per change
              # to main, not on every pull request push.
              "if" = "github.event_name != 'pull_request'";
              runs-on = "ubuntu-26.04";
              timeout-minutes = 45;
              permissions.contents = "read";
              steps = nixInstall ++ [
                # From scratch anyway; saving would replace coverage's cache.
                (restoreStoreCache coverageCachePrefix)
                {
                  name = "Build with cargo --timings";
                  run = ''
                    nix build -L --no-update-lock-file .#build-timings --out-link timings
                    cat timings/summary.md >> "$GITHUB_STEP_SUMMARY"
                  '';
                }
                {
                  uses = uploadArtifact;
                  "with" = {
                    name = "build-timings";
                    path = "timings/cargo-timing.html";
                    if-no-files-found = "error";
                    retention-days = 30;
                  };
                }
              ];
            };
          };
        };
        # Findings as SARIF in GitHub code scanning, so they show on the changed
        # lines of a pull request and in the Security tab. The blocking gates stay
        # in `nix flake check`; this adds zizmor's online audits, which need the
        # network and so can't run in the build sandbox, and clippy's findings as
        # annotations.
        "code-scanning.yml" = {
          name = "Code scanning";
          on = {
            push.branches = [ "main" ];
            pull_request = { };
            # Online audits can change with no change here: a pinned action can
            # turn out to be vulnerable, or a tag can move.
            schedule = [ { cron = "17 4 * * 1"; } ];
            workflow_dispatch = { };
          };
          permissions.contents = "read";
          concurrency = {
            group = "\${{ github.workflow }}-\${{ github.ref }}";
            cancel-in-progress = true;
          };
          jobs = {
            zizmor = {
              name = "zizmor";
              "if" = sameRepository;
              runs-on = "ubuntu-26.04";
              timeout-minutes = 15;
              permissions = {
                contents = "read";
                security-events = "write";
              };
              steps = nixInstall ++ [
                {
                  # The regular persona, as in the flake check. The pedantic one
                  # mostly asks for YAML comments, which generated workflows can't
                  # carry. GH_TOKEN enables the online audits: impostor commits,
                  # known-vulnerable actions, ref confusion and stale pins.
                  name = "Audit the workflows, including online audits";
                  env.GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                  run = "nix shell --no-update-lock-file --inputs-from . nixpkgs#zizmor --command zizmor --format sarif --no-exit-codes . > zizmor.sarif";
                }
                {
                  uses = uploadSarif;
                  "with" = {
                    sarif_file = "zizmor.sarif";
                    category = "zizmor";
                  };
                }
              ];
            };
            clippy = {
              name = "clippy";
              "if" = sameRepository;
              runs-on = "ubuntu-26.04";
              timeout-minutes = 30;
              permissions = {
                contents = "read";
                security-events = "write";
              };
              steps = nixInstall ++ [
                {
                  # Without -D warnings: the gate is checks.clippy; this records
                  # every finding, so it can be shown on the lines it concerns.
                  name = "Run clippy";
                  run = "nix develop --no-update-lock-file .#lint --command cargo clippy --locked --all-targets --all-features --message-format=json > clippy.json";
                }
                {
                  name = "Convert to SARIF";
                  run = "nix shell --no-update-lock-file --inputs-from . nixpkgs#clippy-sarif nixpkgs#sarif-fmt --command sh -c 'clippy-sarif < clippy.json | tee clippy.sarif | sarif-fmt'";
                }
                {
                  uses = uploadSarif;
                  "with" = {
                    sarif_file = "clippy.sarif";
                    category = "clippy";
                  };
                }
              ];
            };
          };
        };
        # OpenSSF Scorecard: a weekly supply-chain hygiene score, published for the
        # README badge and uploaded as SARIF. Publishing only works if this
        # workflow keeps to Scorecard's rules: no workflow-level env, defaults or
        # write permissions, and only approved actions in the job, so no run steps.
        "scorecard.yml" = {
          name = "Scorecard";
          on = {
            push.branches = [ "main" ];
            schedule = [ { cron = "23 5 * * 1"; } ];
          };
          permissions.contents = "read";
          jobs.analysis = {
            name = "Scorecard analysis";
            runs-on = "ubuntu-26.04";
            timeout-minutes = 15;
            permissions = {
              contents = "read";
              actions = "read";
              security-events = "write";
              # Signs the results, so the Scorecard API can trust where they came
              # from before it publishes them.
              id-token = "write";
            };
            steps = [
              {
                uses = checkout;
                "with".persist-credentials = false;
              }
              {
                uses = scorecardAction;
                "with" = {
                  results_file = "results.sarif";
                  results_format = "sarif";
                  publish_results = true;
                  fail_on_publish_error = true;
                };
              }
              {
                "if" = "always()";
                uses = uploadArtifact;
                "with" = {
                  name = "scorecard-sarif";
                  path = "results.sarif";
                  retention-days = 5;
                };
              }
              {
                "if" = "always()";
                uses = uploadSarif;
                "with".sarif_file = "results.sarif";
              }
            ];
          };
        };
        # Re-runs a finished run's failed jobs when GitHub itself failed to run
        # them: the job never got a runner, or its runner died. A job that ran and
        # failed is left alone, and a run is tried at most three times. Dispatched
        # by the retry job at the end of the workflows above; scripts/ci-retry.sh
        # makes the decision, and can be run by hand with DRY_RUN=1.
        "ci-retry.yml" = {
          name = "CI retry";
          on.workflow_dispatch.inputs.run_id = {
            description = "Workflow run to inspect and, if GitHub failed to run its jobs, re-run";
            required = true;
            type = "string";
          };
          permissions.contents = "read";
          concurrency = {
            group = "ci-retry-\${{ inputs.run_id }}";
            cancel-in-progress = false;
          };
          jobs.retry = {
            name = "Re-run infrastructure failures";
            runs-on = "ubuntu-26.04";
            timeout-minutes = 20;
            permissions = {
              contents = "read";
              actions = "write";
              checks = "read";
            };
            steps = [
              {
                uses = checkout;
                "with".persist-credentials = false;
              }
              {
                name = "Re-run the run's failed jobs if GitHub failed to run them";
                env = {
                  GH_TOKEN = "\${{ secrets.GITHUB_TOKEN }}";
                  GH_REPO = "\${{ github.repository }}";
                  RUN_ID = "\${{ inputs.run_id }}";
                };
                run = "bash scripts/ci-retry.sh";
              }
            ];
          };
        };
      };
      rendered = lib.mapAttrs (name: workflow:
        pkgs.writeText "${name}.json" (builtins.toJSON workflow)
      ) workflows;
      generated = pkgs.runCommand "github-workflows" {
        nativeBuildInputs = [ pkgs.remarshal pkgs.python3 ];
      } ''
        mkdir -p "$out"
        ${lib.concatStringsSep "\n" (lib.mapAttrsToList (name: file: ''
          printf '%s\n' '# Generated from nix/ci.nix. Run: nix run .#generate-workflows' > "$out/${name}"
          remarshal --from json --to yaml-1.1 --yaml-style-newline '|' --width inf ${file} >> "$out/${name}"
        '') rendered)}
        python3 ${./annotate-action-pins.py} ${./ci.nix} "$out"/*.yml
      '';
      generateWorkflows = pkgs.writeShellApplication {
        name = "generate-workflows";
        runtimeInputs = [ pkgs.git pkgs.coreutils ];
        text = ''
          root=$(git rev-parse --show-toplevel)
          mkdir -p "$root/.github/workflows"
          install -m644 ${generated}/* "$root/.github/workflows/"
        '';
      };
      ci = pkgs.writeShellApplication {
        name = "ci";
        text = ''
          : "''${DOCKER_HOST:?set DOCKER_HOST to the Docker-compatible Unix socket}"
          export ESTUS_TEST_FIXTURE=${config.legacyPackages.ssh-fixture-image}
          exec ${config.legacyPackages.ssh-acceptance}/bin/ssh-baseline
        '';
      };
      # What a store cache keeps: dependency builds, the vendored crate sources
      # and the flake inputs. Everything else is either rebuilt from the
      # change's own source anyway or fetched from a binary cache.
      storeRoots = paths: pkgs.writeText "estus-ci-store-roots" (lib.concatLines (map toString paths));
      flakeInputs = lib.mapAttrsToList (_: input: input.outPath) (removeAttrs inputs [ "self" ]);
      vendor = estusBuild.depsArgs.cargoVendorDir;
    in
    {
      legacyPackages.github-workflows = generated;
      legacyPackages.ci-store-roots = {
        baseline = storeRoots ([ estusBuild.cargoArtifacts estusBuild.testCargoArtifacts vendor ] ++ flakeInputs);
        lint = storeRoots ([ estusBuild.cargoArtifacts estusDev.msrvCheck.cargoArtifacts vendor ] ++ flakeInputs);
        coverage = storeRoots ([ config.legacyPackages.coverage.cargoArtifacts vendor ] ++ flakeInputs);
      };
      # The checks split between SSH baseline's jobs. `platform` runs on every
      # platform; `lint`, every other check, runs once, on Linux x86-64. clippy
      # also runs on macOS, which has code of its own; the Windows job lints
      # Windows.
      legacyPackages.ci-checks =
        let
          platformNames = [ "package" "tests" "wheel" "hm-module" "hm-module-validation" ]
            ++ lib.optional pkgs.stdenv.hostPlatform.isDarwin "clippy";
        in
        {
          platform = pkgs.linkFarm "estus-platform-checks" (lib.getAttrs platformNames config.checks);
          lint = pkgs.linkFarm "estus-lint-checks" (removeAttrs config.checks platformNames);
        };
      checks.workflows = pkgs.runCommand "github-workflows-current" {
        nativeBuildInputs = [ pkgs.diffutils ];
      } ''
        diff -ru ${generated} ${../.github/workflows}
        touch "$out"
      '';
      # Static security analysis of the workflows. It reads the generated files,
      # which checks.workflows keeps identical to the committed ones. Offline,
      # because the build sandbox has no network: the online audits only check
      # pins against GitHub, and the actions here are already pinned by SHA.
      checks.zizmor = pkgs.runCommand "github-workflows-zizmor" {
        nativeBuildInputs = [ pkgs.zizmor ];
      } ''
        export HOME="$TMPDIR" NO_COLOR=1
        zizmor --offline --no-progress --config ${../.github/zizmor.yml} ${generated}/*.yml
        touch "$out"
      '';
      apps = {
        generate-workflows = {
          type = "app";
          program = lib.getExe generateWorkflows;
        };
      } // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        ci = {
          type = "app";
          program = lib.getExe ci;
        };
      };
    };
}
