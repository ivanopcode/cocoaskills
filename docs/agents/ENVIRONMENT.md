# Private validation environment

Work began on 2026-12-02 and continued on 2026-12-03, Asia/Tbilisi. The host was macOS 27.2.1 (26B131), arm64. The private source checkout is `~/Downloads/csk-agents/work/csk`. The main QA scratch is `/private/tmp/csk-agents.TSmbTu`. Evidence copies in the delivery directory summarize results from multiple source checkpoints. Counts from overlapping runs must not be added.

## Sources and actions

| Input | Identity / operation |
|---|---|
| Base | Local clone and private fetch of csk-0250.bundle. Verified `1e2c83047648ceb6d4aa6ff538677182e4fbe2ee`, prerequisite `0e8590fde1030ba83bcb0f22906310eb5df4219b`. Base commit has no embedded gpgsig |
| Environment spec | Private reference clone, git show origin/main, `015993db5b8172b3439ba0b1757a041c0057d6f4` |
| Book | Read-only git show of chapters 07/24 at `bc1132c9d9be60864ef7195efa83215357ad3011` |
| Reference manager / launcher | `902bc73f26dff006e8bc9ad940670d4cc89e4633` / `fffa6cf854b89de9c044f7abb1655cd33d863e5d` |
| Session host / a2a | `ee09f90e9d44509343cc32ac6329e2a6c242f560` / `02f9a6ef2005dffd5d10cb3d53b68b266b05b697` |
| Existing bench supervisor | Read-only source. SHA-256 `1282f067041da3ce5a1399ea9935fea76c8d1aae2225723b32ba5ec81c63d743`. Neither live station was inspected or changed |
| Input reports | STATUS-AND-PROPOSAL.md SHA-256 `f8f2d6a3872ef2305d0e3413d4899be1828458675578a1bc4fbbf07ccd895272`. GUI-PROBES.md `ec1b80bc10aa4aa72d91a51c55183b0b86a7b31a9e9da9722170a70f44e023d8` |
| Signing | Sourced the configured agent-git-env. The configured swarm socket had no identities. Public-key fixture tests used disposable keys. No alternate human signing identity was used |
| Tracking | Local task TASK-261202-m1kxu1. No push, PR, published issue or external message |

## Isolated execution

Every test checkout or fixture used absolute physical paths under task-owned scratch. The launch environment set HOME, USERPROFILE, XDG_CONFIG_HOME, XDG_CACHE_HOME, XDG_DATA_HOME, XDG_STATE_HOME, TMPDIR, TMP, TEMP, GOCACHE, GOMODCACHE and GOPATH to owned directories. Go used local toolchains with telemetry off. Linux test processes ran as an unprivileged guest user. Network services in protocol tests were synthetic loopback or private pipe/socket processes. Native installation, macOS Keychain and real account login were outside the probes.

The existing Wildberries venv's Python link was broken. The working sibling venv supplied Python 3.12.13, pytest and jsonschema without modifying that venv. The originally selected Go 1.25.5 did not meet the candidate's build contract. The installed Go 1.26.10 SDK was used with isolated caches and a fixture manager installation. For wheel packaging, a separate scratch Python 3.13 venv received public binary build dependencies from a local wheelhouse. No software was installed into the host toolchain or a personal agent home.

The Linux guest used the official Ubuntu Noble ARM64 cloud image, SHA-256 `50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`, verified against the published checksum. QEMU HVF used a disposable qcow2 overlay, read-only cidata image, direct serial evidence and `-nic none`. Inputs and binary Python wheels were downloaded on the host into scratch before boot. An early guest seed used a filename the guest ISO mount could not locate. Its corrected source archive and an explicit typing_extensions wheel were used for subsequent runs. Each guest powered itself off.

## Native interface probes

Static help and registry commands ran with a clean HOME, XDG and tmp per binary under a seatbelt profile that denied networking, personal agent state and Keychain access. Success means only the requested static command succeeded. The receipt file includes child PIDs.

- Claude Code 2.1.333 — version, help, agents help and attach help exited 0. `agents --json` in a new empty registry returned `[]`.
- OpenCode 1.18.30 — version and serve/run/attach/acp help exited 0.
- pi 0.84.2 — version and help exited 0. Installed RPC and JSON-mode documentation supplied the event definitions.
- agy 1.5.17 — version, help, models help and acp help exited 0. A models help call with --gemini_dir selected also exited 0.
- Muse 1.4.25-R9361.1 — version, help, exec/sessions/session-message help and static MSP schema export. The stable schema SHA-256 is `8c535c6d4ddaf736c06d3fedcaf28e64a61b9ba20cbc3f6c7bea385d2a073b25`. An empty-registry invocation exited 1 in the restrictive sandbox. It yielded no live-target evidence.
- Gemini package metadata reported 0.54.4. Its isolated help/version commands exited 1. Codex help was not executed because the installed binary resolves into the excluded personal Codex tree. Its app-server reference implementation and fake protocol servers were used.
- No real GUI application, live session, real mail account, Dock integration, native credential store or signing/notarization ceremony was started.

## Test entry points

The principal agent suite uses `python -m pytest -q tests/test_agent*.py tests/test_station*.py`. Independent slices also ran narrower production-entry tests, negative cases and deliberate control mutations. The type-check command used the repository's strict settings and `--follow-imports=silent` for the changed modules. Packaging uses `python -m build --wheel --no-isolation` with an independently populated private build environment and a normal installed console-script smoke test.

Legacy validation used the existing RELEASED_SUITE_PIN for released tests, the original candidate revision `6001dc33281b94a4ec7442ab15278550dd0f51d9` for its Go/schema-8 jobs and the original draft-source pin. The two release pin files were not changed. Candidate upstream VALIDATION.md for the exact base reported 25,185 passed, 333 skipped, 19 failed and 106 errors in its ordinary core partition. The original report and the current runs are distinct evidence.

The first legacy run denied even local TCP bind. A bounded control reproduced PermissionError. A corrected sandbox permitted loopback bind and kept external network access denied. A separate CLI golden run initially lacked a Git object database for the historical CLI. A second run reproduced the read-only tripwire error caused by the macOS xcrun git shim's cache diagnostic. The final golden replay used the private checkout's full history and the direct Xcode Git executable. All 76 exercised cases passed and two skipped. The bootstrap force-replacement race was fixed and included in that replay.

See the delivery's evidence files for exact aggregate results, source snapshot IDs, failed or skipped lanes and mutation outcomes. No release-CI status or formal conformance certificate was generated.

## Observed checkpoints

| Checkpoint | Command group | Exit | Observation |
|---|---|---:|---|
| macOS / machine-02 | Machine wire fixtures and original config tests | 0 | 219 passed |
| macOS / turns-04 | Native/hosted entry points, machine, config, OpenCode | 0 | 245 passed |
| macOS / agents-full-01 | All agent/station test modules at that checkpoint | 0 | 686 passed, 1 skipped |
| macOS / frozen-full-01 | Agent and station suites plus existing transaction, skillspec and bounded-allocation suites | 0 | 1,045 passed, 3 skipped. QA tree 9213b87f2173409cda6c633aa43000128e1c8e1e |
| macOS / review-final-07 | Session identities, hook rollover, terminal receipts, pipe bound, reservations, login, discovery and native entry points | 0 | 30 passed. Subsequent overflow/reconcile retry added one passing public lifecycle test |
| macOS / candidate-01 | Existing test_builds_go_v1, test_schema8_candidate_conformance and test_go_build_e2e against the pinned candidate checkout | 0 | 389 passed, 4 skipped |
| macOS / golden-rerun-03 | Existing CLI v1 golden matrix plus bootstrap force/if-missing races | 0 | 76 passed, 2 skipped |
| macOS / whole-project typing | Packaged checkout with generated version module. Strict mypy --platform linux src/csk | 0 | 190 source files. Running on the unbuilt macOS checkout separately reported the absent generated version and two pre-existing Darwin waitid type errors |
| Linux / 007 | Agent and station modules, Python 3.12.3, QEMU ARM64, three pytest workers | 0 | 684 passed, 3 skipped. Earlier Linux runs surfaced real symlink diagnostics, fixture commit reuse and workspace/Keychain assumptions. The rerun used the corrected inputs and product fixes |
| Mutation controls | Invalid machine schema, incorrect Codex turn receipt, suppressed kernel lease check | 1 each, expected | Each altered implementation failed on its target assertion. Further station, posture, network-contact and orphan-recovery controls are recorded in their own handoffs |
| Legacy initial core attempt | Ordinary tests under first outer sandbox, four workers | 2, interrupted | 17,558 passed, 126 skipped, 97 failed and 139 errors before interruption. A direct local-bind control proved the harness unusable for required loopback fixtures. It was replaced |
| Package build | build --wheel --no-isolation in a private venv, followed by local wheel install | 0 | Pure-Python wheel, including packaged wire schemas and plugin entry points. SCM-derived metadata uses the base's 0.24.2.dev42 identity. No release tag was created |

Real CLI probe commands and PIDs are in evidence/help-probes.txt. Static output is in evidence/help/. The seatbelt profile and driver are archival copies with the original scratch paths. Slice-specific command and result evidence is indexed beside the restored tree. The overall ordinary regression verdict is reported separately in the final validation section below.

The additional generation-evidence inspection ran seven isolated tests. The independently executed upstream tools/validate.py returned 0 and reported 75 schemas and 1,294 vector files. These are reference-model results and are excluded from the csk runtime counts. Corpus and schema copies retain the original MIT licence and notice under src/csk/agent_schemas.

## Final validation

The initial full ordinary run at tree ffba62ba508efbca35cf5bc9773a90cc4a7e3265 had 27,651 passes, 212 skips, 82 failures and four setup errors. Paired replay of all 86 unsuccessful IDs on the candidate and on pristine 1e2c830 first revealed six candidate-only differences. These were fixed. The next matched replay had seven passes, 75 failures and four setup errors on both revisions with identical unsuccessful node IDs. The original historical launcher object was then restored, real PTYs were enabled only for the fixture and the Paramiko test dependency was supplied in scratch.

A separate compatibility pass closed previously inherited issues. The documented caller-table regeneration added exactly one observed substitution label to read_lock. All 11 original drift and negative controls passed with regeneration disabled. SSH fixtures use a fresh host key, /dev/null server config and loopback bind. Eight actual rejection and transport tests passed. Case-sensitive APFS volumes now use sparse images under each disposable fixture, mounted in the same scratch tree, with no eraseDisk command. Three native tests passed. FD/handle publication stamping repaired the original released GC observation while preserving no-follow semantics. Its unchanged assertion and adjacent controls passed, with native Windows verification outstanding.

| Gate | Pytest result or receipt |
|---|---|
| macOS arm64, final agent/station suites and adjacent regressions | 1707 passed, 5 skipped in 66.62s (0:01:06) |
| Ubuntu ARM64, complete guest source and platform-selected adjacent regressions | 1331 passed, 37 skipped in 73.67s (0:01:13) |
| Full existing ordinary suite, macOS resource split | 5 failed, 27715 passed, 213 skipped, 2 warnings in 1336.90s (0:22:16) |
| 19 original native-resource cases run outside the outer seatbelt with isolated homes and task-owned resources | 15 passed, 4 skipped in 22.93s |
| Whole draft-source file in a single process plus the Apple SSH control with its development package metadata | 329 passed, 1 skipped, 1 warning in 42.78s |
| Released protocol at the unchanged release pin | 1053 passed, 1 skipped in 1175.38s (0:19:35) |
| Candidate Go/schema-8/E2E at the unchanged candidate pin | 389 passed, 4 skipped in 363.64s (0:06:03) |

The parallel ordinary run reported five failures. The draft-source JUnit accounting assertion requires a whole module in one process, and the Apple SSH probe requires Paramiko distribution metadata in addition to the importable module. The complete serial module and dependency replay passed, leaving three native macOS MCP verification cases listed in evidence/legacy-remaining.txt. Their production oracle rejects the installed Proxyman bundle/helper under the test conditions. The same IDs failed on the supplied base. The real app, the trust policy, and the personal Keychain were left untouched. A synthetic verifier is not counted as a passing native test. The 19 separately declared native-resource items are listed in evidence/native-resource-cases.txt. They include the loopback-only test sshd, case-sensitive mounts, nested sandbox checks and disposable shell or process fixtures.

Original cases are counted in their reported runs; overlapping replays are not totals. The ship-core checkout ran the same legacy files as the delivery. Later edits to new agent modules were verified in the final cross-platform agent suites.

The shipping wheel was installed in a scratch environment. Its console script installed a role, resolved a fragment, loaded the packaged draft corpus and propagated exit 17. An unannounced atomic filesystem deposit woke the installed host and was applied exactly once by a fake runtime. Strict project-wide mypy ran on the packaged source with the Linux target. Exact outputs are in evidence/ and source verification in TREE.txt. The independent specification oracle validated 75 schemas and 1,294 vector files. This does not add csk runtime passes.

The configured signing socket had no identities, and the supplied base contains no embedded commit signature. No implementation commit was created. Source identity is provided by the Git tree and the independently communicated SHA-256 of the bundle. Both independent restores compare every tracked file's bytes and executable bit. Authoring used Codex; the writing lanes had no trusted exact model ID. The independent static reviewer was invoked as gpt-6.2-astra.

Private raw logs listed in runs.tsv are retained under ~/Downloads/csk-agents/work/.temp/qa-results/. The delivery contains shareable summaries and sanitized residual IDs. Temporary disks, guest accounts and test caches are not part of the bundle. No personal agent, real account or GUI session was used as the recipient of a test message.

The final agent/adjacent suite ran against QA tree 81eba8e9a321947705c0dbc7ef39266a2dd2218b on both platforms. Darwin kqueue and Linux inotify were exercised with unannounced incoming files. Production code and tests are byte-identical to the final package. The ordinary partition began at 644d93a7c93f92e3b0264639b6f79070a0d2bdc1. Later changes to station/profile modules and their fixtures were exercised by the final agent suite. The shipping wheel contained the final directory spool, and its installed host consumed the published item once. The strict Linux-target mypy run covered 194 files.
