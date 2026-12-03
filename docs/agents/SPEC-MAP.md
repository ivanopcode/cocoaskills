# Specification to implementation

The normative tree is 015993db5b8172b3439ba0b1757a041c0057d6f4. “Operational” denotes a production path with local fixture evidence. “Partial” identifies a remaining contract or evidence gap. “Inspection” means the tool can validate data without establishing live execution authority. Family counts and individual limitations are in CONFORMANCE.md. No formal conformance qualification has been performed.

| Environments section or amendment | Module / P1 slice | Relevant corpus | Status and boundary |
|---|---|---|---|
| §1.1 diagnostics, §1.2 source snapshots | agent_profiles_store, agent_profiles_graph / 2 | v1 | Operational local capture and protected input checks |
| §1.3 lock identity, §1.4 requirements, ranges, resolution | agent_profiles, agent_profiles_versions, git_admission / 2–3 | v1, environments-repair-preserve-lock | Commit/state pins, CCJ, version selection, bounded Git resolution. Remaining graph cases in the family ledger |
| §2.1 package shape and diagnostics | agent_profiles_graph, agent_profiles_store / 2 | v1, profile-skill-directories-v1 | Closed context declarations. Directory support is bounded by the package reader |
| §§2.2–2.3 MCP packages, naming, surfacing | agent_profiles_graph, agent_env_adapters / 2,8 | v1 | Package closure and typed projection. Per-vendor launch guarantees differ |
| §§3–3.1 instructions and system modules | agent_profiles_store, agent_env_surfaces / 2,4 | v1 | Separate root and admitted system channels |
| §4 store and integrity | agent_profiles_store, agent_env_validation / 2,11 | environment-store-verification-v2 | Entry, owner, file type and pin checks. Runtime and offline policy cases tabulated separately |
| §§5.1–5.4 header, monolithic/referenced/empty | agent_profiles_store, agent_env_surfaces / 4,8 | v1 | Admitted forms vary by adapter. Unsupported forms refuse |
| §§5.5–5.7 system output, hashes, diagnostics | agent_env, agent_env_adapters / 4,5 | v1, environments-muse-v4 | Owned deterministic projections and drift checks. No invented Muse prompt channel |
| §5.8 MCP outputs and MCP runtime pins | agent_env_adapters, agent_run / 5,8 | v1 | Agent-specific descriptors, regular-file checks and machine environment-name admission |
| §§6–6.1 composition, precedence, conflicts | agent_profiles_graph, agent_profiles / 2,3 | v1 | Overlay composition and atomic selection. See profile review |
| §7.1 home controls and skill targets | agent_env_adapters, agent_env / 4,8 | v1, muse-native-v1, antigravity-managed-home-v1 | Six managed adapter layouts. Skills-only targets use their existing surfaces. Windows home operations refuse |
| §7.2 context forms and §7.3 prompt transport | agent_env_surfaces, agent_run / 4,6,8 | v1, environments-muse-launch-argv | Registry-shaped inert and active channels. Root exclusivity differs between Muse interactive/exec and serve |
| §7.4 credentials, seeds, isolation | agent_env_seeds, agent_env_adapters, agent_login / 8–9 | codex-seed-c-v1, login-readiness-v1, local-setup-token-v1 | File metadata, private origins, seed C and interactive login wrapper. Secret injection and actual identity verification have separate limits |
| §§7.5–7.6 shadowing and secondary fixed-home targets | agent_env, agent_env_surfaces / 8 | v1 | Partial shadow detection and controlled native projections |
| §§7.7–7.9 diagnostics, MCP channels, version records | agent_env, agent_run, TURN-INTERFACES.md / 6,8 | v1, antigravity-managed-home-v1 | Verified local help versions and adapter-specific residuals recorded |
| §7.10.1 private trust records, §7.10.2 repository identity | agent_env_trust / 8 | workspace-trust-v1 | Local exact path, remote and root-commit identity. Stale evidence lapses |
| §7.10.3 consent, §7.10.4 binding, §7.10.5 revocation/recovery | agent_env_trust, agent_run / 6,8 | workspace-trust-v1, workspace-trust-policy-grant-v1 | Explicit and native launch records. Complete policy-derived and implicit-bind lifecycle remains separate |
| §8.1 modes, §8.2 marker | agent_env / 4 | v1, codex-seed-c-v1 | Managed vs in-place ownership and explicit foreign-marker takeover |
| §§8.3–8.3.1 backups and write discipline | agent_env, transactions / 4 | v1, managed-home-snapshot-v1 | Reuses manager journal with named preimages and restore |
| §§8.4–8.5 drift, absence and refusal | agent_env, agent_profiles_store / 4,11 | v1, environment-store-verification-v2 | Protected reads, foreign ownership, credential fork and symlink negatives |
| §9.1 install, resolve and closure audit | agent_profiles_graph / 2–3 | context-detectors, v1 | Strict audit at install. Scoped findings and remaining legacy migration evidence in CONFORMANCE.md |
| §§9.2–9.3 current, update, remove and scoped use | agent_profiles, agent_env / 3,4 | profile-generations-v1, v1 | Registered generations and transactions. Full successor proof is separate |
| §9.4 scoped skills and commands | agent_profiles_commands, agent_env_surfaces / 9–10 | profile-skill-directories-v1, profile-skill-plan-v1, profile-command-roots-v1, profile-command-path | Real protected command generation and execution for supported Go roots |
| §§9.5–9.7 onboarding, import and diagnostics | agent_profiles / 3 | v1 | Native import and explicit selection have bounded scope |
| §9.8 preparation and login | agent_login, agent_profiles_prepare / 9 | login-readiness-v1, local-setup-token-v1 | Report-only non-interactive preparation. Backend proof depends on the current caller |
| §§10.1–10.2 resolution, D0018, fragment revisions | agent_env, agent_run / 5–6 | environments-muse-v4, environments-muse-launch-argv, home-leases-v1 | Versioned fragments and permission veto. Managed/native and hosted paths share launch planning |
| §§10.3–10.4 influence boundary, refusals | agent_env_adapters, agent_run / 5–7 | v1, profile-codex-settings-v1 | Registry controls env and argv. New role model declarations are documented in a separate proposal |
| §10.5 materialization and lifetime | agent_env_snapshot, agent_leases, agent_process_lease / 5,11 | managed-home-snapshot-v1, home-leases-v1 | Relocatable export and local custody. Remote bind/release without an independent observation refuses |
| §10.6 leaf-1 project context and D0028 | agent_project_context / 11 | project-context-leaf1-v1 | Inspection of exact records and modes. There is no deployed certified strict launch |
| §§11–11.1 umbrella discovery | agent_discovery / 6 | v1 | An unknown subcommand resolves only inside trusted roots. PATH-only candidates refuse |
| §12 status, garbage collection and integrity | agent_env, agent_profiles / 4,11 | v1, environment-store-verification-v2 | Local currency, backups, history and store operations. Full retention evidence is incomplete |
| §§12.1–12.2 machine and fleet knobs | config, agent_config / 1 | v1 | v1 compatibility, v2/v3 environment knobs, scoped later carriers. Backed-up user writes and locked-policy tests |
| §§13–13.1 original and additive conformance | agent_env_validation, tests/test_agent_vector_contracts.py / 12 | All 26 requested families | SHA-256-pinned archive, separate wire/operation counts, no OS certification |
| Manager §12.2–12.8 repair, profile switching, materialization, snapshot and status | agent_profiles, agent_env, agent_env_snapshot / 3–5,11 | v1, managed-home-snapshot-v1, environments-repair-preserve-lock | Private store and mutation journal. Specific gaps in each family handoff |
| D0017, CIP-0003, CIP-0015/D0024, D0032 | agent_env_adapters, agent_env_seeds, agent_login / 8–9 | login-readiness-v1, local-setup-token-v1, muse-native-v1 | Agent-specific auth ownership. File presence and authenticated service login are separate facts |
| CIP-0017, CIP-0018, CIP-0033 | agent_env_adapters, agent_run, agent_models / 7–9 | muse-native-v1, antigravity-managed-home-v1, profile-codex-settings-v1 | Preserve frozen wire and empty settings vocabulary. Provider extension lives outside the frozen manifest |
| CIP-0007, CIP-0040, v9 | agent_profiles_commands, agent_run / 10 | profile-command-path, profile-command-roots-v1 | Native command bytes and receipt verified before PATH application |
| CIP-0014, CIP-0027 | agent_env_snapshot, agent_env_origin / 11 | managed-home-snapshot-v1, provisioning-origin-v1 | Snapshot and saved origin enforce independent boundaries |
| Effective posture and machine Claude environment | agent_posture, agent_machine_claude / 1,6,11 | effective-posture-v1, machine-claude-env-v1 | Offline posture records do not grant execution. Only documented machine-owned Claude settings can enter its child |
| Local hosted launch selection, CIP-0016/CIP-0023 | agent_run, station_host / 5–6 and P2 | local-hosted-launches | csk uses explicit native and station entry points. The retired backend and full upstream receiver selection matrix are outside that local route |

Future, not normative in P1: CIP-0008, 0009, 0011, 0019, 0028, 0032, 0034, 0037, 0038, 0039, and host notification. CIP-0024 belongs to P2. CIP-0035 and CIP-0036 are Draft inputs for P3.
