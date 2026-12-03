# Local hosted launch vector applicability

**3 of 54 upstream observations have matching local CLI evidence.** The three cover native-no-selection for Claude Code, Codex and Muse. Another three observations demonstrate the route-equivalent explicit CocoaSkills command. They are outside the exact upstream selector count. At spec origin/main commit 015993db5b8172b3439ba0b1757a041c0057d6f4, conformance/local-hosted-launches/cases.json contains 18 semantic cases. Its README requires each case through the actual launcher selection entry point for Claude Code, Codex and Muse. Each case has a forbidden observation. Receiver lookup includes attempted contact. These are operational observations with no wire accept/refuse count.

## Entry-point evidence

**Targeted selection test.** tests/test_agent_hosted_selection.py::test_native_selection runs the public csk CLI under a PTY with task-local homes, a disposable Git repository and three distinguishable fake executables. The suite reads the pinned original cases. A ready synthetic Unix listener represents local availability. A launcher-side observer records access to the local station directory, lookup of receiver commands, and socket connection attempts. In each clean invocation the selected child records its own executable and terminal stdin/stdout and the observer records zero receiver lookups. A paired plant on the same native route performs a station-directory lookup, a receiver-command lookup and a local socket connection. It must match the original forbidden observation while the same native child still executes. The instrument covers the Python launcher and the local discovery surfaces in this implementation. It does not exercise a CIP-0016 receiver.

- **Native.** tests/test_agent_machine_claude.py::test_machine_child_projection executes csk run with fake Claude and Codex and inspects the child environment. tests/test_agent_run.py::test_run_native_receipt observes Claude argv and exit status. tests/test_agent_vector_contracts.py::test_native_muse_argv_vectors executes fake Muse and inspects argv for a different corpus. All three runtime families therefore have evidence for direct native launch. Those earlier tests establish native child behavior. The targeted selection test supplies the lookup evidence.
- **Station.** tests/test_agents_live.py::test_live_station_cli exercises csk station up and two deliveries to fake Claude and Codex. tests/test_station_muse.py::test_msp_station exercises explicit station start, delivery and restart with a pinned returned Muse session. They establish CocoaSkills' separate local station entry point. CIP-0016 assigns its admitted hosted route to the selected board's tb-sessiond, with jointly published launcher/receiver requirements.
- **Scope.** TASK.md §2 excludes ax and tb-sessiond. All 18 cases describe local selection. None requires a successful remote activation. Several refusal cases require only ordering and no provider start and could be observed without running the excluded backend if its selector existed. A generic parser error cannot establish those semantic refusals.

## Case accounting

| Exact case | Expected route and lookup | CocoaSkills applicability and evidence |
| --- | --- | --- |
| native-no-selection | Native, no lookup | Matching selection outcome for all three runtimes through csk run ENV with the current profile. Real PTY, zero observed lookup, forbidden trace explicitly rejected. |
| explicit-native | Native, no lookup | Route-equivalent evidence for all three runtimes through csk run ENV --profile dev under a PTY, including the no-lookup and forbidden traces. The explicit run subcommand selects the local native entry point. The named profile selects a role. CocoaSkills has no separate upstream explicit-native host selector. |
| backend-does-not-enable-hosting | Native, no lookup | Native execution is witnessed. The tests do not set the local-task-board backend while leaving host selection native. This row needs no actual receiver activation. |
| native-legacy-ax | ax, no lookup | Requires activating the excluded legacy ax route. No counterpart. |
| explicit-hosted-absent-backend | local-task-board, lookup | Successful routing to the excluded receiver with absent backend. Station tests do not exercise this default. |
| explicit-hosted-local-backend | local-task-board, lookup | Successful routing to the explicitly selected excluded receiver. Its jointly published compatible release is a prerequisite. |
| migrated-operator-default | local-task-board, lookup | Requires operator migration state and successful routing to that receiver. No equivalent station default or matrix test. |
| unmigrated-operator-default | Refuse, no lookup | Pre-contact refusal for an unmigrated operator default. No counterpart or fallback witness. Diagnostic and exit are unallocated. |
| machine-default-gated | Refuse, no lookup | Requires session_host_default_not_ready, exit 16 and no provider start. No equivalent machine-host default selector test. |
| ax-conflict-before-default-gate | Refuse, no lookup | Requires host_configuration_conflict, exit 2, before the machine-default gate. A conflict case never runs ax. No selector/precedence witness. |
| ax-conflict-explicit-hosted | Refuse, no lookup | Requires host_configuration_conflict and exit 2 for explicit hosted plus ax. Both inputs belong to the excluded selector contract. No corresponding test. |
| dispatcher-unimplemented | Refuse, no lookup | Explicit dispatcher must refuse with no native fallback. No remote activation is requested. Diagnostic and exit are unallocated. No equivalent selector witness. |
| receiver-missing | Refuse, lookup | Requires lookup of the selected board receiver, session_host_missing and exit 1. Missing station records or sockets identify a different endpoint. |
| receiver-unreachable | Refuse, lookup | Requires attempted contact with that receiver, session_host_unavailable and exit 1. No corresponding receiver-client observation. |
| hosted-network-before-contact | Refuse, no lookup | Hosted source network request must return network_scope_unsupported, exit 16, before contact. This case requires no network operation. No equivalent selection gate test. |
| hosted-terminal-before-contact | Refuse, no lookup | Nonterminal hosted selection must return session_host_terminal_required and exit 6 before contact. Local station startup supports detached hosts and exercises another contract. |
| hosted-piped-stdin-before-contact | Refuse, no lookup | Piped source input must return session_host_stdin_unsupported and exit 6 before contact. Private station turn delivery through pipes is a different operation. |
| hosted-attached-stdin-before-handoff | Refuse, lookup unspecified | Composed plan with attached stdin must return session_host_stdin_unsupported and exit 6 before handoff. This is a launcher composition gate. The spec leaves lookup count open. No corresponding plan-handoff test. |

## Conformance table correction

The two pinned files and wire counts of 0/0 in CONFORMANCE.md are correct. Operational reporting must distinguish the three matching no-selection outcomes, three additional explicit-route equivalents, and the remaining 48 observations for 16 cases without a local counterpart under the required effective inputs. No further exact pre-contact gates exist in the current CLI grammar. These observations do not qualify the upstream hosted release.

The isolated Darwin run of the final test file passed all six parametrized cases in 15.69 seconds. Each case launched one clean child and one planted control, giving twelve child receipts. The private test log is .temp/hosted-selection.jVyfBJ/run-02.log in the candidate worktree.
