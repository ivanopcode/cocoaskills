# Read-only generation evidence inspection

The source is protocol/profile-generations.md §§7 and 10, Appendix B and conformance/profile-generations-v1 at 015993d. The source identifies 48 textual pairs, six meta-clauses, ten A1 bind-replay trace steps and 96 unchanged captured inputs at baseline ab6b1b0960473b359c84d96e7c7749b9be6011e0. Its three meta-schemas describe authoring metadata. Its native witnesses remain unexecuted and its successor production mappings remain unallocated.

Run csk profile generations inspect-draft for the full evidence summary. Add --pair Q4-V12 for the published A1 wording and its parent row. --archive PATH verifies a supplied evidence archive against the same publication and baseline pins. The packaged archive contains the exact three upstream instances, their schemas and the 96 referenced baseline byte streams. Pair clauses, pending gates, input membership, the A1 parent link, SHA-256 and Git blob ID are checked. The published text and schema identities are checked independently. Verification does not create a manager home or acquire a home lease.

The inspector also evaluates a small in-memory model of the known A1 retry branches. Original operation+payload+expected revision retrieves the existing outcome; changed original identity conflicts; a distinct stale mutation fails CAS. Unavailable custody/registration cannot be admitted. Released and broken tombstones cannot revive a binding. Tests inject the two wrong A1 controls (premature CAS; extra start on replay) and assert their specific failures, alongside valid neighbors. These are local model controls, not execution of a native holder or a production replay transaction. The implementation does not claim the upstream external authoring checker or its complete skeleton trace audit.

tests/test_agent_generation_evidence.py verifies the ordinary CLI, the exact archived counts, absence of manager writes, and rejection of altered baseline bytes, a claimed native success, a missing trace input and modified A1 expectations.

Final check: seven isolated tests passed on macOS arm64. Logs are work/.temp/profile-generation-draft-01.log and work/.temp/profile-generation-tests-01.log.
