# Independent profile implementation review

Reviewed agent_profiles, agent_profiles_graph and agent_profiles_store in the private candidate build. Graph traversal has an explicit cycle check, reopens protected store data, verifies path-package digests and holds the manager lock across profile operations. The environment consumer exercises the projected profile shape in a separate integration check.

## Changes requested

1. The parser accepts --confirm-system-delta but the producer never tests the value. A profile reinstall or update can change model-facing system modules silently. Compare the admitted before/after system projection and stop with the specified refusal before publishing the new registration; include the positive explicit-confirmation case.
2. Compose currently saves the new registration and then writes the new machine overlays. A config error, crash or migrating backup mismatch after registration leaves the old config with an unusable lock. Implement one transaction or explicit recoverable intent across these writes, including a planted failure. Removal of a configured overlay has the inverse ordering problem.
3. MCP env_names are decoded by the graph validator. Check the effective passable_env_names policy as part of closure admission, including [] and explicit null; identify and test any admitted extension to the loader-variable exclusions. A configured allowlist is independently meaningful.
4. Capture Git source tree attestation independently of the private registration's entry digest, or document this verification-v2 limit distinctly from path-pin verification. Validate normalization collisions (NFD and case) as well as whole-path portability.

The receipt/activation machinery currently preflights multiple environment homes, then commits each and switches the pointer separately. Record that partial multi-home success is possible after an interruption. Claim per-home transactionality only.

## Signing and retirement review follow-up

The independent reviewer identified a crash-replay issue when another manager replaces a marker without changing the containing directory inode. The retirement ticket now binds the full marker set and digest of each observed marker. Before detaching a live home, recovery revalidates its ownership sidecar and captured marker. Final unlink and rmdir check the directory entry identity against the earlier observation. A regression changes the marker in the same inode after simulated interruption and verifies foreign bytes remain. GPG admission now compares exact primary pub/fpr records before public-key import and still requires the exact VALIDSIG fingerprint after verification. No operator keyring is opened.
