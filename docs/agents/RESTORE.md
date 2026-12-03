# Restore the private candidate

The bundle contains the historical candidate on feat/csk-agents and the complete working result at refs/csk/agents-tree. Use a fresh, empty directory. For independent integrity verification, set EXPECTED_TREE to the full tree ID in the original owner-facing handoff. Leaving it unset checks consistency with the included manifest. This procedure fetches only the local bundle, checks out the candidate base, then stages and materializes the result. A simple clone of the historical branch alone yields the base.

```sh
set -eu
bundle="$HOME/Downloads/csk-agents/out/csk-agents.bundle"
dest="$(mktemp -d "${TMPDIR:-/tmp}/csk-agents-restore.XXXXXX")"
expected_tree="$(awk '$1 == "tree" {print $2}' "$(dirname "$bundle")/TREE.txt")"
test -n "$expected_tree"
if test -n "${EXPECTED_TREE:-}"; then
  test "$expected_tree" = "$EXPECTED_TREE"
fi
git -C "$dest" init -q
git -C "$dest" bundle verify "$bundle"
git -C "$dest" fetch "$bundle" \
  refs/heads/feat/csk-agents:refs/heads/feat/csk-agents \
  refs/csk/agents-tree:refs/csk/agents-tree \
  refs/csk/test-baselines/mcp-launcher:refs/csk/test-baselines/mcp-launcher
test "$(git -C "$dest" rev-parse refs/heads/feat/csk-agents)" = "1e2c83047648ceb6d4aa6ff538677182e4fbe2ee"
test "$(git -C "$dest" rev-parse refs/csk/agents-tree)" = "$expected_tree"
git -C "$dest" switch feat/csk-agents
git -C "$dest" read-tree -m -u HEAD refs/csk/agents-tree
test "$(git -C "$dest" write-tree)" = "$(git -C "$dest" rev-parse refs/csk/agents-tree)"
git -C "$dest" diff --cached --stat
```

The private signing socket had no identities. The supplied base 1e2c830 itself has no embedded gpgsig. No new implementation commit was created. The delivery hashes establish integrity against a separately retained copy, without authenticating authorship. The separate binary patch is a second way to apply the same reviewed tree on 1e2c830. Verify SHA256SUMS from the delivery directory and compare the output tree with TREE.txt. Use the original handoff’s base, tree and bundle SHA-256 when a signing-enabled lane prepares the requested slice history.

The separate test-baseline ref preserves existing historical commit 20a158c2bfa927dcbe8988971c810bf6d1446a43. Four original launcher-recovery fixtures use git archive on this object. It is present on an older upstream feature branch and is not an ancestor of the candidate. This ref makes that prerequisite available to a restored checkout. It is not part of the implementation diff.
