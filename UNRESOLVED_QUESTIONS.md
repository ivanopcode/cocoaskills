# Unresolved questions

## Skillfile lock Git directory agreement

The pinned `protocol/skillfile-sources.md` contains two sentences whose
application to legacy configured Git entries diverges:

1. “For both Git identity kinds these two directory fields MUST agree.”
2. “For legacy entries the directory is `.` relative to that entry's selected repository.”

The pinned corpus fixture
`conformance/skillfile-sources-v1/schema-cases/skillfile-lock-v1/valid-configured-git.json`
(curator-spec `574636785c9da22757095ca279e8a9da801156ec`) takes the loose side:
its configured-Git package has `directory: "."` while the member records
`agents/skills/review`, and the case is schema-valid. The committed mirror
`tests/fixtures/skillfile-v2/hand-authored/Skillfile.lock.json` represents the
same interop shape as produced by another conforming manager.

The csk decision for this draft is strict-on-write and tolerant-on-read. New
locks emit `.` for configured-Git members and require network-Git member/package
directories to agree. The tolerance applies to the entire read surface:
`read_lock` and `parse_lock` both accept the hand-authored configured-Git
spelling, and a canonical read → write round trip preserves it byte-exactly.
Strict configured-Git agreement remains available as an explicit opt-in
(`parse_lock(..., strict=True)`) for write-path validation only. A stricter
peer can consume csk-produced locks; a csk reader can consume this peer's
legacy lock without rewriting it during a read.

## Go families newer than the newest qualified family

Should curator-spec `protocol/core.md` §4.2.1 permit a manager to accept a Go
release family newer than its newest qualified family with a warning, while
retaining the full `go-v1` lockdown, toolchain identity, and per-toolchain
rebuild rules? The current MUST ties admission to a tested family. `csk`
proposes changing that rule to MAY for newer families, provided the manager
keeps every existing probe and identity check and emits a stable warning. The
manager still refuses families below its supported floor and untested
families below the newest qualified one. The amendment proposal is filed as
[curator-spec issue #101](https://github.com/relux-works/curator-spec/issues/101).
This section is the conformance deviation record: the default path deliberately
warns and continues for newer families, while the released-corpus refusal vector
runs with strict refusal enabled and a sibling conformance test pins the default
warning-and-continue behavior.

## Go 1.26 and 1.27 release floors

The 0.25.0 candidate raised the 1.26 floor from 1.26.10 to 1.26.11 and kept the
1.27 floor at 1.27.3, while the pinned download is 1.27.4. No reason for moving
only the 1.26 floor is recorded. 1.26.10/1.27.3 and 1.26.11/1.27.4 appear to be
same-day release pairs, so a security fix that requires 1.26.11 would also
require 1.27.4, and CI no longer runs a real Go at the 1.27.3 floor. The owner
decides whether to raise the 1.27 floor to 1.27.4 (CI already runs it) or to
record why only the 1.26 floor moved and restore a 1.27.3 CI lane. The 0.25.0
changelog states the floors without a reason until then.
