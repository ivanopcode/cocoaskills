# Contributing

Translations: [Русский](CONTRIBUTING.ru.md). English is the source of truth.

## Development setup

Requires Python 3.11+ and git.

```bash
git clone https://github.com/ivanopcode/cocoaskills.git
cd cocoaskills
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
```

The test suite builds throwaway git repositories and runs the real install
pipeline against temporary stores; no network access is required.

## Code conventions

- The codebase type-checks under `mypy` strict mode; run `python -m mypy`
  before pushing. Configuration lives in `pyproject.toml`. The `dev` extra
  pins one exact mypy release, so CI does not change type checkers on its
  own; move to a newer mypy in a separate pull request that also fixes
  whatever the new release reports.
- The runtime package uses the standard library only. New runtime dependencies
  require a design discussion first.
- Match the surrounding code: module layout, error types per module, dataclass
  models, and explicit validation with actionable messages.
- Names that become filesystem paths go through `identifiers.py`.
- Everything that parses third-party input (manifests, archives, URLs)
  validates before acting and never executes manifest-provided code.
- Tests accompany the change. Command fixtures ship both `unix_path` and
  `win_path` entrypoints; platform-specific assertions carry explicit
  platform markers. CI runs Linux, macOS, and Windows across supported
  Python versions.

## Commits and pull requests

- Commit messages: English, imperative mood, a short subject line, and a body
  that explains behavior changes.
- One logical change per commit; tests and docs travel with the change.
- Update `CHANGELOG.md` under `[Unreleased]` (Keep a Changelog format) for
  user-visible changes.

## Design changes

Behavioral or format changes to manifests, resolution, install layout, or the
audit model start as an RFC in `docs/` (`v<target>-design.md`, numbered RFC
titles, a Status header). Implementation follows an accepted RFC. The RFC
history is indexed in [ARCHITECTURE.md](ARCHITECTURE.md#design-history).

## Documentation

- All documentation must follow [docs/prose-style.md](docs/prose-style.md).
- Russian is the primary documentation language: `README.md`, `docs/skill-authoring.md`, `docs/cli.md`, and `docs/reference.md` are written in Russian.
- `ARCHITECTURE.md` and `SECURITY.md` remain in English.
- `CONTRIBUTING.md` is in English and serves as the source of truth for contributing guidelines; `CONTRIBUTING.ru.md` is its Russian translation.
- Code blocks in a translation stay identical to the original.
- The style avoids em dashes, guillemet quotes, and rhetorical antitheses; state what things are.

## Releases

Maintainers release by updating `CHANGELOG.md` (move `[Unreleased]` into a
version section with compare links) and pushing an annotated `v*` tag. CI
builds the distributions, publishes to PyPI, and creates the GitHub release
with checksums and attestations. The Homebrew formula in
`ivanopcode/homebrew-csk` is bumped after the release.

## CLI child fixtures

Acquisition CLI subprocess fixtures use `child_cli_environment()` from
`tests/child_cli_environment.py` before applying explicit caller overrides.
The shared autouse fixture owns those children's temp directories, including
nested children and fault-injection processes joined before teardown. Cleanup
restores directory access and unlinks files and symlinks. POSIX cleanup never
chmods files. On Windows, a refused deletion of a read-only regular file can
clear its read-only attribute only when its link count is exactly one. Shared
read-only files are refused without changing attributes, even if both names
appear inside the fixture; cleanup does not infer exclusive ownership of them.
Symlink targets are never traversed or chmodded. These rules assume fixture
children have been joined and no other writer is changing the owned scratch.
Cleanup errors name the retained scratch path and fail teardown. If the test
body also failed, an exception group retains both original exception objects.
An unsuccessful deletion retry restores the private file's original mode;
restoration failures are reported alongside the removal failure.
The parent retains its inherited temp environment and natural `tempfile` cache,
so short-path fixtures such as Unix-domain sockets keep their original budget.
