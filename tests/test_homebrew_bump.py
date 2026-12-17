from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "bump_homebrew_formula.py"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SMOKE_WORKFLOW = ROOT / ".github" / "workflows" / "distribution-smoke.yml"

FORMULA = """class Cocoaskills < Formula
  include Language::Python::Virtualenv

  desc "Local skill manager for AI agent skills"
  homepage "https://github.com/ivanopcode/cocoaskills"
  url "https://github.com/ivanopcode/cocoaskills/releases/download/v0.12.0/cocoaskills-0.12.0.tar.gz"
  sha256 "e70e904e35730a5ea2710d2dba35fdb9024acf8fc54616eaa5c1fc7ed92a7541"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/csk --version")
  end
end
"""

SDIST_DIGEST = "7b780594d16c67a9ff886d1ebe0d192b5069c7a4c67cc7c1a118c227c33f5f9e"
WHEEL_DIGEST = "a383f32c56f5f5eae0873e0c3a8d7851f48d7181a6276fdd016f9acaa3afa8ae"

# The tap formula vendors its runtime dependencies. Its own url and sha256 rows
# sit at the class-body indentation; resource rows sit deeper, inside resource
# blocks and inside platform blocks, and one resource url has no options.
RESOURCE_FORMULA = """class Cocoaskills < Formula
  include Language::Python::Virtualenv

  desc "Local skill manager for AI agent skills"
  homepage "https://github.com/ivanopcode/cocoaskills"
  url "https://github.com/ivanopcode/cocoaskills/releases/download/v0.12.0/cocoaskills-0.12.0.tar.gz"
  sha256 "e70e904e35730a5ea2710d2dba35fdb9024acf8fc54616eaa5c1fc7ed92a7541"
  license "Apache-2.0"

  depends_on "python@3.13"

  resource "anyio" do
    url "https://files.pythonhosted.org/packages/aa/anyio-4.16.0-py3-none-any.whl",
        using: :nounzip
    sha256 "1111111111111111111111111111111111111111111111111111111111111111"
  end

  resource "h11" do
    url "https://files.pythonhosted.org/packages/bb/h11-0.16.0.tar.gz"
    sha256 "2222222222222222222222222222222222222222222222222222222222222222"
  end

  on_macos do
    on_arm do
      resource "rpds-py" do
        url "https://files.pythonhosted.org/packages/cc/rpds_py-2026.9.1-cp313-cp313-macosx_11_0_arm64.whl",
            using: :nounzip
        sha256 "3333333333333333333333333333333333333333333333333333333333333333"
      end
    end
  end

  on_linux do
    on_intel do
      resource "rpds-py" do
        url "https://files.pythonhosted.org/packages/dd/rpds_py-2026.9.1-cp313-cp313-manylinux_2_17_x86_64.whl",
            using: :nounzip
        sha256 "4444444444444444444444444444444444444444444444444444444444444444"
      end
    end
  end

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/csk --version")
  end
end
"""
RELEASE_URL = (
    "https://github.com/ivanopcode/cocoaskills/releases/download/"
    "v0.13.0/cocoaskills-0.13.0.tar.gz"
)


def _load_bumper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bump_homebrew_formula", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bumper = _load_bumper()


def _checksums(version: str = "0.13.0") -> str:
    return (
        f"{WHEEL_DIGEST}  cocoaskills-{version}-py3-none-any.whl\n"
        f"{SDIST_DIGEST}  cocoaskills-{version}.tar.gz\n"
    )


def _fixture(tmp_path: Path, *, formula: str = FORMULA, version: str = "0.13.0"):
    formula_path = tmp_path / "Formula" / "cocoaskills.rb"
    formula_path.parent.mkdir(parents=True)
    formula_path.write_text(formula, encoding="utf-8")
    checksums_path = tmp_path / "SHA256SUMS"
    checksums_path.write_text(_checksums(version), encoding="utf-8")
    return formula_path, checksums_path


def test_bump_rewrites_url_and_digest_from_verified_checksums(tmp_path: Path) -> None:
    formula_path, checksums_path = _fixture(tmp_path)

    result = bumper.bump(
        formula_path=formula_path,
        checksums_path=checksums_path,
        tag="v0.13.0",
        repo="ivanopcode/cocoaskills",
    )

    assert result["changed"] == "true"
    assert result["version"] == "0.13.0"
    assert result["digest"] == SDIST_DIGEST
    updated = formula_path.read_text(encoding="utf-8")
    assert (
        '  url "https://github.com/ivanopcode/cocoaskills/releases/download/'
        'v0.13.0/cocoaskills-0.13.0.tar.gz"' in updated
    )
    assert f'  sha256 "{SDIST_DIGEST}"' in updated
    assert "0.12.0" not in updated
    # Everything outside the two release rows is preserved verbatim.
    assert updated.splitlines()[0] == FORMULA.splitlines()[0]
    assert updated.endswith("end\n")


def test_bump_takes_the_sdist_digest_not_the_wheel(tmp_path: Path) -> None:
    formula_path, checksums_path = _fixture(tmp_path)

    bumper.bump(
        formula_path=formula_path,
        checksums_path=checksums_path,
        tag="v0.13.0",
        repo="ivanopcode/cocoaskills",
    )

    assert WHEEL_DIGEST not in formula_path.read_text(encoding="utf-8")


def test_bump_is_idempotent(tmp_path: Path) -> None:
    formula_path, checksums_path = _fixture(tmp_path)
    kwargs = dict(
        formula_path=formula_path,
        checksums_path=checksums_path,
        tag="v0.13.0",
        repo="ivanopcode/cocoaskills",
    )

    assert bumper.bump(**kwargs)["changed"] == "true"
    first = formula_path.read_text(encoding="utf-8")
    assert bumper.bump(**kwargs)["changed"] == "false"
    assert formula_path.read_text(encoding="utf-8") == first


@pytest.mark.parametrize("tag", ["v0.13.0-rc.4", "v1.2.3-alpha.2", "v1.2.3-beta.7"])
def test_bump_refuses_prereleases(tmp_path: Path, tag: str) -> None:
    formula_path, checksums_path = _fixture(tmp_path)

    with pytest.raises(bumper.contract.ContractError, match="prerelease"):
        bumper.bump(
            formula_path=formula_path,
            checksums_path=checksums_path,
            tag=tag,
            repo="ivanopcode/cocoaskills",
        )

    assert formula_path.read_text(encoding="utf-8") == FORMULA


def test_bump_fails_when_checksums_lack_the_sdist(tmp_path: Path) -> None:
    formula_path, checksums_path = _fixture(tmp_path, version="0.12.9")

    with pytest.raises(bumper.contract.ContractError, match="no row for"):
        bumper.bump(
            formula_path=formula_path,
            checksums_path=checksums_path,
            tag="v0.13.0",
            repo="ivanopcode/cocoaskills",
        )

    assert formula_path.read_text(encoding="utf-8") == FORMULA


def test_bump_fails_when_formula_is_missing(tmp_path: Path) -> None:
    _, checksums_path = _fixture(tmp_path)

    with pytest.raises(bumper.contract.ContractError, match="does not exist"):
        bumper.bump(
            formula_path=tmp_path / "Formula" / "absent.rb",
            checksums_path=checksums_path,
            tag="v0.13.0",
            repo="ivanopcode/cocoaskills",
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda text: text.replace('  url "', '  url "', 1) + '  url "x"\n', "url row"),
        (
            lambda text: text.replace("  license", f'  sha256 "{SDIST_DIGEST}"\n  license'),
            "sha256 row",
        ),
    ],
)
def test_rewrite_fails_closed_on_ambiguous_formulas(mutate, match: str) -> None:
    with pytest.raises(bumper.contract.ContractError, match=match):
        bumper.rewrite_formula(
            mutate(FORMULA),
            url="https://example.invalid/cocoaskills-0.13.0.tar.gz",
            digest=SDIST_DIGEST,
        )


def _bump_kwargs(formula_path: Path, checksums_path: Path) -> dict[str, object]:
    return dict(
        formula_path=formula_path,
        checksums_path=checksums_path,
        tag="v0.13.0",
        repo="ivanopcode/cocoaskills",
    )


# Claim: when the formula vendors resources, the bump rewrites exactly the
# formula's own url and sha256 rows. Every other line, including all resource
# urls and digests, stays byte-identical. This is the regression witness for the
# v0.26.1 release run, which refused this formula shape.
def test_bump_rewrites_only_top_level_rows_when_formula_vendors_resources(
    tmp_path: Path,
) -> None:
    formula_path, checksums_path = _fixture(tmp_path, formula=RESOURCE_FORMULA)

    result = bumper.bump(**_bump_kwargs(formula_path, checksums_path))

    assert result["changed"] == "true"
    before = RESOURCE_FORMULA.splitlines(keepends=True)
    after = formula_path.read_text(encoding="utf-8").splitlines(keepends=True)
    assert len(after) == len(before)
    changed = [i for i, (old, new) in enumerate(zip(before, after)) if old != new]
    assert len(changed) == 2
    assert after[changed[0]] == f'  url "{RELEASE_URL}"\n'
    assert after[changed[1]] == f'  sha256 "{SDIST_DIGEST}"\n'
    assert before[changed[0]].startswith('  url "https://github.com/')
    assert before[changed[1]].startswith('  sha256 "e70e904e')


# Claim: rerunning the bump on a resource-vendoring formula that already names
# the release reports no change and leaves the file untouched. A rerun of the
# release job after a manual bump therefore succeeds instead of refusing.
def test_bump_with_resources_is_a_no_op_once_the_formula_is_current(
    tmp_path: Path,
) -> None:
    formula_path, checksums_path = _fixture(tmp_path, formula=RESOURCE_FORMULA)
    kwargs = _bump_kwargs(formula_path, checksums_path)

    assert bumper.bump(**kwargs)["changed"] == "true"
    first = formula_path.read_text(encoding="utf-8")
    assert bumper.bump(**kwargs)["changed"] == "false"
    assert formula_path.read_text(encoding="utf-8") == first


# Claim: resource blocks do not loosen the ambiguity refusal. Each of these
# formulas still refuses, and bump() leaves the file untouched:
# - a second top-level sha256 row;
# - a missing top-level url row;
# - a resource url dedented to the top level (Ruby keeps the last url, so
#   rewriting only one of the two rows would be wrong);
# - no Formula class, or two of them;
# - a class body that is not indented.
@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (
            lambda text: text.replace("  license", f'  sha256 "{SDIST_DIGEST}"\n  license', 1),
            "sha256 row",
        ),
        (lambda text: re.sub(r'(?m)^  url "https://github\.com/[^\n]*\n', "", text, count=1), "url row"),
        (
            lambda text: text.replace(
                '    url "https://files.pythonhosted.org/packages/bb/',
                '  url "https://files.pythonhosted.org/packages/bb/',
                1,
            ),
            "url row",
        ),
        (lambda text: text.replace("class Cocoaskills < Formula", "module Cocoaskills", 1), "Formula class"),
        (lambda text: text + "class Other < Formula\nend\n", "Formula class"),
        (lambda text: text.replace("  include Language", "include Language", 1), "class body"),
    ],
)
def test_bump_with_resources_fails_closed_on_ambiguous_formulas(
    tmp_path: Path, mutate, match: str
) -> None:
    mutated = mutate(RESOURCE_FORMULA)
    assert mutated != RESOURCE_FORMULA
    formula_path, checksums_path = _fixture(tmp_path, formula=mutated)

    with pytest.raises(bumper.contract.ContractError, match=match):
        bumper.bump(**_bump_kwargs(formula_path, checksums_path))

    assert formula_path.read_text(encoding="utf-8") == mutated


def test_release_workflow_bumps_the_tap_on_stable_tags_only() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    match = re.search(
        r"(?ms)^  bump-homebrew-tap:\n(.*?)(?=^  [a-z][a-z0-9_-]*:|\Z)", workflow
    )
    assert match is not None, "release.yml is missing the bump-homebrew-tap job"
    job = match.group(0)

    assert "needs: [build, publish-pypi]" in job

    if_match = re.search(r"(?ms)^\s*if:\s*(.*?)\n(?=\s*\S+:)", job)
    assert if_match is not None, "bump-homebrew-tap job is missing an if: condition"
    condition = " ".join(if_match.group(1).split())
    assert "needs.build.result == 'success'" in condition
    assert "needs.publish-pypi.result == 'success'" in condition
    assert "needs.build.outputs.prerelease == 'false'" in condition
    # publish-pypi is skipped on stable tags when the TestPyPI lane is
    # skipped, so the guard must opt out of the implicit success() via always().
    assert "always()" in condition

    # The digest comes from the artifact the release contract already verified.
    assert "name: checksums" in job
    assert "--checksums dist/SHA256SUMS" in job
    assert "secrets.HOMEBREW_TAP_TOKEN" in job
    assert "if: steps.formula.outputs.changed == 'true'" in job


def test_homebrew_smoke_lane_waits_for_the_bump() -> None:
    workflow = SMOKE_WORKFLOW.read_text(encoding="utf-8")
    match = re.search(
        r"(?ms)^  homebrew-smoke:\n(.*?)(?=^  [a-z][a-z0-9_-]*:|\Z)", workflow
    )
    assert match is not None, "distribution-smoke.yml is missing homebrew-smoke"
    job = match.group(0)

    # `release: published` fires before the Release workflow bumps the tap, so
    # the lane must not run on it; workflow_run fires after the whole run.
    assert "github.event_name != 'release'" in job
    assert "needs.resolve-version.outputs.prerelease == 'false'" in job
    assert "github.event_name != 'workflow_dispatch' || inputs.include_homebrew" in job
    # The bump is no longer a manual precondition, so the lane is opt-out.
    assert "Enable after the tap formula is bumped" not in workflow
