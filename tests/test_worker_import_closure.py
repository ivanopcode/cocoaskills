"""Import closure of the go-v1 build worker entry modules.

The go-v1 worker starts through ``csk.cli`` and proves every module it loaded
against its trusted code base: the standard library and the bound csk package
tree. A third-party package imported anywhere in that closure makes every
native Go build refuse with ``build_execution_worker_identity_invalid``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

# Reports each module a clean interpreter loads while running the given import
# statements, except standard-library and csk modules. A site-packages or
# dist-packages directory never counts as standard library, even when it sits
# inside the interpreter's standard-library tree.
_PROBE = r"""
import json, os, sys, sysconfig
sys.path.insert(0, sys.argv[1])
before = set(sys.modules)
for statement in sys.argv[2:]:
    exec(statement)
import csk
package = os.path.realpath(os.path.dirname(csk.__file__))
roots = {os.path.realpath(sysconfig.get_paths()[key]) for key in ("stdlib", "platstdlib")}
roots.add(os.path.realpath(os.path.join(sys.base_prefix, "DLLs")))
def inside(path, root):
    return path == root or path.startswith(root + os.sep)
outside = []
for name in sorted(set(sys.modules) - before):
    origin = getattr(sys.modules[name], "__file__", None)
    if not origin:
        continue
    path = os.path.realpath(origin)
    if inside(path, package):
        continue
    third_party_dir = {"site-packages", "dist-packages"} & set(path.split(os.sep))
    if any(inside(path, root) for root in roots) and not third_party_dir:
        continue
    outside.append(name)
print(json.dumps(outside))
"""


def _loaded_outside_stdlib_and_csk(*statements: str) -> list[str]:
    import csk

    source = Path(csk.__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-I", "-c", _PROBE, str(source), *statements],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    loaded: list[str] = json.loads(result.stdout)
    return loaded


# Claim: importing the worker entry modules loads only standard-library and csk
# modules. Regression for 0.26.0, where csk.cli pulled httpx, httpcore, h11,
# certifi and truststore into the worker through catalog and local_models.
def test_worker_entry_modules_load_only_stdlib_and_csk() -> None:
    assert _loaded_outside_stdlib_and_csk("import csk.cli", "import csk.builds.go_v1") == []


# Claim: the probe reports a third-party module, here the declared runtime
# dependency jsonschema, so the empty result above is evidence, not a blind spot.
def test_probe_reports_a_third_party_import() -> None:
    assert "jsonschema" in _loaded_outside_stdlib_and_csk("import csk.cli", "import jsonschema")
