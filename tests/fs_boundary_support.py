"""Boundary support: entry-point enumeration and broad fault injection.

The invariant is "No raw OSError escapes a public entry point", tested
without knowing which calls a module makes. Entry points are derived from
the CLI command table plus explicit routes reached through ``cli.main``
and the modules' exported API (inspect), so a command or public function
added later fails the pin test. Faults are injected broadly at the os/io layer (every os
function derived via dir(os), plus io.open/builtins.open) when any path
argument touches the marker, rather than at named call sites.

Ordinal sweep (BUG-260921-hv5upg rev 2): ``broad_fault`` accepts ``nth``
to fail the Nth touching call for N = 1..K, letting calls 1..N-1 through,
so a seam behind an already-guarded one gets its own firing.
``count_touches`` dry-runs an entry point with no fault to observe the
touch sequence per (entry point, marker, fixture). Every breadth pair
has a sweep driver firing every (ordinal, errno) combination and
asserting the pinned per-ordinal outcome, plus a K+1 run asserting no
firing, so touching more than K is visible instead of silently
truncated. The breadth drivers themselves remain first-touch samples
(four errnos at the first touch); only the sweep drivers sweep, and the
linkage test fails a breadth pair without its sweep.

On Windows, a sweep's unfaulted run is also its measured touch baseline.
If the product drops a refusal touch, that touch disappears from the
Windows baseline too; fixed POSIX sequence pins are the evidence that
catches a removed touch. Windows sweeps still fail when a currently
observable touch is not counted or faulted.

Below-swallow injection: on Python 3.14 ``Path.exists/is_dir/is_file/is_mount``
(and the ``os.path`` predicates) swallow every OSError from the underlying
``os.stat`` and return False, so an os-layer fault never reaches the boundary.
``broad_fault`` additionally wraps those predicates to raise directly when the
receiver touches the marker, with the same ordinal accounting. High-level
wrappers suspend counting of nested calls while passing through so one
logical call counts once; the dry run and the firing runs share the same
suspension accounting, so their ordinals align.

Coverage statement (measured on 3.11/3.12/3.13/3.14; BUG-260921-hv5upg rev 2).

25 of 25 (entry point, marker, fixture) pairs swept, 0 unswept: the 23
breadth pairs below each have a same-marker sweep, plus 2 branch/marker
extras (bootstrap ``--if-missing`` and parent probe). Per pair: K, then
per ordinal ``call@module`` with R = structured refusal, C = contained
non-refusal (guard degrades by design), D = declared non-named outcome.
A declared ordinal pins its outcome; it is not skipped.

* bootstrap create (K=2): stat@cli bootstrap R,
  replace@config save D(guarded CLI traceback).
* bootstrap --if-missing (K=1): stat@cli bootstrap R.
* init target (K=8 on 3.11/3.12, K=7 on 3.13/3.14): resolve
  internals@cli C(exit 0; on 3.11/3.12 ordinal 2 with ELOOP refuses),
  guard stat@cli R, require/present/write@manifest RRR,
  exists+write@gitignore_gate D(guarded CLI traceback x2).
* config show (K=1): read@cli R.
* hybrid status (K=1): read@cli C([unreadable marker], exit 0).
* list (K=1), status --all (K=1): read@manifest R.
* list --paths (K=2): stat@cli suffix C("(unreadable)", exit 0),
  read@manifest R.
* project resolve (K=3 on 3.11/3.12, K=2 on 3.13/3.14): stat@cli R,
  resolve internals@project_resolver C(exit 0; on 3.11/3.12 ordinal 3
  with ELOOP reports a guarded RuntimeError traceback, declared).
* project add (K=3), ensure_empty (K=3), ensure_project (K=3):
  require/present/write@manifest RRR.
* add, remove, remove_decl (K=2 each): read/write@manifest RR.
* audit publish (K=1): read@cli R (dry/K+1 exit 2 on record validation).
* audit trust (K=4): trust-read/verdict-read@trust RR(unreadable),
  mkdir/write@trust RR(unwritable).
* audit allow (K=2): mkdir/write@trust RR(unwritable).
* trust record, cached verdict, load_manifest (K=1 each): read R.
* store, pin (K=3 each): mkdir/mkdir/write@trust RRR(unwritable).
* parent probe (K=1): stat@cli parent-probe R.

Ordinal relativity (review N3): an ordinal counts touching calls from
entry start in the fixture's path, including config/resolver touches;
every sweep pins the per-ordinal (call, module, func) sequence,
so a fixture change that shifts ordinals fails the pin instead of
silently reassigning expectations. Two pairs have version-split
sequences (``resolve()`` is lstat+stat on 3.11/3.12, one lstat on
3.13/3.14); both branches are pinned from measurement.

Errno by ordinal (review N4): every (ordinal, errno) combination is
exercised (EACCES/EIO/ENAMETOOLONG/ELOOP at every ordinal of every
sweep); no combination is assumed. The matrix found two errno-sensitive
ordinals, both pinned per combination: init resolve-stat ELOOP refuses
on 3.11/3.12, and project-resolve hash-stat ELOOP reports a guarded
``RuntimeError`` traceback (``realpath`` loop mapping) on 3.11/3.12.

Glob (review N2, measured per version): a glob resolving to the marker
is visible except where noted, and a fault there is observable (raw
raise or a listing that differs from the unfaulted one), so an
unguarded glob seam on a marked path fails its sweep. Blind spots,
each pinned by a test: a glob matching unmarked entries only (all
versions, no touching call); ``dir.glob`` on 3.13
(``glob._Globber.scandir`` captures ``os.scandir`` at import time);
``parent.glob(name)`` on 3.12/3.13 (no candidate stat).

Per-module reach: ``csk.audit.trust`` all seams swept via the trust and
audit pairs; ``csk.manifest`` all seams swept via the manifest and CLI
pairs; ``csk.cli`` covered-leaf seams swept via the CLI pairs, and the
25 out-of-scope leaves census-pinned (each mapped handler holds no
``cli.py`` seam; the mapping is verified against the dispatch branches,
and ``()`` leaves reach no ``_cmd_*``). ``csk.config`` and every other
non-named module are out of contract per AC (a) "in the named modules";
their ordinals appear above as C/D with pinned outcomes, never as
refusals owed.

Still NOT exercised: seams on paths no driver marks (position C);
flag/option variants inside covered leaves that take a different
filesystem path (``status`` with a target or ``--attest``,
``add``/``remove`` via resolver path search, ``audit --all/--global``);
import-time bindings captured before the patch (package idiom census:
0 such sites; 3.13 ``glob._Globber.scandir`` is the measured instance)
and non-``os`` syscallers (``io.FileIO``, fd-relative ``dir_fd``,
``DirEntry`` methods); predicate swallow on interpreters other than the
measured 3.11/3.12/3.13/3.14 set.
"""

from __future__ import annotations

import argparse
import builtins
import contextlib
import glob
import importlib
import inspect
import io
import os
import pathlib
import traceback
import types
from collections.abc import Iterator
from pathlib import Path, PurePath

import pytest

from csk import cli

#: Pure path-string conversions with no syscall (verified against CPython
#: source: os.fspath/fsencode/fsdecode perform no I/O). Excluded from
#: broad patching so pure path manipulation on the marker never faults.
#: Everything else in os is wrapped; non-path calls pass through.
_PURE_OS_NAMES: frozenset[str] = frozenset({"fspath", "_fspath", "fsencode", "fsdecode"})


def _os_patch_names() -> list[str]:
    """Derive the os functions to wrap (dir(os), pure-string ops excluded)."""
    names: list[str] = []
    for name in dir(os):
        if name in _PURE_OS_NAMES:
            continue
        try:
            obj = getattr(os, name)
        except AttributeError:
            continue
        if isinstance(obj, (types.BuiltinFunctionType, types.FunctionType)):
            names.append(name)
    return sorted(names)


OS_PATCH_NAMES: tuple[str, ...] = tuple(_os_patch_names())

#: Path predicates that swallow OSError from the underlying stat on 3.14 and
#: return False instead of reaching the boundary. Wrapped to raise directly
#: when the receiver touches the marker (below-swallow injection).
PATH_PREDICATE_NAMES: tuple[str, ...] = (
    "exists",
    "is_dir",
    "is_file",
    "is_symlink",
    "is_mount",
    "is_junction",
)

#: os.path predicates with the same swallow shape. Wrapped to raise directly.
OS_PATH_PREDICATE_NAMES: tuple[str, ...] = (
    "exists",
    "isdir",
    "isfile",
    "islink",
    "lexists",
    "getsize",
    "ismount",
    "isjunction",
)

# Pure string helpers that happen to use CPython's private ``_path_*``
# naming convention. They never touch the filesystem, so an OSError injected
# into them would be an impossible fault. Unknown future ``_path_*`` names
# remain discoverable by default.
_LEXICAL_PATH_HELPER_NAMES: frozenset[str] = frozenset(
    {"_path_normpath", "_path_splitroot", "_path_splitroot_ex"}
)


def _discover_path_fast_path_targets(
    modules: list[tuple[str, types.ModuleType]],
) -> tuple[tuple[str, types.ModuleType, str], ...]:
    """Discover callable path probes from the supplied live platform modules."""
    targets: list[tuple[str, types.ModuleType, str]] = []
    for module_label, module in modules:
        for name in dir(module):
            if not name.startswith("_path_") or name in _LEXICAL_PATH_HELPER_NAMES:
                continue
            try:
                value = getattr(module, name)
            except AttributeError:
                continue
            if callable(value):
                targets.append((module_label, module, name))
    return tuple(targets)


def _runtime_path_fast_path_targets() -> tuple[tuple[str, types.ModuleType, str], ...]:
    """Discover filesystem path fast paths exposed by this Windows runtime.

    Windows pathlib routes predicates through callable ``nt._path_*`` names.
    Its ``Path.resolve()`` path is instrument-blind: ``ntpath`` retains its
    own ``_getfinalpathname`` binding, so wrapping ``nt._getfinalpathname``
    intercepts nothing. Resolution names are therefore not discovered; live
    predicate names are discovered so their touch sequence is measured on
    the running platform rather than copied from POSIX.
    """
    if os.name != "nt":
        return ()

    modules: list[tuple[str, types.ModuleType]] = []
    try:
        nt_module = importlib.import_module("nt")
    except ImportError:
        pass
    else:
        modules.append(("nt", nt_module))
    modules.append(("os.path", os.path))
    return _discover_path_fast_path_targets(modules)


RUNTIME_PATH_FAST_PATH_NAMES: frozenset[str] = frozenset(
    f"{module_label}.{name}"
    for module_label, _module, name in _runtime_path_fast_path_targets()
)


def _path_probe_values() -> tuple[tuple[str, object], ...]:
    """Capture live OS probe functions before the test injectors patch them."""
    values: dict[int, tuple[str, object]] = {}
    for module_label, module in (("os", os), ("os.path", os.path)):
        for name in dir(module):
            try:
                value = getattr(module, name)
            except AttributeError:
                continue
            if callable(value):
                values.setdefault(id(value), (f"{module_label}.{name}", value))
    for module_label, module, name in _runtime_path_fast_path_targets():
        value = getattr(module, name)
        values.setdefault(id(value), (f"{module_label}.{name}", value))
    return tuple(values.values())


_PATH_PROBE_VALUES = _path_probe_values()
_PATH_PROBE_LABELS = {id(value): label for label, value in _PATH_PROBE_VALUES}


def _discover_glob_probe_bindings() -> tuple[
    tuple[str, type, str, object, object, str], ...
]:
    """Find glob/pathlib class attributes that alias a discovered OS probe.

    Descriptor names and values come from the loaded standard-library
    modules. Matching uses object identity so an import-time builtin binding
    on Windows is found without a platform-specific attribute list.
    """
    bindings: list[tuple[str, type, str, object, object, str]] = []
    for module_label, module in (("glob", glob), ("pathlib", pathlib)):
        for class_name, cls in vars(module).items():
            if not inspect.isclass(cls) or cls.__module__ != module.__name__:
                continue
            for attribute, descriptor in vars(cls).items():
                value = (
                    descriptor.__func__
                    if isinstance(descriptor, (staticmethod, classmethod))
                    else descriptor
                )
                probe_label = _PATH_PROBE_LABELS.get(id(value))
                if probe_label is None:
                    continue
                bindings.append(
                    (
                        f"{module_label}.{class_name}.{attribute}",
                        cls,
                        attribute,
                        descriptor,
                        value,
                        probe_label,
                    )
                )
    return tuple(bindings)


GLOB_PROBE_BINDINGS = _discover_glob_probe_bindings()


def _preserve_descriptor(descriptor: object, wrapper: object) -> object:
    """Keep static/class method binding while replacing its function."""
    if isinstance(descriptor, staticmethod):
        return staticmethod(wrapper)  # type: ignore[arg-type]
    if isinstance(descriptor, classmethod):
        return classmethod(wrapper)  # type: ignore[arg-type]
    return wrapper


def is_runtime_path_fast_path(name: str) -> bool:
    """Whether ``name`` is one of this runtime's discovered path fast paths."""

    return name in RUNTIME_PATH_FAST_PATH_NAMES


def os_touch_name(name: str, kwargs: dict[str, object]) -> str:
    """Name one wrapped ``os`` call by the operation it performs.

    ``os.stat(path, follow_symlinks=False)`` is an lstat. ``Path.lstat()``
    issues it in that spelling on 3.11-3.13 and as ``os.lstat(path)`` on
    3.14, so both are recorded as ``os.lstat``: one pinned sequence then
    holds on every measured interpreter. A following ``os.stat`` keeps its
    own name, so a pin never accepts one operation for the other.
    """
    if name == "stat" and kwargs.get("follow_symlinks") is False:
        return "os.lstat"
    return f"os.{name}"

#: Modules whose seams the boundary family owns (the same set as the seam
#: family's ``IN_SCOPE_MODULES``, restated so this module stays importable
#: without the seam support). A touch whose innermost ``csk`` frame is in
#: one of these must produce a structured refusal; touches elsewhere are
#: declared per ordinal in the sweep driver, never silently skipped.
NAMED_MODULES: frozenset[str] = frozenset(
    {
        "csk.audit.trust",
        "csk.manifest",
        "csk.cli",
    }
)


class Touch(str):
    """One touching call observed by :func:`count_touches`, with its site.

    Behaves as the call name (``"os.stat"``, ``"Path.exists"``), and
    carries the innermost ``csk`` production frame that issued the call:
    :attr:`module` (dotted, ``""`` when no ``csk`` frame is on the stack),
    :attr:`func`, and :attr:`lineno`. :attr:`site` renders the triple for
    pins (``"csk.cli:_cmd_init:1187"`` or ``"<no csk frame>"``).
    """

    module: str
    func: str
    lineno: int

    def __new__(cls, name: str, *, module: str = "", func: str = "", lineno: int = 0) -> "Touch":
        self = super().__new__(cls, name)
        self.module = module
        self.func = func
        self.lineno = lineno
        return self

    @property
    def site(self) -> str:
        if not self.module:
            return "<no csk frame>"
        return f"{self.module}:{self.func}:{self.lineno}"

    @property
    def is_named(self) -> bool:
        return self.module in NAMED_MODULES


def _dotted_csk_module(filename: str) -> str:
    """Map a frame filename to its dotted ``csk`` module, or ``""``."""
    parts = filename.split(os.sep)
    if "csk" not in parts:
        return ""
    idx = len(parts) - 1 - parts[::-1].index("csk")
    leaf = parts[-1]
    if not leaf.endswith(".py"):
        return ""
    return ".".join([*parts[idx:-1], leaf[:-3]])


def _innermost_csk_frame() -> tuple[str, str, int]:
    """Innermost ``csk`` frame of the current stack as (module, func, lineno).

    ``("", "", 0)`` when the call comes from the harness itself (a
    synthetic entry or a predicate self-test) rather than production.
    """
    for frame in reversed(traceback.extract_stack()):
        module = _dotted_csk_module(frame.filename)
        if module:
            return module, frame.name, frame.lineno or 0
    return "", "", 0


def enumerate_cli_leaves(*, draft: bool) -> set[tuple[str, ...]]:
    """Derive parser leaves and explicit production entry-point routes."""
    parser = cli.build_parser(draft=draft)
    leaves: set[tuple[str, ...]] = set()

    def walk(sub: argparse.ArgumentParser, prefix: tuple[str, ...]) -> None:
        found = False
        for action in sub._actions:
            if isinstance(action, argparse._SubParsersAction):
                found = True
                for name, child in action.choices.items():
                    walk(child, prefix + (name,))
        if not found and prefix:
            leaves.add(prefix)

    walk(parser, ())
    check_help = io.StringIO()
    with contextlib.redirect_stdout(check_help), contextlib.redirect_stderr(io.StringIO()):
        check_status = cli.main(["check", "--help"])
    if check_status == 0 and check_help.getvalue().startswith("usage: csk check"):
        leaves.add(("check",))
    return leaves


def enumerate_public_api(module: types.ModuleType) -> set[str]:
    """Derive public functions defined in one module (inspect, not listed)."""
    return {
        name
        for name, func in inspect.getmembers(module, inspect.isfunction)
        if not name.startswith("_") and func.__module__ == module.__name__
    }


def _arg_touches(value: object, norm_target: str) -> bool:
    try:
        raw = os.fspath(value)  # type: ignore[arg-type]
    except TypeError:
        return False
    if isinstance(raw, bytes):
        try:
            raw = os.fsdecode(raw)
        except (UnicodeDecodeError, ValueError):
            return False
    if not isinstance(raw, str):
        return False
    try:
        candidate_anchor, candidate_parts = _normalized_path_parts(raw)
        marker_anchor, marker_parts = _normalized_path_parts(norm_target)
    except (TypeError, ValueError):
        return False
    if not marker_parts:
        return candidate_anchor == marker_anchor and not candidate_parts
    return (
        candidate_anchor == marker_anchor
        and candidate_parts[: len(marker_parts)] == marker_parts
    )


def _normalized_path_parts(value: str) -> tuple[str, tuple[str, ...]]:
    """Normalize path components without calling patchable ``os.path`` code."""

    path = PurePath(value)
    components: list[str] = []
    for part in path.parts:
        if part == path.anchor:
            continue
        if part == "..":
            if components and components[-1] != "..":
                components.pop()
            elif not path.root:
                components.append(part)
            continue
        components.append(part)
    return path.anchor, tuple(components)


def _call_touches(args: tuple[object, ...], kwargs: dict[str, object], norm_target: str) -> bool:
    for value in args:
        if _arg_touches(value, norm_target):
            return True
    for value in kwargs.values():
        if _arg_touches(value, norm_target):
            return True
    return False


@contextlib.contextmanager
def broad_fault(
    monkeypatch: pytest.MonkeyPatch,
    *,
    target: Path,
    err: int,
    nth: int | None = None,
) -> Iterator[list[tuple[str, int]]]:
    """Raise OSError(err) from a touching call, else pass through.

    With ``nth=None`` (default) every touching call raises, so the entry
    executes exactly its first touching seam: the historical first-touch
    sample, kept for the breadth drivers. With ``nth=N`` (1-indexed) only
    the Nth touching call raises and calls 1..N-1 pass through, so each
    ordinal gets its own firing.

    Yields the firing log; drivers assert it is non-empty, proving the
    fault hit the entry point's path and the test is not vacuous. Sweep
    drivers assert exactly one firing at the requested ordinal.
    """
    if nth is not None and nth < 1:
        raise ValueError(f"nth must be >= 1, got {nth!r}")
    norm_target = os.path.normpath(os.fspath(target))
    firings: list[tuple[str, int]] = []
    state = {"touches": 0, "suspended": False}

    def _should_fire(name: str) -> bool:
        if state["suspended"]:
            return False
        state["touches"] += 1
        if nth is None or state["touches"] == nth:
            firings.append((name, err))
            return True
        return False

    def _fire() -> None:
        raise OSError(err, os.strerror(err))

    for name in OS_PATCH_NAMES:
        original = getattr(os, name, None)
        if original is None:
            continue

        def _wrapper(
            *args: object,
            __original: object = original,
            __name: str = name,
            **kwargs: object,
        ) -> object:
            if state["suspended"]:
                func = __original
                assert callable(func)
                return func(*args, **kwargs)
            if _call_touches(args, kwargs, norm_target):
                if _should_fire(os_touch_name(__name, kwargs)):
                    _fire()
            func = __original
            assert callable(func)
            return func(*args, **kwargs)

        monkeypatch.setattr(os, name, _wrapper)

    for module_label, module, name in _runtime_path_fast_path_targets():
        original = getattr(module, name)

        def _fast_path_wrapper(
            *args: object,
            __original: object = original,
            __label: str = f"{module_label}.{name}",
            **kwargs: object,
        ) -> object:
            if not state["suspended"] and _call_touches(args, kwargs, norm_target):
                if _should_fire(__label):
                    _fire()
                state["suspended"] = True
                try:
                    func = __original
                    assert callable(func)
                    return func(*args, **kwargs)
                finally:
                    state["suspended"] = False
            func = __original
            assert callable(func)
            return func(*args, **kwargs)

        monkeypatch.setattr(module, name, _fast_path_wrapper)

    for label, cls, attribute, descriptor, original, _probe_label in GLOB_PROBE_BINDINGS:
        def _glob_probe_wrapper(
            *args: object,
            __original: object = original,
            __label: str = label,
            **kwargs: object,
        ) -> object:
            if not state["suspended"] and _call_touches(args, kwargs, norm_target):
                if _should_fire(__label):
                    _fire()
                state["suspended"] = True
                try:
                    return __original(*args, **kwargs)  # type: ignore[operator]
                finally:
                    state["suspended"] = False
            return __original(*args, **kwargs)  # type: ignore[operator]

        monkeypatch.setattr(
            cls,
            attribute,
            _preserve_descriptor(descriptor, _glob_probe_wrapper),
        )

    original_io_open = io.open
    original_builtin_open = builtins.open

    def _io_open_wrapper(file: object, *args: object, **kwargs: object) -> object:
        if _arg_touches(file, norm_target):
            if _should_fire("io.open"):
                _fire()
            state["suspended"] = True
            try:
                return original_io_open(file, *args, **kwargs)  # type: ignore[arg-type]
            finally:
                state["suspended"] = False
        return original_io_open(file, *args, **kwargs)  # type: ignore[arg-type]

    def _builtin_open_wrapper(file: object, *args: object, **kwargs: object) -> object:
        if _arg_touches(file, norm_target):
            if _should_fire("builtins.open"):
                _fire()
            state["suspended"] = True
            try:
                return original_builtin_open(file, *args, **kwargs)  # type: ignore[arg-type]
            finally:
                state["suspended"] = False
        return original_builtin_open(file, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(io, "open", _io_open_wrapper)
    monkeypatch.setattr(builtins, "open", _builtin_open_wrapper)

    # Below-swallow predicates: Path.exists/is_* and os.path.* swallow the
    # os-layer fault on 3.14, so raise directly at the predicate instead.
    for pred in PATH_PREDICATE_NAMES:
        original_pred = getattr(Path, pred, None)
        if original_pred is None:
            continue

        def _pred_wrapper(
            self: Path,
            *args: object,
            __original: object = original_pred,
            __pred: str = pred,
            **kwargs: object,
        ) -> object:
            if _arg_touches(self, norm_target):
                if _should_fire(f"Path.{__pred}"):
                    _fire()
                state["suspended"] = True
                try:
                    func = __original
                    assert callable(func)
                    return func(self, *args, **kwargs)
                finally:
                    state["suspended"] = False
            func = __original
            assert callable(func)
            return func(self, *args, **kwargs)

        monkeypatch.setattr(Path, pred, _pred_wrapper)

    for pred in OS_PATH_PREDICATE_NAMES:
        original_pred = getattr(os.path, pred, None)
        if original_pred is None or not callable(original_pred):
            continue

        def _os_path_wrapper(
            *args: object,
            __original: object = original_pred,
            __pred: str = pred,
            **kwargs: object,
        ) -> object:
            if _call_touches(args, kwargs, norm_target):
                if _should_fire(f"os.path.{__pred}"):
                    _fire()
                state["suspended"] = True
                try:
                    func = __original
                    assert callable(func)
                    return func(*args, **kwargs)
                finally:
                    state["suspended"] = False
            func = __original
            assert callable(func)
            return func(*args, **kwargs)

        monkeypatch.setattr(os.path, pred, _os_path_wrapper)

    yield firings


@contextlib.contextmanager
def count_touches(
    monkeypatch: pytest.MonkeyPatch,
    *,
    target: Path,
) -> Iterator[list[Touch]]:
    """Dry-run helper: record every touching call without faulting.

    Yields the touch log; its length is K for the sweep over this
    (entry point, marker). Each entry is a :class:`Touch`: the call
    name plus the innermost ``csk`` frame that issued it, so the sweep
    driver can pin which ordinals land in named modules and which are
    declared non-named. Uses the same patch points and the same
    suspension accounting as :func:`broad_fault`, so the count and the
    order match the ordinals the sweep will fire at: a firing run with
    ``nth=k`` passes calls 1..k-1 through untouched, so its k-th touch
    is the dry run's k-th touch.
    """
    norm_target = os.path.normpath(os.fspath(target))
    touches: list[Touch] = []
    state = {"suspended": False}

    def _record(name: str) -> None:
        module, func, lineno = _innermost_csk_frame()
        touches.append(Touch(name, module=module, func=func, lineno=lineno))

    for name in OS_PATCH_NAMES:
        original = getattr(os, name, None)
        if original is None:
            continue

        def _wrapper(
            *args: object,
            __original: object = original,
            __name: str = name,
            **kwargs: object,
        ) -> object:
            if not state["suspended"] and _call_touches(args, kwargs, norm_target):
                _record(os_touch_name(__name, kwargs))
            func = __original
            assert callable(func)
            return func(*args, **kwargs)

        monkeypatch.setattr(os, name, _wrapper)

    for module_label, module, name in _runtime_path_fast_path_targets():
        original = getattr(module, name)

        def _fast_path_wrapper(
            *args: object,
            __original: object = original,
            __label: str = f"{module_label}.{name}",
            **kwargs: object,
        ) -> object:
            if not state["suspended"] and _call_touches(args, kwargs, norm_target):
                _record(__label)
                state["suspended"] = True
                try:
                    func = __original
                    assert callable(func)
                    return func(*args, **kwargs)
                finally:
                    state["suspended"] = False
            func = __original
            assert callable(func)
            return func(*args, **kwargs)

        monkeypatch.setattr(module, name, _fast_path_wrapper)

    for label, cls, attribute, descriptor, original, _probe_label in GLOB_PROBE_BINDINGS:
        def _glob_probe_wrapper(
            *args: object,
            __original: object = original,
            __label: str = label,
            **kwargs: object,
        ) -> object:
            if not state["suspended"] and _call_touches(args, kwargs, norm_target):
                _record(__label)
                state["suspended"] = True
                try:
                    return __original(*args, **kwargs)  # type: ignore[operator]
                finally:
                    state["suspended"] = False
            return __original(*args, **kwargs)  # type: ignore[operator]

        monkeypatch.setattr(
            cls,
            attribute,
            _preserve_descriptor(descriptor, _glob_probe_wrapper),
        )

    original_io_open = io.open
    original_builtin_open = builtins.open

    def _io_open_wrapper(file: object, *args: object, **kwargs: object) -> object:
        if _arg_touches(file, norm_target):
            if not state["suspended"]:
                _record("io.open")
            state["suspended"] = True
            try:
                return original_io_open(file, *args, **kwargs)  # type: ignore[arg-type]
            finally:
                state["suspended"] = False
        return original_io_open(file, *args, **kwargs)  # type: ignore[arg-type]

    def _builtin_open_wrapper(file: object, *args: object, **kwargs: object) -> object:
        if _arg_touches(file, norm_target):
            if not state["suspended"]:
                _record("builtins.open")
            state["suspended"] = True
            try:
                return original_builtin_open(file, *args, **kwargs)  # type: ignore[arg-type]
            finally:
                state["suspended"] = False
        return original_builtin_open(file, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(io, "open", _io_open_wrapper)
    monkeypatch.setattr(builtins, "open", _builtin_open_wrapper)

    for pred in PATH_PREDICATE_NAMES:
        original_pred = getattr(Path, pred, None)
        if original_pred is None:
            continue

        def _pred_wrapper(
            self: Path,
            *args: object,
            __original: object = original_pred,
            __pred: str = pred,
            **kwargs: object,
        ) -> object:
            if _arg_touches(self, norm_target):
                if not state["suspended"]:
                    _record(f"Path.{__pred}")
                state["suspended"] = True
                try:
                    func = __original
                    assert callable(func)
                    return func(self, *args, **kwargs)
                finally:
                    state["suspended"] = False
            func = __original
            assert callable(func)
            return func(self, *args, **kwargs)

        monkeypatch.setattr(Path, pred, _pred_wrapper)

    for pred in OS_PATH_PREDICATE_NAMES:
        original_pred = getattr(os.path, pred, None)
        if original_pred is None or not callable(original_pred):
            continue

        def _os_path_wrapper_fixed(
            *args: object,
            __original: object = original_pred,
            __pred: str = pred,
            **kwargs: object,
        ) -> object:
            if _call_touches(args, kwargs, norm_target):
                if not state["suspended"]:
                    _record(f"os.path.{__pred}")
                state["suspended"] = True
                try:
                    func = __original
                    assert callable(func)
                    return func(*args, **kwargs)
                finally:
                    state["suspended"] = False
            func = __original
            assert callable(func)
            return func(*args, **kwargs)

        monkeypatch.setattr(os.path, pred, _os_path_wrapper_fixed)

    yield touches
