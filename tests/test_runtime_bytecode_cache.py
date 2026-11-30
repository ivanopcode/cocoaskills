"""Regenerable CPython bytecode caches never block runtime publication, collection or status."""
from __future__ import annotations

from dataclasses import replace
import json
import os
import py_compile
import importlib.util
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from conftest import commit_all, make_config, make_project, make_skill_repo, run, write_files, write_skillfile
from csk import cli, config, gc, install_marker, installer, locking, manifest, published_trees, status, transactions
from csk.sources import lock as source_lock, publish
from csk.sources.package_identity import package_identity_sha256


MEMBER = 'a' * 40
INVENTORY = {
    'scripts': 'directory',
    'scripts/main.py': 'file',
    'scripts/tool': 'file',
    'scripts/lib': 'directory',
    'scripts/lib/util.py': 'file',
    'docs': 'directory',
    'docs/guide.md': 'file',
}
SKILL_FILES = {
    'SKILL.md': '---\nname: writer\ndescription: Bytecode cache fixture\n---\n',
    'agent-skill.json': json.dumps({
        'schema_version': 2,
        'runtime_roots': ['scripts'],
        'commands': {'write-tool': {'type': 'script', 'unix_path': 'scripts/tool', 'win_path': 'scripts/tool'}},
    }),
    'scripts/tool': '#!/bin/sh\nprintf original\n',
    'scripts/main.py': 'import helper\nprint(helper.VALUE)\n',
    'scripts/helper.py': 'VALUE = 7\n',
    'scripts/helper.tool.py': 'VALUE = 3\n',
    'scripts/lib/util.py': 'VALUE = 1\n',
}


def build_tree(root: Path, inventory: dict[str, str]) -> None:
    root.mkdir(parents=True)
    for relative, kind in sorted(inventory.items()):
        path = root / relative
        if kind == 'directory':
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'VALUE = 1\n')


def write_cache(directory: Path, *names: str) -> Path:
    cache = directory / '__pycache__'
    cache.mkdir(exist_ok=True)
    for name in names:
        (cache / name).write_bytes(b'\x00cached bytecode')
    return cache


def validate(root: Path, inventory: dict[str, str], *, allow: bool) -> None:
    published_trees.validate_tree(root, home=root.parent, skill='writer', member=MEMBER,
                                  inventory=inventory, allow_bytecode_caches=allow)


def refusal(root: Path, inventory: dict[str, str], *, allow: bool) -> str:
    with pytest.raises(published_trees.RuntimeTreeModified) as refused:
        validate(root, inventory, allow=allow)
    return str(refused.value)


def remedy_command(path: Path) -> str:
    if os.name == 'nt':
        return f"Remove-Item -LiteralPath '{path}'"
    return f'rm -rf -- {shlex.quote(str(path))}'


def symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f'symlinks unavailable: {exc}')


def tree_state(*roots: Path) -> dict[str, tuple[object, ...]]:
    state: dict[str, tuple[object, ...]] = {}
    for root in roots:
        if not root.exists():
            continue
        for path in (root, *root.rglob('*')):
            info = path.lstat()
            value = (path.read_bytes() if stat.S_ISREG(info.st_mode) else
                     os.readlink(path) if stat.S_ISLNK(info.st_mode) else None)
            # Stable lock ownership tokens are permitted coordination telemetry.
            if isinstance(value, bytes) and b'"protocol":"csk-stable-file-lock-v1"' in value:
                value = b'stable-lock-owner'
            state[str(path)] = (stat.S_IMODE(info.st_mode), stat.S_IFMT(info.st_mode), value)
    return state


def sealed(root: Path) -> bool:
    return all(not path.lstat().st_mode & 0o222 for path in (root, *root.rglob('*')))


# Cache names read right to left (.pyc, optional decimal opt level, one cache-tag shaped <tag>) map back to their module, any non-empty stem included; every other spelling is not a cache file.
@pytest.mark.parametrize('name, source', [
    ('main.cpython-313.pyc', 'main.py'),
    ('main.cpython-313.opt-1.pyc', 'main.py'),
    ('main.cpython-314.opt-2.pyc', 'main.py'),
    ('main.pypy310.pyc', 'main.py'),
    ('main.cpython-313t.pyc', 'main.py'),
    ('helper.tool.cpython-313.pyc', 'helper.tool.py'),
    ('helper.tool.cpython-313.opt-1.pyc', 'helper.tool.py'),
    ('pkg.main.cpython-313.pyc', 'pkg.main.py'),
    ('main.cpython-313.opt1.pyc', 'main.cpython-313.py'),
    ('main.pyc', None),
    ('main.telemetry.pyc', None),
    ('main.Cpython-313.pyc', None),
    ('main.cpython_313.pyc', None),
    ('main.313.pyc', None),
    ('main.cpython-313.py', None),
    ('main.cpython-313.PYC', None),
    ('main.cpython-313.opt-.pyc', None),
    ('main.cpython-313.opt-x.pyc', None),
    ('main.cpython-313.pyc.4398046511104', None),
    ('.cpython-313.pyc', None),
    ('main..pyc', None),
    ('a..cpython-313.pyc', 'a..py'),
    ('.a.cpython-313.pyc', '.a.py'),
    ('py.cpython-313.pyc', 'py.py'),
    ('x.cpython-313.opt-.pyc', None),
    ('main.opt-1.pyc', None),
    ('notes.txt', None),
])
def test_bytecode_cache_source_names(name, source):
    assert published_trees.bytecode_cache_source(name) == source


# Every name the running CPython derives for a module, plain or optimized, dotted or not, maps back to that module.
@pytest.mark.parametrize('module', ['main.py', 'helper.tool.py', 'a.b.c.py', 'x_1.py', '.a.py', 'main..py'])
@pytest.mark.parametrize('optimization', ['', 1, 2])
def test_bytecode_cache_source_inverts_cpython_names(module, optimization):
    cache = Path(importlib.util.cache_from_source(module, optimization=optimization))
    assert cache.parent.name == '__pycache__'
    assert published_trees.bytecode_cache_source(cache.name) == module


# A dotted module's cache is regenerable only beside that inventoried module; a dotted stem without its .py stays foreign.
def test_dotted_module_cache_is_tolerated_beside_its_module(tmp_path):
    inventory = {**INVENTORY, 'scripts/helper.tool.py': 'file'}
    root = tmp_path / 'generation'
    build_tree(root, inventory)
    cache = write_cache(root / 'scripts', 'helper.tool.cpython-313.pyc', 'helper.tool.cpython-313.opt-1.pyc',
                        'main.cpython-313.pyc')
    assert published_trees.regenerable_bytecode_caches(root, inventory) == (cache,)
    validate(root, inventory, allow=True)
    (cache / 'helper.other.cpython-313.pyc').write_bytes(b'\x00cached bytecode')
    assert published_trees.regenerable_bytecode_caches(root, inventory) == ()
    assert remedy_command(cache) in refusal(root, inventory, allow=True)


# Discarding never touches a __pycache__ the inventory lists: a shipped cache is source, not a regenerable one.
def test_discard_leaves_a_shipped_cache_untouched(tmp_path):
    inventory = {**INVENTORY, 'scripts/__pycache__': 'directory',
                 'scripts/__pycache__/main.cpython-313.pyc': 'file'}
    root = tmp_path / 'generation'
    build_tree(root, inventory)
    shipped = root / 'scripts/__pycache__/main.cpython-313.pyc'
    before = tree_state(root)
    assert published_trees.discard_private_bytecode_caches(root, inventory) == ()
    assert tree_state(root) == before and shipped.is_file()
    # Positive control: the same tree with the cache not inventoried is discarded.
    assert published_trees.discard_private_bytecode_caches(root, INVENTORY) == (shipped.parent,)


# Caches of inventoried sibling modules are exactly what runtime validation exempts; today's validation refuses the same tree.
def test_runtime_validation_exempts_only_regenerable_caches(tmp_path):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    caches = {
        write_cache(root / 'scripts', 'main.cpython-313.pyc', 'main.cpython-313.opt-1.pyc',
                    'main.cpython-313.opt-2.pyc'),
        write_cache(root / 'scripts/lib', 'util.cpython-313.pyc', 'util.pypy310.pyc'),
    }
    assert set(published_trees.regenerable_bytecode_caches(root, INVENTORY)) == caches
    assert all(published_trees.is_regenerable_bytecode_cache(cache, root=root, inventory=INVENTORY)
               for cache in caches)
    before = tree_state(root)
    validate(root, INVENTORY, allow=True)
    # Positive control: without the runtime exemption (contexts, and every earlier release) the cache is foreign.
    assert remedy_command(root / 'scripts/__pycache__') in refusal(root, INVENTORY, allow=False)
    assert published_trees.regenerable_bytecode_caches(root, None) == ()
    assert tree_state(root) == before


# An empty cache directory left by an interrupted bytecode write holds no state and is tolerated beside inventoried modules.
def test_empty_cache_directory_is_tolerated(tmp_path):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    cache = write_cache(root / 'scripts')
    assert published_trees.regenerable_bytecode_caches(root, INVENTORY) == (cache,)
    validate(root, INVENTORY, allow=True)


# A Windows junction or reparse-point file is never a cache, even though lstat reports a directory or regular file.
@pytest.mark.parametrize('reparse', ['directory', 'file'])
def test_reparse_points_are_not_caches(tmp_path, monkeypatch, reparse):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc')
    # Positive control: the unmodified cache is accepted.
    assert published_trees.is_regenerable_bytecode_cache(cache, root=root, inventory=INVENTORY)
    target = cache if reparse == 'directory' else cache / 'main.cpython-313.pyc'
    native_lstat = Path.lstat

    def junction_lstat(path):
        info = native_lstat(path)
        if path != target:
            return info
        return SimpleNamespace(st_mode=info.st_mode, st_reparse_tag=0xA0000003, st_file_attributes=0x400)
    monkeypatch.setattr(Path, 'lstat', junction_lstat)
    assert not published_trees.is_regenerable_bytecode_cache(cache, root=root, inventory=INVENTORY)
    assert published_trees.regenerable_bytecode_caches(root, INVENTORY) == ()


def link_or_skip(target: Path, link: Path) -> None:
    try:
        os.link(target, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f'hard links unavailable: {exc}')


# A proven cache whose path is swapped for a link after the proof is left alone: the file behind the link survives.
def test_discard_skips_a_cache_swapped_after_the_proof(tmp_path, monkeypatch):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc')
    outside = tmp_path / 'outside'
    outside.mkdir()
    victim = outside / 'main.cpython-313.pyc'
    victim.write_bytes(b'outside bytes')
    native_proof = published_trees._proven_bytecode_caches

    def swapping_proof(*args, **kwargs):
        proven = native_proof(*args, **kwargs)
        cache.rename(tmp_path / 'moved-cache')
        symlink_or_skip(cache, outside)
        return proven
    monkeypatch.setattr(published_trees, '_proven_bytecode_caches', swapping_proof)
    assert published_trees.discard_private_bytecode_caches(root, INVENTORY) == ()
    assert victim.read_bytes() == b'outside bytes'
    assert cache.is_symlink() and (tmp_path / 'moved-cache/main.cpython-313.pyc').is_file()
    # Positive control: without the swap the same cache is discarded.
    monkeypatch.setattr(published_trees, '_proven_bytecode_caches', native_proof)
    cache.unlink()
    (tmp_path / 'moved-cache').rename(cache)
    assert published_trees.discard_private_bytecode_caches(root, INVENTORY) == (cache,)
    assert victim.read_bytes() == b'outside bytes'


@pytest.fixture
def windows_thaw(monkeypatch):
    """Drive the path-based removal that clears read-only file attributes, as on Windows, on every OS."""
    monkeypatch.setattr(published_trees, '_DIR_FD_REMOVAL', False)
    monkeypatch.setattr(published_trees, '_CLEARS_READ_ONLY_FILES', True)


# The Windows thaw clears a read-only proven file only while it is still a regular file with no other link; a hard-linked
# or swapped file is left untouched (no attribute change behind the link) and the cache stays for the backstop.
@pytest.mark.parametrize('shape', ['single', 'hard-linked', 'swapped'])
def test_windows_thaw_of_read_only_cache_files(tmp_path, monkeypatch, windows_thaw, shape):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc')
    proven = cache / 'main.cpython-313.pyc'
    outside = tmp_path / 'outside.pyc'
    outside.write_bytes(b'outside bytes')
    outside.chmod(0o444)
    if shape == 'hard-linked':
        proven.unlink()
        link_or_skip(outside, proven)
    else:
        proven.chmod(0o444)
    if shape == 'swapped':
        native_proof = published_trees._proven_bytecode_caches

        def swapping_proof(*args, **kwargs):
            proof = native_proof(*args, **kwargs)
            proven.unlink()
            symlink_or_skip(proven, outside)
            return proof
        monkeypatch.setattr(published_trees, '_proven_bytecode_caches', swapping_proof)
    removed = published_trees.discard_private_bytecode_caches(root, INVENTORY)
    assert stat.S_IMODE(outside.stat().st_mode) == 0o444 and outside.read_bytes() == b'outside bytes'
    if shape == 'single':
        # Positive control: an ordinary read-only proven file is cleared and the cache discarded.
        assert removed == (cache,) and not cache.exists()
    else:
        assert removed == () and os.path.lexists(proven)


# A hard-linked cache file is accepted as a regular file; discarding the private copy unlinks only its staged name.
def test_hard_linked_cache_file_is_accepted_and_only_its_name_is_unlinked(tmp_path):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    cache = write_cache(root / 'scripts')
    outside = tmp_path / 'outside.pyc'
    outside.write_bytes(b'\x00shared bytecode')
    link_or_skip(outside, cache / 'main.cpython-313.pyc')
    assert outside.stat().st_nlink == 2
    validate(root, INVENTORY, allow=True)
    assert published_trees.discard_private_bytecode_caches(root, INVENTORY) == (cache,)
    assert not cache.exists()
    assert outside.read_bytes() == b'\x00shared bytecode' and outside.stat().st_nlink == 1


# Discarding unlinks only proven files: an entry that appears afterwards survives and the cache stays for the predicate to judge.
def test_discard_never_removes_an_unproven_entry(tmp_path, monkeypatch):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc', 'main.cpython-313.opt-1.pyc')
    late = cache / 'notes.txt'
    native_unlink = os.unlink

    # Hook os.unlink, which both the descriptor-relative and the path-based removal use.
    def racing_unlink(path, *args, **kwargs):
        if not late.exists():
            late.write_text('written after the proof')
        native_unlink(path, *args, **kwargs)
    monkeypatch.setattr(os, 'unlink', racing_unlink)
    assert published_trees.discard_private_bytecode_caches(root, INVENTORY) == ()
    assert late.read_text() == 'written after the proof'
    assert cache.is_dir() and not published_trees.is_regenerable_bytecode_cache(cache, root=root, inventory=INVENTORY)


# An unlink failure leaves that cache in place without raising; other caches are still discarded.
def test_discard_leaves_a_cache_it_cannot_remove(tmp_path, monkeypatch):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    stuck = write_cache(root / 'scripts', 'main.cpython-313.pyc')
    other = write_cache(root / 'scripts/lib', 'util.cpython-313.pyc')
    native_unlink = os.unlink

    # Hook os.unlink, which both the descriptor-relative and the path-based removal use.
    def failing_unlink(path, *args, dir_fd=None, **kwargs):
        directory = os.fstat(dir_fd) if dir_fd is not None else Path(path).parent.lstat()
        if os.path.samestat(directory, stuck.lstat()):
            raise PermissionError(13, 'simulated', os.fspath(path))
        native_unlink(path, *args, dir_fd=dir_fd, **kwargs)
    monkeypatch.setattr(os, 'unlink', failing_unlink)
    assert published_trees.discard_private_bytecode_caches(root, INVENTORY) == (other,)
    assert (stuck / 'main.cpython-313.pyc').is_file() and not other.exists()


def _notes(root, outside, inventory):
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc')
    (cache / 'notes.txt').write_text('state')
    return cache, lambda: (cache / 'notes.txt').unlink()


def _subdirectory(root, outside, inventory):
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc')
    (cache / 'nested').mkdir()
    return cache, lambda: (cache / 'nested').rmdir()


def _symlinked_cache(root, outside, inventory):
    outside.mkdir()
    target = write_cache(outside, 'main.cpython-313.pyc')
    link = root / 'scripts/__pycache__'
    symlink_or_skip(link, target)

    def repair():
        link.unlink()
        write_cache(root / 'scripts', 'main.cpython-313.pyc')
    return link, repair


def _orphan_stem(root, outside, inventory):
    cache = write_cache(root / 'scripts', 'orphan.cpython-313.pyc')
    return cache, lambda: (cache / 'orphan.cpython-313.pyc').rename(cache / 'main.cpython-313.pyc')


def _stem_in_other_directory(root, outside, inventory):
    cache = write_cache(root / 'scripts/lib', 'main.cpython-313.pyc')
    return cache, lambda: (cache / 'main.cpython-313.pyc').rename(cache / 'util.cpython-313.pyc')


def _uninventoried_parent(root, outside, inventory):
    extra = root / 'scripts/extra'
    extra.mkdir()
    (extra / 'main.py').write_text('VALUE = 1\n')
    write_cache(extra, 'main.cpython-313.pyc')
    return extra, lambda: inventory.update({'scripts/extra': 'directory', 'scripts/extra/main.py': 'file'})


def _root_level(root, outside, inventory):
    cache = write_cache(root, 'main.cpython-313.pyc')
    return cache, lambda: cache.rename(root / 'scripts/__pycache__')


def _pyc_symlink(root, outside, inventory):
    cache = write_cache(root / 'scripts')
    outside.mkdir()
    target = outside / 'main.cpython-313.pyc'
    target.write_bytes(b'\x00cached bytecode')
    link = cache / 'main.cpython-313.pyc'
    symlink_or_skip(link, target)

    def repair():
        link.unlink()
        link.write_bytes(b'\x00cached bytecode')
    return cache, repair


def _interrupted_write(root, outside, inventory):
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc', 'main.cpython-313.pyc.4398046511104')
    return cache, lambda: (cache / 'main.cpython-313.pyc.4398046511104').unlink()


def _cache_is_a_file(root, outside, inventory):
    path = root / 'scripts/__pycache__'
    path.write_bytes(b'not a directory')

    def repair():
        path.unlink()
        write_cache(root / 'scripts', 'main.cpython-313.pyc')
    return path, repair


def _shipped_cache(root, outside, inventory):
    # A cache the source snapshot itself ships is inventory, never a regenerable cache.
    inventory.update({'scripts/__pycache__': 'directory', 'scripts/__pycache__/main.cpython-313.pyc': 'file'})
    cache = write_cache(root / 'scripts', 'main.cpython-313.pyc', 'main.cpython-313.opt-1.pyc')
    extra = cache / 'main.cpython-313.opt-1.pyc'
    return extra, extra.unlink


# Each non-cache shape keeps today's exact refusal and remedy; the minimal repair next to it is accepted again.
@pytest.mark.parametrize('arrange', [
    _notes, _subdirectory, _symlinked_cache, _orphan_stem, _stem_in_other_directory,
    _uninventoried_parent, _root_level, _pyc_symlink, _interrupted_write, _cache_is_a_file, _shipped_cache,
], ids=lambda arrange: arrange.__name__.strip('_'))
def test_non_cache_shapes_keep_todays_refusal(tmp_path, arrange):
    root = tmp_path / 'generation'
    build_tree(root, INVENTORY)
    inventory = dict(INVENTORY)
    remedy_path, repair = arrange(root, tmp_path / 'outside', inventory)
    assert not published_trees.regenerable_bytecode_caches(root, inventory)
    before = tree_state(root)
    message = refusal(root, inventory, allow=True)
    assert message == refusal(root, inventory, allow=False)
    assert remedy_command(remedy_path) in message
    assert tree_state(root) == before
    repair()
    validate(root, inventory, allow=True)


@pytest.fixture(params=[1, 2], ids=['schema-1', 'schema-2'])
def cached_runtime(tmp_path, monkeypatch, capsys, request):
    project = make_project(tmp_path)
    skills = tmp_path / 'skills'
    skills.mkdir()
    home = tmp_path / 'manager home'
    locking.provision_new_manager_home(home)
    cfg = make_config(home, skills, project, agents=['codex_cli'])
    cfg = replace(cfg, experimental=config.ExperimentalConfig(skillfile_sources=True))
    if request.param == 1:
        _, commit = make_skill_repo(skills, 'writer', SKILL_FILES, tag='v1')
        document = {'schema_version': 1, 'skills': [{'name': 'writer', 'tag': 'v1'}]}
    else:
        write_files(tmp_path / 'source/writer', SKILL_FILES)
        document = {'schema_version': 2, 'sources': {'local': {'path': str(tmp_path / 'source')}},
                    'skills': [{'name': 'writer', 'from': 'local', 'directory': 'writer'}]}
        commit = None
    write_skillfile(project, document)
    config.save_config(cfg)
    monkeypatch.chdir(project)
    monkeypatch.setenv('CSK_CONFIG', str(cfg.path))
    assert cli.main(['install', 'app']) == 0
    capsys.readouterr()
    return SimpleNamespace(project=project, home=home, runtime=runtime_path(project, home, commit),
                           commit=commit, cfg=cfg, source=tmp_path / 'source/writer')


def runtime_path(project: Path, home: Path, commit: str | None) -> Path:
    if commit is not None:
        return home / 'runtime/writer' / commit
    member = source_lock.read_lock((project / 'Skillfile.lock.json').read_bytes()).members[0]
    return publish.runtime_entry_path(home, 'writer', package_identity_sha256(member.package))


def run_skill(runtime: Path, *, keep_modes: bool = False) -> Path:
    """Run the skill as an unprotected tree allowed it: CPython writes real caches for imported siblings."""
    scripts = runtime / 'scripts'
    modes = {path: stat.S_IMODE(path.lstat().st_mode) for path in (runtime, scripts)}
    for path in (runtime, scripts):
        path.chmod(modes[path] | stat.S_IRWXU)
    environment = {key: value for key, value in os.environ.items()
                   if key not in {'PYTHONDONTWRITEBYTECODE', 'PYTHONPYCACHEPREFIX'}}
    for flags in ([], ['-O']):
        child = subprocess.run([sys.executable, *flags, str(scripts / 'main.py')],
                               capture_output=True, text=True, env=environment)
        assert child.returncode == 0 and child.stdout == '7\n', child.stderr
    if keep_modes:
        for path in (scripts, runtime):
            path.chmod(modes[path])
    cache = scripts / '__pycache__'
    names = sorted(path.name for path in cache.iterdir())
    # Positive control: the fixture really reproduces a CPython-written cache, plain and optimized.
    assert len(names) == 2 and all(name.startswith('helper.') for name in names), names
    assert any('.opt-1.' in name for name in names)
    return cache


# Field regression (schema 1 and 2): a runtime CPython wrote a cache into installs and upgrades; the generation is republished sealed without it, repeatedly.
@pytest.mark.parametrize('command', ['install', 'upgrade'])
def test_cached_runtime_reinstalls_without_cache(cached_runtime, capsys, command):
    runtime, home = cached_runtime.runtime, cached_runtime.home
    # Windows trees stay unsealed, so a skill run recreates the cache before each later command; the
    # second round restores the sealed parent modes, as when only the cache was written into a sealed tree.
    for keep_modes in (False, True):
        run_skill(runtime, keep_modes=keep_modes)
        replaced = (runtime / 'scripts').lstat()
        assert cli.main([command, 'app']) == 0, capsys.readouterr()
        capsys.readouterr()
        assert runtime.is_dir() and not list(runtime.rglob('__pycache__'))
        assert not os.path.samestat(replaced, (runtime / 'scripts').lstat())
        assert (runtime / 'scripts/helper.py').read_text() == 'VALUE = 7\n'
        assert sorted(path.name for path in runtime.parent.iterdir()) == [runtime.name]
        if os.name == 'posix':
            assert sealed(runtime)
        else:
            # Windows-only expectation: csk changes no file attributes, so the republished tree stays writable.
            assert (runtime / 'scripts/helper.py').stat().st_mode & stat.S_IWRITE
    assert not list((home / 'state/transactions/v1').glob('*.json*'))


# A live cache file hard-linked to a file outside the tree is accepted; replacing the generation leaves the outside inode intact.
def test_hard_linked_live_cache_file_survives_outside(cached_runtime, tmp_path, capsys):
    fixture = cached_runtime
    cache = run_skill(fixture.runtime)
    victim = sorted(cache.iterdir())[0]
    outside = tmp_path / 'outside.pyc'
    outside.write_bytes(victim.read_bytes())
    outside.chmod(0o640)
    victim.unlink()
    link_or_skip(outside, victim)
    before = (outside.read_bytes(), stat.S_IMODE(outside.stat().st_mode))
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not cache.exists()
    assert (outside.read_bytes(), stat.S_IMODE(outside.stat().st_mode)) == before
    assert outside.stat().st_nlink == 1


# Selecting a new generation removes the cached old one through journaled cleanup and publishes the new one without a cache.
def test_upgrade_replaces_cached_generation(cached_runtime, capsys):
    fixture = cached_runtime
    document = json.loads((fixture.project / 'Skillfile.json').read_text())
    new_commit = None
    if fixture.commit is not None:
        authored = fixture.cfg.skills_root / 'writer'
        (authored / 'scripts/helper.py').write_text('VALUE = 8\n')
        new_commit = commit_all(authored, 'next generation')
        run(['git', 'tag', 'v2'], authored)
        document['skills'][0]['tag'] = 'v2'
    else:
        (fixture.source / 'scripts/helper.py').write_text('VALUE = 8\n')
    write_skillfile(fixture.project, document)
    run_skill(fixture.runtime)
    assert cli.main(['upgrade', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    new_runtime = runtime_path(fixture.project, fixture.home, new_commit)
    assert new_runtime != fixture.runtime and not fixture.runtime.exists()
    assert (new_runtime / 'scripts/helper.py').read_text() == 'VALUE = 8\n'
    assert not list(new_runtime.rglob('__pycache__'))
    if os.name == 'posix':
        assert sealed(new_runtime)


# A non-cache entry inside __pycache__ still refuses install and upgrade with today's remedy and changes nothing.
@pytest.mark.parametrize('command', ['install', 'upgrade'])
def test_foreign_file_in_cache_still_refuses(cached_runtime, capsys, command):
    fixture = cached_runtime
    cache = run_skill(fixture.runtime)
    (cache / 'notes.txt').write_text('state')
    roots = (fixture.project / '.agents', fixture.home / 'runtime', fixture.home / 'source-v1/runtime')
    before = tree_state(*roots)
    assert cli.main([command, 'app']) == 1
    output = capsys.readouterr()
    diagnostic = output.out + output.err
    assert 'runtime_tree_modified' in diagnostic and "/__pycache__'" in diagnostic.replace(os.sep, '/')
    assert remedy_command(cache) in diagnostic
    assert tree_state(*roots) == before
    (cache / 'notes.txt').unlink()
    assert cli.main([command, 'app']) == 0
    capsys.readouterr()
    assert not cache.exists()


# The legacy collector keeps a referenced cached generation untouched and removes an unreferenced one; a foreign file in the cache still blocks it.
def test_gc_collects_cached_generation(cached_runtime):
    fixture = cached_runtime
    if fixture.commit is None:
        pytest.skip('Legacy collector; source-v1 generations leave through refresh and uninstall')
    cache = run_skill(fixture.runtime, keep_modes=True)
    kept = tree_state(fixture.runtime)
    with locking.ManagerHomeLock(fixture.home) as guard:
        assert gc._collect_runtime_entries(fixture.home, {('writer', fixture.commit)}, guard=guard) == (0, [])
        assert tree_state(fixture.runtime) == kept
        (cache / 'notes.txt').write_text('state')
        before = tree_state(fixture.runtime)
        removed, warnings = gc._collect_runtime_entries(fixture.home, set(), guard=guard)
        assert removed == 0 and len(warnings) == 1
        assert 'runtime_tree_modified' in warnings[0] and remedy_command(cache) in warnings[0]
        assert tree_state(fixture.runtime) == before
        (cache / 'notes.txt').unlink()
        assert gc._collect_runtime_entries(fixture.home, set(), guard=guard) == (1, [])
    assert not fixture.runtime.exists()


def compile_cache(source: Path, *optimizations: int | str) -> Path:
    """Let CPython write a module's caches at its own cache paths, keeping the parent's sealed mode."""
    directory = source.parent
    mode = stat.S_IMODE(directory.lstat().st_mode)
    directory.chmod(mode | stat.S_IRWXU)
    for optimization in optimizations or ('',):
        level = -1 if optimization == '' else int(optimization)
        py_compile.compile(str(source), cfile=importlib.util.cache_from_source(str(source), optimization=optimization),
                           optimize=level, doraise=True)
    directory.chmod(mode)
    return directory / '__pycache__'


def compile_nested_cache(runtime: Path) -> Path:
    return compile_cache(runtime / 'scripts/lib/util.py')


# A cache CPython writes for a dotted module file (as importlib loads it) blocks neither schema-2 status nor install/upgrade.
@pytest.mark.parametrize('command', ['install', 'upgrade'])
def test_dotted_module_cache_does_not_block(cached_runtime, capsys, command):
    fixture = cached_runtime
    cache = compile_cache(fixture.runtime / 'scripts/helper.tool.py', '', 1)
    assert sorted(path.name for path in cache.iterdir()) == sorted(
        Path(importlib.util.cache_from_source('helper.tool.py', optimization=level)).name for level in ('', 1))
    if fixture.commit is None:
        assert_status_clean(capsys)
    assert cli.main([command, 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not cache.exists() and (fixture.runtime / 'scripts/helper.tool.py').read_text() == 'VALUE = 3\n'
    if os.name == 'posix':
        assert sealed(fixture.runtime)


# Schema-2 status stays current with caches (also nested) in an intact generation and still reports a foreign file in one as drift; legacy status never reads runtime bytes.
def test_status_ignores_regenerable_cache(cached_runtime, capsys):
    fixture = cached_runtime
    if fixture.commit is not None:
        pytest.skip('Legacy status compares no runtime tree, so there is nothing to tolerate')
    assert_status_clean(capsys)
    cache = run_skill(fixture.runtime, keep_modes=True)
    nested = compile_nested_cache(fixture.runtime)
    assert [path.name for path in nested.iterdir()] == [Path(importlib.util.cache_from_source('util.py')).name]
    assert_status_clean(capsys)
    assert cache.is_dir() and nested.is_dir()
    # Positive control: the comparison still sees every non-cache difference, in either cache.
    for foreign in (cache / 'notes.txt', nested / 'notes.txt'):
        foreign.write_text('state')
        code, output = status_check(capsys)
        assert code != 0 and 'differ from the lock' in output
        foreign.unlink()
    assert_status_clean(capsys)


# Without a locked inventory, schema-2 status reads the same stored record as the install preflight, so a cache is still not drift.
def test_status_inventory_falls_back_to_stored_record(cached_runtime):
    fixture = cached_runtime
    if fixture.commit is not None:
        pytest.skip('The stored-record fallback belongs to source-v1 runtimes')
    clean = transactions.digest_path(fixture.runtime)
    run_skill(fixture.runtime, keep_modes=True)
    live = transactions.digest_path(fixture.runtime)
    assert live != clean
    spec = publish.TargetSpec(target_class=publish.CLASS_RUNTIME, identifier=f'writer/{fixture.runtime.name}',
                              live_path=fixture.runtime, kind='entry', staged=None, runtime_inventory=None)
    assert publish._live_digest_without_bytecode_caches(spec, fixture.runtime, live) == clean
    # Negative control: a foreign file next to the cache keeps the full live digest.
    (fixture.runtime / 'scripts/__pycache__/notes.txt').write_text('state')
    live = transactions.digest_path(fixture.runtime)
    assert publish._live_digest_without_bytecode_caches(spec, fixture.runtime, live) == live


# Global install reuses a cached generation the same way: it is republished sealed and without the cache.
def test_global_install_republishes_without_cache(monkeypatch, tmp_path, capsys):
    project = make_project(tmp_path)
    skills = tmp_path / 'skills'
    skills.mkdir()
    home = tmp_path / 'manager home'
    locking.provision_new_manager_home(home)
    cfg = make_config(home, skills, project, agents=['codex_cli'])
    config.save_config(cfg)
    monkeypatch.setenv('CSK_CONFIG', str(cfg.path))
    _, commit = make_skill_repo(skills, 'writer', SKILL_FILES, tag='v1')
    (home / 'global').mkdir(parents=True, exist_ok=True)
    (home / 'global/Skillfile.json').write_text(json.dumps(
        {'schema_version': 1, 'agents': ['codex_cli'], 'skills': [{'name': 'writer', 'tag': 'v1'}]}))
    assert cli.main(['global', 'install']) == 0
    runtime = home / 'runtime/writer' / commit
    run_skill(runtime)
    assert cli.main(['global', 'install']) == 0, capsys.readouterr()
    assert runtime.is_dir() and not list(runtime.rglob('__pycache__'))
    if os.name == 'posix':
        assert sealed(runtime)


# Staging drops only proven caches from its private copy and never reads the snapshot when no generation was copied.
def test_staged_copy_discards_only_regenerable_caches(tmp_path):
    snapshot = tmp_path / 'snapshot'
    write_files(snapshot, SKILL_FILES)
    staged_home = tmp_path / 'staged'
    plan = SimpleNamespace(decl=SimpleNamespace(name='writer'), resolved=SimpleNamespace(commit=MEMBER),
                           snapshot=snapshot)
    staged = staged_home / 'runtime/writer' / MEMBER
    shutil.copytree(snapshot / 'scripts', staged / 'scripts')
    cache = write_cache(staged / 'scripts', 'helper.cpython-313.pyc', 'helper.cpython-313.opt-1.pyc')
    (staged / 'scripts/data').mkdir()
    foreign = write_cache(staged / 'scripts/data', 'helper.cpython-313.pyc')
    installer.discard_staged_bytecode_caches(staged_home, plan)
    assert not cache.exists()
    # Negative control: a __pycache__ that is not a regenerable cache is left for preflight to refuse.
    assert (foreign / 'helper.cpython-313.pyc').is_file()
    assert sorted(path.name for path in (staged / 'scripts').iterdir()) == ['data', 'helper.py', 'helper.tool.py', 'lib', 'main.py', 'tool']
    absent = SimpleNamespace(decl=plan.decl, resolved=SimpleNamespace(commit='b' * 40), snapshot=tmp_path / 'missing')
    installer.discard_staged_bytecode_caches(staged_home, absent)
    assert not (staged_home / 'runtime/writer' / ('b' * 40)).exists()


CONTEXT_FILES = {
    'SKILL.md': '---\nname: reader\ndescription: Command-less context fixture\n---\n',
    'scripts/main.py': 'import helper\nprint(helper.VALUE)\n',
    'scripts/helper.py': 'VALUE = 7\n',
    'scripts/lib/util.py': 'VALUE = 1\n',
}


@pytest.fixture(params=[(1, 'auto'), (1, 'copy'), (2, 'auto'), (2, 'copy')],
                ids=['schema-1-auto', 'schema-1-copy', 'schema-2-auto', 'schema-2-copy'])
def context_skill(tmp_path, monkeypatch, capsys, request):
    schema, adapter_mode = request.param
    project = make_project(tmp_path)
    skills = tmp_path / 'skills'
    skills.mkdir()
    home = tmp_path / 'manager home'
    locking.provision_new_manager_home(home)
    cfg = make_config(home, skills, project, agents=['codex_cli'])
    cfg = replace(cfg, adapter_mode=adapter_mode,
                  experimental=config.ExperimentalConfig(skillfile_sources=True))
    commit = None
    if schema == 1:
        _, commit = make_skill_repo(skills, 'reader', CONTEXT_FILES, tag='v1')
        document = {'schema_version': 1, 'skills': [{'name': 'reader', 'tag': 'v1'}]}
    else:
        write_files(tmp_path / 'source/reader', CONTEXT_FILES)
        document = {'schema_version': 2, 'sources': {'local': {'path': str(tmp_path / 'source')}},
                    'skills': [{'name': 'reader', 'from': 'local', 'directory': 'reader'}]}
    write_skillfile(project, document)
    config.save_config(cfg)
    monkeypatch.chdir(project)
    monkeypatch.setenv('CSK_CONFIG', str(cfg.path))
    assert cli.main(['install', 'app']) == 0
    capsys.readouterr()
    context = project / '.agents/skills/reader'
    adapter = project / '.codex/skills/reader'
    # Positive control of the fixture: a command-less skill ships scripts/ in its agent context.
    assert (context / 'scripts/main.py').is_file() and (context / '.csk-install.json').is_file()
    # Copy mode always mirrors the context; auto mode links where the host allows it (Windows may fall back to a copy).
    assert (adapter / 'scripts/main.py').is_file()
    if adapter_mode == 'copy':
        assert not adapter.is_symlink()
    return SimpleNamespace(project=project, home=home, context=context, adapter=adapter, commit=commit,
                           cfg=cfg, schema=schema, adapter_mode=adapter_mode, source=tmp_path / 'source/reader')


def run_context_script(context: Path) -> Path:
    """Run a context script as an agent would; CPython writes a real cache into the context tree."""
    environment = {key: value for key, value in os.environ.items()
                   if key not in {'PYTHONDONTWRITEBYTECODE', 'PYTHONPYCACHEPREFIX'}}
    for flags in ([], ['-O']):
        child = subprocess.run([sys.executable, *flags, str(context / 'scripts/main.py')],
                               capture_output=True, text=True, env=environment)
        assert child.returncode == 0 and child.stdout == '7\n', child.stderr
    cache = context / 'scripts/__pycache__'
    names = sorted(path.name for path in cache.iterdir())
    assert len(names) == 2 and all(name.startswith('helper.') for name in names), names
    return cache


def backdate_marker(context: Path) -> bytes:
    """Give the live marker an older install time, so only reuse can keep these exact bytes."""
    data = json.loads((context / '.csk-install.json').read_bytes())
    data['installed_at'] = '2020-01-02T03:04:05Z'
    raw = install_marker.serialize_install_marker(data)
    (context / '.csk-install.json').write_bytes(raw)
    return raw


def status_check(capsys) -> tuple[int, str]:
    code = cli.main(['status', 'app', '--check', '--json'])
    output = capsys.readouterr()
    return code, output.out + output.err


def assert_status_clean(capsys) -> None:
    code, output = status_check(capsys)
    assert code == 0, output


# Field regression for contexts: running a command-less skill's script from its context (or a copied adapter) never blocks install/upgrade or reads as drift.
@pytest.mark.parametrize('command', ['install', 'upgrade'])
def test_context_cache_does_not_block_install_or_status(context_skill, capsys, command):
    fixture = context_skill
    caches = [run_context_script(fixture.context)]
    if not fixture.adapter.is_symlink():
        caches.append(run_context_script(fixture.adapter))
    marker = backdate_marker(fixture.context)
    if not fixture.adapter.is_symlink():
        # A copied mirror was written together with its context, so it carries the same marker bytes.
        assert backdate_marker(fixture.adapter) == marker
    assert_status_clean(capsys)
    assert cli.main([command, 'app']) == 0, capsys.readouterr()
    output = capsys.readouterr().out.splitlines()
    # Both lanes reuse the current context: its live marker bytes, backdated install time included, are kept.
    assert (fixture.context / '.csk-install.json').read_bytes() == marker
    assert (fixture.adapter / '.csk-install.json').read_bytes() == marker
    if fixture.schema == 1:
        # The legacy lane keeps reporting the context as current: only its staged copy dropped the cache.
        assert any(line.startswith('app: reader ') and line.endswith(' up-to-date') for line in output), output
    assert_status_clean(capsys)
    # Staging never republishes or mirrors a cache, so the replaced context and adapter copy leave without it.
    assert not any(cache.exists() for cache in caches)
    assert (fixture.context / 'scripts/helper.py').read_text() == 'VALUE = 7\n'
    assert cli.main([command, 'app']) == 0, capsys.readouterr()
    capsys.readouterr()


# Selecting a new commit or snapshot republishes the context from its source without the cache.
def test_context_upgrade_drops_cache(context_skill, capsys):
    fixture = context_skill
    run_context_script(fixture.context)
    document = json.loads((fixture.project / 'Skillfile.json').read_text())
    if fixture.schema == 1:
        authored = fixture.cfg.skills_root / 'reader'
        (authored / 'scripts/helper.py').write_text('VALUE = 8\n')
        commit_all(authored, 'next')
        run(['git', 'tag', 'v2'], authored)
        document['skills'][0]['tag'] = 'v2'
    else:
        (fixture.source / 'scripts/helper.py').write_text('VALUE = 8\n')
    write_skillfile(fixture.project, document)
    assert cli.main(['upgrade', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert (fixture.context / 'scripts/helper.py').read_text() == 'VALUE = 8\n'
    assert not (fixture.context / 'scripts/__pycache__').exists()
    assert_status_clean(capsys)


# Removing the skill cleans up its context even when an agent run left a cache in it.
def test_stale_context_with_cache_is_removed(context_skill, capsys):
    fixture = context_skill
    run_context_script(fixture.context)
    document = json.loads((fixture.project / 'Skillfile.json').read_text())
    document['skills'] = []
    write_skillfile(fixture.project, document)
    assert cli.main(['install' if fixture.schema == 1 else 'upgrade', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not fixture.context.exists() and not fixture.adapter.exists()


# Each non-cache shape in a context keeps today's refusal and remedy and changes nothing; status reports it; the repair installs again.
@pytest.mark.parametrize('arrange', [
    _notes, _subdirectory, _symlinked_cache, _orphan_stem, _stem_in_other_directory,
    _root_level, _pyc_symlink, _interrupted_write, _cache_is_a_file,
], ids=lambda arrange: arrange.__name__.strip('_'))
def test_context_non_cache_shapes_keep_todays_refusal(context_skill, tmp_path, capsys, arrange):
    fixture = context_skill
    if fixture.adapter_mode == 'copy':
        pytest.skip('One adapter mode per shape suffices; the context refusal does not depend on it')
    remedy_path, repair = arrange(fixture.context, tmp_path / 'outside', {})
    assert status_check(capsys)[0] != 0
    roots = (fixture.project / '.agents', fixture.project / '.codex', fixture.home)
    before = tree_state(*roots)
    assert cli.main(['install', 'app']) == 1
    output = capsys.readouterr()
    diagnostic = output.out + output.err
    assert 'runtime_tree_modified' in diagnostic and "'reader'" in diagnostic
    assert remedy_command(remedy_path) in diagnostic
    assert tree_state(*roots) == before
    repair()
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert_status_clean(capsys)


# The legacy status fallback treats a context cache as current and still reports any other context change as drift.
def test_basic_status_fallback_ignores_context_cache(context_skill):
    fixture = context_skill
    if fixture.schema != 1 or fixture.adapter_mode != 'auto':
        pytest.skip('Legacy fallback reads only the canonical schema-1 context')
    decl = manifest.load_manifest(fixture.project).skills[0]
    skills_root = fixture.project / '.agents/skills'
    cache = run_context_script(fixture.context)
    assert status._basic_skill_status(fixture.cfg, skills_root, decl).label == 'up-to-date'
    (cache / 'notes.txt').write_text('state')
    assert status._basic_skill_status(fixture.cfg, skills_root, decl).label == 'content-drift'


# A global command-less skill run from its global context (also with a read-only cache) installs again with a clean global status; a foreign file in the cache still refuses.
def test_global_context_cache_does_not_block_install_or_status(monkeypatch, tmp_path, capsys):
    project = make_project(tmp_path)
    skills = tmp_path / 'skills'
    skills.mkdir()
    home = tmp_path / 'manager home'
    locking.provision_new_manager_home(home)
    cfg = make_config(home, skills, project, agents=['codex_cli'])
    config.save_config(cfg)
    monkeypatch.setenv('CSK_CONFIG', str(cfg.path))
    make_skill_repo(skills, 'reader', CONTEXT_FILES, tag='v1')
    (home / 'global').mkdir(parents=True, exist_ok=True)
    (home / 'global/Skillfile.json').write_text(json.dumps(
        {'schema_version': 1, 'agents': ['codex_cli'], 'skills': [{'name': 'reader', 'tag': 'v1'}]}))
    assert cli.main(['global', 'install']) == 0
    context = home / 'global/skills/reader'
    cache = run_context_script(context)
    capsys.readouterr()
    assert cli.main(['global', 'status', '--check', '--json']) == 0, capsys.readouterr()
    assert cli.main(['global', 'install']) == 0, capsys.readouterr()
    output = capsys.readouterr().out.splitlines()
    # The context stays current; only its staged copy dropped the cache, so the replaced tree leaves without it.
    assert any(line.startswith('global: reader ') and line.endswith(' up-to-date') for line in output), output
    assert not cache.exists() and (context / 'scripts/helper.py').is_file()
    assert cli.main(['global', 'status', '--check', '--json']) == 0, capsys.readouterr()
    cache = run_context_script(context)
    if os.name == 'posix' and os.geteuid() != 0:
        # A read-only global cache is dropped from the private copy as well; the live tree keeps its modes until replaced.
        cache.chmod(0o555)
        capsys.readouterr()
        assert cli.main(['global', 'status', '--check', '--json']) == 0, capsys.readouterr()
        assert cli.main(['global', 'install']) == 0, capsys.readouterr()
        output = capsys.readouterr().out.splitlines()
        assert any(line.startswith('global: reader ') and line.endswith(' up-to-date') for line in output), output
        assert not cache.exists()
        cache = run_context_script(context)
    (cache / 'notes.txt').write_text('state')
    capsys.readouterr()
    assert cli.main(['global', 'status', '--check', '--json']) != 0
    assert cli.main(['global', 'install']) == 1
    output = capsys.readouterr()
    assert 'runtime_tree_modified' in output.out + output.err and remedy_command(cache) in output.out + output.err




def record_chmods(monkeypatch) -> list[str]:
    """Record every path os.chmod is asked to change, delegating to the real call."""
    seen: list[str] = []
    native_chmod = os.chmod

    def recording_chmod(path, mode, *args, **kwargs):
        # A descriptor names an already opened private directory, never a live path.
        seen.append(f'fd:{path}' if isinstance(path, int) else os.fspath(path))
        return native_chmod(path, mode, *args, **kwargs)
    monkeypatch.setattr(os, 'chmod', recording_chmod)
    return seen


def assert_no_live_chmod(chmods: list[str], *roots: Path) -> None:
    """Below the live roots only the transaction engine's own entries may change mode.

    Its desired copy and the retired tree it cleans up are renamed out of the
    live namespace (``.csk-txn-*``); descriptor-based changes act on opened
    private directories.
    """
    for target in chmods:
        if target.startswith('fd:'):
            continue
        path = Path(target)
        for root in roots:
            if path == root or root in path.parents:
                assert any(part.startswith('.csk-txn-') for part in path.relative_to(root).parts), target


# A read-only live context cache (left by a user or tool) is dropped from the private copy only: the context is reused
# with its marker bytes, nothing is republished or mirrored, and csk never changes a mode in the live tree.
@pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='POSIX directory write permission')
def test_read_only_context_cache_is_discarded_from_the_private_copy(context_skill, capsys, monkeypatch):
    fixture = context_skill
    caches = [run_context_script(fixture.context)]
    if not fixture.adapter.is_symlink():
        caches.append(run_context_script(fixture.adapter))
    marker = backdate_marker(fixture.context)
    if not fixture.adapter.is_symlink():
        assert backdate_marker(fixture.adapter) == marker
    live = {os.fspath(path) for cache in caches for path in (cache, *cache.iterdir())}
    for cache in caches:
        cache.chmod(0o555)
    chmods = record_chmods(monkeypatch)
    assert_status_clean(capsys)
    assert all(stat.S_IMODE(cache.lstat().st_mode) == 0o555 for cache in caches)
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not live & set(chmods)
    assert_no_live_chmod(chmods, fixture.project, fixture.home)
    # Reused, not rebuilt: the backdated live marker bytes survive.
    assert (fixture.context / '.csk-install.json').read_bytes() == marker
    assert not any(cache.exists() for cache in caches)
    assert not (fixture.adapter / 'scripts/__pycache__').exists()
    assert_status_clean(capsys)


# Fail closed: when even the private copy cannot drop its cache (an unwritable parent directory), that copy is never
# published; the context is rebuilt or projected afresh from its source and no __pycache__ reaches the context or mirror.
@pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='POSIX directory write permission')
def test_unremovable_private_cache_falls_back_to_a_fresh_context(context_skill, capsys):
    fixture = context_skill
    run_context_script(fixture.context)
    trees = [fixture.context]
    if not fixture.adapter.is_symlink():
        run_context_script(fixture.adapter)
        trees.append(fixture.adapter)
    for tree in trees:
        (tree / 'scripts').chmod(0o555)
    if fixture.schema == 1:
        assert_status_clean(capsys)
    else:
        # Schema-2 status stages like install: the copy keeps its cache, so the member is not reused and reads as drift.
        code, output = status_check(capsys)
        assert code != 0 and 'differ from the lock' in output
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    output = capsys.readouterr().out.splitlines()
    # The member was projected afresh instead of reused.
    assert any(line.startswith('app: reader ') and line.endswith(' installed') for line in output), output
    assert not (fixture.context / 'scripts/__pycache__').exists()
    assert not (fixture.adapter / 'scripts/__pycache__').exists()
    assert (fixture.context / 'scripts/helper.py').read_text() == 'VALUE = 7\n'
    assert_status_clean(capsys)


# Discarding from a private context copy removes only proven caches (by the copy's own marker) and leaves a markerless copy untouched.
def test_discard_private_context_caches(context_skill, tmp_path):
    fixture = context_skill
    if fixture.adapter_mode != 'auto':
        pytest.skip('The marker, not the adapter mode, decides')
    private = tmp_path / 'private'
    shutil.copytree(fixture.context, private, symlinks=True)
    proven = write_cache(private / 'scripts', 'helper.cpython-313.pyc', 'helper.cpython-313.opt-1.pyc')
    unproven = write_cache(private / 'scripts/lib', 'orphan.cpython-313.pyc')
    assert published_trees.discard_private_context_caches(private) == (proven,)
    assert not proven.exists() and (unproven / 'orphan.cpython-313.pyc').is_file()
    markerless = tmp_path / 'markerless'
    shutil.copytree(fixture.context, markerless, symlinks=True)
    (markerless / '.csk-install.json').unlink()
    cache = write_cache(markerless / 'scripts', 'helper.cpython-313.pyc')
    before = tree_state(markerless)
    assert published_trees.discard_private_context_caches(markerless) == ()
    assert tree_state(markerless) == before and cache.is_dir()


# A nested context cache (scripts/lib/__pycache__) written by CPython keeps install and status clean and leaves with the context.
def test_nested_context_cache_through_install_and_status(context_skill, capsys):
    fixture = context_skill
    if fixture.adapter_mode != 'auto':
        pytest.skip('Adapter copies are covered by the context witness')
    nested = compile_cache(fixture.context / 'scripts/lib/util.py', '', 1)
    top = run_context_script(fixture.context)
    assert_status_clean(capsys)
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not nested.exists() and not top.exists()
    assert_status_clean(capsys)


# A context cache file hard-linked to a file outside the tree is accepted; replacing the context leaves the outside inode intact.
def test_hard_linked_context_cache_file_survives_outside(context_skill, tmp_path, capsys):
    fixture = context_skill
    if fixture.adapter_mode != 'auto':
        pytest.skip('One adapter mode suffices for the inode property')
    cache = run_context_script(fixture.context)
    victim = sorted(cache.iterdir())[0]
    outside = tmp_path / 'outside.pyc'
    outside.write_bytes(victim.read_bytes())
    outside.chmod(0o640)
    victim.unlink()
    link_or_skip(outside, victim)
    before = (outside.read_bytes(), stat.S_IMODE(outside.stat().st_mode))
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not cache.exists()
    # Only the tree's name of the inode is gone: the outside file keeps its bytes and mode.
    assert (outside.read_bytes(), stat.S_IMODE(outside.stat().st_mode)) == before
    assert outside.stat().st_nlink == 1


# A foreign file in a copied adapter mirror's cache is refused by the mirror's own marker with today's remedy; removing it installs again.
def test_adapter_mirror_foreign_cache_entry_still_refuses(context_skill, capsys):
    fixture = context_skill
    if fixture.adapter.is_symlink():
        pytest.skip('Only a copied mirror carries its own marker')
    cache = run_context_script(fixture.adapter)
    (cache / 'notes.txt').write_text('state')
    if fixture.schema == 2:
        # Schema-2 status compares copied mirrors; legacy status never reads adapters.
        assert status_check(capsys)[0] != 0
    roots = (fixture.project / '.agents', fixture.project / '.codex', fixture.home)
    before = tree_state(*roots)
    assert cli.main(['install', 'app']) == 1
    output = capsys.readouterr()
    diagnostic = output.out + output.err
    assert 'runtime_tree_modified' in diagnostic and remedy_command(cache) in diagnostic
    assert tree_state(*roots) == before
    (cache / 'notes.txt').unlink()
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not cache.exists()
    assert_status_clean(capsys)



# A generation whose node has no active script commands owns no runtime target: install neither republishes nor
# removes it, so its tolerated cache is never sealed into anything (the staging guard matches target existence).
def test_generation_without_active_commands_is_never_republished(tmp_path, monkeypatch, capsys):
    project = make_project(tmp_path)
    skills = tmp_path / 'skills'
    skills.mkdir()
    home = tmp_path / 'manager home'
    locking.provision_new_manager_home(home)
    cfg = make_config(home, skills, project, agents=['codex_cli'])
    config.save_config(cfg)
    monkeypatch.chdir(project)
    monkeypatch.setenv('CSK_CONFIG', str(cfg.path))
    provider_repo, commit = make_skill_repo(skills, 'writer', SKILL_FILES, tag='v1')
    write_skillfile(project, {'schema_version': 1, 'skills': [{'name': 'writer', 'tag': 'v1'}]})
    assert cli.main(['install', 'app']) == 0
    runtime = home / 'runtime/writer' / commit
    cache = run_skill(runtime)
    make_skill_repo(skills, 'consumer', {'csk-skill.json': json.dumps({
        'schema_version': 4, 'capabilities': {'exec': 'none', 'network': 'none'},
        'dependencies': {'skills': {'writer': {'git': str(provider_repo), 'ref': {'kind': 'tag', 'value': 'v1'},
                                               'mode': 'context'}}}})}, tag='v1')
    write_skillfile(project, {'schema_version': 1, 'skills': [{'name': 'consumer', 'tag': 'v1'}]})
    before = tree_state(runtime)
    capsys.readouterr()
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    output = capsys.readouterr().out
    assert 'app: writer ' in output and 'commands=[]' in output
    assert tree_state(runtime) == before and cache.is_dir()
    assert sorted(path.name for path in runtime.parent.iterdir()) == [commit]


# Fail closed for runtimes too: if the staged copy cannot drop its cache (on Windows, a read-only hard-linked cache
# file is deliberately kept), the generation is rebuilt from its snapshot and republished sealed without a cache.
def test_unclean_staged_generation_is_rebuilt_from_its_snapshot(cached_runtime, capsys, monkeypatch):
    fixture = cached_runtime
    if fixture.commit is None:
        pytest.skip('Schema-2 runtime staging always rebuilds from the frozen bytes')
    cache = run_skill(fixture.runtime)
    # Simulate a cache the private copy cannot drop; the fixture cannot make the thawed copy unremovable on every OS.
    monkeypatch.setattr(published_trees, 'discard_private_bytecode_caches', lambda path, inventory: ())
    assert cli.main(['install', 'app']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert not cache.exists() and not list(fixture.runtime.rglob('__pycache__'))
    assert (fixture.runtime / 'scripts/helper.py').read_text() == 'VALUE = 7\n'
    if os.name == 'posix':
        assert sealed(fixture.runtime)




@pytest.fixture
def unreadable(request):
    """Make a directory unlistable for one test and restore it for cleanup."""
    paths: list[Path] = []

    def seal(path: Path) -> Path:
        path.chmod(0o000)
        paths.append(path)
        return path
    yield seal
    for path in paths:
        if os.path.lexists(path):
            path.chmod(0o755)


# An uninspectable cache (an unlistable __pycache__) is never proven and never reads as clean: status compares in full
# and reports it, install refuses with a coded error and deletes nothing.
@pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='POSIX directory read permission')
def test_uninspectable_context_cache_never_reads_as_clean(context_skill, capsys, unreadable):
    fixture = context_skill
    if fixture.adapter_mode != 'auto':
        pytest.skip('One adapter mode suffices for the status and install verdicts')
    cache = unreadable(run_context_script(fixture.context))
    code, output = status_check(capsys)
    assert code != 0, output
    assert cli.main(['install', 'app']) == 1
    output = capsys.readouterr()
    diagnostic = output.out + output.err
    assert 'generation_unreadable' in diagnostic or 'runtime_tree_modified' in diagnostic, diagnostic
    assert os.path.lexists(cache)


# The same holds for a runtime: install refuses with a coded error; schema-2 status compares the runtime and reports it.
@pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='POSIX directory read permission')
def test_uninspectable_runtime_cache_never_reads_as_clean(cached_runtime, capsys, unreadable):
    fixture = cached_runtime
    cache = unreadable(run_skill(fixture.runtime, keep_modes=True))
    if fixture.commit is None:
        code, output = status_check(capsys)
        assert code != 0, output
    assert cli.main(['install', 'app']) == 1
    output = capsys.readouterr()
    diagnostic = output.out + output.err
    assert 'generation_unreadable' in diagnostic or 'runtime_tree_modified' in diagnostic, diagnostic
    assert os.path.lexists(cache)
