"""Regenerable CPython bytecode caches never block runtime publication, collection or status."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from conftest import commit_all, make_config, make_project, make_skill_repo, run, write_files, write_skillfile
from csk import cli, config, gc, installer, locking, published_trees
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
            state[str(path)] = (stat.S_IMODE(info.st_mode), stat.S_IFMT(info.st_mode), value)
    return state


def sealed(root: Path) -> bool:
    return all(not path.lstat().st_mode & 0o222 for path in (root, *root.rglob('*')))


# CPython's cache names map back to their module; every other spelling is not a cache file.
@pytest.mark.parametrize('name, source', [
    ('main.cpython-313.pyc', 'main.py'),
    ('main.cpython-313.opt-1.pyc', 'main.py'),
    ('main.cpython-314.opt-2.pyc', 'main.py'),
    ('main.pypy310.pyc', 'main.py'),
    ('main.pyc', None),
    ('main.cpython-313.py', None),
    ('main.cpython-313.PYC', None),
    ('main.cpython-313.opt-.pyc', None),
    ('main.cpython-313.opt-x.pyc', None),
    ('main.cpython-313.opt1.pyc', None),
    ('main.cpython-313.pyc.4398046511104', None),
    ('.cpython-313.pyc', None),
    ('main..pyc', None),
    ('pkg.main.cpython-313.pyc', None),
    ('notes.txt', None),
])
def test_bytecode_cache_source_names(name, source):
    assert published_trees.bytecode_cache_source(name) == source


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


# Status stays current with a cache in an otherwise intact generation; schema-2 status still reports a foreign file in it as drift.
def test_status_ignores_regenerable_cache(cached_runtime, capsys):
    fixture = cached_runtime
    assert cli.main(['status', 'app', '--check', '--json']) == 0
    capsys.readouterr()
    cache = run_skill(fixture.runtime, keep_modes=True)
    assert cli.main(['status', 'app', '--check', '--json']) == 0, capsys.readouterr()
    capsys.readouterr()
    assert cache.is_dir()
    if fixture.commit is None:
        # Positive control: the schema-2 comparison still sees every non-cache difference.
        (cache / 'notes.txt').write_text('state')
        assert cli.main(['status', 'app', '--check', '--json']) != 0
        output = capsys.readouterr()
        assert 'differ from the lock' in output.out + output.err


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
    assert sorted(path.name for path in (staged / 'scripts').iterdir()) == ['data', 'helper.py', 'main.py', 'tool']
    absent = SimpleNamespace(decl=plan.decl, resolved=SimpleNamespace(commit='b' * 40), snapshot=tmp_path / 'missing')
    installer.discard_staged_bytecode_caches(staged_home, absent)
    assert not (staged_home / 'runtime/writer' / ('b' * 40)).exists()
