"""Offline signatures over bounded fixture objects. No ambient keyring or production identity."""
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from csk import agent_profiles
from csk import agent_profiles_signers as signers
from csk import cli, git_admission
from csk.sources import transport

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX managed signer proof")


def test_profile_signed_commit_and_tag(tmp_path, monkeypatch, capsys):
    # Each allowlisted SSH identity can independently sign the commit or its exact annotated tag.
    # A different key, an unsigned revision, and changed signature bytes never install a registration.
    import json
    git, keygen = "/usr/bin/git", "/usr/bin/ssh-keygen"
    if not Path(keygen).exists():
        pytest.skip("OpenSSH signing executable unavailable")
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    env = dict(HOME=str(tmp_path), PATH="/usr/bin:/bin", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_AUTHOR_NAME="Fixture",GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Fixture",GIT_COMMITTER_EMAIL="fixture@example.invalid")
    def run(args, data=None):
        return subprocess.run(args, cwd=repo, env=env, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True).stdout
    keys = []
    for n in ("good", "other"):
        key = tmp_path/n
        run([keygen,"-q","-t","ed25519","-N","","-f",str(key)])
        keys.append(key.with_suffix(".pub").read_text().strip())
    g=[git,"-c","gpg.format=ssh","-c","user.signingkey="+str(tmp_path/"good")]
    run([*g,"init","-q"])
    tree = run([*g,"mktree"],b"").strip().decode()
    def commit(flags):
        return run([*g,"commit-tree",tree,*flags,"-m","synthetic"]).strip().decode()
    unsigned, signed = commit([]), commit(["-S"])
    run([*g, "tag","-s","v1.0.0",unsigned,"-m","fixture"])
    raw_tag = run([*g,"cat-file","tag","refs/tags/v1.0.0"])
    manifest = b'{"name":"role","schema_version":1,"version":"1.0.0"}'
    def make(key, with_tag=False):
        return git_admission.Snapshot("sha1",key,(git_admission.SnapshotFile("agent-context.json",manifest),),
            b"","",with_tag,run([*g,"cat-file","commit",key]),raw_tag if with_tag else b"")
    good = [{"type":"ssh","key":keys[0]}]
    assert signers.verify(make(signed),good,home)==signers.identity(good[0])
    assert signers.verify(make(unsigned,True),good,home)==signers.identity(good[0])
    with pytest.raises(ValueError,match="context_source_unsigned"):
        signers.verify(make(unsigned),good,home)
    with pytest.raises(ValueError,match="context_source_signer_rejected"):
        signers.verify(make(signed),[{"type":"ssh","key":keys[1]}],home)
    monkeypatch.setenv("CSK_CONFIG",str(home/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"sys.json"))
    monkeypatch.setattr(transport,"acquire",lambda *a,**k: SimpleNamespace(snapshot=make(signed)))
    def set_rule(key):
        return cli.main(["env","config","set","source_signers",json.dumps({"example.test/role":[{"type":"ssh","key":key}]})])
    assert set_rule(keys[0])==0
    assert cli.main(["profile","install","https://example.test/role","--revision",signed])==0
    assert agent_profiles.load_profile(home,"role")["name"]=="role"
    assert set_rule(keys[1])==0
    with pytest.raises(ValueError,match="context_source_signer_rejected"):
        agent_profiles.load_profile(home,"role")
