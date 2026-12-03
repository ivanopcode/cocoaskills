"""Offline verification of Git commit/tag objects acquired by the bounded transport."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from .agent_profiles_store import ProfileError, checked_dir, protected
from .git_admission import Snapshot
from .protocol_json import read_bytes


def identity(rule: dict[str, Any]) -> str:
    if rule["type"] == "ssh":
        key = " ".join(rule["key"].split()[:2])
        return "ssh:" + hashlib.sha256(key.encode()).hexdigest()
    return f"gpg:{rule['fingerprint']}"


def _object_id(kind: str, data: bytes, algorithm: str) -> str:
    return hashlib.new(algorithm, kind.encode() + b" " + str(len(data)).encode() + b"\0" + data).hexdigest()


def verify(snapshot: Snapshot, allowed: list[dict[str, Any]], home: Path) -> str:
    commit = snapshot.commit_object
    if not commit or _object_id("commit", commit, snapshot.object_format) != snapshot.commit:
        raise ProfileError("environment_store_untrusted")
    subjects = []
    if snapshot.tag_verified and snapshot.tag_object:
        subjects.append(("tag", snapshot.tag_object))
    subjects.append(("commit", commit))
    signed = [(kind, raw) for kind, raw in subjects if (b"\ngpgsig " in b"\n"+raw.split(b"\n\n",1)[0] if kind == "commit"
              else b"-----BEGIN SSH SIGNATURE-----" in raw or b"-----BEGIN PGP SIGNATURE-----" in raw)]
    if not signed:
        raise ProfileError("context_source_unsigned")
    # Use system tools from absolute paths; disable every user config, helper, network key lookup and agent socket.
    git = "/usr/bin/git"
    with tempfile.TemporaryDirectory(prefix="csk-signers-") as tmp:
        root = Path(tmp)
        ring = root / "gnupg"
        ring.mkdir(mode=0o700)
        (ring/"gpg.conf").write_text("no-auto-key-retrieve\nauto-key-locate clear\n")
        env = {"HOME":tmp, "XDG_CONFIG_HOME":tmp, "GNUPGHOME":str(ring), "PATH":"/usr/bin:/bin",
               "GIT_CONFIG_NOSYSTEM":"1", "GIT_CONFIG_GLOBAL":os.devnull, "GIT_TERMINAL_PROMPT":"0", "LC_ALL":"C"}
        repo = root / "proof.git"
        def run(command: list[str], data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  cwd=root, env=env, timeout=10)
        if run([git, "init","--bare","--template=",f"--object-format={snapshot.object_format}",str(repo)]).returncode:
            raise ProfileError("context_source_signer_rejected")
        base = [git, "--no-replace-objects", "--git-dir="+str(repo)]
        for kind, raw in subjects:
            result = run([*base,"hash-object","-w","-t",kind,"--stdin"],raw)
            if result.returncode or result.stdout.strip().decode("ascii") != _object_id(kind, raw, snapshot.object_format):
                raise ProfileError("environment_store_untrusted")
        for rule in allowed:
            signer = identity(rule)
            if rule["type"] == "ssh":
                public = root / "allowed"
                public.write_text('csk namespaces="git" ' + " ".join(rule["key"].split()[:2])+"\n")
                options = ["-c","gpg.ssh.allowedSignersFile="+str(public),"-c","gpg.ssh.program=/usr/bin/ssh-keygen", "-c","gpg.program=/usr/bin/false", "-c","gpg.x509.program=/usr/bin/false"]
                armor = b"-----BEGIN SSH SIGNATURE-----"
            else:
                gpg = next((path for path in ("/usr/bin/gpg","/opt/homebrew/bin/gpg","/usr/local/bin/gpg") if os.access(path, os.X_OK)), None)
                if gpg is None:
                    continue
                try:
                    folder = checked_dir(checked_dir(home/"environments") / "public-keys")
                    pub = folder / (rule["fingerprint"]+".asc")
                    protected(pub, False)
                    raw_key = read_bytes(pub, maximum=1024**2, follow_symlinks=False)
                except (OSError, ProfileError):
                    continue
                if not raw_key.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
                    continue
                result = run([gpg,"--no-options","--batch","--no-autostart","--with-colons","--import-options","show-only","--dry-run","--import"],raw_key)
                colon_rows = [line.split(b":") for line in result.stdout.splitlines()]
                primary = {colon_rows[i+1][9] for i,row in enumerate(colon_rows[:-1])
                           if row[0] == b"pub" and len(colon_rows[i+1]) > 9 and colon_rows[i+1][0] == b"fpr"}
                if result.returncode or any(row[0] in (b"sec",b"ssb") for row in colon_rows) or primary != {rule["fingerprint"].encode()}:
                    continue
                if run([gpg,"--no-options","--batch","--no-autostart","--import"],raw_key).returncode:
                    continue
                options = ["-c", "gpg.program="+gpg, "-c","gpg.ssh.program=/usr/bin/false", "-c","gpg.x509.program=/usr/bin/false"]
                armor = b"-----BEGIN PGP SIGNATURE-----"
            for kind, raw in signed:
                if armor not in raw:
                    continue
                oid = _object_id(kind, raw, snapshot.object_format)
                if kind == "tag" and run([*base,"rev-parse","--verify",oid+"^{commit}"]).stdout.strip() != snapshot.commit.encode():
                    continue
                result = run([*base,*options,"verify-"+kind,"--raw",oid])
                if result.returncode:
                    continue
                if rule["type"] == "gpg":
                    status = result.stderr.splitlines() + result.stdout.splitlines()
                    if not any(line.startswith(b"[GNUPG:] VALIDSIG ") and rule["fingerprint"].encode() in (line.split()[2],line.split()[-1]) for line in status):
                        continue
                return signer
    raise ProfileError("context_source_signer_rejected")
