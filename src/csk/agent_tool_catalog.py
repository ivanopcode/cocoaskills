"""Closed profile CLI catalog. Profile bytes select identities, never fetch origins or installer flags."""
from __future__ import annotations

from datetime import datetime, timezone
import ast
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import unicodedata
from urllib.parse import urlsplit
from typing import Any

from . import protocol_json
from .agent_env_validation import _validator
from .agent_profiles_store import ProfileError, checked_dir, protected, record, save
from .agent_profiles_versions import comparator_sets, satisfies
from .command_names import require_unreserved_command_name
from .identifiers import is_valid_identifier, is_valid_portable_path

UV = "aqua/astral-sh/uv"
COLAB = "pypi/google-colab-cli"
UV_VERSION = "0.13.10"
COLAB_VERSION = "0.8.0"
# Official release pins recorded by the protocol implementation, 902bc73f26dff006e8bc9ad940670d4cc89e4633.
UV_ASSETS = {
    "darwin-arm64":("uv-aarch64-apple-darwin","e419bf07533bdbf48795fc793601c834dd79db57a8c49ce8e25cfe3a8639958d"),
    "darwin-amd64":("uv-x86_64-apple-darwin","153e03197588204c04fc4c81cc4bafbfa4280222a385e4ee36a87aeec0ae63b4"),
    "linux-amd64":("uv-x86_64-unknown-linux-musl","5597970380083a340b7983af05a84824b4db1c62b7059c796935b7fd6dc95fd2"),
    "linux-arm64":("uv-aarch64-unknown-linux-musl","68174084fe40b6300361c5b2038066120dc62c92920c22a0f31f6fc74b066b57"),
}
RECEIPT = ".curator-tool-receipt.json"
LIMIT = 256 * 1024**2


def tool_manifest(data: dict[str, Any]) -> dict[str,dict[str,str]]:
    if not _validator("tool-provisioning-v1/agent-skill-v10.schema.json").is_valid(data):
        raise ProfileError("manifest_invalid")
    tools = data.get("dependencies",{}).get("tools",{})
    for alias, requirement in tools.items():
        if alias.casefold().startswith(("csk-","curator-")):
            raise ProfileError("environment_reserved_command_name")
        if not (alias == "uv" and requirement["id"] == UV):
            require_unreserved_command_name(alias)
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}",alias) or not is_valid_identifier(alias) or alias.startswith("curator-"):
            raise ProfileError("environment_reserved_command_name")
        if alias in data.get("commands",{}):
            raise ProfileError("profile_skill_command_conflict")
        ident = requirement["id"]
        if not all(is_valid_identifier(part) for part in ident.split("/")):
            raise ProfileError("tool_catalog_unknown")
        comparator_sets(requirement["version"])
    return dict(tools)


def _folder(home: Path, *parts: str, create: bool) -> Path:
    base = checked_dir(home)
    for part in ("tools",*parts):
        base = checked_dir(base/part,create=create)
    return base


def _sha(path: Path) -> str:
    protected(path,False)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as data:
        return hashlib.file_digest(data,"sha256").hexdigest()


def _url(platform: str) -> tuple[str,str,str]:
    if platform not in UV_ASSETS:
        raise ProfileError("tool_platform_unsupported")
    stem,sha = UV_ASSETS[platform]
    return stem,sha,"https://github.com/astral-sh/uv/releases/download/"+UV_VERSION+"/"+stem+".tar.gz"


def stage_archive(home: Path, platform: str, source: Path) -> Path:
    """Enroll only archive bytes that match the manager's immutable catalog."""
    _,expected,_ = _url(platform)
    if not source.is_absolute() or source.is_symlink() or not source.is_file() or source.stat().st_size > LIMIT:
        raise ProfileError("tool_archive_invalid")
    folder = _folder(home,"downloads",create=True)
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        snapshot=Path(temp)/"archive"
        with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as inp, snapshot.open("xb") as out:
            while data:=inp.read(65536):
                out.write(data)
                if out.tell()>LIMIT:
                    raise ProfileError("tool_archive_invalid")
        if _sha(snapshot)!=expected:
            raise ProfileError("tool_archive_checksum_mismatch")
        path=folder/(expected+".tar.gz")
        if os.path.lexists(path):
            if _sha(path)!=expected:
                raise ProfileError("tool_archive_checksum_mismatch")
        else:
            os.rename(snapshot,path)
        return path


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        target=urlsplit(newurl)
        if target.scheme!="https" or target.hostname not in {"github.com","objects.githubusercontent.com","release-assets.githubusercontent.com"} or target.username or target.password or target.port not in (None,443):
            raise ProfileError("tool_download_origin_invalid")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def _archive(home: Path, platform: str) -> Path:
    _,sha,url = _url(platform)
    store = _folder(home,"downloads",create=True)
    archive = store/(sha+".tar.gz")
    if os.path.lexists(archive):
        if _sha(archive)!=sha:
            raise ProfileError("tool_archive_checksum_mismatch")
        return archive
    if os.environ.get("CSK_TOOLS_OFFLINE")=="1":
        raise ProfileError("tool_offline_artifact_missing")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_Redirect())
    with tempfile.TemporaryDirectory(dir=store) as temp:
        download=Path(temp)/"download"
        deadline=time.monotonic()+120
        try:
            with opener.open(url,timeout=8) as response,download.open("xb") as target:
                while data:=response.read(65536):
                    target.write(data)
                    if target.tell()>LIMIT or time.monotonic()>deadline:
                        raise ProfileError("tool_download_limit")
        except OSError as exc:
            raise ProfileError("tool_download_unavailable") from exc
        return stage_archive(home,platform,download)


def _unpack(archive: Path, target: Path, stem: str) -> None:
    seen: set[str]=set()
    extracted=set()
    size=0
    try:
        with tarfile.open(archive,"r|gz") as stream:
            for item in stream:
                path=item.name
                key=unicodedata.normalize("NFD",unicodedata.normalize("NFD",path).casefold())
                if (not is_valid_portable_path(path) or key in seen or len(seen)>=2048 or
                    not (item.isfile() or item.isdir()) or item.size<0 or getattr(item,"sparse",None)):
                    raise ProfileError("tool_archive_invalid")
                seen.add(key)
                size+=item.size
                if size>2*LIMIT:
                    raise ProfileError("tool_archive_invalid")
                if path not in (stem+"/uv",stem+"/uvx"):
                    continue
                if not item.isfile() or not 0<item.size<=LIMIT:
                    raise ProfileError("tool_archive_invalid")
                binary=target / path.rsplit("/",1)[1]
                raw=stream.extractfile(item)
                if raw is None:
                    raise ProfileError("tool_archive_invalid")
                with raw, binary.open("xb") as out:
                    shutil.copyfileobj(raw,out,65536)
                binary.chmod(0o500)
                extracted.add(binary.name)
    except (tarfile.TarError,EOFError,OSError) as exc:
        raise ProfileError("tool_archive_invalid") from exc
    if extracted != {"uv","uvx"}:
        raise ProfileError("tool_archive_invalid")


def _wheel_lock(path: Path) -> None:
    protected(path,False)
    lines=protocol_json.read_bytes(path,follow_symlinks=False).decode("ascii").splitlines()
    pkgs=set()
    for line in lines:
        match=re.fullmatch(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)==([a-zA-Z0-9][a-zA-Z0-9.+-]*)(?: --hash=sha256:[0-9a-f]{64})+",line)
        if not match or match[1] in pkgs:
            raise ProfileError("tool_wheel_lock_invalid")
        pkgs.add(match[1])
        if match[1]=="google-colab-cli" and match[2]!=COLAB_VERSION:
            raise ProfileError("tool_wheel_lock_invalid")
    if "google-colab-cli" not in pkgs:
        raise ProfileError("tool_wheel_lock_invalid")


def _install_colab(home: Path, stage: Path, platform: str) -> None:
    uv,_,_ = obtain(home,UV,"latest",platform)
    runtime=_folder(home,"runtime",create=True)
    folders={n:checked_dir(runtime/n,create=True) for n in ("python","cache","tmp","config","home")}
    env={"HOME":str(folders["home"]),"XDG_CONFIG_HOME":str(folders["config"]), "TMPDIR":str(folders["tmp"]),
         "PATH":"/usr/bin:/bin","LANG":"C","UV_NO_CONFIG":"1","UV_NO_PROGRESS":"1","UV_LINK_MODE":"copy",
         "UV_CACHE_DIR":str(folders["cache"]),"UV_PYTHON_INSTALL_DIR":str(folders["python"]),
         "UV_PYTHON_DOWNLOADS":"automatic","UV_MANAGED_PYTHON":"1","PYTHONNOUSERSITE":"1"}
    venv=stage/"venv"
    requirement=["--default-index","https://pypi.org/simple","google-colab-cli=="+COLAB_VERSION]
    if os.environ.get("CSK_TOOLS_OFFLINE")=="1":
        env.update(UV_OFFLINE="1",UV_PYTHON_DOWNLOADS="never")
        wheelhouse=_folder(home,"wheelhouse",create=False)
        pin=wheelhouse/"google-colab-cli.lock"
        _wheel_lock(pin)
        requirement=["--no-index","--find-links",str(wheelhouse),"--require-hashes","--requirements",str(pin)]
    for args in (["venv","--relocatable","--python","3.12",str(venv)],["pip","install","--only-binary",":all:",
                  "--python",str(venv/"bin/python"),*requirement]):
        result=subprocess.run([str(uv),*args],cwd=stage,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,timeout=180,umask=0o077)
        if result.returncode:
            raise ProfileError("tool_provisioning_pypi_failed")
    # uv may leave a shared, writable process lock. Both uv processes have
    # exited and this staging venv is private and has no other consumers.
    (checked_dir(venv) / ".lock").unlink(missing_ok=True)
    _python_origin(home,venv)


def _python_origin(home: Path, venv: Path) -> Path:
    runtime = _folder(home,"runtime","python",create=False)
    cfg = venv/"pyvenv.cfg"
    protected(cfg,False)
    values = {}
    for line in protocol_json.read_bytes(cfg,maximum=65536,follow_symlinks=False).decode("utf-8").splitlines():
        if not line.strip():
            continue
        key,sep,value=line.partition("=")
        key=key.strip().casefold()
        if not sep or not key or key in values:
            raise ProfileError("tool_python_origin_invalid")
        values[key]=value.strip()
    if values.get("include-system-site-packages","").casefold()!="false" or "home" not in values:
        raise ProfileError("tool_python_origin_invalid")
    for entry in ("home","executable","base-executable","base-prefix","base-exec-prefix"):
        if entry not in values:
            continue
        target=Path(values[entry])
        if not target.is_absolute() or not target.resolve(strict=True).is_relative_to(runtime):
            raise ProfileError("tool_python_origin_invalid")
    interpreter=(venv/"bin/python").resolve(strict=True)
    if not interpreter.is_relative_to(runtime) or not os.access(interpreter,os.X_OK):
        raise ProfileError("tool_python_origin_invalid")
    checked_dir(runtime)
    cursor=runtime
    for part in interpreter.relative_to(runtime).parts[:-1]:
        cursor=checked_dir(cursor/part)
    protected(interpreter,False)
    # The generation invokes its absolute venv Python expressly. Both a native
    # Python shebang and uv's relocatable shell/Python polyglot must parse as Python code.
    script=venv/"bin/colab"
    protected(script,False)
    try:
        ast.parse(protocol_json.read_bytes(script,maximum=1048576,follow_symlinks=False))
    except (ValueError,SyntaxError,UnicodeError) as exc:
        raise ProfileError("tool_console_script_invalid") from exc
    return interpreter


def _tree(home: Path, root: Path, platform: str) -> str:
    """Pin the venv script/module tree, including links to its managed interpreter."""
    rows=[]
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=lambda e: (_ for _ in ()).throw(e)):
        checked_dir(Path(parent))
        for name in sorted(dirs+files):
            path=Path(parent)/name
            rel=path.relative_to(root).as_posix()
            if not is_valid_portable_path(rel):
                raise ProfileError("tool_store_untrusted")
            if path.is_symlink():
                resolved=path.resolve(strict=True)
                if not resolved.is_relative_to(root) and not resolved.is_relative_to(home/"tools/runtime/python"):
                    raise ProfileError("tool_python_origin_invalid")
                if resolved.is_file():
                    rows.append([rel,os.readlink(path),_sha(resolved)])
                else:
                    if not resolved.is_relative_to(root):
                        raise ProfileError("tool_python_origin_invalid")
                    rows.append([rel,os.readlink(path)])
            elif not path.is_dir():
                rows.append([rel,_sha(path)])
    return hashlib.sha256(protocol_json.canonical_bytes(sorted(rows))).hexdigest()


def _sealed(home: Path, store: Path, ident: str, version: str, platform: str, *, executable: str | None = None) -> tuple[Path,str,str]:
    checked_dir(store)
    value=record(store/RECEIPT)
    if (not _validator("tool-provisioning-v1/tool-receipt-v1.schema.json").is_valid(value) or
            (value["id"],value["version"],value["platform"])!=(ident,version,platform)):
        raise ProfileError("tool_store_untrusted")
    receipt=hashlib.sha256(protocol_json.canonical_bytes(value)).hexdigest()
    binding=record(_folder(home,"bindings",create=False)/(ident.replace("/","_")+"-"+version+"-"+platform))
    if binding.get("receipt_sha256")!=receipt:
        raise ProfileError("tool_store_untrusted")
    executable = executable if ident==UV and executable in ("uv","uvx") else ("uv" if ident==UV else "colab")
    target=store/(executable if ident==UV else "venv/bin/colab")
    if value["executables"][executable] != {"relative_path":target.relative_to(store).as_posix(),"sha256":_sha(target)}:
        raise ProfileError("tool_store_untrusted")
    if ident==UV and (value["archive_sha256"]!=_url(platform)[1] or value["backend"]!="aqua"):
        raise ProfileError("tool_store_untrusted")
    if ident==COLAB:
        _python_origin(home,store/"venv")
        if binding.get("venv_sha256") != _tree(home,store/"venv",platform):
            raise ProfileError("tool_store_untrusted")
    return target, receipt, version


def obtain(home: Path, ident: str, constraint: str, platform: str, *, executable: str | None = None) -> tuple[Path,str,str]:
    if platform not in UV_ASSETS:
        raise ProfileError("tool_platform_unsupported")
    if ident not in (UV,COLAB):
        raise ProfileError("tool_catalog_unknown")
    version=UV_VERSION if ident==UV else COLAB_VERSION
    if not satisfies(version,comparator_sets(constraint)):
        raise ProfileError("tool_version_unavailable")
    parent=_folder(home,"store",*ident.split("/"),version,create=True)
    target=parent/platform
    if os.path.lexists(target):
        return _sealed(home,target,ident,version,platform,executable=executable)
    binding_dir=_folder(home,"bindings",create=True)
    anchor=binding_dir/(ident.replace("/","_")+"-"+version+"-"+platform)
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        stage=Path(temporary)/"tool"
        stage.mkdir(mode=0o700)
        value={"schema":"curator-tool-receipt/1","id":ident,"version":version,"platform":platform,
               "provisioned_at":datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")}
        binding={}
        if ident==UV:
            stem,sha,url=_url(platform)
            _unpack(_archive(home,platform),stage,stem)
            value.update(backend="aqua",archive_url=url,archive_sha256=sha)
            paths={"uv":"uv","uvx":"uvx"}
        else:
            _install_colab(home,stage,platform)
            value.update(backend="pypi-uv")
            paths={"colab":"venv/bin/colab"}
            binding["venv_sha256"]=_tree(home,stage/"venv",platform)
        receipt: dict[str,Any]={**value,"executables":{name:{"relative_path":path,"sha256":_sha(stage/path)} for name,path in paths.items()}}
        if not _validator("tool-provisioning-v1/tool-receipt-v1.schema.json").is_valid(receipt):
            raise ProfileError("tool_receipt_invalid")
        save(stage/RECEIPT,receipt)
        binding["receipt_sha256"]=hashlib.sha256(protocol_json.canonical_bytes(receipt)).hexdigest()
        # A complete private tree appears at once. Publish its independent binding before making it reachable.
        save(anchor,binding)
        os.rename(stage,target)
    return _sealed(home,target,ident,version,platform,executable=executable)


def selected(home: Path, ident: str, version: str, platform: str, *, executable: str | None = None) -> tuple[Path,str,str]:
    expected={UV:UV_VERSION,COLAB:COLAB_VERSION}.get(ident)
    if version!=expected or platform not in UV_ASSETS:
        raise ProfileError("tool_store_untrusted")
    path=_folder(home,"store",*ident.split("/"),version,platform,create=False)
    return _sealed(home,path,ident,version,platform,executable=executable)
