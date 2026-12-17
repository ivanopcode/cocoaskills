"""A station-owned, password-protected OpenCode v1 server on a private loopback port."""
from __future__ import annotations

import base64
from collections.abc import Callable
import contextlib
import http.client
import os
import re
import secrets
import select
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import gateway_sidecar, protocol_json
from .agent_run import launch_plan
from .process_groups import signal_group
from .station_runtime import (
    NoStart,
    StationGatewayLease,
    apply_mail,
    resolve_station_project_id,
    run_station_cleanup,
)
from .station_store import StationError, require


class OpenCodeServer:
    def __init__(
        self,
        rec: dict[str, Any],
        frag: dict[str, Any],
        path: Path,
        lease_fd: int,
        *,
        gateway_session: gateway_sidecar.GatewaySession | None = None,
        expected_chain_digest: str | None = None,
        auto_acquire_gateway: bool = False,
    ):
        require(rec["agent"]["env_id"] == "opencode", "station_runtime_mismatch")
        from .agent_native_opencode import Observer
        self.record = rec
        self.path = path
        self.observer = Observer()
        self.project = rec["project"]
        self.gateway_session: gateway_sidecar.GatewaySession | None = gateway_session
        self._expected_chain_digest: str | None = expected_chain_digest
        self._gateway_lease: StationGatewayLease | None = None
        self._cleanup_callbacks: list[Callable[[], None]] = []
        selection: dict[str, Any] = {}
        try:
            if auto_acquire_gateway and self.gateway_session is None:
                self._gateway_lease = StationGatewayLease.acquire(
                    path.parent.parent,
                    rec,
                    expected_chain_digest=self._expected_chain_digest,
                )
                if self._gateway_lease is not None:
                    self.gateway_session = self._gateway_lease.session
            station_project_id = resolve_station_project_id(path.parent.parent, rec)
            from .station_runtime import _load_station_machine_config, _resolve_station_profile_and_slot

            _oc_cfg = _load_station_machine_config(path.parent.parent)
            _, resolved_slot_tag = _resolve_station_profile_and_slot(
                rec,
                machine_cfg=_oc_cfg,
                project_id=station_project_id,
                env_id="opencode",
            )
            cmd, self.env = launch_plan(
                path.parent.parent,
                frag,
                model=rec["agent"].get("model"),
                effort=rec["agent"].get("effort"),
                managed=True,
                station=True,
                project_id=station_project_id,
                permissions="native",
                native_args=[],
                protocol_selection=selection,
                gateway_session=self.gateway_session,
                expected_chain_digest=(
                    self._expected_chain_digest
                    if self._expected_chain_digest is not None
                    else (self._gateway_lease.chain_digest_sha256 if self._gateway_lease is not None else None)
                ),
                cleanup_callbacks=self._cleanup_callbacks,
                cwd=Path(self.project),
                slot_tag=resolved_slot_tag,
            )
            self.cmd = [cmd[0], "serve", "--hostname", "127.0.0.1", "--port", "0"]
            self.model: dict[str, str] | None = None
            # Selection belongs to the prompt, never to the server process CLI.
            require(len(cmd) == 1, "station_opencode_model_unsupported")
            raw_provider_id = selection.get("provider_id")
            self.provider_id: str | None = (
                raw_provider_id if isinstance(raw_provider_id, str) and raw_provider_id else None
            )
            self.variant = selection.get("effort")
            selected = selection.get("model")
            if selected:
                if "/" in selected:
                    provider, model = selected.split("/", 1)
                    require(bool(provider and model), "station_opencode_model_unsupported")
                    self.model = {"providerID": provider, "modelID": model}
                elif self.provider_id:
                    self.model = {"providerID": self.provider_id, "modelID": selected}
                else:
                    raise StationError("station_opencode_model_unsupported")
            apply_mail(rec, path, self.cmd, self.env)
            self.env["OPENCODE_SERVER_USERNAME"] = "opencode"
            self.env["OPENCODE_SERVER_PASSWORD"] = secrets.token_urlsafe(32)
        except BaseException:
            with contextlib.suppress(Exception):
                run_station_cleanup(self._cleanup_callbacks)
            if self._gateway_lease is not None:
                self._gateway_lease.release()
                self._gateway_lease = None
            raise
        self.lease = lease_fd
        self.port: int | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.session: str | None = None
        self.turn = threading.Lock()
        self.healthy = False
        self.drain: threading.Thread | None = None

    def _http(self, method: str, route: str, payload: Any = None, *, auth: bool = True) -> Any:
        require(self.port is not None and self.process is not None and self.process.poll() is None, "station_server_down")
        headers = {"Content-Type": "application/json", "x-opencode-directory": quote(self.project, safe="/")}
        if auth:
            pair = ("opencode:" + self.env["OPENCODE_SERVER_PASSWORD"]).encode()
            headers["Authorization"] = "Basic " + base64.b64encode(pair).decode()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600 if route.endswith("/message") else 5)
        try:
            conn.request(method, route, headers=headers,
                         body=protocol_json.canonical_bytes(payload) if payload is not None else None)
            response = conn.getresponse()
            if not auth:
                require(response.status == 401, "station_server_auth_unverified")
                return None
            require(response.status == 200, "station_server_response_unknown")
            raw = protocol_json._read_bounded(response, 8 * 1024**2)
            require(len(raw) <= 8 * 1024**2, "station_result_oversize")
            return protocol_json.loads(raw)
        except StationError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise StationError("station_server_response_unknown") from exc
        finally:
            conn.close()

    def start(self) -> None:
        require(self.process is None, "station_already_running")
        self.process = subprocess.Popen(self.cmd, env=self.env, cwd=self.project, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
                                       pass_fds=(self.lease,))
        try:
            assert self.process.stdout is not None
            fd = self.process.stdout.fileno()
            data = b""
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and len(data) < 8192:
                if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                chunk = os.read(fd, 1024)
                if not chunk:
                    break
                data += chunk
                match = re.search(rb"(?:^|\n)opencode server listening on http://127\.0\.0\.1:([1-9][0-9]{0,4})\r?\n", data)
                if match:
                    self.port = int(match[1])
                    break
            require(self.port is not None and self.port <= 65535, "station_server_endpoint_unknown")
            self._http("GET", "/session/status", auth=False)
            health = self._http("GET", "/global/health")
            require(isinstance(health, dict) and health.get("healthy") is True and health.get("version") == "1.18.30",
                    "station_server_version_unsupported")
            def discard() -> None:
                try:
                    while os.read(fd, 65536):
                        pass
                except OSError:
                    return
            self.drain = threading.Thread(target=discard, name="opencode-output", daemon=True)
            self.drain.start()
            self.healthy = True
        except BaseException:
            self.stop()
            raise

    def resume(self, session: str) -> None:
        self.start()
        require(self._ready(session) == "idle","station_resume_unconfirmed")
        self.session = session

    def capabilities(self) -> list[str]:
        return ["deliver:next_turn", "attach", "observe:protocol"]

    def attach(self) -> list[str]:
        from .station_control import module_argv
        return module_argv("csk.agent_native_opencode", str(self.path))

    def observe(self, epoch: str, after: int) -> dict[str, Any]:
        return self.observer.since(epoch, after)

    def _verify(self, sid: str) -> None:
        require(isinstance(sid, str) and re.fullmatch(r"ses_[A-Za-z0-9_-]{1,128}", sid), "station_session_mismatch")
        info = self._http("GET", "/session/" + sid)
        require(isinstance(info, dict) and info.get("id") == sid and info.get("directory") == self.project,
                "station_session_mismatch")

    def _ready(self, sid: str) -> str:
        self._verify(sid)
        rows = self._http("GET", "/session/status")
        require(isinstance(rows, dict), "station_server_response_unknown")
        if sid not in rows:
            return "idle"
        row = rows[sid]
        require(isinstance(row, dict), "station_server_response_unknown")
        return {"idle": "idle", "busy": "busy", "retry": "busy"}.get(row.get("type"), "parked")

    def status(self) -> str:
        if self.process is None or self.process.poll() is not None:
            return "down"
        if not self.healthy:
            return "starting"
        if self.turn.locked():
            return "busy"
        try:
            if self.session:
                return self._ready(self.session)
            require(self._http("GET", "/global/health").get("healthy") is True, "station_server_down")
            return "idle"
        except (OSError, ValueError, StationError, AttributeError):
            return "parked"

    def deliver(self, text: str, mode: str, session: str | None) -> str:
        require(mode == "next_turn", "station_mode_unsupported")
        if not self.turn.acquire(False):
            raise NoStart("station_not_idle")
        try:
            sid = session
            if sid is None:
                row = self._http("POST", "/session", {})
                require(isinstance(row, dict), "station_session_mismatch")
                sid = row.get("id")
            require(isinstance(sid, str), "station_session_mismatch")
            if self._ready(sid) != "idle":
                raise NoStart("station_not_idle")
            self.session = sid
            self.observer.note("session.idle", sid)
            body: dict[str, Any] = {"parts": [{"type": "text", "text": text}]}
            if self.model:
                body["model"] = self.model
            if self.variant:
                body["variant"] = self.variant
            reply = self._http("POST", "/session/" + sid + "/message", body)
            info = reply.get("info") if isinstance(reply, dict) else None
            require(isinstance(info, dict) and info.get("role") == "assistant" and info.get("sessionID") == sid
                    and info.get("error") is None and isinstance(info.get("id"), str), "station_turn_unconfirmed")
            self.observer.note("message.assistant.completed", sid)
            return sid
        finally:
            self.turn.release()

    def stop(self) -> bool:
        try:
            self.healthy = False
            proc = self.process
            if proc is None:
                return True
            if sys.platform != "win32" and hasattr(os, "killpg"):
                kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
                sigs: tuple[int, ...] = (signal.SIGTERM, kill_sig) if kill_sig != signal.SIGTERM else (signal.SIGTERM,)
                for sig in sigs:
                    if proc.poll() is not None:
                        break
                    if not signal_group(proc.pid, sig, proc):
                        break
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        continue
                    if not signal_group(proc.pid, 0, proc):
                        break
            else:
                if proc.poll() is None:
                    with contextlib.suppress(OSError):
                        proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        with contextlib.suppress(OSError):
                            proc.kill()
                        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                            proc.wait(timeout=2)
            proc.poll()
            if self.drain is not None:
                self.drain.join(timeout=1)
                if self.drain.is_alive():
                    return False
            if proc.stdout:
                proc.stdout.close()
            if sys.platform != "win32" and hasattr(os, "killpg"):
                if not signal_group(proc.pid, 0, proc):
                    return proc.returncode is not None
                return False
            return proc.returncode is not None
        finally:
            with contextlib.suppress(Exception):
                run_station_cleanup(self._cleanup_callbacks)
            if self._gateway_lease is not None:
                self._gateway_lease.release()
                self._gateway_lease = None


def open_runtime(
    record: dict[str, Any],
    fragment: dict[str, Any],
    path: Path,
    lease_fd: int,
    *,
    gateway_session: gateway_sidecar.GatewaySession | None = None,
    expected_chain_digest: str | None = None,
    auto_acquire_gateway: bool = False,
) -> OpenCodeServer:
    return OpenCodeServer(
        record,
        fragment,
        path,
        lease_fd,
        gateway_session=gateway_session,
        expected_chain_digest=expected_chain_digest,
        auto_acquire_gateway=auto_acquire_gateway,
    )
