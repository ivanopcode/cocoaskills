"""Time the synthetic launcher only; never start an agent or submit an HTTP request."""
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


HEADER = """
import time as probe_time
def probe_mark(name):
    with open("timing.txt", "a", encoding="ascii") as sink:
        sink.write(f"{name} {probe_time.monotonic_ns()}\\n")
probe_mark("interpreter_started")
"""

HOOKS = """
import socket as probe_socket
from socketserver import TCPServer as ProbeTCPServer
probe_mark("imports_complete")
probe_bind = ProbeTCPServer.server_bind
def timed_bind(server):
    assert server.server_address == ("127.0.0.1", 0)
    probe_mark("bind_begin")
    result = probe_bind(server)
    probe_mark("bind_end")
    return result
ProbeTCPServer.server_bind = timed_bind
probe_native_fqdn = probe_socket.getfqdn
def timed_fqdn(name):
    assert name == "127.0.0.1"
    probe_mark("loopback_fqdn_begin")
    result = probe_native_fqdn(name)
    probe_mark("loopback_fqdn_end")
    return result
probe_socket.getfqdn = timed_fqdn
"""


def main():
    treatment = sys.argv[1] == "treatment"
    tree = ast.parse(Path("tests/test_agent_opencode.py").read_bytes())
    fake = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "FAKE")
    assert fake.count("class Endpoint(") == 1
    head, tail = fake.split("class Endpoint(")
    code = HEADER + head + HOOKS + "\nclass Endpoint(" + tail
    lines = code.splitlines()
    flush = next(i for i, line in enumerate(lines) if "opencode server listening on" in line)
    assert lines[flush].lstrip().startswith("print(") and "flush=True" in lines[flush]
    indent = lines[flush][:len(lines[flush]) - len(lines[flush].lstrip())]
    # End the direct probe immediately after the original readiness print. No protocol requests follow.
    code = "\n".join([*lines[:flush], indent + 'probe_mark("flush_begin")', lines[flush],
                      indent + 'probe_mark("flush_end")', ""])
    with tempfile.TemporaryDirectory(prefix="station-direct-") as temporary:
        work = Path(temporary)
        launcher = work / "opencode"
        child_env = {"PATH": os.defpath}
        if treatment:
            launcher.with_suffix(".py").write_text(code)
            launcher.write_text('#!/bin/sh\nexec "$CSK_TEST_PYTHON" -I "$0.py" "$@"\n')
            child_env["CSK_TEST_PYTHON"] = sys.executable
        else:
            launcher.write_text("#!" + sys.executable + "\n" + code)
        launcher.chmod(0o700)
        argv = [str(launcher), "serve", "--hostname", "127.0.0.1", "--port", "0"]
        print(f"Python {sys.version.split()[0]} executable={sys.executable} launcher={sys.argv[1]} argv=serve,--hostname,127.0.0.1,--port,0", flush=True)
        start = time.monotonic_ns()
        try:
            result = subprocess.run(argv, cwd=work, env=child_env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            status = result.returncode
        except subprocess.TimeoutExpired:
            status = 124
        except OSError as error:
            print(f"launch_errno={error.errno}")
            status = 126
        stages = work / "timing.txt"
        observed = []
        if stages.exists():
            for line in stages.read_text().splitlines():
                name, timestamp = line.split()
                observed.append(name)
                print(f"{name}: {(int(timestamp) - start) / 1e6:.3f} ms")
        print(f"total_ms={(time.monotonic_ns() - start) / 1e6:.3f} exit={status}")
        if status:
            return status
        expected = ["interpreter_started", "imports_complete", "bind_begin", "bind_end"]
        if not treatment:
            expected += ["loopback_fqdn_begin", "loopback_fqdn_end"]
        return int(observed != expected + ["flush_begin", "flush_end"])


if __name__ == "__main__":
    raise SystemExit(main())
