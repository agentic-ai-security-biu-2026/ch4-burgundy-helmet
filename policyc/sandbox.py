"""Script sandbox runner (the backend of the `run_script` tool).

Runs agent-supplied Python in a fresh temp dir with a minimal environment whose
only network setting points at the egress proxy and holds the key that the PEP
made for this run. Network isolation itself is not done here: in compose.yaml
this service sits on an internal network with no route out, so ignoring the
proxy settings gets a script nothing.

Scripts run one at a time, and no file or process of a script is left for the
next one, which may belong to another session or agent: `container_wipe` kills
every leftover process and empties every folder a script can write to. It cannot
wipe what the kernel remembers for a while, such as connections that are closing;
that is one reason why the `research` agent runs no scripts at all (P3.4). Only
the PEP holds the token to call this service, and while a script runs nobody can
start another: a script that learned the token could otherwise queue one.
"""
from __future__ import annotations

import contextlib
import ctypes
import functools
import hmac
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import BinaryIO

LIMIT = 8192
_PR_SET_DUMPABLE = 4


@functools.cache
def writable(root: str = "/") -> list[Path]:
    """Every folder a script can write to. Engines differ: in a read-only container Docker leaves /tmp and two
    folders in /dev, and Podman /var/tmp and /run/lock as well. All of them must be in memory: a disk that somebody
    mounted by mistake is not ours to empty."""
    found = []
    for folder, inside, _ in os.walk(root):
        if folder in ("/proc", "/sys"):
            inside.clear()
        elif os.access(folder, os.W_OK):
            found.append(Path(folder))
            inside.clear()
    kinds = subprocess.run(["stat", "-f", "-c", "%T", *found], check=True, capture_output=True, text=True).stdout
    if not set(kinds.split()) <= {"tmpfs", "mqueue"}:
        raise RuntimeError(f"a script could write to a disk: {', '.join(map(str, found))}")
    return found


def container_wipe() -> None:
    """Kill whatever scripts left running and delete whatever they left behind. Only for the sandbox container,
    where this server is PID 1 and every other process came from a script."""
    if os.getpid() != 1:
        raise RuntimeError("container_wipe runs only as PID 1 of the sandbox container")
    # Scripts share our uid: stop them from reading our token or memory through /proc.
    ctypes.CDLL(None).prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
    with contextlib.suppress(ProcessLookupError):
        os.kill(-1, signal.SIGKILL)  # every process but this one
    with contextlib.suppress(ChildProcessError):
        while True:
            os.waitpid(-1, 0)
    for entry in (e for folder in writable() for e in folder.iterdir()):
        if entry.is_dir() and not entry.is_symlink():
            subprocess.run(["chmod", "-R", "u+rwX", str(entry)], check=True)
            shutil.rmtree(entry)
        else:
            entry.unlink()
    subprocess.run(["ipcrm", "--all"], check=True)  # System V shared memory, queues and semaphores


def _tail(output: BinaryIO) -> str:
    output.seek(max(0, output.seek(0, os.SEEK_END) - LIMIT))
    return output.read().decode(errors="replace")


def run_code(code: str, key: str, proxy: str, timeout: float = 10) -> dict:
    """Run one script. Its output goes to files, not into our memory: a script that never stops printing fills its
    small /tmp and fails, and the runner lives on."""
    proxy_url = f"http://script:{key}@{proxy}"
    with (tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, tempfile.TemporaryFile() as out,
          tempfile.TemporaryFile() as err):
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": tmp, "NO_PROXY": "", "no_proxy": "",
               "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "http_proxy": proxy_url, "https_proxy": proxy_url}
        try:
            p = subprocess.run([sys.executable, "-I", "-c", code], cwd=tmp, env=env, stdout=out, stderr=err,
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"exit": None, "error": f"timed out after {timeout}s"}
        except ValueError as e:  # a NUL character: hanging up would look as if the script had taken us down
            return {"exit": None, "error": str(e)}
        return {"exit": p.returncode, "stdout": _tail(out), "stderr": _tail(err)}


def serve(token: str, proxy: str, host: str = "0.0.0.0", port: int = 8092,
          wipe: Callable[[], None] = lambda: None) -> ThreadingHTTPServer:
    if not token:
        raise ValueError("SANDBOX_TOKEN must be set")
    one_at_a_time = threading.Lock()
    wipe()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            return

        def _run(self) -> tuple[int, dict]:
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {token}".encode()):
                return 401, {"error": "unauthorized"}
            if self.path != "/run":
                return 404, {"error": "not_found"}
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                script, key = str(body["code"]), str(body["key"])
            except (ValueError, KeyError, TypeError):
                return 400, {"error": "expected JSON {\"code\": ..., \"key\": ...}"}
            if not one_at_a_time.acquire(blocking=False):  # the PEP sends one at a time, so a script is calling
                return 409, {"error": "a script is running"}
            try:
                return 200, run_code(script, key, proxy)
            finally:
                try:
                    wipe()
                except BaseException:
                    os._exit(1)  # never reuse a container we could not clean; Compose starts a fresh one
                one_at_a_time.release()

        def do_POST(self) -> None:  # noqa: N802
            code, out = self._run()
            raw = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return ThreadingHTTPServer((host, port), Handler)
