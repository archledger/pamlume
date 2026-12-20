# SPDX-License-Identifier: GPL-3.0-or-later
"""Run one synthetic case under the pinned x86-64 Linux sandbox."""

import hashlib
import os
import re
import subprocess
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory


BWRAP = Path("/usr/bin/bwrap")
# Interpreter and DT_NEEDED closure on the qualification image.
RUNTIME = (
    "/lib64/ld-linux-x86-64.so.2", "/usr/lib/libc.so.6", "/usr/lib/libgcc_s.so.1",
    "/usr/lib/libpam.so.0", "/usr/lib/libaudit.so.1", "/usr/lib/libcap-ng.so.0",
    "/usr/lib/libmd.so.0",
)


@dataclass(frozen=True)
class Module:
    path: Path
    digest: str


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect_module(path, expected):
    selected = Module(path, digest(path))
    result = subprocess.run(
        ["/usr/bin/readelf", "--wide", "--dyn-syms", path], env={}, timeout=30,
        capture_output=True, text=True, check=True,
    )
    exports = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[7].startswith("pam_sm_"):
            continue
        kind, binding, visibility, index, name = fields[3:8]
        if index == "UND" or binding == "LOCAL" or visibility in ("HIDDEN", "INTERNAL"):
            continue
        if kind != "FUNC" or binding != "GLOBAL" or visibility != "DEFAULT":
            raise ValueError(f"unexpected PAM symbol: {line}")
        exports.append(name)
    if result.stderr or not exports or sorted(exports) != sorted(expected):
        raise ValueError(f"expected {expected}, found {exports}: {result.stderr}")
    return selected


def run_case(driver, module, policy, case) -> subprocess.CompletedProcess:
    if not os.getuid() or not os.geteuid():
        raise PermissionError("native tests require an unprivileged user")
    if not re.fullmatch(r"[a-z0-9_-]+", case) or not policy:
        raise ValueError("missing or invalid synthetic case")
    with TemporaryDirectory(prefix="pamlume-case-") as scratch, ExitStack() as files:
        root = Path(scratch)
        staged = root / "fixture.so"
        staged.write_bytes(module.path.read_bytes())
        if digest(staged) != module.digest:
            raise ValueError("staged module digest changed")
        service = root / "service"
        service.write_text(policy, encoding="ascii")
        namespaces = ("user", "pid", "ipc", "net", "mnt")
        ids = " ".join(str(os.stat(f"/proc/self/ns/{n}").st_ino) for n in namespaces)
        invocation = time.monotonic_ns()
        proof = root / "proof"
        proof.write_text(f"{ids}\n{module.digest}\n{digest(service)}\n{invocation}\n")
        command = [
            BWRAP, "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-net",
            "--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv",
            "--chdir", "/", "--proc", "/proc", "--tmpfs", "/dev", "--tmpfs", "/tmp",
        ]
        for dest in RUNTIME:
            src = Path(dest).resolve(strict=True)
            if not src.is_file() or src.stat().st_uid or src.stat().st_mode & 0o022:
                raise PermissionError(f"untrusted runtime file: {src}")
            command.extend(["--ro-bind", src, dest])
        # Bubblewrap copies these into private read-only mounts before exec.
        fds = []
        for path, dest in [(driver, "/driver"), (staged, "/fixture.so"),
                           (service, "/policy/pamlume-test"), (proof, "/proof")]:
            fd = files.enter_context(path.open("rb")).fileno()
            fds.append(fd)
            mode = "0500" if dest == "/driver" else "0400"
            command.extend(["--perms", mode, "--ro-bind-data", str(fd), dest])
        command.extend(["--remount-ro", "/", "--", "/driver", case])
        result = subprocess.run(command, env={}, input="", pass_fds=fds, timeout=30,
                                capture_output=True, text=True, check=True)
        identity, _, _ = result.stdout.partition("\n")
        if not re.fullmatch(rf"identity {case} {module.digest} \d+:[1-9]\d* {invocation}", identity):
            raise ValueError(f"{case}: missing or incorrect loaded object identity")
        return result
