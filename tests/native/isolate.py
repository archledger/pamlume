# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run one synthetic case under the selected Linux guest profile."""

import hashlib
import os
import re
import selectors
import subprocess
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from . import policies, profiles


BWRAP = Path("/usr/bin/bwrap")
STREAM_LIMIT = 16384


@dataclass(frozen=True)
class Module:
    path: Path
    digest: str


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_exports(path):
    result = subprocess.run(
        ["/usr/bin/readelf", "--wide", "--dyn-syms", path], env={}, timeout=30,
        capture_output=True, text=True, check=True,
    )
    exports = []
    for line in result.stdout.splitlines():
        if "pam_sm_" not in line:
            continue
        fields = line.split(maxsplit=6)
        if len(fields) != 7:
            raise ValueError(f"malformed PAM symbol: {line}")
        kind, binding, visibility, tail = fields[3:]
        # GNU readelf may insert [attributes] before Ndx. Only one space
        # separates Ndx from the name, which can itself start with spaces.
        match = re.fullmatch(r"(\[[^]]*\]\s+)?(\S+) (.*)", tail)
        if not match:
            raise ValueError(f"malformed PAM symbol: {line}")
        attributes, index, name = match.groups()
        if not name.lstrip().startswith("pam_sm_"):
            continue
        if index == "UND" or binding == "LOCAL" or visibility in ("HIDDEN", "INTERNAL"):
            continue
        if attributes or name[0].isspace():
            raise ValueError(f"malformed PAM symbol: {line}")
        if kind != "FUNC" or binding != "GLOBAL" or visibility != "DEFAULT":
            raise ValueError(f"unexpected PAM symbol: {line}")
        exports.append(name)
    return exports, result.stderr


def inspect_module(path, expected):
    selected = Module(path, digest(path))
    exports, stderr = read_exports(path)
    if stderr or not exports or sorted(exports) != sorted(expected):
        raise ValueError(f"expected {expected}, found {exports}: {stderr}")
    return selected


def bounded_run(command, fds, timeout):
    """Drain both pipes under one deadline, including the wait after EOF."""
    deadline = time.monotonic() + timeout
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    with selectors.DefaultSelector() as selector, subprocess.Popen(
        command, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        pass_fds=fds,
    ) as child:
        try:
            child.stdin.close()
            for name in buffers:
                selector.register(getattr(child, name), selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not (ready := selector.select(remaining)):
                    raise subprocess.TimeoutExpired(command, timeout)
                for key, _ in ready:
                    data = buffers[key.data]
                    chunk = os.read(key.fd, STREAM_LIMIT - len(data) + 1)
                    if not chunk:
                        selector.unregister(key.fd)
                    elif len(data) + len(chunk) > STREAM_LIMIT:
                        raise ValueError(f"native {key.data} limit exceeded")
                    else:
                        data.extend(chunk)
            child.wait(timeout=deadline - time.monotonic())
        finally:
            if child.returncode is None:
                child.kill()
    result = subprocess.CompletedProcess(command, child.returncode,
                                         buffers["stdout"].decode(), buffers["stderr"].decode())
    result.check_returncode()
    return result


def sandbox(profile):
    if not os.getuid() or not os.geteuid():
        raise PermissionError("native tests require an unprivileged user")
    command = [
        BWRAP, "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-net",
        "--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv",
        "--chdir", "/", "--proc", "/proc", "--tmpfs", "/dev", "--tmpfs", "/tmp",
    ]
    for dest in profile.runtime:
        command.extend(["--ro-bind", profile.runtime_file(dest), dest])
    return command


def run_probe(path, profile):
    command = sandbox(profile)
    with path.open("rb") as file:
        fd = file.fileno()
        command.extend(["--perms", "0500", "--ro-bind-data", str(fd), "/probe",
                        "--remount-ro", "/", "--", "/probe"])
        result = bounded_run(command, [fd], timeout=30)
    if result.stderr:
        raise ValueError("unexpected ABI diagnostics")
    return result.stdout


def run_case(driver, module, policy, case, profile=None) -> subprocess.CompletedProcess:
    if not os.getuid() or not os.geteuid():
        raise PermissionError("native tests require an unprivileged user")
    if not re.fullmatch(r"[a-z0-9_-]+", case) or not policy:
        raise ValueError("missing or invalid synthetic case")
    service_name = "pamlume-test"
    if case.startswith("stack-"):
        if policy != policies.policy(case):
            raise ValueError("unexpected stack policy")
        service_name = case
    if profile is None:
        profile = profiles.load_profile(profiles.DEFAULT)
    if profile.policies.get(service_name) != policy:
        raise ValueError("unexpected private policy")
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
        command = sandbox(profile)
        # Bubblewrap copies these into private read-only mounts before exec.
        fds = []
        for path, dest in [(driver, "/driver"), (staged, "/fixture.so"),
                           (service, f"/policy/{service_name}"), (proof, "/proof")]:
            fd = files.enter_context(path.open("rb")).fileno()
            fds.append(fd)
            mode = "0500" if dest == "/driver" else "0400"
            command.extend(["--perms", mode, "--ro-bind-data", str(fd), dest])
        command.extend(["--remount-ro", "/", "--", "/driver", case])
        result = bounded_run(command, fds, timeout=30)
        identity, _, _ = result.stdout.partition("\n")
        if not re.fullmatch(rf"identity {case} {module.digest} \d+:[1-9]\d* {invocation}", identity):
            raise ValueError(f"{case}: missing or incorrect loaded object identity")
        return result


def run_benchmark(driver, module):
    """Reuse the checked single-rule authentication service and output limits."""
    case = "stack-message"
    result = run_case(driver, module, policies.policy(case), case)
    if result.stderr:
        raise ValueError("unexpected benchmark diagnostics")
    return result.stdout.partition("\n")[2]
