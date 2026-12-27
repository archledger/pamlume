# SPDX-License-Identifier: MIT OR Apache-2.0
"""Repository-owned Linux-PAM guest profiles. No runtime discovery or fallback."""

import errno
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from . import policies


DIRECTORY = Path(__file__).resolve().with_name("profiles")
DEFAULT = "arch-x86_64-gnu"
# Pin the complete reviewed file, including field types, paths, inventory and order.
APPROVED = {
    DEFAULT: "505ed2a1df58ca10a61623391d1f6e6275c2216ecfa94a9ba7a97c72beedf83f",
    "alpine-x86_64-musl": "430e6c2e10b7b1bdbb9063c5740206ac1c24e07b0a46f04f2417dd4a4b931666",
    "arch-1.7.4-x86_64-gnu": "2285da8c84bd3fc905ba98daa7fa15c365c35506552a75c4d7a7be67504dcffa",
    "debian-forky-aarch64-gnu": "d6813d7a7813a9deb13e89c2f9787499892660457de9f5dbb492a8588b9c4eab",
    "debian-forky-x86_64-gnu": "a70b61654252662a0fab8d2e59561b7cae5017d0ce7c653d02d00e443638f26b",
    "ubuntu-26.10-x86_64-gnu": "61d04125ccf591824f56570077447b8d6fd4e702ed893704f61c29595e159f5f",
    "fedora-44-x86_64-gnu": "65395742e977f4d8990cbba3b44b80fbfd14e8bc01cd36b4840f3f112fc8b88e",
}


def trusted_file(name, expected, *, source=None):
    path = Path(name).resolve(strict=True)
    directory = Path(name).parent.resolve(strict=True)
    # A multiarch interpreter may link into a different, explicitly pinned directory.
    if source is not None and path != Path(source):
        raise ValueError("unexpected loader source")
    if (source is None and path.parent != directory) or not path.is_file():
        raise ValueError(f"expected regular file: {name}")
    for part in {path, *path.parents, directory, *directory.parents}:
        info = part.stat()
        if info.st_uid or info.st_mode & 0o022:
            raise PermissionError(f"untrusted system path: {part}")
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"system file digest mismatch: {name}")
    return path


@dataclass(frozen=True)
class RuntimeProfile:
    name: str
    target: str
    cc_target: str
    architecture: str
    endian: str
    elf_class: int
    machine: int
    libc: str
    loader: str
    pam_version: str
    packages: MappingProxyType
    headers: MappingProxyType
    tools: MappingProxyType
    link_inputs: MappingProxyType
    runtime: MappingProxyType
    policies: MappingProxyType
    loader_source: str | None = None
    rpm_inventory_sha256: str | None = None
    apk_inventory_sha256: str | None = None

    @property
    def inventory_sha256(self):
        return self.rpm_inventory_sha256 or self.apk_inventory_sha256

    @property
    def musl(self):
        return self.target == "x86_64-unknown-linux-musl"

    @property
    def rustflags(self):
        return ("-Ctarget-feature=-crt-static",) if self.musl else ()

    @property
    def pkg_config(self):
        return "pkgconf" if "/usr/bin/pkgconf" in self.tools else "pkg-config"

    def __post_init__(self):
        if self.loader not in self.runtime:
            raise ValueError("missing runtime loader")

    def runtime_file(self, name):
        source = self.loader_source if name == self.loader else None
        return trusted_file(name, self.runtime[name], source=source)

    def check_elf(self, path, *, executable=False, required=()):
        """Check identity and loader inputs without running the object."""
        with path.open("rb") as stream:
            header = stream.read(20)
        if (len(header) != 20 or header[:4] != b"\x7fELF"
                or header[4] != {32: 1, 64: 2}[self.elf_class]
                or header[5] != {"little": 1, "big": 2}[self.endian]
                or int.from_bytes(header[18:20], self.endian) != self.machine
                or int.from_bytes(header[16:18], self.endian) not in ((2, 3) if executable else (3,))):
            raise ValueError(f"wrong ELF identity: {path.name}")
        result = subprocess.run(
            ["/usr/bin/readelf", "-W", "-l", "-d", path], env={}, timeout=30,
            capture_output=True, text=True, check=True,
        )
        output = result.stdout
        interpreters = re.findall(r"Requesting program interpreter: (.*?)\]", output)
        if interpreters != ([self.loader] if executable else []):
            raise ValueError(f"wrong ELF interpreter: {path.name}")
        needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", output)
        allowed = {Path(name).name for name in self.runtime}
        libc = "libc.musl-x86_64.so.1" if self.musl else "libc.so.6"
        if (result.stderr or output.count("(NEEDED)") != len(needed)
                or not {libc, *required} <= set(needed) <= allowed
                or "(RPATH)" in output or "(RUNPATH)" in output):
            raise ValueError(f"unexpected ELF dependencies: {path.name}")

    def validate(self, version):
        if self.rpm_inventory_sha256 and Path("/sys/fs/selinux/enforce").read_text() != "1":
            raise ValueError("Fedora guest requires enforcing SELinux")
        # A missing GNU query is insufficient to identify musl. Verify the
        # packaged loader, compiler inputs and APK inventory below as well.
        try:
            gnu = os.confstr("CS_GNU_LIBC_VERSION")
        except ValueError:
            gnu = None  # Python does not know the GNU name.
        except OSError as error:
            if error.errno != errno.EINVAL:
                raise
            gnu = None  # Alpine Python knows the name, musl rejects the query.
        if self.musl:
            matches = gnu is None and self.libc == "musl " + self.packages["musl"]
        else:
            matches = gnu == self.libc
        if (os.uname().machine != self.architecture or sys.byteorder != self.endian
                or sys.maxsize.bit_length() + 1 != self.elf_class or not matches):
            raise ValueError("guest architecture or C runtime mismatch")
        for name, checksum in self.tools.items():
            if not os.access(trusted_file(name, checksum), os.X_OK):
                raise PermissionError(f"tool is not executable: {name}")
        if str(Path(sys.executable).resolve()) not in self.tools:
            raise ValueError("unexpected Python interpreter")
        for files in (self.headers, self.link_inputs):
            for name, checksum in files.items():
                # Alpine's libc linker name points directly at its runtime loader.
                source = self.loader if self.musl and name == "/usr/lib/libc.so" else None
                trusted_file(name, checksum, source=source)
        for name in self.runtime:
            self.runtime_file(name)
        if version("cc", "-dumpmachine") != self.cc_target:
            raise ValueError("unexpected C compiler target")
        # Check what the compiler selects, including earlier include/search paths.
        deps = version("cc", "-std=c11", "-O2", "-pthread", "-M",
                       "tests/native/driver.c", "tests/native/abi.c")
        selected = {p for p in deps.split() if "/security/" in p or p.endswith("/sha2.h")}
        if selected != set(self.headers):
            raise ValueError("unexpected PAM or digest headers")
        for name in self.link_inputs:
            path = Path(name)
            if path.suffix == ".so":
                selected = Path(version("cc", f"-print-file-name={path.name}"))
                if not selected.is_absolute() or selected.resolve(strict=True) != path.resolve(strict=True):
                    raise ValueError(f"unexpected linker input: {name}")
        return self.validate_packages(version)

    def validate_packages(self, version):
        prefix = ""
        if self.inventory_sha256:
            # Unpacked Fedora and Alpine images have no installed package database.
            path = trusted_file("/usr/share/guest-packages.json", self.inventory_sha256)
            inventory = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
            packages = [f"{name} {inventory[name]['Version']}" for name in self.packages]
        elif "/usr/bin/dpkg-query" in self.tools:
            arch = {"x86_64": "amd64", "aarch64": "arm64"}[self.architecture]
            prefix = f"{arch} "
            fields = "-f=${Architecture} ${Package} ${Version}\n"
            packages = sorted(version("dpkg-query", "-W", fields, *self.packages).splitlines())
        else:
            packages = version("pacman", "-Q", *self.packages).splitlines()
        expected = [f"{k} {v}" for k, v in self.packages.items()]
        if (packages != [prefix + row for row in expected]
                or version(self.pkg_config, "--modversion", "pam") != self.pam_version):
            raise ValueError("unexpected native package set")
        return expected


def unique_fields(pairs):
    fields = dict(pairs)
    if len(pairs) != len(fields):
        raise ValueError("duplicate profile field")
    return MappingProxyType(fields)


def load_profile(name: str) -> RuntimeProfile:
    if name not in APPROVED:
        raise ValueError("unsupported runtime profile")
    path = DIRECTORY / f"{name}.json"
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError("invalid runtime profile path")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != APPROVED[name]:
        raise ValueError("unapproved runtime profile contents")
    profile = RuntimeProfile(name, **json.loads(data, object_pairs_hook=unique_fields))
    expected = {"pamlume-test": "session required /fixture.so\n",
                **{case: policies.policy(case) for case in policies.CASES}}
    if profile.policies != expected:
        raise ValueError("unexpected private policies")
    return profile
