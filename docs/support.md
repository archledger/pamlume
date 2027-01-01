# Support

Pamlume targets Linux-PAM. See the
[backend decisions](https://github.com/archledger/pamlume/blob/8cedd98f6427c2a19ab3563d407ec5b5da548522/docs/backends.md)
for FreeBSD, macOS and illumos.

See [release checks](https://github.com/archledger/pamlume/blob/1824e3dc3edfae78e24833656184cd75a2e74a47/docs/releasing.md)
before carrying a claim to a new revision. A receipt applies only to
the named build and operations.
The [v0.2.0 developer preview](https://github.com/archledger/pamlume/releases/tag/v0.2.0)
and development builds are for synthetic tests only. v0.1.0 remains
the stable release and rollback point.

## v0.1.0

These results apply to Pamlume
[`8982f74df8257ec09bfb69dad43fed0da1899627`](https://github.com/archledger/pamlume/releases/tag/v0.1.0)
on x86-64 Linux with glibc. Each column records the exact package used
for that exercise. A dash means no evidence at that level.

| System | Runtime PAM | Runtime glibc | Install PAM | Hardware PAM |
| --- | --- | --- | --- | --- |
| Arch Linux | `1.7.3-1` | `2.44+r95+ga19add984c22-1` | `1.7.3-1` | — |
| CachyOS (Arch) | — | — | — | `1.7.3-1.1` |
| Fedora 44 | `1.7.2-2.fc44` | `2.43-9.fc44.x86_64` | `1.7.2-1.fc44` | `1.7.2-2.fc44` |
| Debian testing | `1.7.0-8` | `2.43-7` | — | — |
| Ubuntu 26.10 | `1.7.0-5ubuntu4` | `2.44-1ubuntu2.1` | — | — |

- **Runtime** covers warning and module lifetime checks against matched
  libraries in offline VMs. Arch was the reference build. Debian and
  Ubuntu contributed library sets only.
- **Install** covers Irlume package installation, upgrade, rollback,
  re-upgrade and removal in full OS guests with SELinux enforcing on Fedora.
- **Hardware** covers controlled Irlume comparisons on Fedora KDE with
  enforcing SELinux and on an isolated test service on CachyOS.
  The hardware and install columns identify PAM packages separately.
  Do not infer their C runtime versions from the runtime column.

The [release evidence](https://github.com/archledger/pamlume/blob/8982f74df8257ec09bfb69dad43fed0da1899627/docs/evidence.md#2026-12-21-cross-distro-module-residency)
does not extend to other packages, modules, stacks or architectures.
Musl and Linux-PAM below 1.7.0 are outside this scope. The
[excluded Ubuntu builds](https://github.com/archledger/pamlume/blob/8982f74df8257ec09bfb69dad43fed0da1899627/docs/provenance.md#excluded-ubuntu-lts-builds-verified-2026-12-21-utc)
include 22.04 (`1.4.0-11ubuntu2.8`, missing the cleanup fixes in
`50ab1eda` and `4e8af902`) and 24.04 (`1.5.3-5ubuntu5.7`, missing
`4e8af902`). Source comparisons through v1.7.4 do not extend the runtime
matrix. Evaluate each consumer and its native dependencies separately.

## Development runner

**Module level — Runtime tested.** On 2026-12-22, each profile passed
debug and release builds with Rust 1.88.0 and 1.100.1 using synthetic
inputs in disposable offline guests. Each link
pins the package and file inventory at the indicated source revision.
The results cover only the operations in `docs/evidence.md` under
“Development guest matrix”. They leave the v0.1.0 table unchanged.

- [Arch Linux x86-64](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/tests/native/profiles/arch-x86_64-gnu.json)
  used PAM `1.7.3-1` and glibc `2.44+r95+ga19add984c22-1` at `b73d62a`.
- [Arch core-testing x86-64](https://github.com/archledger/pamlume/blob/bb9c1e04647ef29be597889f46cd902e2796a910/tests/native/profiles/arch-1.7.4-x86_64-gnu.json)
  used PAM `1.7.4-1` and glibc `2.44+r95+ga19add984c22-1` at `bb9c1e0`
  and again at [`b73d62a`](https://github.com/archledger/pamlume/commit/b73d62a9907ec855ef63f725fa299621856f3628).
- [Debian testing x86-64](https://github.com/archledger/pamlume/blob/978e8bcfd38fd1763bbbb72ca882e61b89841067/tests/native/profiles/debian-forky-x86_64-gnu.json)
  used PAM `1.7.0-8` and glibc `2.43-9` at `978e8bc`.
- [Debian testing ARM64 (emulated)](https://github.com/archledger/pamlume/blob/5f1b082b8db9365fa28a410f336cf60adf3db014/tests/native/profiles/debian-forky-aarch64-gnu.json)
  used PAM `1.7.0-8` and glibc `2.43-9` at `5f1b082`.
- [Ubuntu 26.10 x86-64](https://github.com/archledger/pamlume/blob/7794678d3b95e93d687601d0c9000c76d5bd8660/tests/native/profiles/ubuntu-26.10-x86_64-gnu.json)
  used PAM `1.7.0-5ubuntu4` and glibc `2.44-1ubuntu2.2` at `7794678`.
- [Fedora 44 GA x86-64](https://github.com/archledger/pamlume/blob/19e6b37b4e168189bbf3f452fe472c59f83d1c88/tests/native/profiles/fedora-44-x86_64-gnu.json)
  used PAM `1.7.2-1.fc44` and glibc `2.43-2.fc44` at `19e6b37`.

The default remains `arch-x86_64-gnu`. Fedora ran with SELinux enforcing.
The two Debian profiles use the same PAM and glibc package versions.
The ARM64 guest ran under full-system emulation. Native ARM64 performance,
physical devices, installation and the application-side API remain
outside these results. Repeat the runtime matrix for changed inputs and
new operations before extending these claims.

The “Module conversations” section in `docs/evidence.md` covers a
separate run on 2026-12-22 at [`2c658b4`](https://github.com/archledger/pamlume/commit/2c658b4149ff21c62c64d7d5fc13d4fc83399459).
All six profiles passed the additional reply transfer, single prompt
and bounded text conversation cases. These results leave v0.1.0 unchanged.

On 2026-12-22, all six profiles passed the native
[password cases at `225bc4b`](https://github.com/archledger/pamlume/blob/225bc4b20ba1adf7c3c03aa7f763800f96ee1777/docs/evidence.md#password-phases-and-cache-reuse)
and [transaction cleanup checks at `22cfc1f`](https://github.com/archledger/pamlume/blob/22cfc1fa5522b3eeee40bc9c357d035b99039970/docs/evidence.md#transaction-cleanup-checks).
The second run repeated the compile inventory only on x86-64. The
separate Arch x86-64 lifetime check adds no builds to the final-dispatch
exception. The v0.1.0 support table remains unchanged.

## Development client

**Client level — Runtime tested.** The experimental `client` feature was
tested at [`c71ac28`](https://github.com/archledger/pamlume/commit/c71ac28d2e66ec8128c186fb642f5b230069b90c)
only with the private `pamlume-probe` fixture in the
[Arch x86-64 guest](https://github.com/archledger/pamlume/blob/c71ac28d2e66ec8128c186fb642f5b230069b90c/tests/native/profiles/arch-x86_64-gnu.json)
using PAM `1.7.3-1` and glibc `2.44+r95+ga19add984c22-1`.
See `docs/client-consumer.md` for the synthetic cases and exclusions.
No client is included in v0.1.0. Module results do not extend to clients.

## Alpine development profile

**Module level — Runtime tested.** On 2026-12-22, the
[Alpine 3.25 x86-64 profile](https://github.com/archledger/pamlume/blob/adb7c55c9c8c676889b7e0eaeff05358554c7e2c/tests/native/profiles/alpine-x86_64-musl.json)
passed with Linux-PAM `1.7.3-r0` and musl `1.2.6-r7` at `adb7c55`.
The guest results in `docs/evidence.md` under “Alpine 3.25 x86-64” cover
dynamically linked modules with a fixed service only. The glibc
final-dispatch exception excludes musl. Retest changed libraries,
toolchains and operations independently.

## Ubuntu LTS development decisions

**Module level — Excluded.** On 2026-12-22, the review of Ubuntu
22.04 (`1.4.0-11ubuntu2.8`) confirmed that normal teardown leaks the
allocated copy of the configuration directory path. Both that build
and Ubuntu 24.04 (`1.5.3-5ubuntu5.7`) omit handler cleanup on failed
initialization. See “Ubuntu LTS package review” in `docs/evidence.md`
for the amd64 builds and retest criteria. The nearest Ubuntu runtime
evidence is the 26.10 x86-64 profile at `7794678` above. Neither decision
changes v0.1.0.
