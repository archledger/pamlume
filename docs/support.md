# Support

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

The default `arch-x86_64-gnu` profile pins the Arch Linux 1.7.3-1
module test image. Selecting it adds no results to the release table.
Other guest profiles and application-side operations remain pending.
