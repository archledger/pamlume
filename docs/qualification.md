# Qualifying a Linux-PAM module build

Run the following **only as an unprivileged user in a disposable offline
guest**. Use synthetic inputs and a clean checkout at the revision under
review. Start with the [guest prerequisites](evidence.md#native-test-prerequisites)
and select the exact [guest profile](../tests/native/profiles/). The
runner needs no installed modules, test subject accounts or changes to
system PAM policy. Prepare both toolchains for the guest architecture.
Use the default Rustup home for 1.88.0. If stable has a separate home,
set `stable_home` to its absolute path. The runner tests select stable
when `RUSTUP_HOME` is set and 1.88.0 when it is unset.

Define this function in each guest from the checkout root.

```sh
set -eu
guest=arch-x86_64-gnu  # replace with the selected profile filename without .json
qualify() (
    toolchain=$1
    if [ "$toolchain" = stable ]; then
        export RUSTUP_HOME="${stable_home:-$HOME/.rustup}"
    else
        unset RUSTUP_HOME
    fi
    PAMLUME_TEST_PROFILE_ID="$guest" python3 -B -m unittest discover -s tests -p 'test_runner.py'
    for build in debug release
    do
        python3 -B tests/run.py all --toolchain "$toolchain" --profile "$build" --profile-id "$guest"
    done
)
```

On a single image with both toolchains, run both commands. On split
images, run only `qualify 1.88.0` in the minimum-toolchain guest and
only `qualify stable` in the stable guest.

```sh
qualify 1.88.0
qualify stable
```

Only the unit tests use `PAMLUME_TEST_PROFILE_ID`. The runner uses
`--profile` for the Cargo build mode and `--profile-id` for the guest.
Both selectors for the guest default to `arch-x86_64-gnu`. On that
reference image repeat the matrix without the selectors. A different
native image must fail with the default. The `compile` lane only checks
the Rust host and consumer builds. The `all` lane runs those checks,
including symbol inspection, before native execution.

## Preparing the guest inputs

Verify package provenance before staging. Keep package inputs read-only,
root-owned and separate from the writable checkout and build directories.
Use the paths and file hashes from the profile. The offline guest's
inventory describes the test inputs, including unpacked packages.

- Arch uses `pacman -Q`. On 2026-12-22,
  [1.7.4-1](https://archlinux.org/packages/core-testing/x86_64/pam/)
  was in `core-testing`. Arch is a rolling distribution. For the 1.7.4
  test image, substitute only the signed `pam-1.7.4-1-x86_64.pkg.tar.zst`
  payload and inventory entry in the reference guest. Its archive SHA-256 is
  `6fd2ce7610610e8010885e6a9c355cbbec1a68ba9dfd31030c5b678232ef4dcf`.
- Debian and Ubuntu use [dpkg-query](https://manpages.debian.org/testing/dpkg/dpkg-query.1.en.html)
  to check the name, version and binary architecture (`amd64` or `arm64`)
  of each unpacked package. Preserve the loader symlink to the exact
  multiarch file in `loader_source`. The sandbox mounts that file at the
  interpreter path required by the executable.
  [Debian testing](https://www.debian.org/releases/forky/) has no fixed
  stable support window and can receive delayed security fixes. Ubuntu
  [26.10](https://documentation.ubuntu.com/release-notes/26.10/) has
  a support window through July 2027.
- Fedora 44 requires enforcing SELinux. Use the [GA RPM inventory](#fedora-44-inventory)
  and the matching signed payload. The runner calls `pkgconf` directly.
  Keep package tools and metadata outside the per-case sandbox.
  [Fedora 44 updates](https://discussion.fedoraproject.org/t/fedora-linux-43-has-reached-end-of-life/210034)
  are expected until about one month after Fedora 46. Updated packages
  require separate verification.
- Alpine 3.25 uses the [verified APK inventory](#alpine-325-inventory),
  `pkgconf` and native `x86_64-unknown-linux-musl` toolchains. The runner
  selects [dynamic libc](https://doc.rust-lang.org/reference/linkage.html#static-and-dynamic-c-runtimes)
  with `-Ctarget-feature=-crt-static` for the Rust probe and consumers.
  Require `/lib/ld-musl-x86_64.so.1` as the interpreter and as the target
  of `/usr/lib/libc.so`. Both native fixtures must depend on
  `libc.musl-x86_64.so.1` and `libpam.so.0`. Reject the default and
  explicit Arch profiles before loading a fixture.

## What must match

The runner trusts the reviewed checkout, offline guest image, package
inventory and preinstalled Rust toolchains. It records the compiler versions
and checks the Rust host, C compiler target, machine, word size, byte order,
C runtime, package versions, tool and header hashes, linker inputs, and the
exact interpreter and shared libraries mounted by Bubblewrap. The profile
pins private policy text. The synthetic driver independently checks the
mounted policy and isolation before loading the fixture. Each case sees
only the approved runtime files and the private inputs needed by the driver.

Before the first case, compare the C and Rust probes inside the same
sandbox without a fixture or policy. C checks each callback declaration
against [the Linux-PAM entry type](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h).
Each Rust export has a compile-time function pointer check. The Rust probe
uses the library's helper declarations, resolves their addresses without
calling them and exercises the status and flag types. Compare sizes,
alignment, offsets, character signedness, constants and flag combinations.
The Rust probe compares the actual private conversation declarations and
batch limits with
[the C structs](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h).
Agreement alone cannot establish response ownership.

Require zero exit status for each full run. The 135 compile cases cover
45 successful builds with exact symbol sets and 90 expected rejections
with matching diagnostics. The 31 native cases cover 10 direct cases and
21 private services.

Compare the default and explicit runs on the reference guest. Match
statuses, calls, prompts, ordering per handle and cleanup. Invocation IDs
and device/inode pairs are local to a run. Compare both runs with the
previous runner only for shared, unchanged behavior on the same fixture
sources and guest. Verify new or changed expectations independently.
Check [password transcripts](evidence.md#password-phases-and-cache-reuse)
against the C reference and [drop counts](evidence.md#transaction-cleanup-checks)
against the driver's counters. A deliberately wrong expectation must fail.

Retain only synthetic evidence with the revision, profile digest, date,
compiler, machine and emulation status. Record missing or failing cases
as pending.

## Adding a profile

Before registration, verify that an unknown profile ID and an existing
mismatched profile both stop before fixture loading. Review the new
guest's package provenance, header declarations, dynamic
dependencies, loader paths and private services before registering its
exact JSON file and SHA-256 in `tests/native/profiles.py`. The digest covers
the entire file, including every path, key and formatting change. Extend
the package and compiler checks for that guest where necessary. Never
derive an accepted profile from the running machine or mount a library
directory. Re-run the matrix before claiming support. For ARM64, use
a full-system guest. Distinguish emulation from a native ARM64 guest
and require the latter for native performance or hardware evidence.

Keep build, runtime, installation and physical-device results separate for
each consumer, package set and operation. A successful load cannot establish
module lifetime through final dispatch. See the [release record](support.md)
for the scope of historical evidence.

## Rechecking Ubuntu LTS builds

Reopen a [Jammy or Noble exclusion](evidence.md#ubuntu-lts-package-review)
only for a specific vendor build with documented cleanup fixes.

1. [Verify the Ubuntu archive signatures](https://documentation.ubuntu.com/security/software-integrity/archive-verification/)
   on the base release, Updates and Security `InRelease` files. Check
   the SHA-256 of each `main/binary-amd64/Packages.xz` index and the
   Updates and Security `main/source/Sources.xz` indexes against the
   corresponding signed file. Use those indexes to verify the matching
   `pam` source files, `libpam0g`, development headers, modules and
   runtime inputs. Both reviewed builds used the base release index
   for the unchanged `libcap-ng0` and `libcrypt1` packages.
2. Replay `debian/patches/series` in order. Check `debian/rules` for
   build-time patches, including Jammy's `debian/patches-applied/series`.
   Compare patch order and binary digest with the Launchpad build log.
   Inspect both cleanup paths and recheck vendor advisories and the
   [Linux-PAM 1.7.0 minimum](provenance.md#excluded-ubuntu-lts-builds-verified-2026-12-21-utc).
   Keep builds requiring local patches or special cleanup rules excluded.
3. In a disposable offline guest, use a private configuration directory
   and leak checks. Force initialization failure after handler allocation,
   verify normal teardown and repeat transactions in one process.
   Require all three to release their allocations. Before changing
   support, run the full matrix on the exact new profile, including
   [profile rejection checks](#adding-a-profile).

## Fedora 44 inventory

The input file `/usr/share/guest-packages.json` records the 107 verified
RPMs used to prepare the guest. Compare the inventory derived from the
verified payload with this reference. Copying a manifest proves neither
signature verification nor package installation. Rebuild it from the
`x86_64` and `noarch` records in [Fedora 44 Everything GA](https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os/repodata/repomd.xml).
The compressed primary index had SHA-256
`c48e47563bbf65b996c95caf4a608223f982c314cab637e6ab87dd1df67b9d26`.
Verify each RPM signature with the [Fedora 44 key](https://fedoraproject.org/security/)
and check the package and payload digests. The signer fingerprint was
`36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`. Select these names.

```text
audit-libs bash binutils binutils-gold bubblewrap bzip2-libs coreutils
coreutils-common cpp cyrus-sasl-lib diffutils elfutils-debuginfod-client
elfutils-libelf elfutils-libs expat fedora-rpm-macros file file-libs
findutils gawk gcc gdbm-libs git-core glibc glibc-common glibc-devel
glibc-minimal-langpack gmp grep gzip jansson json-c kernel-headers
keyutils-libs krb5-libs libacl libarchive libatomic libattr libbrotli
libcap libcap-devel libcap-ng libcbor libcom_err libcurl libeconf libevent
libffi libfido2 libgcc libgomp libidn2 libmd libmd-devel libmpc libnghttp2
libnghttp3 libnsl2 libpkgconf libpsl libselinux libssh libstdc++
libstdc++-devel libtirpc libtool-ltdl libunistring libuuid libverto
libxcrypt libxcrypt-devel libxml2 libzstd lua-libs lz4-libs make mpdecimal
mpfr ncurses-libs ngtcp2 ngtcp2-crypto-ossl openldap openssl-libs pam
pam-devel pam-libs pcre2 pkgconf pkgconf-m4 pkgconf-pkg-config popt python3
python3-libs readline rpm rpm-libs rpm-sequoia rustup sed sqlite-libs
systemd-libs tar xz xz-libs zlib-ng-compat zlib-ng-compat-devel
```

Key the JSON object by package name. For each record use the following
fields from the primary index and the verified signature.

| Field | Value |
| --- | --- |
| `Package`, `Architecture` | Name and architecture |
| `Version`, `Epoch` | `ver-rel` and epoch as separate strings |
| `Filename`, `SHA256` | Relative location href and lowercase package checksum |
| `Size`, `Installed-Size` | Package and installed sizes in bytes as integers |
| `Signer` | Uppercase primary key fingerprint without spaces |

Write UTF-8 bytes using `json.dumps(records, indent=2, sort_keys=True) + "\n"`.
Check the result against `rpm_inventory_sha256` in the
[profile](../tests/native/profiles/fedora-44-x86_64-gnu.json). Record
a new guest separately if any signed input has changed.

## Alpine 3.25 inventory

Use the [main x86-64 index](https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/APKINDEX.tar.gz)
snapshot `v3.25.1-109-g0a6c89a0bf3`, SHA-256
`3abe66149e35440c8f2a01d006fc62a423dfacbb19c46ac6f0c3c7951a1a1333`.
Verify the index and each APK with the
[Alpine signing key](https://alpinelinux.org/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub)
whose SHA-256 is `207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f`.
Check the control checksum, package identity, size and signed payload
digest. The [branch lifetime](https://alpinelinux.org/releases/) does
not guarantee that the CDN still serves this snapshot.

```text
binutils brotli-libs bubblewrap busybox c-ares ca-certificates-bundle
gcc git gmp isl26 jansson libatomic libbz2 libcap2 libcrypto3 libcurl
libexpat libffi libgcc libgcc-static libgomp libidn2 libmd libmd-dev
libncursesw libpanelw libpsl libssl3 libstdc++ libunistring linux-headers
linux-pam linux-pam-dev mpc1 mpdecimal mpfr4 musl musl-dev
ncurses-terminfo-base nghttp2-libs pcre2 pkgconf python3 readline
skalibs-libs sqlite-libs utmps-libs xz-libs zlib zstd-libs
```

Key `/usr/share/guest-packages.json` by package name (`P`). For each of
these 50 inputs, use the following fields.

| Fields | Source |
| --- | --- |
| `Version`, `IndexArchitecture`, `License`, `SourceCommit`, `ControlChecksum` | APKINDEX `V`, `A`, `L`, `c`, `C` |
| `Dependencies` | Split `D` on whitespace, preserving order, or use an empty list |
| `Architecture`, `DataSHA256` | Signed `.PKGINFO` fields `arch` and `datahash` |
| `URL`, `SHA256` | Index directory URL plus `P-V.apk`, digest of the entire APK |
| `IndexDescription`, `IndexSHA256` | Trimmed `DESCRIPTION` and compressed index digest |
| `Signer`, `KeySHA256` | Public key filename and digest |

Use lowercase hexadecimal SHA-256 values. Write UTF-8 bytes with
`json.dumps(records, indent=2, sort_keys=True) + "\n"` and compare with
`apk_inventory_sha256` in the [profile](../tests/native/profiles/alpine-x86_64-musl.json).
Stage only the `libpam*` libraries from `linux-pam`. Exclude vendor
policies, helpers and modules. Keep package metadata outside the sandbox.
