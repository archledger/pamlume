# Qualifying a Linux-PAM module build

Run the following **only as an unprivileged user in a disposable offline
guest**. Use synthetic inputs and a clean checkout at the revision under
review. Start with the [guest prerequisites](evidence.md#native-test-prerequisites)
and the [Arch profile](../tests/native/profiles/arch-x86_64-gnu.json).
Preinstall both Rust toolchains. The runner needs no installed modules,
accounts for test subjects or changes to the system PAM policy.

```sh
set -eu
python3 -B -m unittest discover -s tests -p 'test_runner.py'
for toolchain in 1.88.0 stable
do
    for build in debug release
    do
        python3 -B tests/run.py all --toolchain "$toolchain" --profile "$build"
    done
done
python3 -B tests/run.py all --toolchain stable --profile release --profile-id arch-x86_64-gnu
```

`--profile` selects Cargo's build mode. `--profile-id` selects a
repository-owned guest definition and defaults to `arch-x86_64-gnu`.
The default fails on a different native image. `compile` only checks the
Rust host and consumer builds. It cannot establish runtime compatibility.

## What must match

The runner trusts the reviewed checkout, offline guest image, package
database and preinstalled Rust toolchains. It records the compiler versions
and checks the Rust host, C compiler target, machine, word size, byte order,
glibc, package versions, tool and header hashes, linker inputs, and the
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
Conversation layouts are test-only mirrors of
[the C structs](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h).
No conversation API or ownership guarantee follows from agreement.

Require zero exit status, 62 compile cases and 26 native cases, including
all expected rejections, symbol sets, direct calls and private services.
Compare the default and explicit runs against the previous runner on the
same fixture sources and guest. Match statuses, calls, prompts, ordering
per handle and cleanup. Invocation IDs and device/inode pairs are local to
a run. A changed expectation must fail. Retain only synthetic evidence
with the revision, profile digest, date, compiler, machine and emulation
status. Record missing or failing cases as pending.

## Adding a profile

Review a new guest's package provenance, header declarations, dynamic
dependencies, loader paths and private services before registering its
exact JSON file and SHA-256 in `tests/native/profiles.py`. The digest covers
the entire file, including every path, key and formatting change. Extend
the package and compiler checks for that guest where necessary. Never
derive an accepted profile from the running machine or mount a library
directory. Re-run the matrix before claiming support.

Keep build, runtime, installation and physical-device results separate for
each consumer, package set and operation. A successful load cannot establish
module lifetime through final dispatch. See the [release record](support.md)
for the scope of historical evidence.
