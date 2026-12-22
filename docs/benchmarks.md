# Private PAM module benchmarks

On 22 December 2026, two fresh Arch Linux guest boots compared Pamlume
v0.1.0 with commit `f9fed86a98f4822c82d63efa38a351402b49b019`.
Stripped Rust module size stayed at **315,408 bytes**. No workload crossed
the 10% median latency review threshold in either boot. Cold load varied
from −4.1% to +9.7% across boots. The second paired interval extends past
10%. These observations do not establish a speedup or bound future latency.

[Boot 1 data](bench-1.json) and [boot 2 data](bench-2.json) contain the raw
batch times, trial order, summaries, package versions, build settings,
linked libraries and hashes. All PAM usernames, responses and policies were synthetic.

## Results

Each time is **median / p95 per operation** over 30 batch averages.
The last column shows the median paired percentage change from v0.1.0
to the candidate and the interval from the 10th to 21st sorted changes.
Negative changes mean lower latency.

| Workload | Boot | v0.1.0 | Candidate | Minimal C | Paired change, % [interval] |
|---|---:|---:|---:|---:|---:|
| Cold load (µs) | 1 | 141.51 / 374.49 | 135.71 / 277.98 | 46.03 / 63.52 | -3.37 [-9.45, +3.87] |
| Cold load (µs) | 2 | 129.28 / 180.97 | 141.77 / 191.59 | 43.51 / 84.14 | +7.66 [+1.71, +12.33] |
| Warm dispatch (ns) | 1 | 8.99 / 12.42 | 8.82 / 12.94 | 2.34 / 3.13 | -0.03 [-13.92, +0.61] |
| Warm dispatch (ns) | 2 | 8.81 / 11.02 | 8.81 / 11.02 | 2.32 / 3.78 | -0.01 [-9.01, +0.05] |
| Cached user (ns) | 1 | 35.65 / 50.35 | 35.28 / 52.07 | 5.60 / 10.25 | +0.94 [-5.41, +3.46] |
| Cached user (ns) | 2 | 35.26 / 46.08 | 35.19 / 46.89 | 5.60 / 10.85 | -1.04 [-3.41, +7.14] |
| Silent miss (ns) | 1 | 18.89 / 34.49 | 18.44 / 32.17 | 4.75 / 11.57 | -0.91 [-8.87, +2.80] |
| Silent miss (ns) | 2 | 18.52 / 27.11 | 17.71 / 26.39 | 4.64 / 9.29 | -4.36 [-5.84, +0.31] |
| Prompt (ns) | 1 | 64.91 / 113.18 | 67.09 / 110.50 | 44.00 / 71.62 | +1.27 [-1.45, +8.89] |
| Prompt (ns) | 2 | 64.23 / 106.72 | 65.13 / 98.33 | 46.69 / 83.01 | -0.04 [-1.57, +1.44] |
| Private stack (µs) | 1 | 183.61 / 284.15 | 178.68 / 258.32 | 78.85 / 99.28 | +1.42 [-9.54, +6.51] |
| Private stack (µs) | 2 | 166.01 / 206.44 | 173.51 / 214.67 | 75.11 / 102.39 | +3.68 [-0.44, +7.08] |

The paired interval has nominal 95.72% coverage for independent continuous
changes with a common median. Treat it as descriptive here. VM scheduling
and shared caches can correlate trials. Frequency policy was unavailable
inside the guest. P95 uses nearest rank (29th of 30). Review compares the
two **medians** directly, distinct from the median of paired changes.
Investigate increases above 10% in median latency or 5% in stripped size
against the previous release. Reproducible increases require a fix or a
documented reviewer decision before proceeding.

Both Rust builds had a 228,979-byte `.text` section and linked libpam,
libgcc_s, libc and the ELF loader. Minimal C had 422 bytes of `.text`,
14,264 bytes stripped and linked libpam and libc. Sizes came from
`size -A` and `strip --strip-all` on a copy. Timings used the original
modules. Driver and Rust module hashes differed between boots. Temporary
build paths may contribute. Byte-for-byte reproducibility is unproven.

## Workloads and controls

The [Rust consumer](../tests/consumers/bench.rs) uses the same public
interface on both commits. The [C reference and driver](../tests/native/bench.c)
use Linux-PAM directly. All fixtures are GPL-3.0-or-later. Minimal C provides
context for this workload only. It omits Rust's ownership and panic handling.
Unsupported operations and unmeasured libraries are incomparable.

- **Load** times one eager `dlopen` in a fresh process after the sandbox
  verifies the file. Filesystem caches may be warm. Status zero means load
  success only.
- **Dispatch**, **cached** and **silent** each time 8,192 warmed direct
  callbacks. Dispatch has no arguments. Cached acquisition finds a preset
  name. Silent acquisition finds no name and returns `PAM_AUTHINFO_UNAVAIL`
  (9). None prompts.
- **Prompt** times 512 callbacks including clearing the cached name before
  each synthetic exchange. **Stack** times eight complete private
  `pam_start_confdir`, `pam_authenticate`, `pam_end` transactions with one
  required module. Both prompt once per operation. All timed authentication callbacks except
  the silent miss must return `PAM_PERM_DENIED` (6).

The [runner](../tests/bench.py) discards one warm-up pass per module,
then cycles through all six module orders five times. Each batch exceeds
the 1 ns reported monotonic clock resolution. Divide each `samples_ns`
entry by the first value in its `workloads` row to obtain ns per operation.
The other two values give the checked final status and total prompts per
batch. Pair entries by trial index within one boot.

## Reproduce the comparison

Use a connected preparation machine with independently trusted signing
keys. The measured commit must be available from GitHub. A squash commit
alone cannot reproduce this checkout. Check both signer fingerprints
against trusted copies and stop on any discrepancy.

```bash
set -eu
git clone --no-checkout https://github.com/archledger/pamlume benchmark
cd benchmark
measured=f9fed86a98f4822c82d63efa38a351402b49b019
git fetch origin "$measured"
git verify-commit "$measured"
git verify-tag v0.1.0
test "$(git rev-parse 'v0.1.0^{commit}')" = 8982f74df8257ec09bfb69dad43fed0da1899627
git checkout --detach "$measured"
```

Prepare two fresh disposable **offline** guests with this clean clone
including Git history, the [native prerequisites](evidence.md#native-test-prerequisites),
GNU tar, size, strip and ld. Match the recorded package set and preinstall
rustup with stable Rust and Cargo 1.100.1. The measured x86-64 q35 KVM
guests used kernel 7.3.9-arch1-1, two virtual CPUs reporting AMD Ryzen 7
5700G and 3,072 MiB RAM. Rust used Cargo release defaults (opt-level 3)
and LLD 23.1.5. GCC 16.2.1 compiled C at `-O3` and the driver at `-O2`
with GNU ld 2.47.

Run once per boot as an unprivileged user inside the clone. Save the
two reports separately outside the checkout. The opt-in declares that
the guest is offline. Never run the benchmark on a host.

```bash
set -eu
test "$(git rev-parse HEAD)" = f9fed86a98f4822c82d63efa38a351402b49b019
python3 -B -m unittest discover -s tests -p 'test_bench.py'
PAMLUME_OFFLINE_GUEST=1 python3 -B tests/bench.py > ../bench.json
```
