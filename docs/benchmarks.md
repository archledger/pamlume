# Private PAM module benchmarks

On 23 December 2026 (UTC), two fresh Arch Linux guest boots compared Pamlume
v0.1.0 with commit `5cd1023f042509dfba6c2fafb7ab72fdd0e05bab`.
**Neither boot triggered review.** Median latency changes ranged from
−9.14% to +4.86%. The stripped Rust module shrank by 32 bytes, from
315,408 to 315,376 bytes. These synthetic workloads do not establish
a speedup or predict production latency.

[Boot 1 data](bench-1.json) and [boot 2 data](bench-2.json) contain the raw
batch times, trial order, summaries, package versions, build settings,
linked libraries and hashes. All PAM usernames, responses and policies
were synthetic. The [previous report](https://github.com/archledger/pamlume/blob/5cd1023f042509dfba6c2fafb7ab72fdd0e05bab/docs/benchmarks.md)
covers commit `f9fed86`.

## Results

Each time is **median / p95 per operation** over 30 batch averages. P95
is the 29th smallest average (nearest rank). Both change columns compare
the candidate with v0.1.0. Negative values mean lower latency.

- **Direct median change** is `100 × (candidate median / v0.1.0 median − 1)`,
  using unrounded times. Investigate increases above 10% in this column
  or above 5% in stripped size. Reproducible increases above either
  threshold require a fix or a documented reviewer decision before proceeding.
- **Paired median** is the median of 30 percentage changes. Each pair
  compares batches at the same trial index within one boot. The brackets
  show the 10th and 21st smallest changes.

| Workload | Boot | v0.1.0 | Candidate | Minimal C | Direct median change, % | Paired median, % [interval] |
|---|---:|---:|---:|---:|---:|---:|
| Cold load (µs) | 1 | 176.40 / 285.12 | 164.86 / 246.28 | 55.10 / 83.86 | -6.54 | -4.84 [-13.56, -0.64] |
| Cold load (µs) | 2 | 160.50 / 303.79 | 164.03 / 280.06 | 57.86 / 73.93 | +2.20 | +3.96 [+0.22, +15.63] |
| Warm dispatch (ns) | 1 | 8.83 / 16.32 | 8.85 / 16.89 | 2.59 / 4.07 | +0.28 | -1.70 [-15.21, +1.09] |
| Warm dispatch (ns) | 2 | 8.87 / 17.97 | 9.16 / 16.05 | 2.85 / 5.00 | +3.29 | +2.75 [-12.35, +19.61] |
| Cached user (ns) | 1 | 36.07 / 59.38 | 36.87 / 63.92 | 6.74 / 10.73 | +2.20 | -0.62 [-6.86, +9.34] |
| Cached user (ns) | 2 | 38.55 / 72.35 | 38.63 / 70.37 | 6.87 / 8.83 | +0.19 | +3.50 [-5.79, +8.87] |
| Silent miss (ns) | 1 | 20.64 / 31.71 | 18.83 / 32.47 | 4.61 / 8.97 | -8.73 | -0.83 [-12.39, +8.33] |
| Silent miss (ns) | 2 | 20.91 / 32.52 | 19.67 / 34.60 | 4.61 / 7.12 | -5.95 | -0.85 [-6.32, +6.40] |
| Prompt (ns) | 1 | 78.06 / 131.40 | 70.92 / 116.80 | 42.99 / 93.18 | -9.14 | -0.05 [-2.37, +2.58] |
| Prompt (ns) | 2 | 64.64 / 167.56 | 67.78 / 114.43 | 49.68 / 69.88 | +4.86 | +0.52 [-2.17, +3.82] |
| Private stack (µs) | 1 | 216.21 / 321.91 | 215.08 / 331.29 | 93.97 / 141.00 | -0.53 | +0.80 [-3.33, +12.82] |
| Private stack (µs) | 2 | 207.23 / 380.26 | 201.51 / 332.37 | 92.41 / 154.25 | -2.76 | -6.04 [-12.31, +2.75] |

Three paired intervals extend above +10%. In boot 1, the upper endpoint
for private stack was +12.82%. In boot 2, the upper endpoints were
+15.63% for cold load and +19.61% for warm dispatch.

Treat these intervals as descriptive.
Their nominal 95.72% coverage assumes independent, continuous changes
with a common median. VM scheduling and shared caches can correlate
trials. CPU frequency policy was unavailable inside the guests.

In both boots, the Rust module's `.text` section shrank by 32 bytes,
from 228,979 to 228,947 bytes. Both Rust builds linked libpam, libgcc_s,
libc and the ELF loader. Minimal C had 422 bytes of `.text`, 14,264 bytes
stripped and linked libpam and libc. The runner measured sections with
`size -A`, used `strip --strip-all` on copies and timed the original
modules. Driver and Rust module hashes differed between boots. Temporary
build paths may contribute. Byte-for-byte reproducibility is unproven.

## Workloads and controls

The [Rust consumer](../tests/consumers/bench.rs) uses the same public
interface on both commits. The [C reference and driver](../tests/native/bench.c)
use Linux-PAM directly. The fixtures used for these measurements were
GPL-3.0-or-later. See [licensing by revision](provenance.md#license-and-dependencies)
for the current checkout. Minimal C provides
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
  required module. Both prompt once per operation. All timed authentication
  callbacks except the silent miss must return `PAM_PERM_DENIED` (6).

The [runner](../tests/bench.py) discards one warm-up pass per module,
then cycles through all six module orders five times. Each batch exceeds
the 1 ns reported monotonic clock resolution. Divide each `samples_ns`
entry by the first value in its `workloads` row to obtain ns per operation.
The other two values give the checked final status and total prompts per
batch.

## Reproduce the comparison

On a connected preparation machine, fetch the measured commit and verify
its signature and the release tag's signature. Check both signer
fingerprints against independently trusted copies and stop on any
discrepancy. Keep the full history so the runner can build both revisions.

```bash
set -eu
git clone --no-checkout https://github.com/archledger/pamlume benchmark
cd benchmark
measured=5cd1023f042509dfba6c2fafb7ab72fdd0e05bab
git fetch origin "$measured"
git verify-commit "$measured"
git verify-tag v0.1.0
test "$(git rev-parse 'v0.1.0^{commit}')" = 8982f74df8257ec09bfb69dad43fed0da1899627
git checkout --detach "$measured"
```

Prepare two fresh disposable **offline** guests with this clean clone
including Git history, the [native prerequisites](evidence.md#native-test-prerequisites),
GNU tar, size, strip and ld. Match the packages and file hashes in the
[Arch Linux guest profile](../tests/native/profiles/arch-x86_64-gnu.json).
Preinstall rustup with stable Rust and Cargo 1.100.1. The x86-64 q35 KVM
guests used kernel 7.3.9-arch1-1, two virtual CPUs reporting AMD Ryzen 7
5700G and 3,072 MiB RAM. Rust used Cargo release defaults and LLD 23.1.5.
GCC 16.2.1 compiled the C reference at `-O3` and the driver at `-O2` with
GNU ld 2.47.

Boot the guests one at a time. Run once per boot as an unprivileged user
inside the clone. Save the two reports separately outside the checkout.
The opt-in declares that the guest is offline. Never run the benchmark
on a host.

```bash
set -eu
test "$(git rev-parse HEAD)" = 5cd1023f042509dfba6c2fafb7ab72fdd0e05bab
test "$(git rev-parse 'HEAD^{tree}')" = 26fe34713a07f89b57f8b181add41193226abb62
python3 -B -m unittest discover -s tests -p 'test_bench.py'
PAMLUME_OFFLINE_GUEST=1 python3 -B tests/bench.py > ../bench.json
```
