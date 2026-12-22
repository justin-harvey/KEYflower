# Check your install

Do not take the numbers on this site on trust: every claim has a test, and you
can run all of them on your own machine.

## Before you start

- Node.js 24 or newer and `git`. The tests run from a clone of the repo; it
  has no dependencies to install.

```bash
git clone https://github.com/justin-harvey/KEYflower.git
cd KEYflower
```

## 1. The test gate

```bash
npm test                              # the whole gate: crypto vectors, CLI, tunnels, identity, gardens
```

It ends with a count, for example `✓ 204 passed, 0 failed.` Anything but zero
failures is a bug worth reporting.

## 2. Property fuzzing and benchmarks

```bash
npm run test:fuzz                     # seeded random tests: tamper, replay, reordering, parser bounds
npm run bench:quick                   # quick benchmarks; fails if any efficacy check fails
npm run bench                         # the full benchmark run (slower)
```

Each core module also carries its own self-test, which `npm test` runs for
you; you can run one directly:

```bash
node keyflower.mjs                    # the flower library's self-test
node ratchet.mjs                      # the double ratchet's self-test
```

## 3. FIPS readiness

```bash
npm run fips:check                    # is a FIPS provider active? are the algorithms usable under it?
```

Stock Node 24 has no validated FIPS 140-3 module, so expect it to report
that FIPS mode is not active on this host. The primitive probes still run,
and it tells you to re-run on a FIPS host (`npm run test:fips`) to prove them
against a validated boundary.

## 4. Your own hardware (optional)

```bash
KEYFLOWER_HW=tpm2 npm run test:hw     # drives the real CLI against this machine's TPM 2.0
```

Without `KEYFLOWER_HW`, it skips cleanly, so it never fails on a machine with
no chip.

## Check the installed command too

```bash
kf --help                             # the global install answers
kf info                               # "suite: v2 (CNSA 2.0)" on a new flower
```

## Learn how it works

- [Benchmarks](wiki:benchmarks): what is measured, and on which machine.
- [Audit pack](wiki:audit-pack): the known-answer vectors and how to check
  them by hand.
- [CNSA 2.0 & FIPS status](wiki:cnsa-fips): what is certified and what is not.
