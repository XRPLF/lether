# Lether-artifact

Version: June 17, 2026

This is an artifact for: Hongxiao Wang, Muhammed F. Esgin, Ron Steinfeld, and Siu-Ming Yiu: _"Lether: Practical Post-Quantum Account-Based Private Blockchain Payments."_ Accepted to ACM CCS 2026. Preprint: [IACR ePrint 2026/76](https://eprint.iacr.org/2026/76.pdf)

Lether is a practical post-quantum account-based private blockchain payment protocol following the Anonymous Zether paradigm. The core implementation is based on the LaZer lattice proof library and includes the standard Lether transaction proof demo for anonymity set size `N = 16` and homomorphic evaluation level `T = 60`.

We provide self-contained C implementations of the Lether payment-system components used by the artifact. The artifact also contains generated parameters, generated witness/statement data, SageMath scripts for parameter and header generation, and a quick-check script for compiling and running the standard transaction proof demo.

## Directory Structure

What is here:

```text
Lether-artifact
|-- demos/Lether       # C front-end for the Lether standard-setting demo.
|-- src                # Modified LaZer-based C implementation.
|-- scripts            # SageMath scripts and quick-check helper.
|-- third_party        # Third-party source archives used by the build.
|-- docs               # LaZer documentation sources inherited by the artifact.
|-- Makefile           # Top-level build file.
|-- LICENSE            # License file.
`-- README.md          # This file.
```

Important files for artifact evaluation:

```text
demos/Lether/Lether-demo.c     # Demo driver for the transaction proof.
demos/Lether/params.h          # Generated proof-system parameters.
demos/Lether/data.h            # Generated witness and statement data.
demos/Lether/generate-demo-data.sage  # SageMath script that regenerates data.h.
scripts/ref-ah-mmpke-params.sage  # Ref-AH mmPKE parameter and size estimates.
scripts/zeth-lin-codegen.sage       # SageMath script that regenerates params.h.
scripts/zeth-lnp-tbox-codegen.sage  # Helper loaded by zeth-lin-codegen.sage.
scripts/quick_check_lether.sh       # Recommended build-and-run script.
third_party/cpu_features-32b49eb.zip  # Vendored CPU feature detector for HEXL.
```

## Requirements

The quick-check path targets Linux x86-64 and builds only the LNP22 code used by the Lether demo; it does not build the optional LaBRADOR targets. The demo itself is intended not to require AVX512. We recommend running `scripts/quick_check_lether.sh` or `make lib` rather than `make all`.

Required packages:

- C and C++ compilers, such as GCC/G++ or Clang/Clang++
- `make`, `cmake`, `unzip`, `patch`, and SageMath
- GMP and MPFR development libraries

On Ubuntu/Debian-like systems, the required system packages are typically:

```bash
sudo apt-get update
sudo apt-get install build-essential cmake unzip patch libgmp-dev libmpfr-dev
```

## Quick Check

From the artifact root, run:

```bash
chmod +x scripts/quick_check_lether.sh
./scripts/quick_check_lether.sh
```

The script builds the LNP22-only LaZer/Lether `lib` target, builds the Lether demo, runs it three times by default, writes the raw outputs to `quick_check_lether.log`, and prints a proof-size and average-timing summary.

If a machine has many cores and the reader wants to limit build parallelism, the number of build jobs can be set explicitly:

```bash
MAKE_JOBS=4 ./scripts/quick_check_lether.sh
```

The number of demo runs can also be set explicitly:

```bash
LETHER_RUNS=1 ./scripts/quick_check_lether.sh
MAKE_JOBS=4 LETHER_RUNS=5 ./scripts/quick_check_lether.sh
```

## Expected Output

A successful run should include output similar to the following:

```text
[1/3] Building the LNP22-only LaZer/Lether library with ... job(s).
[2/3] Building the Lether standard-setting demo.
[3/3] Running the Lether transaction proof demo (3 sequential run(s)).
--- Run 1/3 ---
load statement As=t, s small ... [OK]
prover generates PoK of s: As-t=0, s small ...
[OK] proof: 516xx bytes. Time: ...
verifier verifies proof ...
[OK] Time: ...
--- Run 2/3 ---
...
--- Run 3/3 ---
...

Quick-check summary
-------------------
Runs: 3
Average proof size: 516xx bytes = 50.xx KiB = 51.xx KB
Last proof size: 516xx bytes
Average prover time: ... sec
Average verifier time: ... sec
Expected: about 51 KB for the transaction proof in the Lether row of Table 1.
```

The proof generation is randomized, so the exact proof size may vary slightly.

The prover and verifier timings printed by the demo should be sub-second on a standard desktop-class machine. Timing values depend on CPU model, compiler version, CPU frequency scaling, and system load.

## Manual Build and Run

If readers prefer to run the steps manually:

```bash
# Build the core library. This is the recommended artifact-evaluation target.
make lib -j$(nproc)

# Build and run the Lether standard-setting demo.
cd demos/Lether
make
./Lether-demo
```

Avoid using `make all` or `make lib-all` as the default artifact-evaluation command. Those targets build the optional LaBRADOR SNARK shared libraries (`liblabrador*.so`) from `src/labrador`, including AVX512-oriented assembly that is not needed by the Lether transaction proof. The Lether demo uses LNP22 via `liblazer.a`, so `make lib` is the recommended target for readers.

## Demo Coverage

The quick-check demo exercises the standard Lether transaction proof for the parameters used in the Lether row of Table 1:

- anonymity set size `N = 16`
- evaluation level `T = 60`
- transaction proof size around `51 KB`
- sub-second proving and verification on a standard desktop-class machine

The repository also contains the parameter-generation scripts and generated data used by the implementation. The quick check is intended to validate the core implementation path for the standard transaction proof; it is not a script for regenerating every table and figure in the paper.

To recompute the Ref-AH mmPKE parameter and size estimates used in the Lether standard setting, run:

```bash
sage scripts/ref-ah-mmpke-params.sage
```

The expected output includes `N = 16`, `T = 60`, `log2(q) = 46`, `n = 26`, `m = 30`, total `|ct|` about `16.53 KB`, and public-key size about `9.34 KB`.

To regenerate the LNP22 proof-system parameters used by the Lether demo, run:

```bash
cd scripts
sage zeth-lin-codegen.sage > ../demos/Lether/params.h
```

The top-level script loads `zeth-lnp-tbox-codegen.sage`, which is why the generated header begins with an `lnp-tbox.sage` comment.

To regenerate the witness/statement data used by the Lether demo, run:

```bash
cd demos/Lether
sage generate-demo-data.sage
```

This overwrites `demos/Lether/data.h`. Regeneration is not required for the quick check because `data.h` is already included in the artifact.

