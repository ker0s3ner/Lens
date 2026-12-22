# Decompilation quality corpus

On macOS, run the combined ARM64 and x86-64 regression suite with

```sh
python3 benchmarks/decomp/run_suite.py --lens target/debug/lens --report /tmp/lens-decomp-suite.json
```

The suite exits unsuccessfully on structural or behavioral regressions.
Source-type pattern counts are reported for review because unobservable
source types can remain ambiguous. The suite does not measure overall IDA
Pro parity. It requires Apple Clang and `dsymutil`.

The JSON report lists each unmatched source-type check by function,
optimization level, and check name. Add `--strict-types` to make any such
mismatch fail the suite. This mode also fails for ambiguous source types.

To detect regressions against the checked-in macOS baseline, run

```sh
python3 benchmarks/decomp/run_suite.py --lens target/debug/lens --strict-types --report /tmp/lens-decomp-suite.json
python3 benchmarks/decomp/compare_baseline.py benchmarks/decomp/baselines/current-strict-macos.json /tmp/lens-decomp-suite.json
python3 -m unittest discover -s benchmarks/decomp -p test_compare_baseline.py
```

The comparison checks successful fixture execution, structural and type
checks, signature recovery, and discovery metrics by architecture and
optimization. Changes to denominators require reviewing the baseline.
These measurements do not establish IDA Pro parity.

On an x86-64 SysV runtime, or macOS with x86-64 execution support, run
`python3 benchmarks/decomp/float_convert.py --lens target/debug/lens` to check
scalar SSE input and return types and truncating versus rounding conversions. The
behavior samples use finite, representable integer results. Mixed integer
and floating inputs are ordered by register bank in inferred signatures.
Their original source interleaving requires a declaration or debug information.
Run `python3 benchmarks/decomp/float_windows.py --lens target/debug/lens` to
check Windows x64 positional scalar arguments and return types using cross-compiled COFF.
The harness recompiles the recovered expressions for the host runtime.

Run `python3 benchmarks/decomp/measure.py --lens target/debug/lens` from the app directory after building Lens. The script compiles the source at two optimization levels and analyzes each function without running the resulting program.

On macOS, pass `--arch x86_64` or `--arch arm64` to compare architectures when the corresponding SDK libraries are available.

The report records basic control flow and memory operation checks separately from source type checks. It includes pseudocode for manual review. These checks cover ten small functions at two optimization levels. They do not measure semantic equivalence, general decompiler accuracy, or IDA Pro feature coverage.

For a behavioral check of the five scalar functions, save a measurement report and recompile its pseudocode against the source fixture.

```sh
python3 benchmarks/decomp/measure.py --lens target/debug/lens --arch arm64 > /tmp/lens-arm64.json
python3 benchmarks/decomp/behavior.py --measurements /tmp/lens-arm64.json --strict
```

The behavioral check uses deterministic boundary and random inputs and reports compilation failures and mismatches. It executes only the included scalar fixture and its generated pseudocode. Passing these finite samples does not establish equivalence.

Memory-reading functions can be checked in isolated workers.

```sh
python3 benchmarks/decomp/memory.py --measurements /tmp/lens-arm64.json --strict
python3 benchmarks/decomp/callback.py --measurements /tmp/lens-arm64.json
```

The report includes compilation failures, worker failures and timeouts. The fixture SIMD header supplies executable definitions for the particular operations used by these examples.

The callback check recompiles the indirect-call fixture and exercises its
recovered callable parameter with bounded inputs.

The callback-width check covers 32-bit and 64-bit results consumed by
arithmetic. It recompiles both recovered functions and samples their behavior.
An inferred 32-bit result describes the caller's observed use and does not
prove the original callback's declared return type.

```sh
python3 benchmarks/decomp/callback_width.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/callback_width.py --lens target/debug/lens --arch x86_64
```

Bit-operation checks recompile rotations, extraction, and signed and
logical shifts, then compare boundary and random values with the source.

```sh
python3 benchmarks/decomp/bits.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/bits.py --lens target/debug/lens --arch x86_64
```

The switch check compares return values and writes to a fixture global.
On x86-64 the optimized fixture also checks that a detected jump table
is rendered as a switch.

```sh
python3 benchmarks/decomp/switches.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/switches.py --lens target/debug/lens --arch x86_64
```

The narrow-load check verifies signed and unsigned byte and halfword
parameters, return widths and sampled behavior after recompilation.

```sh
python3 benchmarks/decomp/narrow.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/narrow.py --lens target/debug/lens --arch x86_64
```

Function discovery can be measured against the addresses of 16 source-known
functions before stripping.

```sh
python3 benchmarks/decomp/discovery.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/discovery.py --lens target/debug/lens --arch x86_64
```

For a direct comparison with a licensed IDA executable, use

```sh
python3 benchmarks/decomp/compare_ida.py --lens target/debug/lens --ida /path/to/ida --arch arm64
```

The runner creates temporary IDA databases and exports function entries via
IDC. It measures entry recall on the same stripped fixture at two
optimization levels. This is one capability measurement and cannot establish
overall IDA Pro parity. IDA must support batch IDC execution and have a
valid license. Use `--keep-symbols` for the symbol-bearing comparison.
Use `--lens-only` for a local baseline without an IDA result.

The signature comparison also reports a qualified score that checks base
pointee constness and callback return and parameter categories. Run a
source-grounded baseline without IDA with

```sh
python3 benchmarks/decomp/compare_types_ida.py --lens target/debug/lens --lens-only --arch arm64
```

The strict suite records these qualified baselines as diagnostics. They do
not establish source declarations or overall IDA parity. The licensed
comparison uses `--ida /path/to/ida` in place of `--lens-only`.
Use `run_suite.py --report /path/to/report.json` to retain individual check
names, architecture, status, exit codes and elapsed times alongside the summary.
Checks without an architecture entry run their own target combinations.
Add `--stripped` to remove fixture symbols before analysis while retaining
the original address-to-source-name map for scoring. Both products analyze
the same stripped binary when a licensed IDA is available.

The script tests four optimization levels and verifies that the fixture
symbols were removed. On macOS it builds an adjacent dSYM when dsymutil is
available. Unwind and function-start metadata can remain after stripping.
Other discovered entries include runtime and system functions and are
reported for context. They are not classified as false positives.

The DWARF regression check builds C++ callback and reference signatures.
On macOS it creates a dSYM with dsymutil.

```sh
python3 benchmarks/decomp/debug_types.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/debug_types.py --lens target/debug/lens --arch x86_64
```

The Windows PDB regression builds a PE and its adjacent PDB with Clang
and a COFF linker. It checks structure fields, arrays, callbacks and
pointer-to-array signatures without running the Windows executable.
It also recompiles recovered mixed integer and floating-point functions and
checks their results on the host. Run with `--optimization=-O2` to cover
optimized tail calls as well.

The System V x86-64 mixed scalar regression checks integer and floating
register assignment, including forwarding through an optimized tail call.
It recompiles the generated functions and tests sampled results.
The fixture also exercises mixed signatures with stack-passed scalar arguments
and forwarding calls. The Windows PDB fixture covers the same stack boundary.

```sh
python3 benchmarks/decomp/sysv_float.py --lens target/debug/lens
```

```sh
python3 benchmarks/decomp/pdb_types.py --lens target/debug/lens --link /path/to/lld-link
```

The optimized forwarding regression builds without debug information and
recompiles the recovered caller and callee to check behavior.

```sh
python3 benchmarks/decomp/forwarded.py --lens target/debug/lens
```

The indexed type regression checks optimized array loops, including scalar
comparisons consumed through CPU flags.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/decomp/indexed_types.py --lens target/debug/lens
```

The AArch64 forwarding regression recompiles recovered calls and checks their
results against the source behavior.

```sh
python3 benchmarks/decomp/arm_forwarded.py --lens target/debug/lens
```

The arithmetic regression recompiles signed and unsigned division, remainder,
and multiply-add at two optimization levels. Inputs avoid division overflow.

```sh
python3 benchmarks/decomp/arithmetic.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/arithmetic.py --lens target/debug/lens --arch x86_64
```
Whole-program exports reuse leaf callee summaries within a batch. This
regression checks cache reuse and compares sampled signatures with individual
decompilation.

```sh
python3 benchmarks/decomp/callee_cache.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/callee_cache.py --lens target/debug/lens --arch x86_64
```

Boolean control-flow recovery is checked by recompiling four functions and comparing
1,331 input triples each at O0, O1 and O2 on ARM64 and x86-64. Run
`python3 benchmarks/decomp/boolean_control.py --lens target/debug/lens`.

The array search and accumulation fixture recompiles recovered lower-bound,
count and sum loops and compares results on deterministic inputs. ARM64
and x86-64 pass at O0, O1 and O2. Run the full fixture with
`python3 benchmarks/decomp/search_loops.py --lens target/debug/lens`.
Use `--arch arm64` or `--arch x86_64` to investigate one architecture
on macOS.

### AArch64 variadic calls

Run the following on macOS with Clang and Rust installed.

```sh
python3 benchmarks/decomp/darwin_variadic.py --lens target/debug/lens
python3 benchmarks/decomp/linux_a64_variadic.py --lens target/debug/lens
```

The Darwin fixture checks stack-passed variadic arguments. The Linux fixture
cross-compiles AArch64 ELF and executes recompiled pseudocode on the host,
including a tail call and arguments that overflow the integer register bank.
It requires an LLVM linker, which the script locates in the Rust toolchain
when `ld.lld` is unavailable. Neither check establishes general ABI equivalence.
