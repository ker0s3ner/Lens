"""Run the source-known decompiler regression corpus on both macOS targets."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--report", type=Path, help="Write the summary to this JSON file")
    parser.add_argument("--strict-types", action="store_true", help="Fail on any source type mismatch, including ambiguous types")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    root = Path(__file__).resolve().parent
    results = []
    failures = []
    checks = []

    def run(script, *arguments):
        command = [sys.executable, str(root / script), *map(str, arguments)]
        arch = str(arguments[arguments.index("--arch") + 1]) if "--arch" in arguments else None
        started = time.monotonic()
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            checks.append({"script": script, "architecture": arch, "status": "timeout",
                           "seconds": round(time.monotonic() - started, 2)})
            raise
        checks.append({"script": script, "architecture": arch,
                       "status": "passed" if completed.returncode == 0 else "failed",
                       "exit_code": completed.returncode,
                       "seconds": round(time.monotonic() - started, 2)})
        if completed.returncode:
            raise RuntimeError(f"{script} exited {completed.returncode}: "
                               f"{completed.stderr[-2000:]} {completed.stdout[-1000:]}")
        return completed.stdout

    with tempfile.TemporaryDirectory(prefix="lens-corpus-") as directory:
        for arch in ("arm64", "x86_64"):
            started = time.monotonic()
            try:
                measurements = Path(directory) / f"{arch}.json"
                report = json.loads(run("measure.py", "--lens", lens, "--cc", args.cc, "--arch", arch))
                qualified = json.loads(run("compare_types_ida.py", "--lens", lens, "--cc", args.cc,
                                           "--arch", arch, "--lens-only"))
                stripped = json.loads(run("compare_types_ida.py", "--lens", lens, "--cc", args.cc,
                                          "--arch", arch, "--lens-only", "--stripped"))
                discovery = json.loads(run("compare_ida.py", "--lens", lens, "--cc", args.cc,
                                           "--arch", arch, "--lens-only"))
                precision = json.loads(run("discovery_precision.py", "--lens", lens, "--cc", args.cc,
                                           "--arch", arch, "--check"))
                measurements.write_text(json.dumps(report))
                if report["structural_checks_passed"] != report["structural_checks_total"]:
                    failures.append(f"{arch}: structural checks failed")
                type_mismatches = [
                    {"function": row["function"], "optimization": row["optimization"], "check": check}
                    for row in report["results"]
                    for check, passed in row["type_checks"].items() if not passed
                ]
                if args.strict_types and type_mismatches:
                    failures.append(f"{arch}: {len(type_mismatches)} source type mismatches")
                run("behavior.py", "--measurements", measurements, "--cc", args.cc, "--strict")
                run("memory.py", "--measurements", measurements, "--cc", args.cc, "--strict")
                run("callback.py", "--measurements", measurements, "--cc", args.cc)
                for script in ("callback_width.py", "debug_types.py", "narrow.py", "bits.py", "switches.py", "arithmetic.py"):
                    run(script, "--lens", lens, "--cc", args.cc, "--arch", arch)
                results.append({
                    "architecture": arch,
                    "structural_checks": [report["structural_checks_passed"], report["structural_checks_total"]],
                    "source_type_checks": [report["type_checks_passed"], report["type_checks_total"]],
                    "source_type_mismatches": type_mismatches,
                    "qualified_signature_baseline": [
                        {"optimization": row["optimization"], **row["summary"]["qualified_lens"]}
                        for row in qualified["results"]
                    ],
                    "stripped_signature_baseline": [
                        {"optimization": row["optimization"], **row["summary"]["qualified_lens"]}
                        for row in stripped["results"]
                    ],
                    "stripped_discovery_baseline": [
                        {"optimization": row["optimization"], **row["lens"]}
                        for row in discovery["results"]
                    ],
                    "discovery_precision": precision["results"],
                    "behavior": "passed",
                    "seconds": round(time.monotonic() - started, 2),
                })
            except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
                failures.append(f"{arch}: {error}")
        try:
            run("rust_variants.py", "--lens", lens)
            run("packed_records.py", "--lens", lens, "--cc", args.cc)
            run("float_records.py", "--lens", lens, "--cc", args.cc)
            run("pointer_records.py", "--lens", lens, "--cc", args.cc)
            run("cross_block_records.py", "--lens", lens, "--cc", args.cc)
            run("nested_records.py", "--lens", lens, "--cc", args.cc)
            run("indexed_records.py", "--lens", lens, "--cc", args.cc)
            run("callback_canary.py", "--lens", lens, "--cc", args.cc)
            run("bitfield_behavior.py", "--lens", lens, "--cc", args.cc)
            run("union_behavior.py", "--lens", lens, "--cc", args.cc)
            run("printf_variadic.py", "--lens", lens, "--cc", args.cc)
            run("scanf_variadic.py", "--lens", lens, "--cc", args.cc)
            run("wide_formats.py", "--lens", lens, "--cc", args.cc)
            run("darwin_variadic.py", "--lens", lens, "--cc", args.cc)
            run("linux_a64_variadic.py", "--lens", lens, "--cc", args.cc)
            run("arm32_variadic.py", "--lens", lens, "--cc", args.cc)
            run("bit_count_flags.py", "--lens", lens, "--cc", args.cc)
            run("x87.py", "--lens", lens, "--cc", args.cc)
            run("x86_shift_flags.py", "--lens", lens, "--cc", args.cc)
            run("x86_frame_bias.py", "--lens", lens, "--cc", args.cc)
            run("loop_exits.py", "--lens", lens, "--cc", args.cc)
            run("nested_loops.py", "--lens", lens, "--cc", args.cc)
            run("wide_multiply.py", "--lens", lens, "--cc", args.cc)
            run("modular_ranges.py", "--lens", lens, "--cc", args.cc)
            run("sysv_records.py", "--lens", lens, "--cc", args.cc)
            run("sysv_sret.py", "--lens", lens, "--cc", args.cc)
            run("sysv_sret_calls.py", "--lens", lens, "--cc", args.cc)
            run("win64_records.py", "--lens", lens, "--cc", args.cc)
            run("win64_calls.py", "--lens", lens, "--cc", args.cc)
            run("boolean_control.py", "--lens", lens, "--cc", args.cc)
            run("remainder_loop.py", "--lens", lens, "--cc", args.cc)
            run("search_loops.py", "--lens", lens, "--cc", args.cc)
            run("debug_stack_arrays.py", "--lens", lens, "--cc", args.cc)
            run("debug_multidimensional_stack_arrays.py", "--lens", lens, "--cc", args.cc)
            run("pointer_array_indices.py", "--lens", lens, "--cc", args.cc)
            run("inferred_stack_arrays.py", "--lens", lens, "--cc", args.cc)
            run("x86_double_shift.py", "--lens", lens, "--cc", args.cc)
            run("x86_cpuid.py", "--lens", lens, "--cc", args.cc)
            run("x86_timestamp.py", "--lens", lens, "--cc", args.cc)
            run("x86_bmi_flags.py", "--lens", lens, "--cc", args.cc)
            run("x86_extract_flags.py", "--lens", lens, "--cc", args.cc)
            run("x86_bit_permutations.py", "--lens", lens, "--cc", args.cc)
            run("byte_swap.py", "--lens", lens, "--cc", args.cc)
            run("string_moves.py", "--lens", lens, "--cc", args.cc)
            run("cross_flags.py", "--lens", lens, "--cc", args.cc)
            run("float_pointees.py", "--lens", lens, "--cc", args.cc)
            run("indirect_pointees.py", "--lens", lens, "--cc", args.cc)
            run("simd_flags.py", "--lens", lens, "--cc", args.cc)
            run("scalar_minmax.py", "--lens", lens, "--cc", args.cc)
            run("scalar_sqrt.py", "--lens", lens, "--cc", args.cc)
            run("x86_scalar_fma.py", "--lens", lens, "--cc", args.cc)
            run("lookup.py", "--lens", lens, "--cc", args.cc)
            run("arm_index_extensions.py", "--lens", lens, "--cc", args.cc)
            run("arm_operand_modifiers.py", "--lens", lens, "--cc", args.cc)
            run("arm_logical_flags.py", "--lens", lens, "--cc", args.cc)
            run("pointer_aliases.py", "--lens", lens, "--cc", args.cc)
            run("arm32_bitfields.py", "--lens", lens, "--cc", args.cc)
            run("arm32_logical_flags.py", "--lens", lens, "--cc", args.cc)
            run("thumb_immediates.py", "--lens", lens, "--cc", args.cc)
            run("thumb_it.py", "--lens", lens, "--cc", args.cc)
            run("float_self.py", "--lens", lens, "--cc", args.cc)
            run("readonly.py", "--lens", lens, "--cc", args.cc)
            run("signedness.py", "--lens", lens, "--cc", args.cc)
            run("signed_branches.py", "--lens", lens, "--cc", args.cc)
            run("forwarded_pointers.py", "--lens", lens, "--cc", args.cc)
            run("callee_forwarding.py", "--lens", lens, "--cc", args.cc)
            run("indexed_types.py", "--lens", lens, "--cc", args.cc)
            run("arm_exclusive.py", "--lens", lens, "--cc", args.cc)
            run("arm_casp.py", "--lens", lens, "--cc", args.cc)
            run("arm_lse.py", "--lens", lens, "--cc", args.cc)
            run("arm_atomic_load_store.py", "--lens", lens, "--cc", args.cc)
            run("arm_division.py", "--lens", lens, "--cc", args.cc)
            run("arm_add_flags.py", "--lens", lens, "--cc", args.cc)
            run("arm_carry.py", "--lens", lens, "--cc", args.cc)
            run("x86_adx.py", "--lens", lens, "--cc", args.cc)
            run("arm_vector_types.py", "--lens", lens, "--cc", args.cc)
            run("literal_addresses.py", "--lens", lens, "--cc", args.cc)
            run("arm_widening.py", "--lens", lens, "--cc", args.cc)
            run("arm_multiply_accumulate.py", "--lens", lens, "--cc", args.cc)
            run("arm_widen_scalar.py", "--lens", lens, "--cc", args.cc)
            run("arm_rotate.py", "--lens", lens, "--cc", args.cc)
            run("arm_fma.py", "--lens", lens, "--cc", args.cc)
            run("arm_branch_float.py", "--lens", lens, "--cc", args.cc)
            run("arm_switch_guards.py", "--lens", lens, "--cc", args.cc)
            run("member_pointers.py", "--lens", lens, "--cc", args.cc)
            run("x86_multiply.py", "--lens", lens, "--cc", args.cc)
            run("x86_imul.py", "--lens", lens, "--cc", args.cc)
            run("x86_mulx.py", "--lens", lens, "--cc", args.cc)
            for script in ("arm_high_multiply.py", "riscv_high_multiply.py", "ppc_high_multiply.py"):
                run(script, "--lens", lens, "--cc", args.cc)
            run("signed_records.py", "--lens", lens, "--cc", args.cc)
            run("carry_chain.py", "--lens", lens, "--cc", args.cc)
            run("rotate_carry.py", "--lens", lens, "--cc", args.cc)
            run("partial_registers.py", "--lens", lens, "--cc", args.cc)
            run("conditional_moves.py", "--lens", lens, "--cc", args.cc)
            run("x86_integer_vectors.py", "--lens", lens, "--cc", args.cc)
            run("zero_extension.py", "--lens", lens, "--cc", args.cc)
            run("riscv_upper.py", "--lens", lens, "--cc", args.cc)
            run("riscv_division.py", "--lens", lens, "--cc", args.cc)
            run("riscv_words.py", "--lens", lens, "--cc", args.cc)
            run("riscv_bit_counts.py", "--lens", lens, "--cc", args.cc)
            run("riscv_single_bit.py", "--lens", lens, "--cc", args.cc)
            run("riscv_scaled_add.py", "--lens", lens, "--cc", args.cc)
            for script in ("bit_test.py", "rotate_memory.py", "float_convert.py", "sysv_float.py",
                           "declaration_types.py", "forwarded.py", "arm_forwarded.py", "member_types.py", "debug_locals.py", "debug_atomic.py", "debug_tailcalls.py"):
                run(script, "--lens", lens, "--cc", args.cc)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            failures.append(str(error))
    summary = {"scope": "source-known fixtures and sampled behavior; no IDA parity score",
               "results": results, "checks": checks, "failures": failures}
    output = json.dumps(summary, indent=2)
    print(output)
    if args.report:
        args.report.write_text(output + "\n")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
