"""Ground truth and symbol removal for the source-known discovery fixture."""
import re
import shutil
import subprocess


def fixture_symbols(binary, expected_count):
    output = subprocess.check_output(["nm", "-n", str(binary)], text=True)
    symbols = {}
    for line in output.splitlines():
        match = re.match(r"^([0-9a-fA-F]+)\s+[tT]\s+_?(lens_corpus_\w+)$", line)
        if match:
            symbols[int(match.group(1), 16)] = match.group(2)
    if len(symbols) != expected_count:
        raise RuntimeError(f"Expected {expected_count} fixture symbols, found {len(symbols)}")
    return symbols


def strip_fixture(binary, stripped):
    """Keep the original symbol map as ground truth and analyze a stripped copy."""
    shutil.copy2(binary, stripped)
    subprocess.run(["strip", "-x", str(stripped)], check=True)
    symbols = subprocess.run(["nm", "-n", str(stripped)], capture_output=True, text=True)
    if "lens_corpus_" in symbols.stdout:
        raise RuntimeError("Fixture symbols remain after stripping")
