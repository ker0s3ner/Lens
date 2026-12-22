"""Check named and ordinal PE export forwarding without a Windows runtime."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker or shutil.which("lld-link")
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/gcc-ld/lld-link")
    with tempfile.TemporaryDirectory(prefix="lens-pe-forwarders-") as tmp:
        root = Path(tmp)
        source, obj, dll = root / "probe.c", root / "probe.obj", root / "probe.dll"
        source.write_text("int local(int value) { return value + 1; }\n")
        for arch in ("x86_64", "aarch64"):
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([linker, "/dll", "/noentry", f"/out:{dll}", "/export:local",
                            "/export:Alias=OTHER.Real", "/export:ByOrdinal=OTHER.#12",
                            "/export:Hidden=local,@17,NONAME", "/export:HiddenForward=OTHER.Real,@19,NONAME", str(obj)], check=True)
            report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(dll), "--json"], text=True))
            exports = {row["name"]: row for row in report["export_records"]}
            assert exports["Alias"]["forwarder"] == "OTHER.Real", exports
            assert exports["ByOrdinal"]["forwarder"] == "OTHER.#12", exports
            assert exports["local"]["forwarder"] is None, exports
            assert exports["ordinal_17"]["ordinal"] == 17 and exports["ordinal_17"]["forwarder"] is None, exports
            assert exports["ordinal_19"]["ordinal"] == 19 and exports["ordinal_19"]["forwarder"] == "OTHER.Real", exports
            assert "ordinal_18" not in exports, exports
            entries = {row["start"] for row in report["function_records"]}
            assert exports["local"]["address"] in entries, entries
            assert all(exports[name]["address"] not in entries for name in ("Alias", "ByOrdinal", "ordinal_19")), entries
    print("PE forwarded exports passed on x86-64 and ARM64")


if __name__ == "__main__":
    main()
