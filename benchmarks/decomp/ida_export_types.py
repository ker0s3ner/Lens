"""Run inside IDA with IDAPython and Hex-Rays installed."""
import json
import os
import traceback

import ida_auto
import ida_funcs
import ida_hexrays
import ida_name
import ida_pro
import ida_typeinf
import idautils


def main():
    output = os.environ["LENS_IDA_TYPE_EXPORT"]
    ida_auto.auto_wait()
    available = ida_hexrays.init_hexrays_plugin()
    targets = {}
    if os.environ.get("LENS_IDA_TYPE_TARGETS"):
        with open(os.environ["LENS_IDA_TYPE_TARGETS"], encoding="utf-8") as file:
            targets = {int(address): name for address, name in json.load(file).items()}
    rows = []
    for address in idautils.Functions():
        name = targets.get(address) if targets else ida_name.get_name(address).lstrip("_")
        if name is None:
            continue
        if not name.startswith("lens_corpus_"):
            continue
        row = {"address": address, "name": name, "return": None, "parameters": None}
        if available:
            try:
                function = ida_hexrays.decompile(address)
                tif = ida_typeinf.tinfo_t()
                details = ida_typeinf.func_type_data_t()
                if function and function.get_func_type(tif) and tif.get_func_details(details):
                    row["return"] = str(details.rettype)
                    row["parameters"] = [str(arg.type) for arg in details]
            except Exception:
                row["error"] = traceback.format_exc()
        rows.append(row)
    with open(output, "w", encoding="utf-8") as file:
        json.dump({"hexrays_available": bool(available), "functions": rows}, file)


try:
    main()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
else:
    ida_pro.qexit(0)
