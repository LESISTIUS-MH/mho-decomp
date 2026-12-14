#!/usr/bin/env python3
"""Split a 32-bit x86 Windows PE (.dll/.exe) into COFF .obj target units and generate objdiff.json.

Pure-Python x86 COFF (IMAGE_FILE_MACHINE_I386 = 0x014C) emitter — zero external toolchain required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_ALIGN_16BYTES = 0x00500000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000

IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_DTYPE_FUNCTION = 0x20


def _hex(val: str | int) -> int:
    return int(val, 16) if isinstance(val, str) else int(val)


def parse_symbols(sym_path: Path) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    if not sym_path.is_file():
        return syms
    pat = re.compile(
        r"^\s*([A-Za-z0-9_:$@?]+)\s*=\s*(\.[a-z]+):(0x[0-9A-Fa-f]+)\s*;\s*(?://\s*(.*))?$"
    )
    for raw in sym_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = pat.match(line)
        if not m:
            continue
        name, sec, addr_s, meta = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        sym_type = "function" if "type:function" in meta else "object"
        sz_m = re.search(r"size:(0x[0-9A-Fa-f]+|\d+)", meta)
        size = int(sz_m.group(1), 0) if sz_m else 0
        syms.append({"name": name, "section": sec, "vaddr": int(addr_s, 16), "type": sym_type, "size": size})
    return syms


def inspect_pe(pe_bytes: bytes) -> dict[str, Any]:
    if pe_bytes[:2] != b"MZ":
        raise SystemExit("ERROR: Not a valid MZ/PE executable.")
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_bytes[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise SystemExit("ERROR: Missing PE signature.")
    mach, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", pe_bytes, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    lmaj, lmin = pe_bytes[opt_off + 2], pe_bytes[opt_off + 3]
    img_base = (
        struct.unpack_from("<I", pe_bytes, opt_off + 28)[0]
        if opt_magic == 0x10B
        else struct.unpack_from("<Q", pe_bytes, opt_off + 24)[0]
    )
    sec_off = opt_off + opt_sz
    sections: dict[str, dict[str, str]] = {}
    for i in range(nsec):
        s = pe_bytes[sec_off + i * 40 : sec_off + (i + 1) * 40]
        sname = s[:8].rstrip(b"\x00").decode("ascii", "ignore")
        vsz, va, rsz, roff = struct.unpack_from("<IIII", s, 8)
        sections[sname] = {
            "vaddr": f"0x{img_base + va:08X}",
            "file_offset": f"0x{roff:08X}",
            "size": f"0x{rsz:08X}",
        }
    return {
        "sha256": hashlib.sha256(pe_bytes).hexdigest(),
        "size": len(pe_bytes),
        "machine": f"0x{mach:04X}",
        "linker": f"{lmaj}.{lmin}",
        "image_base": f"0x{img_base:08X}",
        "sections": sections,
    }


def build_x86_coff_obj(text_bytes: bytes, unit_vaddr: int, unit_syms: list[dict[str, Any]]) -> bytes:
    """Build a minimal valid x86 COFF relocatable object (.obj) for objdiff."""
    strtab = bytearray(4)  # First 4 bytes hold total string table length

    def encode_name(name: str) -> bytes:
        raw = name.encode("ascii")
        if len(raw) <= 8:
            return raw.ljust(8, b"\x00")
        off = len(strtab)
        strtab.extend(raw + b"\x00")
        return struct.pack("<II", 0, off)

    sym_records: list[bytes] = []
    if not unit_syms:
        sym_records.append(
            encode_name(f"_fn_{unit_vaddr:08X}")
            + struct.pack("<IhHBB", 0, 1, IMAGE_SYM_DTYPE_FUNCTION, IMAGE_SYM_CLASS_EXTERNAL, 0)
        )
    else:
        for s in sorted(unit_syms, key=lambda x: x["vaddr"]):
            rel_off = s["vaddr"] - unit_vaddr
            sym_name = s["name"] if s["name"].startswith("_") else f"_{s['name']}"
            dtype = IMAGE_SYM_DTYPE_FUNCTION if s["type"] == "function" else 0
            sym_records.append(
                encode_name(sym_name)
                + struct.pack("<IhHBB", rel_off, 1, dtype, IMAGE_SYM_CLASS_EXTERNAL, 0)
            )

    struct.pack_into("<I", strtab, 0, len(strtab))

    coff_hdr_size = 20
    sec_hdr_size = 40
    off_text = coff_hdr_size + sec_hdr_size
    off_symtab = off_text + len(text_bytes)

    coff_hdr = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_I386,
        1,               # NumberOfSections
        0,               # TimeDateStamp
        off_symtab,      # PointerToSymbolTable
        len(sym_records),  # NumberOfSymbols
        0,               # SizeOfOptionalHeader
        0,               # Characteristics
    )
    sec_flags = IMAGE_SCN_CNT_CODE | IMAGE_SCN_ALIGN_16BYTES | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0,                # VirtualSize (0 for COFF .obj)
        0,                # VirtualAddress
        len(text_bytes),  # SizeOfRawData
        off_text,         # PointerToRawData
        0,                # PointerToRelocations
        0,                # PointerToLinenumbers
        0,                # NumberOfRelocations
        0,                # NumberOfLinenumbers
        sec_flags,
    )
    return coff_hdr + sec_hdr + text_bytes + b"".join(sym_records) + bytes(strtab)


def main() -> int:
    ap = argparse.ArgumentParser(description="Split x86 PE (.dll/.exe) into COFF .obj targets and objdiff.json")
    ap.add_argument("--config", type=Path, default=Path("config/mho_final/config.json"))
    ap.add_argument("--symbols", type=Path, default=Path("config/mho_final/symbols.txt"))
    ap.add_argument("--pe", type=Path, default=Path("orig/mho_final/CryGame.dll"))
    ap.add_argument("--discover", action="store_true", help="Print verified PE metadata and exit")
    ap.add_argument("--out-dir", type=Path, default=Path("build/mho_final"))
    ap.add_argument("--objdiff-out", type=Path, default=Path("objdiff.json"))
    args = ap.parse_args()

    if not args.pe.is_file():
        raise SystemExit(f"ERROR: Missing PE binary at {args.pe}. Supply your own local DLL/EXE.")
    pe_bytes = args.pe.read_bytes()
    if args.discover:
        print(json.dumps(inspect_pe(pe_bytes), indent=2))
        return 0

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    expected_sha = cfg.get("pe_sha256")
    if expected_sha:
        actual_sha = hashlib.sha256(pe_bytes).hexdigest()
        if actual_sha != expected_sha.lower():
            raise SystemExit(f"ERROR: PE SHA-256 mismatch!\n  expected: {expected_sha}\n  actual:   {actual_sha}")

    text_sec = cfg["sections"][".text"]
    text_vaddr = _hex(text_sec["vaddr"])
    text_foff = _hex(text_sec["file_offset"])
    syms = parse_symbols(args.symbols)

    target_root = args.out_dir / "target"
    src_obj_root = args.out_dir / "src"
    target_root.mkdir(parents=True, exist_ok=True)
    src_obj_root.mkdir(parents=True, exist_ok=True)

    objdiff_units: list[dict[str, Any]] = []
    for unit in cfg["units"]:
        name = unit["name"]
        u_start = _hex(unit["text_start"])
        u_end = _hex(unit["text_end"])
        slice_bytes = pe_bytes[text_foff + (u_start - text_vaddr) : text_foff + (u_end - text_vaddr)]
        unit_syms = [s for s in syms if s["section"] == ".text" and u_start <= s["vaddr"] < u_end]
        obj_bytes = build_x86_coff_obj(slice_bytes, u_start, unit_syms)

        target_obj = target_root / f"{name}.obj"
        target_obj.parent.mkdir(parents=True, exist_ok=True)
        target_obj.write_bytes(obj_bytes)

        base_obj = src_obj_root / f"{name}.obj"
        entry: dict[str, Any] = {
            "name": name,
            "target_path": target_obj.as_posix(),
            "metadata": {"progress_categories": [unit.get("category", "game")], "source_path": unit.get("src")},
        }
        if base_obj.is_file():
            entry["base_path"] = base_obj.as_posix()
        objdiff_units.append(entry)
        print(f"  [OK] {name:20s} | 0x{u_start:08X}..0x{u_end:08X} ({len(slice_bytes):4d} B) | syms={len(unit_syms)} -> {target_obj.as_posix()}")

    objdiff_doc = {
        "$schema": "https://raw.githubusercontent.com/encounter/objdiff/main/config.schema.json",
        "min_version": "2.0.0",
        "build_target": False,
        "build_base": False,
        "progress_categories": cfg.get("progress_categories", []),
        "units": objdiff_units,
    }
    args.objdiff_out.write_text(json.dumps(objdiff_doc, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {args.objdiff_out.as_posix()} ({len(objdiff_units)} units).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
