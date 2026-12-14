import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import split_pe  # noqa: E402


class TestMhoSplitPe(unittest.TestCase):
    def test_config_and_symbols_valid(self) -> None:
        cfg = json.loads((ROOT / "config/mho_final/config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["pe_size"], 35210504)
        self.assertEqual(len(cfg["pe_sha256"]), 64)
        self.assertEqual(len(cfg["units"]), 4)
        syms = split_pe.parse_symbols(ROOT / "config/mho_final/symbols.txt")
        self.assertEqual(len(syms), 4)

    def test_x86_coff_obj_emitter(self) -> None:
        fake_text = b"\x55\x8b\xec\x5d\xc3"
        syms = [{"name": "fn_10011250", "section": ".text", "vaddr": 0x10011250, "type": "function", "size": 5}]
        obj = split_pe.build_x86_coff_obj(fake_text, 0x10011250, syms)
        mach, nsec = struct.unpack_from("<HH", obj, 0)
        self.assertEqual((mach, nsec), (0x014C, 1))
        self.assertIn(b"_fn_10011250\x00", obj)


if __name__ == "__main__":
    unittest.main()
