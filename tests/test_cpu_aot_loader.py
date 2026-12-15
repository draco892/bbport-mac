"""ARM64 startup limits and AVX selection using small synthetic eboot functions."""
from importlib.util import find_spec
import sys
import unittest
from unittest.mock import patch

from paths import ROOT

sys.path.insert(0, str(ROOT / 'recompiler'))


@unittest.skipUnless(find_spec('capstone') and find_spec('unicorn'), 'requires the CPU audit environment')
class AotLoaderTests(unittest.TestCase):
    def test_instruction_limit_is_independent_of_timeout(self):
        from run_aot_loader import startup_timeout

        self.assertEqual(startup_timeout({}), 175)
        for value in ('1', '500000000', '5000000000', str((1 << 64) - 1)):
            with self.subTest(value=value):
                self.assertEqual(startup_timeout({'BB_AOT_BOOT_SECONDS': '180',
                                                  'BB_AOT_BOOT_INSTRUCTIONS': value}), 205)

    def test_invalid_startup_limits(self):
        from run_aot_loader import startup_timeout

        for name, overflow in (('BB_AOT_BOOT_SECONDS', '601'), ('BB_AOT_BOOT_INSTRUCTIONS', str(1 << 64))):
            for value in ('', '0', '-1', '+1', '1.5', '12ms', ' 5', '1_000', overflow):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, name):
                    startup_timeout({name: value})

    def fragments(self, *functions):
        import run_aot_loader as loader

        image = b''.join(functions)
        ranges, offset = [], 0
        for code in functions:
            ranges.append((0x1000 + offset, len(code), offset))
            offset += len(code)
        with patch.object(loader, 'module', return_value={'elf': image, 'ph': []}), \
             patch.object(loader, 'function_ranges', return_value=(ranges,)):
            sites, _ = loader.avx_fragments(ROOT, [])
        return {at: loader.decode_avx(raw, 0) for at, raw in sites.items() if at < loader.AVX_PROBE}

    def test_rip_inserts_and_ymm_stores_in_multiple_functions(self):
        # Two constants in one function, then a different YMM register in another.
        pair = bytes.fromhex('c4 e3 7d 18 05 30 00 00 00 01 c5 fc 29 44 24 20')
        other = bytes.fromhex('c4 e3 75 18 0d e0 ff ff ff 01 c5 fc 29 4c 24 40')
        sites = self.fragments(pair + pair + b'\xc3', other + b'\xc3')
        self.assertEqual(len(sites), 6)
        for at, reg, displacement in ((0x1000, 0, 48), (0x1010, 0, 48), (0x1021, 1, -32)):
            insert = sites[at]
            self.assertEqual((insert.op, insert.reg, insert.amount), ('avx_insert_half', reg, 1))
            self.assertTrue(insert.memory.rip_relative)
            self.assertEqual((insert.memory.displacement, insert.vector_bytes), (displacement, 16))
            store = sites[at + len(insert.raw)]
            self.assertEqual((store.op, store.reg, store.vector_bytes), ('avx_store', reg, 32))

    def test_immediate_bytes_do_not_select_unrelated_stores(self):
        # The candidate prefix is inside MOVABS's immediate, off an instruction boundary.
        code = bytes.fromhex('48 b8 c4 e3 7d 18 05 00 00 00 c5 fc 29 44 24 20 c3')
        self.assertEqual(self.fragments(code), {})
