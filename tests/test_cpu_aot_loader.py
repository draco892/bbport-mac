"""ARM64 differential audit, startup limits and AVX selection with synthetic functions."""
from importlib.util import find_spec
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from paths import ROOT

sys.path.insert(0, str(ROOT / 'recompiler'))


@unittest.skipUnless(find_spec('capstone'), 'requires Capstone')
class CpuAuditTests(unittest.TestCase):
    def test_interpreter_checks_all_leaves_and_llvm_only_the_lifted_subset(self):
        import audit_real_cpu as audit

        leaves = {
            'first': dict(tier='llvm', code=bytes.fromhex('4889d8c3')),
            'lea': dict(tier='untranslated', code=bytes.fromhex('488d040ac3')),
            'second': dict(tier='llvm', code=bytes.fromhex('4889c1c3')),
        }
        # Two inputs with interleaved tiers. Corrupt different engine/leaf/input combinations.
        def result(*values):
            output = b''.join(bytes([value]) * audit.STATE.size for value in values)
            return subprocess.CompletedProcess([], 0, stdout=output)

        results = [None, result(0, 1, 2, 3, 4, 5), None, result(0, 9, 2, 3, 4, 5),
                   None, result(0, 2, 8, 5)]
        with tempfile.TemporaryDirectory() as out, patch.object(audit.subprocess, 'run', side_effect=results):
            report = audit.compare_leaves(leaves, out, 2)
        self.assertEqual(list(report['leaves']), ['first', 'lea', 'second'])
        self.assertEqual(report['matches'], {'llvm_arm64': 3, 'interpreter_llvm': 4,
                                             'interpreter_untranslated': 1})
        self.assertEqual(report['mismatches'], [
            {'engine': 'interpreter_arm64', 'leaf': 'lea', 'input': 0},
            {'engine': 'llvm_arm64', 'leaf': 'first', 'input': 1},
        ])
        self.assertNotIn('code', report['leaves']['first'])

    def test_no_liftable_leaves_cannot_pass(self):
        from audit_real_cpu import compare_leaves

        with self.assertRaisesRegex(ValueError, 'no LLVM-compatible leaves'):
            compare_leaves({'only': dict(tier='untranslated', code=b'')}, ROOT, 2)

    def test_native_leaf_harness_replays_interleaved_tiers(self):
        import platform
        from pathlib import Path
        import audit_real_cpu as audit
        from cpu_state import STATUS_INDEX

        if platform.system() != 'Darwin' or platform.machine() != 'arm64':
            self.skipTest('requires ARM64 macOS')
        leaves = {
            'mov': dict(tier='llvm', code=bytes.fromhex('4889d8c3')),          # rax = rbx
            'lea': dict(tier='untranslated', code=bytes.fromhex('488d040ac3')),  # rax = rdx + rcx
        }
        inputs, expected = [], []
        for i in range(2):
            registers = [i, 1, 2 + i, 9 + i] + [0] * 12
            record = audit.make_state(i, registers, audit.FLAGS)
            inputs.append(record)
            state = list(audit.STATE.unpack(record))
            state[STATUS_INDEX] = 0
            for value in (9 + i, 3 + i):
                state[0] = value
                expected.append(audit.STATE.pack(*state))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / 'cpu_state_layout.h').write_text(audit.c_layout_checks())
            audit.build_interpreter(directory, leaves)
            result = subprocess.run([directory / 'interpreter'], input=b''.join(inputs),
                                    capture_output=True, check=True, timeout=30)
        self.assertEqual(result.stdout, b''.join(expected))


@unittest.skipUnless(find_spec('capstone'), 'requires Capstone')
class AotLoaderTests(unittest.TestCase):
    def test_strcmp_requires_verified_executable_body(self):
        import run_aot_loader as loader

        body = bytes(range(loader.LIBC_STRCMP_SIZE))
        segment = dict(type=1, vaddr=loader.LIBC_STRCMP_BODY, offset=4, filesz=len(body), flags=5)
        parsed = dict(elf=b'head' + body + b'tail', ph=[segment])
        self.assertIsNone(loader.libc_strcmp_body(parsed))
        with patch.object(loader, 'LIBC_STRCMP_SHA', loader.digest(body)):
            self.assertEqual(loader.libc_strcmp_body(parsed), body)
            self.assertIsNone(loader.libc_strcmp_body(dict(parsed, elf=b'head!' + body)))
            self.assertIsNone(loader.libc_strcmp_body(dict(parsed, ph=[dict(segment, flags=4)])))
            self.assertIsNone(loader.libc_strcmp_body(dict(parsed, ph=[dict(segment, filesz=len(body)-1)])))

    def test_graphics_probe_needs_submission_and_videoout_confirmation(self):
        from run_aot_loader import gpu_flip_observed

        request = 'ARM64 GPU: first graphics flip requested for buffer 0\n'
        summary = 'ARM64 GPU: {} graphics submissions, 1 submit-done calls, {} completed VideoOut flips\n'
        self.assertFalse(gpu_flip_observed(request + 'Window: closed (quit): the game ends\n'))
        self.assertFalse(gpu_flip_observed(request + summary.format(3, 0)))
        self.assertFalse(gpu_flip_observed(summary.format(0, 1)))
        self.assertTrue(gpu_flip_observed(request + summary.format(3, 1)))
        self.assertTrue(gpu_flip_observed(summary.format(104, 20)))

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
            sites = loader.avx_fragments(ROOT, [])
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

    def test_comparisons_selected_at_function_boundaries(self):
        import run_aot_loader as loader

        # A scalar compare aliases the right source. Select the second
        # compare in the same range, but ignore the adjacent function.
        compare = bytes.fromhex('c5 e2 c2 e4 06')
        other = bytes.fromhex('c5 f2 c2 d0 01')
        with patch.object(loader, 'EBOOT_AVX_PREDICATE_SITE', 0x1000):
            sites = self.fragments(compare + other + b'\xc3', other + b'\xc3')
        self.assertEqual(set(sites), {0x1000, 0x1005})
        self.assertEqual([s.amount for s in sites.values()], [6, 1])
        self.assertTrue(all(s.op == 'avx_predicate' and s.scalar for s in sites.values()))
