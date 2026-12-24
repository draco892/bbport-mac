"""Verify that the ARM64 GPU fault bridge retries tracked writes and chains other faults."""
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

from paths import ROOT


@unittest.skipUnless(platform.system() == 'Darwin' and platform.machine() == 'arm64',
                     'requires ARM64 macOS')
class AotGpuFaultTests(unittest.TestCase):
    def test_protected_writes_and_handler_restoration(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'test_aot_gpu_fault'
            subprocess.run(['clang', '-arch', 'arm64', '-std=gnu11', '-O2', '-Wall', '-Wextra',
                            '-Werror', '-I', '.', '-I', 'src', 'src/aot_gpu_fault.c',
                            'tests/test_aot_gpu_fault.c', '-o', binary],
                           cwd=ROOT, check=True, timeout=30)
            result = subprocess.run([binary], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
