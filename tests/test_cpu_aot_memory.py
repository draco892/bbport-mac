"""Check AOT memory placement without launching the GPU or loading a game."""
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

from paths import ROOT


@unittest.skipUnless(platform.system() == 'Darwin' and platform.machine() == 'arm64',
                     'requires ARM64 macOS')
class AotMemoryTests(unittest.TestCase):
    def test_guest_arena_avoids_host_and_remote_gpu(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'test_aot_memory'
            subprocess.run(['clang', '-arch', 'arm64', '-std=gnu11', '-O2', '-Wall', '-Wextra',
                            '-Werror', '-Wno-ignored-attributes', '-DBB_LOW_HEAP_IMPL', '-I', 'src',
                            'src/runtime_memory.c', 'src/runtime_imports.c', 'src/aot_memory.c',
                            'tests/test_aot_memory.c', '-o', binary], cwd=ROOT, check=True, timeout=30)
            result = subprocess.run([binary], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
