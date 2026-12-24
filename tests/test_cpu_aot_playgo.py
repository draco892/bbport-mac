"""Check PlayGo's offline package handling with a synthetic file provider."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

from paths import ROOT


@unittest.skipUnless(platform.system() in ('Darwin', 'Linux') and shutil.which('clang'),
                     'requires clang on macOS or Linux')
class PlayGoTests(unittest.TestCase):
    def test_local_chunks_and_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'test_playgo'
            subprocess.run(['clang', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-Wno-ignored-attributes', '-DBB_LOW_HEAP_IMPL', '-I', 'src',
                            'src/runtime_playgo.c', 'tests/test_playgo.c', '-o', binary],
                           cwd=ROOT, check=True, timeout=30)
            result = subprocess.run([binary], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
