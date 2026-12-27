"""Exercise the shared calendar service without a linked game image."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

from paths import ROOT


@unittest.skipUnless(platform.system() in ('Darwin', 'Linux') and shutil.which('clang'),
                     'requires clang on macOS or Linux')
class RtcTests(unittest.TestCase):
    def test_calendar_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'test_rtc'
            subprocess.run(['clang', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-Wno-ignored-attributes', '-DBB_LOW_HEAP_IMPL', '-I', 'src',
                            'src/runtime_rtc.c', 'src/runtime_imports.c', 'tests/test_rtc.c', '-o', binary],
                           cwd=ROOT, check=True, timeout=30)
            result = subprocess.run([binary], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
