"""Verify offline user, system and network services without loading game data."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

from paths import ROOT


@unittest.skipUnless(platform.system() in ('Darwin', 'Linux') and shutil.which('clang'),
                     'requires clang on macOS or Linux')
class StartupServicesTests(unittest.TestCase):
    def test_user_system_and_network_services(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'test_startup_services'
            subprocess.run(['clang', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-Wno-ignored-attributes', '-DBB_LOW_HEAP_IMPL', '-I', 'src', '-pthread',
                            'src/runtime_startup_services.c', 'tests/test_startup_services.c', '-o', binary],
                           cwd=ROOT, check=True, timeout=30)
            result = subprocess.run([binary], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
