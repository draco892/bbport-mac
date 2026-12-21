"""Run native CPU regression checks without game assets on Apple Silicon."""
from importlib.util import find_spec
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

from paths import ROOT

sys.path.insert(0, str(ROOT / 'recompiler'))


@unittest.skipUnless(platform.system() == 'Darwin' and platform.machine() == 'arm64' and
                     find_spec('capstone'), 'requires ARM64 macOS and Capstone')
class AotStepTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import capstone
        from run_simd import VENDOR, softfloat_inputs

        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.out = Path(folder.name)
        package = Path(capstone.__file__).resolve().parent
        lib = package / 'lib/libcapstone.dylib'
        # Capstone's wheel ships an unversioned file with a versioned install name.
        (cls.out / f'libcapstone.{capstone.cs_version()[0]}.dylib').symlink_to(lib)
        flags = ['clang', '-arch', 'arm64', '-std=gnu11', '-O2']
        fp = softfloat_inputs(json.loads((VENDOR / 'manifest.json').read_text()))
        subprocess.run([*flags, '-c', *fp], cwd=cls.out, check=True, timeout=60)
        cls.cc = [*flags, '-Wall', '-Wextra', '-Werror', '-I', package / 'include',
                  '-I', ROOT / 'src', '-I', ROOT / 'recompiler']
        subprocess.run([*cls.cc, '-c', ROOT / 'src/aot_cpu.c', ROOT / 'src/aot_alu.c',
                        ROOT / 'src/aot_vectors.c', ROOT / 'recompiler/avx_compare.c'],
                       cwd=cls.out, check=True, timeout=60)
        cls.link = [*sorted(cls.out.glob('*.o')), lib, '-Wl,-rpath,@loader_path']

    def run_fixture(self, name):
        binary = self.out / name
        subprocess.run([*self.cc, ROOT / 'tests' / (name + '.c'), *self.link, '-o', binary],
                       check=True, timeout=30)
        subprocess.run([binary], check=True, timeout=30)

    def test_vector_instructions(self):
        self.run_fixture('test_aot_vectors')

    def test_scalar_instructions(self):
        self.run_fixture('test_aot_cpu')
