#!/usr/bin/env python3
"""Build the native ARM64 loader and run it on the standard linked PS4 image."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unicorn
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from audit_real_cpu import IMAGES, function_ranges

from run_real_nonleaf import ROOT, MODULE_SHA, selection
from link_modules import module
from state_stack_lift import CODE_BASE, decode_avx, lift

TOP = ROOT.parent
LIMIT = 512 * 1024 * 1024
RETURN = CODE_BASE + LIMIT
AVX_PROBE = LIMIT - 0x4000
AVX_PROBE_HALVES = 17
AVX_PROBE_CODE = bytes.fromhex('c5 ed ef d3 c4 e2 7d 18 27 c5 f1 6c c0 c5 f8 77 c3 '
                              'c4 e3 7d 18 c2 01 c4 e3 7d 19 c1 01 c3')
AVX_PROBE_SITES = (0, 4, 9, 13, AVX_PROBE_HALVES, AVX_PROBE_HALVES + 6)
# Functions containing AVX sites rejected by Unicorn on the observed startup path.
EBOOT_AVX_BLEND_SITES = (0x103279b, 0x2018028, 0x4e1cc1, 0x1a08021)
EBOOT_AVX_MEMORY_SITES = (0x20b87de, 0x27f70de, 0xd12087, 0xd15ba9, 0xe1623d, 0xe14ad1, 0x27eb47a)
EBOOT_AVX_STACK_CLEARS = {0xe14ad1: 0x37, 0x27eb47a: 0x18}
EBOOT_AVX_UNPACK_SITE = 0x441633
LIBC_AVX_HALVES_SITE = 0xe539


def avx_fragments(game, modules):
    # Start with an independent execution fixture and a few real sites per image.
    sites = {AVX_PROBE + offset: decode_avx(AVX_PROBE_CODE, offset).raw for offset in AVX_PROBE_SITES}
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    for path, base in zip(IMAGES, [0, *(int(item['base'], 16) for item in modules)]):
        parsed = module(game / path)
        if base and not any(parsed['sha256'] == item['sha256'] and base == int(item['base'], 16)
                            for item in modules):
            raise ValueError(f'linked module changed while collecting AVX sites: {path}')
        selected, new_forms = set(), set()
        ranges = function_ranges(parsed['elf'], parsed['ph'])[0]
        startup_paths = ({**dict.fromkeys(EBOOT_AVX_MEMORY_SITES, ('avx_logic', 'avx_load', 'avx_store')),
                          EBOOT_AVX_UNPACK_SITE: ('avx_unpack_low_qwords',),
                          **{site: ('avx_blend',) for site in EBOOT_AVX_BLEND_SITES}} if not base else
                         {LIBC_AVX_HALVES_SITE: ('avx_insert_half', 'avx_extract_half')} if path.endswith('/libc.prx') else {})
        for address, size, offset in ranges:
            for site, operations in startup_paths.items():
                if not address <= site < address + size:
                    continue
                for instruction in cs.disasm(parsed['elf'][offset:offset + size], address):
                    if site in EBOOT_AVX_STACK_CLEARS and not site <= instruction.address < site + EBOOT_AVX_STACK_CLEARS[site]:
                        continue
                    raw = bytes(instruction.bytes)
                    fragment = decode_avx(raw, 0)
                    if (fragment and fragment.raw == raw and fragment.op in operations and
                        (site not in EBOOT_AVX_MEMORY_SITES or fragment.vector_bytes == 32)):
                        sites[base + instruction.address] = raw
        for address, size, offset in ranges[:2048]:
            if not 4 <= size <= 2048:
                continue
            for instruction in cs.disasm(parsed['elf'][offset:offset + size], address):
                raw = bytes(instruction.bytes)
                if raw[0] not in (0xc4, 0xc5) or instruction.mnemonic in selected:
                    continue
                fragment = decode_avx(raw, 0)
                if not fragment or fragment.raw != raw:
                    continue
                if fragment.op in ('avx_broadcast', 'avx_insert', 'avx_compare') and fragment.op not in new_forms:
                    sites[base + instruction.address] = raw
                    new_forms.add(fragment.op)
                if (len(selected) < 4 and fragment.memory is None and
                    fragment.op in ('avx_logic', 'avx_copy', 'avx_zero_upper')):
                    sites[base + instruction.address] = raw
                    selected.add(instruction.mnemonic)
                if len(selected) == 4 and len(new_forms) == 3:
                    break
            if len(selected) == 4 and len(new_forms) == 3:
                break
    return sites


def run(game, out, *, startup=False):
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise ValueError('use native Python on Apple Silicon')
    deps = Path(os.environ.get('BB_DEPS_ARM64', TOP / 'deps-arm64')).resolve()
    sdl = deps / 'lib/libSDL3.dylib'
    if not sdl.is_file() or not (deps / 'include/SDL3/SDL.h').is_file():
        raise ValueError('ARM64 SDL3 is required; run BB_ARCH=arm64 bash tools/macos/setup_deps.sh')
    code, plt, name, call_pc, offsets = selection(game / 'sce_module/libSceFios2.prx')
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        folder = Path(tmp)
        for script in ('prepare.py', 'link_modules.py'):
            subprocess.run([sys.executable, TOP / 'scripts' / script, game, '--out', folder],
                           check=True, timeout=120)
        if startup:
            subprocess.run([sys.executable, TOP / 'scripts/content_profile.py', game, '--out', folder],
                           check=True, timeout=60)
        modules = json.loads((folder / 'link.json').read_text())['modules']
        if len(modules) != 2 or modules[1]['sha256'] != MODULE_SHA:
            raise ValueError('unexpected linked module layout')
        base = int(modules[1]['base'], 16)
        libc_finish = int(modules[0]['base'], 16) + 0x5f0
        libc_finish_code = bytes.fromhex('31c0c3')
        target = base + offsets['PLT_OFFSET']
        entry = base + offsets['FUNCTION_OFFSET']
        spec = {
            'fios_cond': {'address': entry, 'parts': [code.hex()], 'host_imports': {str(call_pc): target}},
            'tls_self': {'address': LIMIT - 0x1000, 'parts': ['65488b042500000000c3']},
            'libc_finish': {'address': libc_finish, 'parts': [libc_finish_code.hex()]},
        }
        fragments = avx_fragments(game, modules)
        spec.update({f'avx_{offset:x}': {'address': offset, 'parts': [raw.hex()], 'avx_fragment': True}
                     for offset, raw in fragments.items()})
        # The lifter bounds each module to 128 entries. AVX fragments have no
        # cross-entry calls, so later modules can contain fragments alone.
        entries = list(spec.items())
        translated = []
        for start in range(0, len(entries), 128):
            batch = dict(entries[start:start + 128])
            ir, *_ = lift(batch, mapped=True, real=True, image_limit=LIMIT, root_return=RETURN, region_limit=LIMIT)
            source = folder / f'aot-{start}.ll'
            source.write_text(ir)
            translated.append(source.with_suffix('.o'))
            subprocess.run(['clang', '-arch', 'arm64', '-O2', '-Wno-override-module',
                            '-c', source, '-o', translated[-1]], check=True, timeout=60)
        constants = dict(AOT_BASE=CODE_BASE, AOT_RETURN=RETURN, AOT_MODULE_BASE=base,
                         AOT_OFFSET=entry, AOT_PLT=target, AOT_GOT=base + offsets['GOT_OFFSET'],
                         AOT_LIBC_FINISH=libc_finish, AOT_AVX_PROBE=AVX_PROBE,
                         AOT_AVX_PROBE_SITES=len(AVX_PROBE_SITES), AOT_AVX_PROBE_HALVES=AVX_PROBE_HALVES)
        header = [f'#define {key} UINT64_C({value})' for key, value in constants.items()]
        header += ['#define AOT_COND_NAME "2Tb92quprl0#p#J"',
                   'extern void entry_fios_cond(BbCpuState *, BbGuestRegions *, BbGuestMemory *);',
                   'extern void entry_tls_self(BbCpuState *, BbGuestRegions *, BbGuestMemory *);',
                   'extern void entry_libc_finish(BbCpuState *, BbGuestRegions *, BbGuestMemory *);']
        for label, data in (('body', code), ('plt', plt), ('name', name), ('libc_finish', libc_finish_code),
                            ('avx_probe', AVX_PROBE_CODE)):
            header.append(f'static const unsigned char aot_{label}[] = {{' + ', '.join(map(str, data)) + '};')
        header.extend(f'extern void entry_avx_{offset:x}(BbCpuState *, BbGuestRegions *, BbGuestMemory *);'
                      for offset in fragments)
        header += ['static const struct { uint64_t offset; uint8_t size, bytes[15], force, reusable;',
                   '    uint8_t memory_size, memory_access, scale, rip_relative; int8_t base, index; int64_t displacement;',
                   '    void (*entry)(BbCpuState *, BbGuestRegions *, BbGuestMemory *);',
                   '} aot_avx_entries[] = {']
        for offset, raw in fragments.items():
            code_bytes = ', '.join(map(str, raw))
            insn = decode_avx(raw, 0)
            # Force known incorrect emulation and the verification sites. Other
            # translations run only when Unicorn reports an invalid instruction.
            force = int(offset >= AVX_PROBE or raw == bytes.fromhex('c5 f8 57 c0') or insn.op in (
                'avx_unpack_low_qwords', 'avx_insert_half', 'avx_extract_half'))
            memory = insn.memory
            reusable = int(raw == bytes.fromhex('c5 fc 57 c0') or (
                insn.op == 'avx_store' and insn.vector_bytes == 32 and memory.base == 4 and memory.index is None
                and not memory.rip_relative))
            descriptor = '0, 0, 0, 0, -1, -1, 0'
            if memory:
                lane_operand = insn.scalar or insn.op in ('avx_broadcast', 'avx_insert', 'avx_compare')
                memory_size = insn.lane_bits // 8 if lane_operand else insn.vector_bytes
                access = 2 if insn.op == 'avx_store' else 1
                descriptor = ', '.join(map(str, (memory_size, access, memory.scale, int(memory.rip_relative),
                                                 memory.base if memory.base is not None else -1,
                                                 memory.index if memory.index is not None else -1,
                                                 memory.displacement)))
            header.append(f'    {{ {offset}, {len(raw)}, {{ {code_bytes} }}, {force}, {reusable}, {descriptor}, '
                          f'entry_avx_{offset:x} }},')
        header += ['};']
        (folder / 'aot_entries.h').write_text('\n'.join(header) + '\n')
        atrac_sources = sorted((TOP / 'third_party/LibAtrac9/C/src').glob('*.c'))
        if not atrac_sources:
            raise ValueError('LibAtrac9 sources missing; initialize the submodule')
        subprocess.run(['clang', '-arch', 'arm64', '-std=c99', '-O2', '-w', '-c', *atrac_sources],
                       cwd=folder, check=True, timeout=60)
        atrac_objects = [folder / source.with_suffix('.o').name for source in atrac_sources]
        binary = folder / 'bb-probe-aot'
        unicorn_root = Path(unicorn.__file__).resolve().parent
        subprocess.run(['clang', '-arch', 'arm64', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-Wno-ignored-attributes', '-DBB_LOW_HEAP_IMPL', '-I', TOP, '-I', TOP / 'src',
                        '-I', unicorn_root / 'include',
                        '-I', ROOT, '-I', folder, '-I', deps / 'include',
                        TOP / 'src/aot_loader.c', TOP / 'src/boot_image.c',
                        TOP / 'src/aot_startup.c', TOP / 'src/aot_memory.c', ROOT / 'state_regions.c',
                        ROOT / 'avx_compare.c',
                        TOP / 'src/runtime_mutex.c', TOP / 'src/runtime_thread.c', TOP / 'src/runtime_rwlock.c',
                        TOP / 'src/runtime_sema.c', TOP / 'src/runtime_time.c',
                        TOP / 'src/runtime_content.c', TOP / 'src/runtime_file.c',
                        TOP / 'src/runtime_startup_services.c', TOP / 'src/runtime_signal.c',
                        TOP / 'src/runtime_ajm.c', TOP / 'src/runtime_audio.c', *atrac_objects,
                        TOP / 'src/runtime_memory.c', TOP / 'src/runtime_imports.c',
                        *translated, unicorn_root / 'lib/libunicorn.a', sdl,
                        '-Wl,-rpath,' + str(sdl.parent), '-lm',
                        '-o', binary], check=True, timeout=60)
        arch = subprocess.check_output(['lipo', '-archs', binary], text=True, timeout=60).strip()
        if arch != 'arm64':
            raise ValueError('loader is not a thin ARM64 executable')
        result = subprocess.run([binary, folder / 'boot-linked.bin'], check=True,
                                capture_output=True, text=True, timeout=60)
        (out / 'loader.log').write_text(result.stdout)
        print(result.stdout, end='')
        for name in ('bb-probe-aot', 'boot-linked.bin', *(['content.bin'] if startup else [])):
            (folder / name).replace(out / name)
        if startup:
            result = subprocess.run([out / binary.name, out / 'boot-linked.bin', '--startup',
                                     '--content-profile', out / 'content.bin', '--app0', game,
                                     '--user', out / 'user'],
                                    capture_output=True, text=True, timeout=100,
                                    env={**os.environ, 'BB_AUDIO': os.environ.get('BB_AUDIO', 'none')})
            (out / 'startup.log').write_text(result.stdout + result.stderr)
            print(result.stdout, end='')
            checkpoints = ('Module 0 initializer returned 0', 'Module 1 initializer returned 0',
                           'Translated module tail calls: 1', 'Entering eboot on ARM64',
                           'Direct-memory probe verified aliases, protection, unmap and release',
                           'AVX handoff verified',
                           'Guest thread probe verified stack, TLS, blocking waits and join',
                           'Runtime: UserService initialized (user 1 logged in)',
                           'ARM64 startup: sceCommonDialogInitialize returned 0',
                           'ARM64 startup: sceSystemServiceParamGetInt(',
                           'ARM64 startup: sceNpSetContentRestriction returned 0',
                           'ARM64 startup: sceHttpInit returned ',
                           'ARM64 startup: sceHttpSetNonblock returned 0',
                           'ARM64 startup: sceHttpCreateEpoll returned 0',
                           'Runtime: Ajm context initialized',
                           'Runtime: audio port 0 opened',
                           'Runtime: audio port 8 opened')
            missing = [line for line in checkpoints if line not in result.stdout]
            if missing:
                raise ValueError(f'ARM64 startup missed {missing[0]!r}; see {out / "startup.log"}')
            if result.returncode not in (0, 2):
                raise ValueError(f'ARM64 startup stopped after the checkpoints (exit {result.returncode}); '
                                 f'see {out / "startup.log"}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--game-dir', type=Path, required=True)
    parser.add_argument('--out', type=Path, default=TOP / 'out/cpu-aot-loader')
    parser.add_argument('--startup', action='store_true', help='execute module initializers and enter eboot')
    args = parser.parse_args()
    try:
        run(args.game_dir.resolve(), args.out.resolve(), startup=args.startup)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f'{error}\n{error.stdout or ""}{error.stderr or ""}')
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
