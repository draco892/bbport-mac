#!/usr/bin/env python3
"""Build the native ARM64 loader and run it on the standard linked PS4 image."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import capstone
import shutil
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from audit_real_cpu import IMAGES, digest, function_ranges, mapped_offset

from run_real_nonleaf import ROOT, MODULE_SHA, selection
from run_simd import VENDOR, softfloat_inputs
from link_modules import module
from state_stack_lift import CODE_BASE, decode_avx, lift

TOP = ROOT.parent
LIMIT = 512 * 1024 * 1024
RETURN = CODE_BASE + LIMIT
AVX_PROBE = LIMIT - 0x4000
AVX_PROBE_HALVES = 17
AVX_PROBE_MIXER = 35
AVX_PROBE_REDUCTION = 51
AVX_PROBE_CODE = bytes.fromhex('c5 ed ef d3 c4 e2 7d 18 27 c5 f1 6c c0 c5 f8 77 c3 '
                              'c4 e3 7d 18 c2 01 c4 e3 7d 19 c1 01 c4 c1 79 fe d8 c3 '
                              'c5 fc c6 ea e4 c5 ff 7c f2 c4 e3 7d 18 3f 01 c3 '
                              'c5 f1 76 1f c5 f8 12 c8 c4 e2 79 02 c0 c5 e8 c2 e2 04 c5 ea c2 f6 06 c3')
AVX_PROBE_SITES = (0, 4, 9, 13, AVX_PROBE_HALVES, AVX_PROBE_HALVES + 6, AVX_PROBE_HALVES + 12,
                   AVX_PROBE_MIXER, AVX_PROBE_MIXER + 5, AVX_PROBE_MIXER + 9,
                   AVX_PROBE_REDUCTION, AVX_PROBE_REDUCTION + 4, AVX_PROBE_REDUCTION + 8,
                   AVX_PROBE_REDUCTION + 13, AVX_PROBE_REDUCTION + 18)
# Functions containing AVX sites selected for native translation during startup.
EBOOT_AVX_BLEND_SITES = (0x103279b, 0x2018028, 0x4e1cc1, 0x1a08021, 0x1d28d67)
EBOOT_AVX_MEMORY_SITES = (0x20b87de, 0x27f70de, 0xd12087, 0xd15ba9, 0xe1623d, 0xe14ad1, 0x27eb47a,
                         0x2194876, 0x216537c, 0x216ebbc, 0x21704c5, 0x21714aa, 0x217164b,
                         0x2176a67, 0x21b1b6f, 0x22c437b)
YMM_MEMORY_OPS = ('avx_logic', 'avx_load', 'avx_store', 'avx_insert_half')
# VEX3, opcode 18, ModRM with mod=00 and r/m=101. This only narrows
# the search. Disassembly must confirm a RIP-relative VINSERTF128.
RIP_INSERT_CANDIDATE = re.compile(rb'\xc4..\x18[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', re.DOTALL)
EBOOT_AVX_MIXER_SITES = (0xd9e482, 0xd9e97e, 0xd9eea2, 0xd9f24e, 0xd9fbbe)
EBOOT_AVX_STACK_CLEARS = {0xe14ad1: 0x37, 0x27eb47a: 0x18}
EBOOT_AVX_UNPACK_SITE = 0x441633
EBOOT_AVX_ADD_SITE = 0x1a86a69
EBOOT_AVX_TEXTURE_REDUCTION = 0x216c8d9
EBOOT_AVX_RESOURCE_FP = (0x22dd174, 0x22dd659, 0x22dd831, 0x22ddbe6, 0x22ddf2e, 0x22de2d6,
                        0x22e09d6, 0x22e3517, 0x22e5f12)
RESOURCE_FP_SOURCES = ('avx_fp', 'avx_logic', 'avx_predicate')
EBOOT_AVX_PREDICATE_SITE = 0xbdb197
EBOOT_AVX_BROADCAST_SITE = 0xd8465d
LIBC_AVX_HALVES_SITE = 0xe539
LIBC_STRCMP_BODY = 0x30164
LIBC_STRCMP_SIZE = 0x301e1 - LIBC_STRCMP_BODY
LIBC_STRCMP_SHA = '697047799c43aa0e9f95e91bf2fee0603e7d55fcabe2e86c0e2d4cc88617af6d'


def libc_strcmp_body(parsed):
    """Only specialize the verified comparison loop, leaving its frame and RET to the CPU."""
    try:
        offset = mapped_offset(parsed['ph'], LIBC_STRCMP_BODY, LIBC_STRCMP_SIZE, executable=True)
    except ValueError:
        return None
    body = parsed['elf'][offset:offset + LIBC_STRCMP_SIZE]
    return body if len(body) == LIBC_STRCMP_SIZE and digest(body) == LIBC_STRCMP_SHA else None


def ymm_constant_sites(cs, image, ranges):
    """Find one anchor per function assembling YMM constants from the image."""
    for address, size, offset in ranges:
        if not RIP_INSERT_CANDIDATE.search(image, offset, offset + size):
            continue
        for instruction in cs.disasm(image[offset:offset + size], address):
            raw = bytes(instruction.bytes)
            if not RIP_INSERT_CANDIDATE.match(raw):
                continue
            fragment = decode_avx(raw, 0)
            if (fragment and fragment.raw == raw and fragment.op == 'avx_insert_half' and
                    fragment.memory and fragment.memory.rip_relative):
                yield instruction.address
                break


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
        memory_sites = set(EBOOT_AVX_MEMORY_SITES) if not base else set()
        if not base:
            memory_sites.update(ymm_constant_sites(cs, parsed['elf'], ranges))
        startup_paths = ({**dict.fromkeys(memory_sites, YMM_MEMORY_OPS),
                          EBOOT_AVX_UNPACK_SITE: ('avx_unpack_low_qwords',),
                          EBOOT_AVX_ADD_SITE: ('avx_add_dwords',),
                          EBOOT_AVX_PREDICATE_SITE: ('avx_predicate',),
                          EBOOT_AVX_TEXTURE_REDUCTION: ('avx_equal_dwords', 'avx_add_dwords', 'avx_move_high',
                                                        'avx_hadd_dwords'),
                          **dict.fromkeys(EBOOT_AVX_RESOURCE_FP, (*RESOURCE_FP_SOURCES, 'avx_blend')),
                          EBOOT_AVX_BROADCAST_SITE: ('avx_broadcast',),
                          **dict.fromkeys(EBOOT_AVX_MIXER_SITES,
                                          ('avx_logic', 'avx_load', 'avx_store', 'avx_fp', 'avx_shuffle_ps',
                                           'avx_hadd_ps', 'avx_insert_half', 'avx_extract_half')),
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
                    # VINSERTF128 builds a YMM result from a 16-byte source.
                    # Keep that read width when registering it alongside 32-byte stores.
                    if (fragment and fragment.raw == raw and fragment.op in operations and
                        (site not in memory_sites or fragment.vector_bytes == 32 or
                         fragment.op == 'avx_insert_half')):
                        at = base + instruction.address
                        sites[at] = raw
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
    # The native dispatcher searches the probe and game ranges separately.
    return dict(sorted(sites.items(), key=lambda item: (item[0] < AVX_PROBE, item[0])))


def startup_timeout(env):
    """Validate native loader limits before building and allow time for setup and shutdown."""
    for name, maximum in (('BB_AOT_BOOT_SECONDS', 600), ('BB_AOT_BOOT_INSTRUCTIONS', (1 << 64) - 1)):
        value = env.get(name)
        if value is not None and (not re.fullmatch('[0-9]+', value) or not 1 <= int(value) <= maximum):
            raise ValueError(f'{name} must be an integer from 1 to {maximum}')
    return int(env.get('BB_AOT_BOOT_SECONDS', '150')) + 25


def gpu_flip_observed(output):
    """A submitted buffer or a successful window close alone cannot verify a flip."""
    return re.search(r'ARM64 GPU: [1-9][0-9]* graphics submissions, [0-9]+ submit-done calls, '
                     r'[1-9][0-9]* completed VideoOut flips\b', output) is not None


def run(game, out, *, startup=False, gpu=False, build_only=False):
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise ValueError('use native Python on Apple Silicon')
    if startup:
        timeout = startup_timeout(os.environ)
    deps = Path(os.environ.get('BB_DEPS_ARM64', TOP / 'deps-arm64')).resolve()
    sdl = deps / 'lib/libSDL3.dylib'
    if not sdl.is_file() or not (deps / 'include/SDL3/SDL.h').is_file():
        raise ValueError('ARM64 SDL3 is required; run BB_ARCH=arm64 bash tools/macos/setup_deps.sh')
    gpu_process = Path(os.environ.get('BB_GPU_PROCESS', TOP / 'out/gpu-arm64/bb-gpu')).resolve()
    gpu_library = gpu_process.with_name('libbbgpu.dylib')
    if gpu and not (gpu_process.is_file() and gpu_library.is_file()):
        raise ValueError('ARM64 GPU artifacts are required; run bash tools/macos/build_gpu_native.sh')
    gpu_inputs = ['-DBB_AOT_GPU', TOP / 'src/aot_gpu_fault.c', TOP / 'src/runtime_pad.c',
                  TOP / 'src/runtime_toypad.c', gpu_library, '-Wl,-rpath,' + str(gpu_library.parent)] if gpu else []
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
        libc_base = int(modules[0]['base'], 16)
        libc_finish = libc_base + 0x5f0
        strcmp = libc_strcmp_body(module(game / IMAGES[1]))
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
                         AOT_AVX_PROBE_SITES=len(AVX_PROBE_SITES), AOT_AVX_PROBE_HALVES=AVX_PROBE_HALVES,
                         AOT_AVX_PROBE_MIXER=AVX_PROBE_MIXER, AOT_AVX_PROBE_REDUCTION=AVX_PROBE_REDUCTION)
        header = [f'#define {key} UINT64_C({value})' for key, value in constants.items()]
        if strcmp is not None:
            header.append(f'#define AOT_LIBC_STRCMP UINT64_C({libc_base + LIBC_STRCMP_BODY})')
            header.append('static const unsigned char aot_libc_strcmp[] = {' + ', '.join(map(str, strcmp)) + '};')
        header += ['#define AOT_COND_NAME "2Tb92quprl0#p#J"',
                   'extern void entry_fios_cond(BbCpuState *, BbGuestRegions *, BbGuestMemory *);',
                   'extern void entry_tls_self(BbCpuState *, BbGuestRegions *, BbGuestMemory *);',
                   'extern void entry_libc_finish(BbCpuState *, BbGuestRegions *, BbGuestMemory *);']
        for label, data in (('body', code), ('plt', plt), ('name', name), ('libc_finish', libc_finish_code),
                            ('avx_probe', AVX_PROBE_CODE)):
            header.append(f'static const unsigned char aot_{label}[] = {{' + ', '.join(map(str, data)) + '};')
        header.extend(f'extern void entry_avx_{offset:x}(BbCpuState *, BbGuestRegions *, BbGuestMemory *);'
                      for offset in fragments)
        header += ['static const struct { uint64_t offset; uint8_t size, bytes[15];',
                   '    uint8_t memory_size, memory_access, scale, rip_relative; int8_t base, index; int64_t displacement;',
                   '    void (*entry)(BbCpuState *, BbGuestRegions *, BbGuestMemory *);',
                   '} aot_avx_entries[] = {']
        for offset, raw in fragments.items():
            code_bytes = ', '.join(map(str, raw))
            insn = decode_avx(raw, 0)
            memory = insn.memory
            descriptor = '0, 0, 0, 0, -1, -1, 0'
            if memory:
                lane_operand = insn.scalar or insn.op in ('avx_broadcast', 'avx_insert', 'avx_compare')
                memory_size = insn.lane_bits // 8 if lane_operand else insn.vector_bytes
                access = 2 if insn.op == 'avx_store' else 1
                descriptor = ', '.join(map(str, (memory_size, access, memory.scale, int(memory.rip_relative),
                                                 memory.base if memory.base is not None else -1,
                                                 memory.index if memory.index is not None else -1,
                                                 memory.displacement)))
            header.append(f'    {{ {offset}, {len(raw)}, {{ {code_bytes} }}, {descriptor}, '
                          f'entry_avx_{offset:x} }},')
        header.append('};')
        (folder / 'aot_entries.h').write_text('\n'.join(header) + '\n')
        atrac_sources = sorted((TOP / 'third_party/LibAtrac9/C/src').glob('*.c'))
        if not atrac_sources:
            raise ValueError('LibAtrac9 sources missing; initialize the submodule')
        subprocess.run(['clang', '-arch', 'arm64', '-std=c99', '-O2', '-w', '-c', *atrac_sources],
                       cwd=folder, check=True, timeout=60)
        atrac_objects = [folder / source.with_suffix('.o').name for source in atrac_sources]
        fp_inputs = softfloat_inputs(json.loads((VENDOR / 'manifest.json').read_text()))
        subprocess.run(['clang', '-arch', 'arm64', '-std=c11', '-O2', '-c', *fp_inputs],
                       cwd=folder, check=True, timeout=60)
        fp_objects = [folder / source.with_suffix('.o').name for source in fp_inputs
                      if isinstance(source, Path) and source.suffix == '.c']
        binary = folder / 'bb-probe-aot'
        capstone_root = Path(capstone.__file__).resolve().parent
        capstone_lib = capstone_root / 'lib/libcapstone.dylib'
        if not capstone_lib.is_file() or not (capstone_root / 'include/capstone/capstone.h').is_file():
            raise ValueError('use the macOS Capstone wheel with bundled headers and library')
        install_name = subprocess.check_output(['otool', '-D', capstone_lib], text=True).splitlines()[-1]
        if not re.fullmatch(r'@rpath/libcapstone(?:\.[0-9]+)*\.dylib', install_name):
            raise ValueError(f'unsupported Capstone install name: {install_name}')
        decoder_library = Path(install_name).name
        shutil.copy2(capstone_lib, folder / decoder_library)
        subprocess.run(['clang', '-arch', 'arm64', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-Wno-ignored-attributes', '-DBB_LOW_HEAP_IMPL', '-I', TOP, '-I', TOP / 'src',
                        '-I', capstone_root / 'include',
                        '-I', ROOT, '-I', folder, '-I', deps / 'include',
                        TOP / 'src/aot_loader.c', TOP / 'src/boot_image.c',
                        TOP / 'src/aot_startup.c', TOP / 'src/aot_memory.c', ROOT / 'state_regions.c',
                        TOP / 'src/aot_cpu.c', TOP / 'src/aot_alu.c', TOP / 'src/aot_vectors.c',
                        ROOT / 'avx_compare.c',
                        *fp_objects,
                        TOP / 'src/runtime_mutex.c', TOP / 'src/runtime_thread.c', TOP / 'src/runtime_rwlock.c',
                        TOP / 'src/runtime_sema.c', TOP / 'src/runtime_time.c', TOP / 'src/runtime_rtc.c',
                        TOP / 'src/runtime_content.c', TOP / 'src/runtime_file.c',
                        TOP / 'src/runtime_rewatch.c',
                        TOP / 'src/runtime_startup_services.c', TOP / 'src/runtime_playgo.c',
                        TOP / 'src/runtime_signal.c',
                        TOP / 'src/runtime_ajm.c', TOP / 'src/runtime_audio.c', *atrac_objects,
                        TOP / 'src/runtime_memory.c', TOP / 'src/runtime_imports.c',
                        *translated, folder / decoder_library, '-Wl,-rpath,@loader_path', sdl,
                        *gpu_inputs,
                        '-Wl,-rpath,' + str(sdl.parent), '-lm',
                        '-o', binary], check=True, timeout=60)
        arch = subprocess.check_output(['lipo', '-archs', binary], text=True, timeout=60).strip()
        if arch != 'arm64':
            raise ValueError('loader is not a thin ARM64 executable')
        if not build_only:
            result = subprocess.run([binary, folder / 'boot-linked.bin'], check=True,
                                    capture_output=True, text=True, timeout=60)
            (out / 'loader.log').write_text(result.stdout)
            print(result.stdout, end='')
        for name in (decoder_library, 'bb-probe-aot', 'boot-linked.bin', *(['content.bin'] if startup else [])):
            (folder / name).replace(out / name)
        if build_only:
            print(f'Built native ARM64 loader in {out}')
            return
        if startup:
            env = {**os.environ, 'BB_AUDIO': os.environ.get('BB_AUDIO', 'none')}
            if gpu:
                env.update(BB_GPU_PROCESS=str(gpu_process), BB_GPU_DEPS=str(deps))
            startup_log = out / 'startup.log'
            with startup_log.open('w') as stream:
                result = subprocess.run([out / binary.name, out / 'boot-linked.bin', '--startup',
                                         '--content-profile', out / 'content.bin', '--app0', game,
                                         '--user', out / 'user', *(['--gpu'] if gpu else [])],
                                        stdout=stream, stderr=subprocess.STDOUT, timeout=timeout,
                                        env=env)
            output = startup_log.read_text(errors='replace')
            print(output, end='')
            if 'exhausted its instruction budget' in output:
                raise ValueError(f'ARM64 startup reached BB_AOT_BOOT_INSTRUCTIONS; see {startup_log}')
            checkpoints = ('Module 0 initializer returned 0', 'Module 1 initializer returned 0',
                           'Translated module tail calls: 1', 'Entering eboot on ARM64',
                           'Direct-memory probe verified aliases, protection, unmap and release',
                           'AVX handoff verified',
                           'Instruction budget probe verified exact limits across import and AVX handoffs and REP stores',
                           'Startup mutex probe verified self-lock detection and recursive release',
                           'POSIX thread probe verified attributes, errno and stale handles',
                           'Offline service probe verified user ID and rejected invalid UserService and PlayGo buffers',
                           'File probe verified POSIX stat and distinct kernel and POSIX errors',
                           'RTC probe verified clock, calendar, ticks and guest buffers',
                           'Offline network probe verified NAT, connection and sign-in state',
                           'Guest thread probe verified stack, TLS, blocking waits and join',
                           'Guest errno probe verified independent main and worker values',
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
            checkpoints += (('GPU process: native GPU core ready (page size', 'ARM64 GPU: registered compute queue',
                             'ARM64 GPU: verified marker and shader packets and rejected invalid guest buffers',
                             'ARM64 GPU: verified event queue delivery, timeout and guest buffers',
                             'ARM64 GPU: opened VideoOut port', 'ARM64 GPU: registered 3 display buffers',
                             'ARM64 GPU: signalled compute queue', 'Runtime: PlayGo initialized;')
                            if gpu else ('CPU and GPU memory mirrors received the same mapping changes',))
            missing = [line for line in checkpoints if line not in output]
            if missing:
                raise ValueError(f'ARM64 startup missed {missing[0]!r}; see {out / "startup.log"}')
            if result.returncode not in (0, 2):
                raise ValueError(f'ARM64 startup stopped after the checkpoints (exit {result.returncode}); '
                                 f'see {out / "startup.log"}')
            if gpu and not gpu_flip_observed(output):
                raise ValueError(f'ARM64 startup did not confirm a graphics submission and VideoOut flip; '
                                 f'see {startup_log}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--game-dir', type=Path, required=True)
    parser.add_argument('--out', type=Path, default=TOP / 'out/cpu-aot-loader')
    parser.add_argument('--startup', action='store_true', help='execute module initializers and enter eboot')
    parser.add_argument('--gpu', action='store_true', help='enable the native GPU process during startup')
    parser.add_argument('--build-only', action='store_true', help='prepare the image and compile without launching')
    args = parser.parse_args()
    if args.gpu and not args.startup:
        parser.error('--gpu requires --startup')
    try:
        run(args.game_dir.resolve(), args.out.resolve(), startup=args.startup, gpu=args.gpu, build_only=args.build_only)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f'{error}\n{error.stdout or ""}{error.stderr or ""}')
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
