# ARM64 CPU backend: early P1 correctness validation

Issue: [#9](https://github.com/bmy/bbport-mac/issues/9).
Updated: 2026-11-25. **P1 is not complete; CPU backend selection remains open.**
The game-dependent P0 baseline remains open: the game is now available and the
CPU Rosetta + native GPU reference launches and initial fixed-camera clinic
measurements are retained, but extended gameplay measurements and representative
game-function translation are pending. See the
[2026-10-27 reference-run report](CPU_BASELINE_2026-10-27.md).

## Completed increment: bounded memory and forward control flow

The new `recompiler/memory_lift.py` experiment lifts a strict instruction subset
from hand-authored x86 bytes into LLVM IR. It accepts statically bounded accesses
to a 64-byte region, fixed-base addressing, 8/16/32/64-bit loads/stores and signed
loads, wrapping arithmetic, comparisons, conditional forward branches, multiple
returns and forward joins. Unsupported code fails before compilation.

The ABI for these fixtures is two inputs (RDI = region pointer; RSI = scalar) and
RAX output. RDI is immutable. The harness resets memory for each invocation,
initializes the region with deterministic data, checks two 16-byte guard areas
and emits both RAX and the full memory/guard snapshot for comparison. No guest
stack, guest address translation or runtime bridge is involved.

CFG validation rejects edges into instruction interiors or outside the function,
backward branches, unreachable instructions and paths using undefined RAX or
comparison state. At joins, RAX must be initialized on every incoming edge and
the flag interpretation must agree on all paths before a branch consumes it.
CMP/TEST operands are captured at comparison time; subsequent MOVs preserve that
state. Arithmetic invalidates supported comparison state, so branches cannot
silently reuse stale flags.

The supported CMP predicates are equality/inequality and signed/unsigned
less/greater (including equality), for both 32-bit and 64-bit operands. TEST
supports only zero/nonzero. This evaluates those branch semantics; it does not
materialize or validate all architectural RFLAGS bits.

## Reproduce and interpret the evidence

```sh
python3 recompiler/run_memory.py
python3 -m unittest discover -s tests -p 'test_cpu*lift.py' -v
```

Requires native ARM64 Python, Xcode/Command Line Tools and Rosetta for the x86
reference runs. The translated ARM64 executable itself is native. The default
output directory is `out/recompiler-memory/`; use `--out` to preserve another run.

Validation on physical Apple Silicon:

| Evidence | Result |
| --- | --- |
| Synthetic memory/control-flow fixtures | 47 |
| Boundary input pairs | 484 |
| Seeded random input pairs | 1,024 (`0xbb109`) |
| Original x86 vs LLVM AOT x86-64 | 70,876 output snapshots; zero differences |
| Original x86 vs LLVM AOT ARM64 | 70,876 output snapshots; zero differences |
| Guard corruption | None |
| Rejection tests for unsafe/undefined code | Passed |

Cases include unsigned carry/wrap boundaries, signed comparison overflow
boundaries, 32-bit zero extension, signed byte/word/dword loads, unaligned and
overlapping memory operations, both conditional outcomes and a two-path join.
Generated IR, exact original instruction bytes, inputs, outputs, compiler identity,
commands and source hashes are retained in the output directory. Each comparison
counts one invocation's RAX plus memory snapshot, not an instruction or individual
byte comparison. This is correctness evidence for the stated subset only.

## Remaining P1 gates

- [x] Integer leaf functions on physical ARM64 (the P0 experiment).
- [x] Bounded synthetic memory accesses and forward direct control flow.
- [x] Bounded synthetic stacks and direct calls/returns across known functions.
- [x] Common-state bounded guest stack, RBP frames, direct CALL/RET, integer stack
  arguments and guest return addresses, compared with whole original x86 functions.
- [x] Bounded intra-function jumps, all Jcc predicates and loops combined with calls.
- [ ] General stack/ABI coverage, recursive execution and cross-function control flow.
- [x] Synthetic guest code-address registry and bounded indirect calls.
- [x] Synthetic synchronous scalar host/guest callbacks with bounded reentry.
- [x] Common-state indirect CALL through registers or checked memory, plus
  synchronous host-to-guest callbacks through a registered host adapter.
- [ ] General target discovery/resolution, indirect jumps and general callback ABI/lifecycle.
- [x] Shared GPR/XMM/RIP/RFLAGS/MXCSR state layout, consumed by the SIMD experiment;
  XMM0–XMM15 execute under the existing bounded instruction contract.
- [x] Bounded 32/64-bit GPR arithmetic and explicit CF/PF/AF/ZF/SF/OF, including
  ADC/SBB, INC/DEC carry preservation and all sixteen CMOVcc conditions in the common state.
- [x] Common-state guest memory accesses: checked single-region mapping, permissions,
  8/16/32/64-bit loads/stores, extensions, SIB addressing and precise checked failures.
- [ ] Full observable guest register/flag execution semantics and migration of the
  remaining instruction and runtime ABI contracts to that common state.
- [x] Bounded register-only SSE/SSE2 integer and FP validation: all rounding modes,
  NaN payloads, masked exception flags, subnormals and all DAZ/FTZ modes.
- [x] Checked MOVDQU/MOVDQA and packed integer SIMD mixed with scalar code.
- [x] Byte/word register arithmetic and partial writes across the low-byte register bank.
- [x] Multi-region guest table with permissions, overlap checks and unmapped-address faults.
- [x] Aligned 64-bit memory XCHG, MFENCE and checked UD2 propagation.
- [x] Isolated AOT execution of one real non-leaf `libSceFios2.prx` function
  through the project's `scePthreadCondInit` implementation.
- [x] RIP-relative scalar memory and indirect CALL through a registered target
  set, 32/64-bit LEA, and selected register-immediate MOV and ALU encodings.
- [x] Checked memory CMP/TEST and immediate MOV stores, register extensions,
  multi-byte NOPs, and 32/64-bit SHL/SHR/SAR/ROL/ROR with immediate or CL counts.
- [x] Checked AVX scalar and packed memory moves and the upper YMM state
  they read or clear.
- [x] AOT AVX ADD/SUB/MUL/DIV with masked guest FP exceptions and Rosetta
  comparisons for packed single-precision arithmetic and scalar VADDSD.
- [x] AVX packed logic, VEX register moves, VMOVDQA/VMOVDQU and VZEROUPPER,
  with an ARM64 handoff for registered register-only instruction sites.
- [x] Checked AVX scalar broadcasts, lane insertion, scalar comparisons with
  masked flags, and variable blends. The real eboot startup uses translated VBLENDVPS.
- [x] Native ARM64 loading of the standard linked image, initial TLS and dispatch
  to one translated module entry with a registered runtime import.
- [x] Native ARM64 startup runs both real module initializers and enters eboot.
  LLVM handles registered entries and a local interpreter executes other supported instructions.
- [x] The ARM64 startup uses the existing direct-memory allocator and mirrors
  mapping, protection and unmapping changes into the CPU engine.
- [x] The ARM64 startup bridges read-write locks, semaphores, POSIX mutex and
  condition-variable operations, and thread attributes. A probe verifies the
  guest callback used by scePthreadOnce.
- [x] ARM64 startup submits graphics commands and records a VideoOut flip
  with the native GPU process on CUSA03173.
- [ ] General SIMD/FP coverage and integration with full guest state, including
  remaining instructions, registers, conversions/comparisons and unmasked traps.
- [ ] Atomics and an explicit strategy for x86 memory ordering on ARM64.
- [ ] Exceptions, unwinding, non-local jumps and runtime fault integration.
- [ ] Representative game/module functions and their instruction/control-flow coverage.
- [ ] Comparison of execution strategies and an explicit CPU-backend decision,
  including a Rosetta-independent compatibility path for uncovered valid targets.

### Real module differential test

On Apple Silicon with Rosetta for the x86 reference, Clang and a native Python
environment containing Capstone, run from the repository root.

```sh
out/cpu-real-tools/bin/python recompiler/run_real_nonleaf.py --game-dir asset/CUSA03173
```

The runner verifies the hash of the local module, selects its 30-byte unwind
range at `0x2e0d0`, and resolves the `CALL` at `0x2e0e1` through the PLT,
GOT and the matching libkernel `JUMP_SLOT` relocation. Both executables call
the project's real `scePthreadCondInit` implementation. The harness retains
the host handle long enough to destroy it and records a deterministic guest
token for comparison.

The four successful inputs compare the return value, defined flags, preserved
registers, guest stack entries and two guest memory writes. A separate
synthetic case checks backward RIP-relative MOV and indirect CALL, indexed LEA,
immediate stores, memory comparisons, register extensions, shifts, rotates,
and AVX moves and arithmetic. ARM64 also checks a disallowed indirect target,
three memory permission failures, AVX alignment and MXCSR failures, and the
real wrapper's UD2 path after an injected service error.

The runner produces `out/cpu-real-nonleaf/verification.json` and a verified
ARM64 Mach-O object in the same directory. It uses an isolated import adapter
and bounded guest regions.

### Native ARM64 linked-image test

The native loader test runs the standard `prepare.py` and `link_modules.py`
pipeline on the local game and feeds the resulting `BBPROBE5` to the same
boot-image reader used by the x86 loader.

```sh
out/cpu-real-tools/bin/python recompiler/run_aot_loader.py --game-dir asset/CUSA03173
```

The script verifies and saves `out/cpu-aot-loader/bb-probe-aot`,
`boot-linked.bin`, and `loader.log`. With `--startup` it also saves
`content.bin` and uses an isolated writable directory under the output
directory. To rerun the load and dispatch:

```sh
out/cpu-aot-loader/bb-probe-aot out/cpu-aot-loader/boot-linked.bin
```

The test uses ARM64 guest address mappings and permissions, applies the linked
image relocations, initializes the main and module TLS areas, and exercises
an AOT guest TLS self-pointer load. It validates the translated
`libSceFios2` entry against the loaded bytes and dispatches its GOT import
to the native `scePthreadCondInit` bridge.

Pass `--startup` to build and run the hybrid startup probe on the same image:

```sh
out/cpu-real-tools/bin/python recompiler/run_aot_loader.py --game-dir asset/CUSA03173 --startup
```

The native executable uses Capstone 5 for decoding, LibAtrac9 from the source
submodule and SDL3 from the ARM64 dependency prefix (`deps-arm64` by default,
overridable with `BB_DEPS_ARM64`). Install the macOS ARM64 wheel with
`out/cpu-real-tools/bin/python -m pip install capstone==5.0.6` if needed.
The build copies the wheel's versioned dynamic library beside the executable.
Keep the two files together. The loader builds and runs without Rosetta.

The local interpreter checks guest code permissions and caches decoded
instructions, rechecking their bytes on reuse. Registered AVX sites and the
libc tail call use LLVM-generated ARM64 code. Other supported instructions
execute in C with a separate guest register file per thread. An unsupported
instruction stops execution and prints the guest RIP and opcode bytes.
The x87 stack currently uses binary64 precision. The interpreter saves and
restores the guest control word but does not model all rounding modes or traps.

The startup probe defaults to the silent audio timer. It executes the libc
and libSceFios2 initializers in link order
and enters eboot, with one validated AOT tail call during libc initialization.
The host bridge dispatches the supported
imports with checked guest addresses and opaque handle tokens. The probe also
checks x87 arithmetic and LIFO finalizer callback execution. The boot log is
`out/cpu-aot-loader/startup.log`. To rerun the startup probe with the compiled
binary and its saved content profile:

```sh
out/cpu-aot-loader/bb-probe-aot out/cpu-aot-loader/boot-linked.bin --startup \
  --content-profile out/cpu-aot-loader/content.bin --app0 asset/CUSA03173 \
  --user out/cpu-aot-loader/user
```

The binary returns 2 when it reaches an unimplemented import after entering eboot.

On Apple Silicon, add `--gpu` to connect the hybrid loader to the native
renderer. Use `tools/macos/build_gpu_native.sh` to build the matching
`bb-gpu` and `libbbgpu.dylib` first.

```sh
out/cpu-real-tools/bin/python recompiler/run_aot_loader.py \
  --game-dir asset/CUSA03173 --out out/cpu-aot-loader-gpu --startup --gpu
```

The script selects the ARM64 GPU artifacts and Vulkan driver. It checks that
the game opens VideoOut, registers three buffers, signals its compute queue,
submits graphics commands and records a nonzero VideoOut flip count.
Closing the window before the summary is printed leaves the flip unverified.
To build the renderer and loader in a fresh directory without launching, run
the following commands in the repository root. They preserve older builds.

```sh
mkdir -p out
build_dir="$(mktemp -d "$PWD/out/cpu-aot-clean.XXXXXX")"
BB_GPU_BUILD_DIR="$build_dir/gpu" bash tools/macos/build_gpu_native.sh
BB_GPU_PROCESS="$build_dir/gpu/bb-gpu" out/cpu-real-tools/bin/python recompiler/run_aot_loader.py \
  --game-dir "$PWD/asset/CUSA03173" --out "$build_dir" --startup --gpu --build-only
```

In the same shell, run the experimental startup with a private user directory.

```sh
BB_GPU_PROCESS="$build_dir/gpu/bb-gpu" BB_GPU_DEPS="${BB_DEPS_ARM64:-$PWD/deps-arm64}" BB_AUDIO=none \
  "$build_dir/bb-probe-aot" "$build_dir/boot-linked.bin" --startup --gpu \
  --content-profile "$build_dir/content.bin" --app0 "$PWD/asset/CUSA03173" --user "$build_dir/user"
```

For the native CPU tests without game data, run
`out/cpu-real-tools/bin/python -m unittest discover -s tests -p 'test_cpu_aot*.py' -v`.
To include the runtime, semaphore and AppContent tests on Apple Silicon,
build their native executables first. Use the same GPU directory as above.

```sh
BB_GPU_PROCESS="$build_dir/gpu/bb-gpu" bash tools/macos/build_runtime_tests.sh
out/cpu-real-tools/bin/python -m unittest discover -s tests -v
```

The test fixtures reserve guest memory before mapping the backing store,
check traps on adjacent host pages and handle both SIGBUS and SIGSEGV.
The separate `audit_real_cpu.py` differential compares all selected leaves
against the x86 reference under Rosetta and runs LLVM for the translatable subset.

The loader uses two independent limits during eboot. Both accept positive
decimal integers in the environment of either the runner or the binary.

| Variable | Default | Scope |
| --- | ---: | --- |
| `BB_AOT_BOOT_SECONDS` | 150 | Shared wall-clock deadline, up to 600 seconds |
| `BB_AOT_BOOT_INSTRUCTIONS` | 2000000000 | Per guest invocation, including a separate counter for each worker, up to UINT64_MAX |

The loader charges each guest instruction before dispatch. Interrupted slices
retain their counts across host imports, callbacks, AVX handoffs and worker
switches. A startup probe runs a sequence containing a thread yield and an
AOT instruction. Five steps must stop immediately before the AOT instruction
and six must reach its end. A second check stops after three of five repeated
stores and resumes for exactly two more. Forward `REP STOS` in the linked
image can execute in batches up to the next clock check, worker scheduling
point or instruction limit. The interpreter retains single stepping for
backwards stores, code overlap and inaccessible spans, so the first invalid
store still faults at the correct guest address.
Module initializers and preflight probes retain
their separate limits of 3,000,000 instructions and five seconds per call.

The loader can also execute the comparison loop of the linked libc
`strcmp` as a native block. The builder checks the executable range and
SHA-256 of the 125 bytes at libc offset `0x30164`. At execution time the
bytes must still match. The block keeps the original prologue and epilogue
in the interpreter and charges the guest instructions along the actual
comparison path. An inaccessible read or an insufficient step budget
leaves the CPU unchanged for single stepping. A preflight check compares
1,216 cases against the linked instructions across all pairs of pointer
alignments, including differences after the string terminator.

The runner writes renderer and loader diagnostics to `startup.log`. Main
thread progress samples include the instruction count, RIP, AVX handoffs
and guest return addresses. Compare the call stacks across samples to check
whether repeated calls to the same libc routine are making progress.
The final main-thread instruction count excludes worker instructions.
The accelerated `strcmp` counters include all guest threads. The default
two-billion-step limit stops before the later clock and network calls on
CUSA03173. For longer runs use the limits in the frame capture example below.

On a manual rerun,
pass `--gpu` to the compiled loader and set `BB_GPU_PROCESS` to the absolute
path of `bb-gpu` and `BB_GPU_DEPS` to the ARM64 dependency prefix.

The startup executes the original direct-memory allocation and mapping for
eboot, using the same runtime allocator as the x86 process. CPU accesses check
the guest permissions of each mapping. In GPU mode the loader first obtains
the renderer's address ranges. It checks the actual address returned by
`mmap` for the entire 16 GiB guest arena and retries past any GPU overlap.
Mapping changes invalidate cached
spans independently of the GPU listener. The memory probe covers physical aliases, protection
changes and queries, unmap, and direct-memory release. It checks that the GPU
and CPU mapping listeners see the same changes. The observed run initializes
read-write locks, semaphores and AppContent, sets up thread attributes, and
starts the guest worker `Core.Logging.BackgroundStrategy`. It initializes
UserService and CommonDialog, reads the system language and initializes the
offline Net, SSL and HTTP services. The loader also bridges libc's guest
signal masks and clocks. All ten libSceRtc imports in the linked image
use the shared calendar service. Guest dates, microsecond ticks and
RFC 2822 strings pass through checked buffers. The network tick uses the
host clock in offline mode. The RTC probe exercises all ten imports,
including the Unix epoch, in-place conversions and truncated buffers.

The offline NetCtl provider reports a disconnected link, failed STUN,
NAT type 3 and no mapped address. It preserves the caller's size field.
The local user remains signed out of PSN. The ARM64 loader returns a
NetCtl callback ID and reports registration status for the NP state
callback. It never invokes guest network callbacks or opens a connection.
The offline HTTP provider accepts HTTPS template options and connection
timeouts without changing any host TLS settings.

The observed startup starts the FD4 and EzWorkPool
workers, initializes AJM in `MOMainThread`, and starts the FMOD mixer,
output, and streaming workers.
The loader supports opening ports, setting volume and submitting samples.
It copies guest audio buffers before releasing the CPU engine for pacing.
File operations use the existing virtual file system with checked guest
paths and buffers. A probe reads `/app0/eboot.bin` metadata and verifies
that a truncated output makes POSIX `stat` return -1 with guest `errno`
set to EFAULT while `sceKernelStat` returns the kernel error code.

PlayGo reads the chunk count from `/app0/sce_sys/playgo-chunk.dat`. The
offline provider reports the chunks as locally installed and assumes a single
chunk if the header is missing or incomplete. The ARM64 and x86 loaders share
this implementation and the single-user login, name and event services.
An invalid event buffer is rejected before it can consume a login event.
GPU builds use SDL for the controller and keyboard. The bridge validates
the 120-byte input state, 28-byte controller information and two vibration
bytes against the guest mappings before calling the input provider.

Each guest worker has a host pthread, an x86 register context, a separate
guarded guest stack, and a fresh copy of the static TLS templates. The
address selects a 32 MiB worker slot directly, followed by a bounds check
on the specific stack or TLS mapping. The workers
take turns under a shared execution lock and release it during blocking
waits. Guest affinity and priority are stored as runtime attributes. The
thread probe checks the guest TLS pointers, stack and handle, waits on a
semaphore and a condition variable, and checks the value returned by join
after both a normal return and `scePthreadExit`. The loader provides a guest
`__error` cell for each thread and synchronizes it with the native runtime when
dispatching imports. The thread probe checks that a guest write to the worker's
cell leaves the main thread's cell intact. It also checks that a failing POSIX
clock call updates the main thread's guest errno.

The synchronization probe also checks guest error-checking and recursive
mutex behavior. When a lock wait reaches the startup deadline, the loader
reports the lock address and the last recorded guest owner.
Uncontended mutex acquisitions return directly through the guest import stub,
and import classification is performed once per linked image.

Registered AVX sites are compiled ahead of time from the linked image's
source modules. The runtime checks their exact bytes, exchanges YMM, RFLAGS
and MXCSR state, and resumes at the following guest instruction. It exposes
checked guest memory for supported AVX loads and stores. The startup checks
a synthetic handoff and a real VXORPS site in isolation. The observed eboot
path also uses AOT handoffs for packed moves, variable blends, `VINSERTF128`,
`VEXTRACTF128`, and `VPUNPCKLQDQ`. The unpack preserves both source lanes
when the destination aliases a source, preventing a guest allocator fault.
The loader also translates the packed integer additions in a game startup
routine. This preserves the first source operand when the destination and
source differ and keeps the game's ring indices intact.
Several FMOD startup routines use AOT floating-point arithmetic with guest
MXCSR handling. The AVX probe checks the results of `VSHUFPS`, `VHADDPS`, and
the memory-source form of `VINSERTF128` across both halves of a YMM register.
The interpreter and LLVM backend share the 32 comparison predicates for
`VCMPSS`, `VCMPSD`, `VCMPPS` and `VCMPPD`, including masked NaN handling.
The interpreter decodes the predicate from the original instruction bytes
to avoid Capstone alias collisions. The translated sites include the
`VCMPNLESS` at image offset `0xbdb197`. The interpreter also handles signed
and unsigned saturating packs independently in each 128-bit half.
The loader scans eboot function ranges for RIP-relative `VINSERTF128` and
confirms each candidate at a decoded instruction boundary. It registers
the 16-byte reads together with the surrounding YMM operations. On CUSA03173,
this covers 27 insert/store pairs across eight functions, including the
resource initialization sites at image offsets `0x22032d5` and `0x21ed7b0`.
The selection tests use synthetic functions and the CPU audit environment.

```sh
out/cpu-real-tools/bin/python -m unittest discover -s tests -p test_cpu_aot_loader.py -v
```

The game's texture resource initialization also uses AOT integer SIMD to
preserve the correct count of entries before allocating the resource table.
The handoff probe exercises its packed comparison, high-lane move and
horizontal addition with distinct source and destination values.
The loader uses the native Gnm driver to register the game's compute queue.
Both processes access its command ring and read pointer through the shared
direct-memory pool. The observed run submitted 18 compute command buffers
and read back cursor 72 after the GPU consumed them. The loader also bridges
the default hardware state and compute shader command builders. Bloodborne
opened VideoOut and registered three display buffers. Later runs passed the
mutex site and advanced the compute queue during resource initialization.
After the RIP-relative inserts were registered, the GPU run reached compute
cursor 168 and exhausted the guest instruction budget at `0x6057101b0`
in libc. The previous counter omitted partial slices before imports and
AVX handoffs, so the historical 500-million limit underestimated the work.
With the corrected counter, a 500-million run stopped earlier at
`0x6020ed588` with compute cursor 72. The same binary with default limits
passed the string comparisons in shader initialization and reached
`VBROADCASTSS` at `0x600c1ef98` after 967,443,335 main-thread steps on
CUSA03173, with compute cursor 168. A run with a three-billion limit reached
the same unsupported instruction. Counts can vary with thread scheduling.

The ARM64 bridge now writes shader and marker packets and checks the guest
buffers for Gnm graphics submissions. Each submission accepts up to 256
buffer pairs. The command data stays in shared guest memory while the driver
consumes it. The ARM64 loader sets `BB_SUBMIT_AHEAD=0` to avoid installing
heap counters at addresses specific to the x86 loader. The GPU and guest
timer imports use the same ARM counter as `RDTSC`.

The render thread can wait for VideoOut events using `sceKernelWaitEqueue`.
The bridge checks the event array, count and optional timeout, releases
the CPU lock during the host wait and revalidates the outputs before
copying each 32-byte event. Short waits let shutdown interrupt a guest
wait with no deadline. The GPU preflight probe triggers a real user event
and checks that an invalid buffer cannot consume it. A second poll must
time out with zero events. The final counter excludes this probe.

On CUSA03173 a run recorded three graphics submissions, one
`sceGnmSubmitDone` and one VideoOut flip before stopping at `VPACKSSDW`
at guest RIP `0x600b75731`. The exact packing sequence now passes both
the isolated CPU test and real startup. After opening the controller and
reading menu resources, the game writes to GPU-tracked shared pages. The
ARM64 loader routes `SIGBUS` and `SIGSEGV` through the renderer's existing
page tracker while the GPU is connected. It retries the instruction when
the renderer resolves the access and leaves unrelated faults to the prior
handler. The GPU process still enforces the guest mapping protections.

With `BB_PRESENT_THREAD=0 BB_HONEST_FLIPS=1` and a six-billion-step limit,
CUSA03173 reached the NexusRevolution Event, Surveillance and Socket
workers. The game read its local clock, queried NAT type 3 and configured
its offline HTTPS template. The next unresolved import was
`sceNetEpollCreate` at guest RIP `0x65008a000` after 2,519,471,586
main-thread instructions. The run recorded 801 handled page faults,
4,852 graphics submissions, 794 VideoOut flips and 765 pad reads.
All four sampled frames were solid gray. A flip count cannot establish
that the title menu is visible. To inspect the final color
buffer during a longer diagnostic run, create an empty trigger file in a
private directory and export the paths before running the loader.

```sh
export BB_DUMP_DIR="$(mktemp -d "$build_dir/frames.XXXXXX")"
export BB_FINAL_DUMP_TRIGGER="$BB_DUMP_DIR/trigger"
touch "$BB_FINAL_DUMP_TRIGGER"
BB_PRESENT_THREAD=0 BB_HONEST_FLIPS=1 BB_AOT_BOOT_SECONDS=300 BB_AOT_BOOT_INSTRUCTIONS=6000000000 \
  BB_GPU_PROCESS="$build_dir/gpu/bb-gpu" BB_GPU_DEPS="${BB_DEPS_ARM64:-$PWD/deps-arm64}" BB_AUDIO=none \
  "$build_dir/bb-probe-aot" "$build_dir/boot-linked.bin" --startup --gpu \
  --content-profile "$build_dir/content.bin" --app0 "$PWD/asset/CUSA03173" --user "$build_dir/user"
```

Each trigger captures one frame. Recreate the same trigger file to sample
again. The raw filename records the dimensions and channel order.

The [register-only SIMD/FP increment](CPU_BACKEND_SIMD.md) now passes 53,040,000
snapshots per AOT backend with zero differences, plus known-answer and rejection
checks. Saturating arithmetic, signed/unsigned packing, low/high unpacking and
word multiply/multiply-add now include aliased operands and integer boundary
corpora. Native host FPSR.QC preservation is checked with QC initially clear and
set. The [common-state increment](CPU_STATE.md) now observes all sixteen XMM
registers, including extended-register known answers and all register-copy pairs.
SIMD preserves GPRs, RIP and RFLAGS. The [GPR/flag increment](CPU_BACKEND_GPR.md)
now executes bounded scalar instructions in the same layout, passing 9,834,960
complete snapshots per backend, including native UBSan. The next work is broader
general-state semantics and integration of memory, calls and SIMD. This does not
complete P1. The whitelist remains an isolated
experiment, not a decision to hand-build a complete x86 decoder/semantics library.
The existing native GPU process and shared protocol remain separate work.

The [common-state memory increment](CPU_BACKEND_STATE_MEMORY.md) combines scalar
instructions with checked guest accesses and passes 4,927,636 complete CPU/memory
snapshots per AOT backend, including native ARM64 UBSan. All primitive fixtures
exercise success, bounds rejection, invalid descriptors and permission denial.
The [common-state stack increment](CPU_BACKEND_STATE_STACK.md) now adds a separate
512-byte stack, active guest RIP, direct calls/returns and stack arguments. It
passes 135,030 complete snapshots per AOT backend and 57,709 successful whole
original x86 replays, including actual guest CALL/RET addresses. The subsequent
[control-flow increment](../recompiler/README.md#common-state-indirect-calls-callbacks-and-branches)
adds checked indirect calls, synchronous callbacks and bounded loops in the same
state. It passes 7,104 snapshots per backend and 4,827 original guest-only x86
replays. The [mixed-state increment](../recompiler/README.md#mixed-simd-region-tables-and-checked-atomic-operations)
adds integer SIMD memory, partial GPR writes, multiple mapped regions and a bounded
atomic and fault contract. Full instruction coverage, ordinary-memory x86 ordering,
exception delivery, the runtime ABI and real game execution remain open.

## Completed increment: bounded stacks and direct calls

```sh
python3 recompiler/run_stack.py
```

`stack_lift.py` extends the shared decoder with stack instructions and direct
rel32 calls, then validates the complete synthetic module before IR emission.
Every target must be an exact known function entry; overlapping functions,
unknown/mid-function targets and cyclic call graphs are rejected. Function
boundaries and code offsets come from `stack_fixtures.json`, not code discovery.

The abstract stack tracks initialized values and the identity of saved RBX/RBP.
PUSH/POP and local loads/stores propagate those identities. Deallocation discards
slot initialization; LEAVE must refer to a valid local frame. A RET requires a
defined result, zero local stack delta and restored RBX/RBP. Direct calls are
allowed only with aligned stacks, and the whole call graph's stack requirement is
checked against the 512-byte region (including space for the root return token).
Local frames are limited to 128 bytes. The fixtures' maximum analyzed requirement
is 128 bytes below a function's entry SP.

The generated LLVM IR represents RAX, RSI, RBX, RBP and SP explicitly. Callees are
native `noinline` functions receiving shared CPU state, memory and stack pointers.
Each call pushes a synthetic return token, and each return checks that token,
stack balance and callee-saved register values. Additional guards check entry
stack bounds/alignment. RBP-relative local addresses are validated symbolically;
their temporary pointer values are not exposed by the supported contract.

The original x86 module uses real CALL/RET instructions and the host stack. A
small assembly bridge preserves the host's own callee-saved registers, seeds the
fixture RBX/RBP values, invokes each original entry and captures the final guest
registers plus actual RSP delta. The C harness compares those observations with
the translated state and checks guest-memory guards. AOT runs additionally check
guards surrounding their explicit stack region.

| Evidence | Result |
| --- | --- |
| Synthetic functions, each also tested as a root entry | 17 |
| Boundary + seeded random input pairs | 484 + 1,024 |
| Original x86 vs explicit-state AOT x86-64 | 25,636 snapshots; zero differences |
| Original x86 vs explicit-state AOT ARM64 | 25,636 snapshots; zero differences |
| Observed state | RAX, RSI, RBX, RBP, normalized RSP delta and the memory/guard snapshot |
| Original RSP/RBX/RBP restoration and AOT stack guards | Passed |
| Stack/call rejection tests and previous memory/branch regression suite | Passed |

Coverage includes nested calls with frame pointers, callee-saved register
preservation, local spills across a call that changes RSI/RAX, allocation reuse
and both positive and negative call displacements. The earlier memory/forward-
branch experiment still passes its 70,876 comparisons per AOT backend.

This does not compare dead stack contents, real code/stack pointer values or raw
return addresses across architectures. AOT SP is an offset into a test buffer and
return tokens are synthetic module offsets. Accesses to return-address slots,
uninitialized slots and escaping frame pointers are rejected. Recursion, indirect
calls, stack arguments, exceptions, full guest virtual addresses and combined
conditional stack/call CFGs remain unsupported. The stack experiment is separate
from the previous conditional-branch corpus; neither demonstrates a whole game
runtime or completes P1.

## Completed increment: guest code addresses and bounded indirect calls

```sh
python3 recompiler/run_indirect.py
```

The indirect mode extends `stack_lift.py` with an immutable registry mapping
synthetic guest entry addresses to native function pointers. The code base is
`0x200000000`, exercising pointer values above 32 bits. The translated CPU state
adds a resolution-error code and faulting address to the existing five fields.
Known entries resolve to LLVM functions; guest values are never used directly as
native call pointers. Every call additionally checks the target set declared for
that specific instruction in the fixture manifest.

Function boundaries and target sets are supplied explicitly. The analyzer includes
every possible declared indirect edge in cycle detection and worst-case stack
accounting. Missing, duplicate, unknown or unused target declarations are rejected,
as are uninitialized register targets, misaligned calls and memory operands outside
the bounded region. Runtime lookup rejects non-entry addresses; a separate check
rejects a registered function that is not allowed at the current call site.

For the original x86 reference, the harness maps the same module bytes at their
guest code addresses with read/execute protection after copying. It requests a
free mapping with an address hint and fails explicitly if the exact address is
unavailable. It does not replace an existing mapping. Real x86 indirect CALLs
therefore consume exactly the 64-bit guest pointers stored in the fixture memory.
The AOT process resolves these integers without mapping or executing the original
image. Guest code pointers can survive stack spills, memory round trips and
returns as data without being replaced by native pointer values.

| Evidence | Result |
| --- | --- |
| Functions / indirect call sites | 16 / 11 |
| Scalar inputs | 484 boundary pairs + 256 seeded random pairs |
| Callee choices | All 9 ordered pairs from 3 different functions |
| Original x86 vs explicit-state AOT x86-64 | 106,560 snapshots; zero differences |
| Original x86 vs explicit-state AOT ARM64 | 106,560 snapshots; zero differences |
| Controlled invalid-target invocations | 10 passed per AOT backend |
| Original stack/direct-call regression | 25,636 comparisons per AOT backend passed |
| Static rejection tests, including prior CPU contracts | Passed |

The valid corpus covers CALL through RAX/RBX, `[rdi]` and `[rdi+disp8]`, including
the last valid pointer slot; spilled/persisted pointers; changing the callee
between invocations; frames, nested calls and two indirect calls in sequence.
Resolver checks also verify all known entries, reject their interior addresses
and confirm native callable pointers differ from their guest identities.

Resolution failures have an explicit contract: status 1 means unregistered guest
address, status 2 means registered but not allowed at this site. The faulting value
is recorded; errors propagate through callers with SP/RBX/RBP restored. RAX/RSI
are unspecified after failure. This is bounded error cleanup, not exception
handling or transactional memory rollback. Negative cases cover null, unknown,
interior, disallowed and actual native-pointer inputs, both at a root site and
through a direct-call chain. These particular roots perform no guest writes before
failure, so their negative tests require unchanged memory. They do not execute
invalid targets in the x86 reference. Stack invariant corruption still traps.

This is an immutable synthetic registry, not a recovered game CFG, real PRX loader
or complete target resolver. Valid targets outside the declared registry are
rejected; a compatibility fallback still needs design and validation. Indirect
jumps, dynamic code changes, general guest stack addresses
and combined conditional call CFGs remain unsupported. P0's missing game evidence
and P1's remaining correctness/architecture gates remain open.

## Completed increment: synchronous host/guest callbacks

```sh
python3 recompiler/run_callback.py
python3 -m unittest discover -s tests -p 'test_cpu*lift.py' -v
```

The callback experiment uses eight synthetic guest functions, six registered
callback entries and one actual native C host import. The host invokes a guest
callback through an opaque registration handle; guest code can call the C
service, which can synchronously reenter a registered guest callback. Direct
guest calls, an indirect guest call, local frames and repeated service calls
exercise the same stack and address-resolution contracts as previous increments.

The x86 reference patches a dedicated import thunk to an assembly ABI bridge
leading to the native C service. The service calls original guest bytes through
the original entry bridge. AOT guest functions call the C service directly, and
host callback entry resolves the original guest identity through the immutable
registry. The host import is excluded from that guest registry. Guest code
addresses remain integers at `0x200000000` plus their module offsets.

Each callback receives independent CPU state and a fresh guarded 512-byte AOT
stack; guest memory is shared. A thread-local active context is saved/restored
across synchronous entry and exit. Callback depth is explicitly bounded, while
the direct/indirect guest call graph remains acyclic. Handles are scoped to a
context and never reused within it; revoking and reusing a binding slot cannot
reactivate the old handle. These bindings belong to the test harness, not a
production loader or exported runtime API.

| Evidence | Result |
| --- | --- |
| Synthetic functions / callback entries / native imports | 8 / 6 / 1 |
| Scalar inputs | 484 boundary pairs + 256 seeded random pairs |
| Callback combinations | 6 outer × 3 inner × 2 service policies × 2 repeated invocations |
| Original x86 vs explicit-state AOT x86-64 | 53,280 snapshots; zero differences |
| Original x86 vs explicit-state AOT ARM64 | 53,280 snapshots; zero differences |
| Rejection and recovery checks | 10 passed per AOT backend |
| CPU static rejection tests, including previous contracts | 32 tests passed |
| Previous indirect-call corpus | 106,560 snapshots per AOT backend; zero differences |

Snapshots compare RAX/RSI/RBX/RBP, normalized SP delta, shared memory and its
guards, a transition-trace hash, callback/service counts and peak callback depth.
Independent count/depth assertions require the expected nested paths to execute.
Both invocations reuse their registrations, context and shared memory. AOT stack
guards and original x86 stack/register restoration are checked at every callback.
Inputs, original image, bridges, generated IR, manifests, outputs, command logs
and source-hashed verification are retained in `out/recompiler-callback/`.

Negative checks reject null/interior/native-pointer targets, a known guest entry
outside the callback whitelist and the host import address. They also cover a
revoked handle, a stale handle after slot reuse, a fresh binding after the handled
error, bounded reentry failure through a guest-call chain and successful reuse
after clearing that diagnostic. Status 1/2 retains the lookup/allowlist contract;
3 means invalid registration handle, 4 means callback depth limit and 5 means
bridge invariant failure. Reentry failure restores callback context, SP/RBX/RBP
and leaves memory unchanged for the tested path. This is not general rollback or
exception handling. Invalid original x86 calls are not executed.

This validates a synchronous same-thread scalar experiment. It does not support
arbitrary host ABIs, stack arguments, asynchronous/cross-thread callbacks, module
unloading, non-local exits or a complete guest register/flag state. No game code
is exercised, and neither P1 nor the game-dependent P0 gates are complete.
