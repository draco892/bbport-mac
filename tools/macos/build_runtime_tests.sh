#!/usr/bin/env bash
# Native executables for test_runtime.py, test_sema.py and test_content.py.
# Build the native GPU first with bash tools/macos/build_gpu_native.sh.
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."
deps=${BB_DEPS_ARM64:-$PWD/deps-arm64}
gpu=${BB_GPU_PROCESS:-$PWD/out/gpu-arm64/bb-gpu}
out=${BB_RUNTIME_TEST_DIR:-$PWD/out}
[[ -f "$deps/lib/libSDL3.dylib" ]] || { echo "Missing ARM64 SDL3 in $deps" >&2; exit 1; }
[[ -f "$(dirname "$gpu")/libbbgpu.dylib" ]] || { echo "Missing ARM64 GPU library next to $gpu" >&2; exit 1; }
deps=$(cd "$deps" && pwd)
gpu_dir=$(cd "$(dirname "$gpu")" && pwd)
mkdir -p "$out/runtime-test-objects"
out=$(cd "$out" && pwd)
objects="$out/runtime-test-objects"
flags=(-arch arm64 -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-ignored-attributes -DBB_LOW_HEAP_IMPL
       -I"$PWD" -I"$PWD/src" -I"$deps/include")
runtime=("$PWD"/src/runtime*.c)
atrac=("$PWD"/third_party/LibAtrac9/C/src/*.c)
(
    cd "$objects"
    clang -arch arm64 -std=c99 -O2 -w -c "${atrac[@]}"
    clang "${flags[@]}" -c "${runtime[@]}"
)
inputs=()
for source in "${runtime[@]}" "${atrac[@]}"; do
    inputs+=("$objects/$(basename "$source" .c).o")
done
for test in runtime sema; do
    clang "${flags[@]}" "tests/test_$test.c" "${inputs[@]}" "$gpu_dir/libbbgpu.dylib" \
        "$deps/lib/libSDL3.dylib" -Wl,-export_dynamic -Wl,-rpath,"$gpu_dir" -Wl,-rpath,"$deps/lib" \
        -o "$out/$test-test"
done
clang "${flags[@]}" tests/test_content.c "$objects/runtime_content.o" -o "$out/content-test"
echo "Built ARM64 runtime-test, sema-test and content-test in $out"
