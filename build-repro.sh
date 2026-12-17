#!/usr/bin/env bash
# Two independent release builds of the same commit must give the same sha256,
# and the binary must be static musl so it runs on any x86_64 host.
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$crate"
target=x86_64-unknown-linux-musl
target_root="${TARGET_ROOT:-$crate/target-repro}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
# Last commit that touched this crate: the timestamp the build is dated with.
epoch="$(git log -1 --format=%ct -- .)"

# The egress BPF object is embedded in the binary (src/egress.rs include_bytes!), so the
# release build checks it too: the clang line below must give the pinned bytes. Measured on
# vader 2026-12-16 with clang 21.1.8 (6ubuntu1): two runs give the same sha256.
bpf_sum=e7573f99d5b69580d44fe54bb5e3d24d2a69d063c2d213517df56d005c726d5c
clang -O2 -g -target bpfel -I/usr/include/x86_64-linux-gnu -Wall \
	-c bpf/egress.c -o "$target_root/egress-check.o"
got="$(sha256sum "$target_root/egress-check.o" | cut -d' ' -f1)"
stored="$(sha256sum bpf/egress.o | cut -d' ' -f1)"
rm -f "$target_root/egress-check.o"
if [ "$got" != "$bpf_sum" ] || [ "$stored" != "$bpf_sum" ]; then
	echo "BPF OBJECT MISMATCH: clang gave $got, bpf/egress.o holds $stored, the pin is $bpf_sum"
	echo "rebuild bpf/egress.o with the clang line in this script, then update the pin here"
	exit 1
fi
echo "bpf/egress.o  $bpf_sum"

for n in 1 2; do
	dir="$target_root/korona-liaison-build-$n"
	rm -rf "$dir"
	mkdir -p "$dir"
	# vader has no musl-gcc, so ring's C is compiled with the host gcc for the
	# musl target (measured on vader 2026-12-16: it links statically and runs).
	flags="--remap-path-prefix=$crate=/src --remap-path-prefix=$dir=/build"
	flags="$flags --remap-path-prefix=$cargo_home=/cargo"
	flags="$flags -C codegen-units=1 -C link-arg=-Wl,--build-id=none"
	SOURCE_DATE_EPOCH="$epoch" CARGO_TARGET_DIR="$dir" CC_x86_64_unknown_linux_musl=cc \
		RUSTFLAGS="$flags" cargo build --release --locked --target "$target"
done

first=""
for n in 1 2; do
	bin="$target_root/korona-liaison-build-$n/$target/release/korona-liaison"
	sum="$(sha256sum "$bin" | cut -d' ' -f1)"
	echo "$sum  build $n"
	file "$bin"
	if [ -z "$first" ]; then
		first="$sum"
	elif [ "$first" != "$sum" ]; then
		echo "NOT REPRODUCIBLE: build 1 and build 2 differ"
		exit 1
	fi
done
echo "REPRODUCIBLE: both builds are $first"
