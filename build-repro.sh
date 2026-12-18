#!/usr/bin/env bash
# Two independent release builds of the same commit must give the same sha256,
# and the binary must be static musl so it runs on any x86_64 host.
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$crate"
target=x86_64-unknown-linux-musl
target_root="${TARGET_ROOT:-$crate/target-repro}"
mkdir -p "$target_root"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
# Last commit that touched this crate: the timestamp the build is dated with.
epoch="$(git log -1 --format=%ct -- .)"

# The egress BPF object is compiled from bpf/egress.c by build.rs (never shipped
# precompiled) and embedded in the binary. Check that clang gives the pinned
# bytes here, with the same flags as build.rs, so a different clang shows up
# before the binary does.
bpf_sum=f2e2dc060904507f17a4b11e837a4e4e94e3e82c0afaf458325f2ea5e74a54d8
clang -O2 -g -target bpfel -fdebug-compilation-dir=. \
	-I/usr/include/x86_64-linux-gnu -Wall \
	-c bpf/egress.c -o "$target_root/egress-check.o"
got="$(sha256sum "$target_root/egress-check.o" | cut -d' ' -f1)"
rm -f "$target_root/egress-check.o"
if [ "$got" != "$bpf_sum" ]; then
	echo "BPF OBJECT MISMATCH: clang gave $got, the pin is $bpf_sum"
	echo "  check your clang version"
	exit 1
fi
echo "egress eBPF object  $bpf_sum"

for n in 1 2; do
	dir="$target_root/syndicate-liaison-build-$n"
	rm -rf "$dir"
	mkdir -p "$dir"
	# our build host has no musl-gcc, so ring's C is compiled with the host gcc for the
	# musl target (measured on our build host 2026-12-16: it links statically and runs).
	flags="--remap-path-prefix=$crate=/src --remap-path-prefix=$dir=/build"
	flags="$flags --remap-path-prefix=$cargo_home=/cargo"
	flags="$flags -C codegen-units=1 -C link-arg=-Wl,--build-id=none"
	SOURCE_DATE_EPOCH="$epoch" CARGO_TARGET_DIR="$dir" CC_x86_64_unknown_linux_musl=cc \
		RUSTFLAGS="$flags" cargo build --release --locked --target "$target"
done

first=""
for n in 1 2; do
	dir="$target_root/syndicate-liaison-build-$n/$target/release"
	bin="$dir/syndicate-liaison"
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
