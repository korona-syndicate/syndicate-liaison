// The egress eBPF program is compiled from bpf/egress.c at build time, never
// shipped precompiled (the owner 12-16: "don't put binaries in that are
// precompiled"). clang's output is byte-identical across runs and machines with
// these flags: -fdebug-compilation-dir=. keeps the build folder's path out of
// the debug info, so anyone who builds in any folder gets the same object
// (build-repro.sh checks its sha256).
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
	println!("cargo:rerun-if-changed=bpf/egress.c");
	let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("egress.o");
	let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
	let ok = Command::new(&clang)
		.args([
			"-O2", "-g", "-target", "bpfel", "-fdebug-compilation-dir=.",
			"-I/usr/include/x86_64-linux-gnu", "-Wall", "-c", "bpf/egress.c",
			"-o",
		])
		.arg(&out)
		.status()
		.expect("clang is needed to compile bpf/egress.c");
	assert!(ok.success(), "clang failed on bpf/egress.c");
}
