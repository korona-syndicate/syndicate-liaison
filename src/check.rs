// Startup build hashes (C75) and the bounded read-only check VM (C77).
//
// Each check program arrives with a `/korona/v1/liaison/keys` answer and runs
// inside fixed step, read, CPU-time, wall-time and memory limits using only
// the seven public read-only primitives documented in README.md:
//   exe_range, mem_text, bpf_info, uname_release, elapsed_us, sha256, hmac.
// Any unknown primitive or limit violation aborts with no answer.

use crate::sign::{hex, sha256_hex};
use ring::hmac;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

pub const REG_COUNT: usize = 16;
pub const MAX_OPS: usize = 32;
pub const MAX_STEP_READ: usize = 65_536;
pub const MAX_TOTAL_READ: usize = 262_144;
pub const MAX_RAW_LEN: usize = 256;
pub const MAX_REG_BYTES: usize = 4_096;
pub const MAX_INPUTS: usize = 8;
pub const MAX_EXPORTS: usize = 8;
pub const MAX_CPU_US: u64 = 200_000;
pub const MAX_WALL_US: u64 = 250_000;

// include/uapi/linux/bpf.h:972 (BPF_OBJ_GET_INFO_BY_FD = 15), 1718, 6659
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildHashes {
	pub exe_sha256: String,
	pub bpf_sha256: String,
}

static STARTUP_HASHES: OnceLock<BuildHashes> = OnceLock::new();

pub fn sha256_file(path: &Path) -> Result<String, String> {
	let mut file = File::open(path)
		.map_err(|e| format!("{}: {e}", path.display()))?;
	let mut hasher = Sha256::new();
	let mut buf = vec![0u8; 65_536];
	loop {
		let n = file
			.read(&mut buf)
			.map_err(|e| format!("{}: {e}", path.display()))?;
		if n == 0 {
			break;
		}
		hasher.update(&buf[..n]);
	}
	Ok(hex(&hasher.finalize()))
}

/// Compute `/proc/self/exe` and embedded egress BPF SHA-256 once at start.
pub fn startup_hashes() -> &'static BuildHashes {
	STARTUP_HASHES.get_or_init(|| {
		let exe = sha256_file(Path::new("/proc/self/exe")).unwrap_or_default();
		let bpf = sha256_hex(crate::egress::object_bytes());
		BuildHashes { exe_sha256: exe, bpf_sha256: bpf }
	})
}

pub struct CheckEnv<'a> {
	pub exe_path: &'a Path,
	pub bpf_fd: i32,
}

impl CheckEnv<'static> {
	pub fn live() -> Self {
		Self {
			exe_path: Path::new("/proc/self/exe"),
			bpf_fd: crate::egress::loaded_prog_fd(),
		}
	}
}

fn thread_cpu_us() -> u64 {
	let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
	// SAFETY: reading this thread's CPU clock into a stack timespec.
	let rc = unsafe {
		libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts)
	};
	if rc != 0 || ts.tv_sec < 0 {
		return 0;
	}
	(ts.tv_sec as u64)
		.saturating_mul(1_000_000)
		.saturating_add((ts.tv_nsec as u64) / 1_000)
}

fn reg_src(idx: u64, init: &[bool; REG_COUNT]) -> Result<usize, String> {
	let i = idx as usize;
	if i >= REG_COUNT || !init[i] {
		return Err(format!("register {i} uninitialized or out of bounds"));
	}
	Ok(i)
}

fn set_reg(
	regs: &mut [Vec<u8>; REG_COUNT],
	init: &mut [bool; REG_COUNT],
	dst: usize,
	val: Vec<u8>,
) -> Result<(), String> {
	if val.len() > MAX_REG_BYTES {
		return Err(format!("register {dst} exceeds {MAX_REG_BYTES} bytes"));
	}
	regs[dst] = val;
	init[dst] = true;
	Ok(())
}

#[repr(C)]
struct BpfInfoAttr {
	bpf_fd: u32,
	info_len: u32,
	info: u64,
}

pub fn run_program(prog: &Value) -> Result<Value, String> {
	run_program_with(prog, &CheckEnv::live())
}

pub fn run_program_with(
	prog: &Value,
	env: &CheckEnv<'_>,
) -> Result<Value, String> {
	if prog.get("v").and_then(Value::as_u64).unwrap_or(1) != 1 {
		return Err("unsupported check program version".into());
	}
	let raw_nonce = prog
		.get("nonce")
		.and_then(Value::as_str)
		.ok_or_else(|| "missing check nonce".to_string())?;
	let nonce_hex = raw_nonce.trim().to_ascii_lowercase();
	if nonce_hex.len() < 32
		|| nonce_hex.len() > 128
		|| !nonce_hex.len().is_multiple_of(2)
	{
		return Err("invalid check nonce length".into());
	}
	let mut nonce_bytes = Vec::with_capacity(nonce_hex.len() / 2);
	for i in (0..nonce_hex.len()).step_by(2) {
		let b = u8::from_str_radix(&nonce_hex[i..i + 2], 16)
			.map_err(|_| "check nonce is not hex".to_string())?;
		nonce_bytes.push(b);
	}

	let ops = prog
		.get("ops")
		.and_then(Value::as_array)
		.ok_or_else(|| "missing check ops".to_string())?;
	if ops.is_empty() || ops.len() > MAX_OPS {
		return Err(format!("op count {} outside 1..={MAX_OPS}", ops.len()));
	}
	let wall_limit_us =
		if let Some(us) = prog.get("max_us").and_then(Value::as_u64) {
			us.min(MAX_WALL_US)
		} else {
			let ms = prog.get("max_ms").and_then(Value::as_u64).unwrap_or(200);
			ms.saturating_mul(1_000).min(MAX_WALL_US)
		};
	if wall_limit_us == 0 {
		return Err("zero check time budget".into());
	}

	let start_wall = Instant::now();
	let start_cpu = thread_cpu_us();
	let mut regs: [Vec<u8>; REG_COUNT] = std::array::from_fn(|_| Vec::new());
	let mut init = [false; REG_COUNT];
	regs[0] = nonce_bytes;
	init[0] = true;

	let mut exe_file: Option<(File, u64)> = None;
	let mut mem_file: Option<(File, u64, u64)> = None;
	let mut scratch = vec![0u8; MAX_STEP_READ];
	let mut total_read = 0usize;
	let mut step_times = Vec::with_capacity(ops.len() + 1);

	for (step_idx, step) in ops.iter().enumerate() {
		step_times.push(Instant::now());
		let op = step
			.get("op")
			.and_then(Value::as_str)
			.ok_or_else(|| "missing op name".to_string())?;
		let dst = step
			.get("dst")
			.and_then(Value::as_u64)
			.ok_or_else(|| "missing dst register".to_string())? as usize;
		if dst == 0 || dst >= REG_COUNT {
			return Err(format!("dst register {dst} out of bounds"));
		}

		match op {
			"exe_range" => {
				let off = step
					.get("off")
					.and_then(Value::as_u64)
					.ok_or_else(|| "exe_range: missing off".to_string())?;
				let len = step
					.get("len")
					.and_then(Value::as_u64)
					.ok_or_else(|| "exe_range: missing len".to_string())?;
				if len == 0 || len > MAX_STEP_READ as u64 {
					return Err(format!("exe_range: invalid len {len}"));
				}
				let n = len as usize;
				let mode = step
					.get("mode")
					.and_then(Value::as_str)
					.unwrap_or("sha256");
				if mode == "raw" && n > MAX_RAW_LEN {
					return Err("exe_range: raw len exceeds limit".into());
				}
				if mode != "sha256" && mode != "raw" {
					return Err(format!("exe_range: unknown mode {mode}"));
				}
				total_read = total_read.saturating_add(n);
				if total_read > MAX_TOTAL_READ {
					return Err("check total read limit exceeded".into());
				}
				if exe_file.is_none() {
					let f = File::open(env.exe_path)
						.map_err(|e| format!("open exe: {e}"))?;
					let size = f
						.metadata()
						.map_err(|e| format!("stat exe: {e}"))?
						.len();
					exe_file = Some((f, size));
				}
				let (f, size) = exe_file.as_ref().unwrap();
				let end = off
					.checked_add(len)
					.ok_or_else(|| "exe_range: offset overflow".to_string())?;
				if end > *size {
					return Err("exe_range: range past executable end".into());
				}
				f.read_exact_at(&mut scratch[..n], off)
					.map_err(|e| format!("exe_range read: {e}"))?;
				let val = if mode == "raw" {
					scratch[..n].to_vec()
				} else {
					Sha256::digest(&scratch[..n]).to_vec()
				};
				set_reg(&mut regs, &mut init, dst, val)?;
			}
			"mem_text" => {
				let off = step
					.get("off")
					.and_then(Value::as_u64)
					.ok_or_else(|| "mem_text: missing off".to_string())?;
				let len = step
					.get("len")
					.and_then(Value::as_u64)
					.ok_or_else(|| "mem_text: missing len".to_string())?;
				if len == 0 || len > MAX_STEP_READ as u64 {
					return Err(format!("mem_text: invalid len {len}"));
				}
				let n = len as usize;
				total_read = total_read.saturating_add(n);
				if total_read > MAX_TOTAL_READ {
					return Err("check total read limit exceeded".into());
				}
				if exe_file.is_none() {
					let f = File::open(env.exe_path)
						.map_err(|e| format!("open exe: {e}"))?;
					let size = f
						.metadata()
						.map_err(|e| format!("stat exe: {e}"))?
						.len();
					exe_file = Some((f, size));
				}
				if mem_file.is_none() {
					let meta = exe_file
						.as_ref()
						.unwrap()
						.0
						.metadata()
						.map_err(|e| format!("exe metadata: {e}"))?;
					let want_maj = libc::major(meta.dev());
					let want_min = libc::minor(meta.dev());
					let want_ino = meta.ino();
					let maps = std::fs::read_to_string("/proc/self/maps")
						.map_err(|e| format!("/proc/self/maps: {e}"))?;
					let mut found = None;
					for line in maps.lines() {
						let mut p = line.split_whitespace();
						let Some(rng) = p.next() else { continue };
						let Some(perm) = p.next() else { continue };
						let _ = p.next();
						let Some(dv) = p.next() else { continue };
						let Some(ino_s) = p.next() else { continue };
						if !perm.starts_with("r-x") {
							continue;
						}
						if ino_s.parse::<u64>().ok() != Some(want_ino) {
							continue;
						}
						let Some((mj, mn)) = dv.split_once(':') else {
							continue;
						};
						let mj = u32::from_str_radix(mj, 16).ok();
						let mn = u32::from_str_radix(mn, 16).ok();
						if mj != Some(want_maj) || mn != Some(want_min) {
							continue;
						}
						let Some((s_hex, e_hex)) = rng.split_once('-') else {
							continue;
						};
						let st = u64::from_str_radix(s_hex, 16).ok();
						let en = u64::from_str_radix(e_hex, 16).ok();
						if let (Some(st), Some(en)) = (st, en) {
							if en > st {
								found = Some((st, en - st));
								break;
							}
						}
					}
					let (vma_base, vma_len) = found.ok_or_else(|| {
						"r-xp text mapping not found".to_string()
					})?;
					let mf = File::open("/proc/self/mem")
						.map_err(|e| format!("/proc/self/mem: {e}"))?;
					mem_file = Some((mf, vma_base, vma_len));
				}
				let (mf, vma_base, vma_len) = mem_file.as_ref().unwrap();
				let end = off
					.checked_add(len)
					.ok_or_else(|| "mem_text: offset overflow".to_string())?;
				if end > *vma_len {
					return Err("mem_text: range past mapped text".into());
				}
				let addr = vma_base
					.checked_add(off)
					.ok_or_else(|| "mem_text: address overflow".to_string())?;
				mf.read_exact_at(&mut scratch[..n], addr)
					.map_err(|e| format!("mem_text read: {e}"))?;
				let digest = Sha256::digest(&scratch[..n]).to_vec();
				set_reg(&mut regs, &mut init, dst, digest)?;
			}
			"bpf_info" => {
				let val = if env.bpf_fd < 0 {
					b"0000000000000000:0:0:0".to_vec()
				} else {
					let mut info = [0u8; 256];
					let mut attr = BpfInfoAttr {
						bpf_fd: env.bpf_fd as u32,
						info_len: info.len() as u32,
						info: info.as_mut_ptr() as u64,
					};
					let sz = std::mem::size_of::<BpfInfoAttr>();
					// SAFETY: read-only query into 256-byte stack buffer.
					let rc = unsafe {
						libc::syscall(
							libc::SYS_bpf,
							BPF_OBJ_GET_INFO_BY_FD,
							&mut attr as *mut BpfInfoAttr,
							sz,
						)
					};
					if rc < 0 {
						let e = std::io::Error::last_os_error();
						return Err(format!("bpf_info: {e}"));
					}
					let id = u32::from_ne_bytes([
						info[4], info[5], info[6], info[7],
					]);
					let tag = hex(&info[8..16]);
					let jited = u32::from_ne_bytes([
						info[16], info[17], info[18], info[19],
					]);
					let xlated = u32::from_ne_bytes([
						info[20], info[21], info[22], info[23],
					]);
					format!("{tag}:{id}:{xlated}:{jited}").into_bytes()
				};
				set_reg(&mut regs, &mut init, dst, val)?;
			}
			"uname_release" => {
				// SAFETY: utsname is POD; uname writes NUL-terminated arrays.
				let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
				let rc = unsafe { libc::uname(&mut uts) };
				if rc != 0 {
					let e = std::io::Error::last_os_error();
					return Err(format!("uname: {e}"));
				}
				let raw: &[u8] = unsafe {
					std::slice::from_raw_parts(
						uts.release.as_ptr() as *const u8,
						uts.release.len(),
					)
				};
				let end = raw
					.iter()
					.position(|b| *b == 0)
					.unwrap_or(raw.len());
				set_reg(&mut regs, &mut init, dst, raw[..end].to_vec())?;
			}
			"elapsed_us" => {
				let from = step
					.get("from")
					.and_then(Value::as_u64)
					.unwrap_or(0) as usize;
				if from > step_idx {
					return Err("elapsed_us: future step reference".into());
				}
				let us = Instant::now()
					.duration_since(step_times[from])
					.as_micros() as u64;
				let raw_us = us.to_string().into_bytes();
				set_reg(&mut regs, &mut init, dst, raw_us)?;
			}
			"sha256" => {
				let inputs = step
					.get("in")
					.and_then(Value::as_array)
					.ok_or_else(|| "sha256: missing in array".to_string())?;
				if inputs.is_empty() || inputs.len() > MAX_INPUTS {
					return Err("sha256: invalid input count".into());
				}
				let mut hasher = Sha256::new();
				for item in inputs {
					let idx = item
						.as_u64()
						.ok_or_else(|| "sha256: bad register".to_string())?;
					let r = reg_src(idx, &init)?;
					let len_be = (regs[r].len() as u16).to_be_bytes();
					hasher.update(len_be);
					hasher.update(&regs[r]);
				}
				set_reg(&mut regs, &mut init, dst, hasher.finalize().to_vec())?;
			}
			"hmac" => {
				let key_idx = step
					.get("key")
					.and_then(Value::as_u64)
					.ok_or_else(|| "hmac: missing key register".to_string())?;
				let kr = reg_src(key_idx, &init)?;
				let inputs = step
					.get("in")
					.and_then(Value::as_array)
					.ok_or_else(|| "hmac: missing in array".to_string())?;
				if inputs.is_empty() || inputs.len() > MAX_INPUTS {
					return Err("hmac: invalid input count".into());
				}
				let key = hmac::Key::new(hmac::HMAC_SHA256, &regs[kr]);
				let mut ctx = hmac::Context::with_key(&key);
				for item in inputs {
					let idx = item
						.as_u64()
						.ok_or_else(|| "hmac: bad register".to_string())?;
					let r = reg_src(idx, &init)?;
					let len_be = (regs[r].len() as u16).to_be_bytes();
					ctx.update(&len_be);
					ctx.update(&regs[r]);
				}
				let tag = ctx.sign().as_ref().to_vec();
				set_reg(&mut regs, &mut init, dst, tag)?;
			}
			other => return Err(format!("forbidden primitive: {other}")),
		}

		let wall_us = start_wall.elapsed().as_micros() as u64;
		let cpu_us = thread_cpu_us().saturating_sub(start_cpu);
		if wall_us > wall_limit_us || cpu_us > MAX_CPU_US {
			return Err("check time limit exceeded".into());
		}
	}

	let out_idx = prog
		.get("out")
		.and_then(Value::as_u64)
		.ok_or_else(|| "missing out register".to_string())?;
	let out_reg = reg_src(out_idx, &init)?;
	if out_reg == 0 {
		return Err("out register cannot be raw nonce reg 0".into());
	}

	let mut exports = Map::new();
	if let Some(list) = prog.get("export").and_then(Value::as_array) {
		if list.len() > MAX_EXPORTS {
			return Err("too many exported registers".into());
		}
		for item in list {
			let idx = item
				.as_u64()
				.ok_or_else(|| "export: bad register".to_string())?;
			let r = reg_src(idx, &init)?;
			if r == 0 {
				return Err("cannot export nonce register 0".into());
			}
			exports.insert(r.to_string(), Value::String(hex(&regs[r])));
		}
	}

	Ok(json!({
		"nonce": nonce_hex,
		"out": hex(&regs[out_reg]),
		"export": exports,
	}))
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::io::Write;
	use std::os::unix::io::AsRawFd;

	const NONCE: &str =
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

	#[test]
	fn startup_hashes_cover_self_exe_and_embedded_bpf_object() {
		let h = startup_hashes();
		assert_eq!(h.exe_sha256.len(), 64);
		assert_eq!(h.bpf_sha256.len(), 64);
		assert_eq!(h.bpf_sha256, sha256_hex(crate::egress::object_bytes()));
		let self_sha = sha256_file(Path::new("/proc/self/exe")).unwrap();
		assert_eq!(h.exe_sha256, self_sha);
	}

	#[test]
	fn honest_program_runs_all_seven_primitives_and_matches_expected_hmac() {
		let prog = json!({
			"v": 1,
			"nonce": NONCE,
			"max_ms": 200,
			"ops": [
				{"op": "exe_range", "dst": 1, "off": 0, "len": 64},
				{
					"op": "exe_range",
					"dst": 2,
					"off": 0,
					"len": 4,
					"mode": "raw"
				},
				{"op": "mem_text", "dst": 3, "off": 0, "len": 64},
				{"op": "bpf_info", "dst": 4},
				{"op": "uname_release", "dst": 5},
				{"op": "elapsed_us", "dst": 6, "from": 0},
				{"op": "sha256", "dst": 7, "in": [0, 1, 2, 3]},
				{"op": "hmac", "dst": 8, "key": 0, "in": [7, 4, 5, 6]}
			],
			"out": 8,
			"export": [4, 5, 6]
		});
		let ans = run_program(&prog).expect("honest check program must pass");
		assert_eq!(ans["nonce"], NONCE);
		assert_eq!(ans["out"].as_str().unwrap().len(), 64);
		let exp = ans["export"].as_object().unwrap();
		let b4 = crate::sign::unhex(exp["4"].as_str().unwrap());
		assert_eq!(String::from_utf8(b4).unwrap(), "0000000000000000:0:0:0");
		let b5 = crate::sign::unhex(exp["5"].as_str().unwrap());
		assert!(!String::from_utf8(b5).unwrap().is_empty());
		let b6 = crate::sign::unhex(exp["6"].as_str().unwrap());
		let elapsed: u64 = String::from_utf8(b6).unwrap().parse().unwrap();
		assert!(elapsed < 200_000);
	}

	#[test]
	fn one_changed_byte_on_disk_or_in_mapped_text_changes_check_output() {
		let name = format!("korona-check-exe-{}", std::process::id());
		let path = std::env::temp_dir().join(name);
		let mut orig = vec![0x90u8; 8192];
		orig[..4].copy_from_slice(b"\x7fELF");
		{
			let mut f = File::create(&path).unwrap();
			f.write_all(&orig).unwrap();
		}
		let f = File::open(&path).unwrap();
		let prot_rx = libc::PROT_READ | libc::PROT_EXEC;
		let prot_rwx = prot_rx | libc::PROT_WRITE;
		let map_ptr = unsafe {
			libc::mmap(
				std::ptr::null_mut(),
				orig.len(),
				prot_rx,
				libc::MAP_PRIVATE,
				f.as_raw_fd(),
				0,
			)
		};
		assert_ne!(map_ptr, libc::MAP_FAILED);

		let prog = json!({
			"v": 1,
			"nonce": NONCE,
			"max_ms": 200,
			"ops": [
				{"op": "exe_range", "dst": 1, "off": 0, "len": 4096},
				{"op": "mem_text", "dst": 2, "off": 0, "len": 4096},
				{"op": "hmac", "dst": 3, "key": 0, "in": [1, 2]}
			],
			"out": 3
		});
		let env = CheckEnv { exe_path: &path, bpf_fd: -1 };
		let honest = run_program_with(&prog, &env).unwrap();

		unsafe {
			assert_eq!(libc::mprotect(map_ptr, 4096, prot_rwx), 0);
			*(map_ptr as *mut u8).add(1337) ^= 0x01;
			assert_eq!(libc::mprotect(map_ptr, 4096, prot_rx), 0);
		}
		let mem_tampered = run_program_with(&prog, &env).unwrap();
		assert_ne!(mem_tampered["out"], honest["out"]);
		unsafe {
			libc::munmap(map_ptr, orig.len());
		}

		let mut modified = orig.clone();
		modified[2048] ^= 0x80;
		std::fs::write(&path, &modified).unwrap();
		let f2 = File::open(&path).unwrap();
		let map_ptr2 = unsafe {
			libc::mmap(
				std::ptr::null_mut(),
				modified.len(),
				prot_rx,
				libc::MAP_PRIVATE,
				f2.as_raw_fd(),
				0,
			)
		};
		assert_ne!(map_ptr2, libc::MAP_FAILED);
		let disk_tampered = run_program_with(&prog, &env).unwrap();
		unsafe {
			libc::munmap(map_ptr2, modified.len());
		}
		std::fs::remove_file(&path).ok();
		assert_ne!(disk_tampered["out"], honest["out"]);
	}

	#[test]
	fn forbidden_primitives_and_resource_limits_are_refused() {
		let bad_ops = [
			"read_file",
			"write_file",
			"exec",
			"shell",
			"socket",
			"connect",
			"",
		];
		for forbidden in bad_ops {
			let prog = json!({
				"v": 1,
				"nonce": NONCE,
				"ops": [{"op": forbidden, "dst": 1}],
				"out": 1
			});
			let err = run_program(&prog).unwrap_err();
			assert!(err.contains("forbidden primitive"), "{forbidden}: {err}");
		}

		let many: Vec<Value> = (0..33)
			.map(|_| json!({"op": "uname_release", "dst": 1}))
			.collect();
		let p_many = json!({"v": 1, "nonce": NONCE, "ops": many, "out": 1});
		assert!(run_program(&p_many).is_err());

		let big_step = json!({
			"v": 1,
			"nonce": NONCE,
			"ops": [{"op": "exe_range", "dst": 1, "off": 0, "len": 65_537}],
			"out": 1
		});
		assert!(run_program(&big_step).is_err());

		let five: Vec<Value> = (0..5)
			.map(|_| {
				json!({"op": "exe_range", "dst": 1, "off": 0, "len": 65_536})
			})
			.collect();
		let p_five = json!({"v": 1, "nonce": NONCE, "ops": five, "out": 1});
		assert!(run_program(&p_five).is_err());

		let raw_big = json!({
			"v": 1,
			"nonce": NONCE,
			"ops": [{
				"op": "exe_range",
				"dst": 1,
				"off": 0,
				"len": 257,
				"mode": "raw"
			}],
			"out": 1
		});
		assert!(run_program(&raw_big).is_err());

		let zero_time = json!({
			"v": 1,
			"nonce": NONCE,
			"max_us": 0,
			"ops": [{"op": "uname_release", "dst": 1}],
			"out": 1
		});
		assert!(run_program(&zero_time).is_err());

		let overwrite_nonce = json!({
			"v": 1,
			"nonce": NONCE,
			"ops": [{"op": "uname_release", "dst": 0}],
			"out": 1
		});
		assert!(run_program(&overwrite_nonce).is_err());

		let uninit_src = json!({
			"v": 1,
			"nonce": NONCE,
			"ops": [{"op": "sha256", "dst": 1, "in": [9]}],
			"out": 1
		});
		assert!(run_program(&uninit_src).is_err());
	}
}
