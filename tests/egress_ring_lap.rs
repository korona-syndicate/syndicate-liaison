// Proof for the stale ring-lap fix: with a 4-slot ring, a packet sent at second S and a
// packet sent at S+4 land in the same slot. The hook must stamp the slot and zero it when
// the second changes, so the slot reports one packet, not two.
//
// Run it with:
//   KORONA_EGRESS_RING_LAP=1 timeout 120 cargo test --locked --test egress_ring_lap -- --nocapture
// For the base proof, build a ring_size-only object (no sec stamp) and add
// KORONA_EGRESS_EXPECT_STALE=1 KORONA_EGRESS_COUNT=nosec KORONA_EGRESS_OBJECT=<path>.

use aya::maps::{Array, HashMap, MapData, PerCpuArray};
use aya::programs::tc::{qdisc_add_clsact, NlOptions, SchedClassifierLinkId, TcAttachOptions};
use aya::programs::{SchedClassifier, TcAttachType};
use aya::EbpfLoader;
use std::env;
use std::ffi::CString;
use std::fs;
use std::net::UdpSocket;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Clone, Copy)]
struct CountSec {
	bytes: u64,
	packets: u32,
	shred_sized: u32,
	matches: u32,
	canary: u32,
	variants: u32,
	sec: u64,
}

unsafe impl aya::Pod for CountSec {}

#[repr(C)]
#[derive(Clone, Copy)]
struct CountNoSec {
	bytes: u64,
	packets: u32,
	shred_sized: u32,
	matches: u32,
	canary: u32,
	variants: u32,
}

unsafe impl aya::Pod for CountNoSec {}

#[test]
fn ring_lap_stale() {
	if env::var("KORONA_EGRESS_RING_LAP").is_err() {
		eprintln!("set KORONA_EGRESS_RING_LAP=1 to run the ring-lap proof");
		return;
	}
	let object = env::var("KORONA_EGRESS_OBJECT")
		.unwrap_or_else(|_| "bpf/egress.o".to_string());
	let bytes = fs::read(&object).unwrap();
	let nosec = env::var("KORONA_EGRESS_COUNT").as_deref() == Ok("nosec");
	let expect_stale = env::var("KORONA_EGRESS_EXPECT_STALE").is_ok();

	let mut loader = EbpfLoader::new();
	loader.override_global("ring_size", &4u32, true);
	let mut bpf = loader.load(&bytes).unwrap();
	let ring_map = bpf.take_map("ring").expect("ring map");
	let mut iface = HashMap::<MapData, u32, u8>::try_from(bpf.take_map("iface").expect("iface map"))
		.unwrap();
	let prog: &mut SchedClassifier = bpf.program_mut("egress_hook").expect("program")
		.try_into().expect("sched classifier");
	prog.load().unwrap();


	run("ip", &["link", "add", "ckr0", "type", "veth", "peer", "name", "ckr1"]);
	run("ip", &["netns", "add", "ckr"]);
	run("ip", &["link", "set", "ckr1", "netns", "ckr"]);
	run("ip", &["addr", "add", "10.82.0.1/24", "dev", "ckr0"]);
	run("ip", &["netns", "exec", "ckr", "ip", "addr", "add", "10.82.0.2/24", "dev", "ckr1"]);
	run("ip", &["link", "set", "ckr0", "up"]);
	run("ip", &["netns", "exec", "ckr", "ip", "link", "set", "ckr1", "up"]);
	let _ = qdisc_add_clsact("ckr0");
	let handle: SchedClassifierLinkId = prog.attach_with_options("ckr0", TcAttachType::Egress,
		TcAttachOptions::Netlink(NlOptions::default())).unwrap();
	let idx = ifindex("ckr0");
	iface.insert(idx, 1u8, 0).unwrap();

	let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
	let start = next_second();
	eprintln!("send1 at {}", monotonic_second());
	sock.send_to(b"ring-lap-one", "10.82.0.2:19991").unwrap();
	wait_until_second(start + 4);
	eprintln!("send2 at {}", monotonic_second());
	sock.send_to(b"ring-lap-two", "10.82.0.2:19991").unwrap();
	thread::sleep(Duration::from_millis(250));

	let slot = (start % 4) as u32;
	eprintln!("start {start} expected {}", start + 4);
	let packets = if nosec {
		let ring = Array::<MapData, CountNoSec>::try_from(ring_map).unwrap();
		ring.get(&slot, 0).unwrap().packets
	} else {
		let ring = PerCpuArray::<MapData, CountSec>::try_from(ring_map).unwrap();
		let expected = (start + 4) as u64;
		let values = ring.get(&slot, 0).unwrap();
		for (cpu, c) in values.iter().enumerate() {
			eprintln!("slot {slot} cpu {cpu} sec {} packets {}", c.sec, c.packets);
		}
		values.iter().filter(|c| c.sec == expected).map(|c| c.packets).sum::<u32>()
	};
	prog.detach(handle).ok();
	run("ip", &["netns", "del", "ckr"]);

	if expect_stale {
		assert!(packets >= 2, "base ring lap did not accumulate the stale slot");
		eprintln!("ring lap: stale slot accumulated {packets} packets");
	} else {
		assert_eq!(packets, 1, "ring lap kept a stale slot");
		eprintln!("ring lap: slot {slot} reported {packets} packet after the lap");
	}
}

fn run(cmd: &str, args: &[&str]) {
	let out = Command::new(cmd).args(args).output().unwrap();
	assert!(out.status.success(), "{cmd} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn ifindex(name: &str) -> u32 {
	let c = CString::new(name).unwrap();
	let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
	assert!(idx != 0, "{name}: {}", std::io::Error::last_os_error());
	idx
}

fn monotonic_second() -> i64 {
	let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
	// SAFETY: CLOCK_MONOTONIC into a timespec we own.
	if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
		panic!("clock_gettime");
	}
	ts.tv_sec
}

fn next_second() -> i64 {
	let target = monotonic_second() + 1;
	wait_until_second(target);
	target
}

fn wait_until_second(target: i64) {
	while monotonic_second() < target {
		thread::sleep(Duration::from_millis(10));
	}
	let _ = Instant::now();
}
