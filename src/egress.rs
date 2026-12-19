// The egress side of the Liaison (korona-syndicate stage 4a and 4b): attach the
// BPF hook in
// bpf/egress.c to every real interface, keep it attached when an interface appears or goes
// away, feed it the shred signatures this daemon delivers, close a 300 s window
// at a random
// moment inside it, and publish the counters and the closed windows in
// status.json.
// Design: NOTES-4-egress.md F and G, MASTER-LIAISON.md R5.
//
// It never fails the daemon: a kernel that will not take the program leaves the state "off"
// with the reason in status.json, and the shreds keep streaming (D6).

use crate::floor::{self, Sec};
use crate::netlink::{self, EventKind, LinkInfo, Netlink};
use aya::maps::{HashMap, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues};
use aya::programs::tc::{qdisc_add_clsact, NlOptions, SchedClassifierLinkId, TcAttachOptions};
use aya::programs::{LinkOrder, SchedClassifier, TcAttachType};
use aya::Ebpf;
use serde_json::{json, Value};
use std::collections::HashMap as Map;
use std::os::fd::AsFd;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// Compiled from bpf/egress.c by build.rs; no precompiled object is shipped, and
// build-repro.sh pins the sha256 of the bytes clang must produce.
const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/egress.o"));
const PROGRAM: &str = "egress_hook";
static LOADED_BPF_FD: AtomicI32 = AtomicI32::new(-1);

/// Embedded egress eBPF object bytes handed to the kernel loader (C75).
pub fn object_bytes() -> &'static [u8] {
	OBJECT
}

/// Fd of the loaded egress eBPF program, or -1 when off (C77).
pub fn loaded_prog_fd() -> i32 {
	LOADED_BPF_FD.load(Ordering::Relaxed)
}

struct ProgFdGuard;

impl Drop for ProgFdGuard {
	fn drop(&mut self) {
		LOADED_BPF_FD.store(-1, Ordering::Relaxed);
	}
}
// NOTES-4-egress.md F: the ring is 300 one-second slots, so a reader can rebuild 5 minutes.
const RING: u32 = 300;
const CANARY_WINDOW: u32 = 6;
const SIG_QUEUE: usize = 4096;
const POLL: Duration = Duration::from_millis(200);
const READ_EVERY: Duration = Duration::from_secs(1);
// NOTES-4-egress.md F: a window is 300 s, closed at a random moment inside it.
pub const WINDOW_SECS: u64 = 300;
pub const WINDOW_JITTER: u64 = 120;
// status.json keeps the last 12 closed windows (MASTER-LIAISON.md 4.5).
const STATUS_WINDOWS: usize = 12;
// The closed windows kept for the report threads, one thread per region. A thread
// that lags by more than this misses the oldest ones, and they are counted (a
// report is never late by hours).
const PENDING_MAX: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
	Auto,
	Tcx,
	Clsact,
}

impl Mode {
	pub fn parse(text: &str) -> Result<Mode, String> {
		match text {
			"" | "auto" => Ok(Mode::Auto),
			"tcx" => Ok(Mode::Tcx),
			"clsact" => Ok(Mode::Clsact),
			_ => Err(format!("--egress-mode must be auto, tcx or clsact, not {text}.")),
		}
	}
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Count {
	bytes: u64,
	packets: u32,
	shred_sized: u32,
	matches: u32,
	canary: u32,
	variants: u32,
	sec: u64,
}

unsafe impl aya::Pod for Count {}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Sig([u8; 16]);

unsafe impl aya::Pod for Sig {}

// Mirrors struct dst in bpf/egress.c. hist counts the closed seconds of this
// destination;
// cur is the second still open, which the reader folds into its bucket too.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Dst {
	sec: u64,
	cur: u64,
	total: u64,
	max_second: u64,
	hist: [u32; 32],
}

unsafe impl aya::Pod for Dst {}

// / One closed window (NOTES-4-egress.md F). No address, no port, no payload:
// only the
/// derived numbers the report entry carries.
#[derive(Clone, Copy)]
pub struct Window {
	pub start: i64,
	pub close: i64,
    // The wall-clock time of the close, which is what the report entry carries
    // as t. The
    // ring and the window clock run on CLOCK_MONOTONIC, so the wall time is
    // taken at close.
	pub t: i64,
	pub seconds: u32,
	pub host_p20_bps: u64,
	pub host_p50_bps: u64,
	pub shredsize_p20_pps: u64,
	pub shred_match: u64,
	pub top_dst_p20_bps: u64,
	pub canary: u64,
	pub dsts: u32,
	// True when the window map was full and some bytes went to the overflow bucket.
	pub dst_overflow: bool,
}

impl Window {
	fn row(&self) -> Value {
		json!({"start": self.start, "close": self.close, "t": self.t, "seconds": self.seconds,
			"host_p20_bps": self.host_p20_bps, "host_p50_bps": self.host_p50_bps,
			"shredsize_p20_pps": self.shredsize_p20_pps, "shred_match": self.shred_match,
			"top_dst_p20_bps": self.top_dst_p20_bps, "canary": self.canary,
			"dsts": self.dsts, "dst_overflow": self.dst_overflow})
	}
}

#[derive(Default)]
struct Shared {
	state: String,
	mode: String,
	reason: String,
	errors: Vec<String>,
	interfaces: Vec<Value>,
	skipped: Vec<Value>,
	// The slot the counters were read at, and what it and the previous slots held.
	second: i64,
	last: Option<Value>,
	window: Option<Value>,
	canary_age_secs: i64,
	devs: Vec<Value>,
	sigs: u64,
	sigs_dropped: u64,
	// 4b: the closed windows. closed counts them all and recent holds the newest
	// PENDING_MAX, so every region's report thread reads each one from its own place;
	// windows holds the last 12 for status.json.
	window_secs: u32,
	closed: u64,
	recent: Vec<Window>,
	windows: Vec<Value>,
	windows_dropped: u64,
}

impl Shared {
	fn push(&mut self, win: Window) {
		self.closed += 1;
		self.recent.push(win);
		if self.recent.len() > PENDING_MAX {
			self.recent.remove(0);
		}
	}
}

pub struct Egress {
	tx: SyncSender<[u8; 16]>,
	shared: Arc<Mutex<Shared>>,
}

impl Egress {
	/// Hand a delivered shred signature to the hook. One call per distinct signature, so a
	/// Merkle FEC set is entered once (NOTES-4-egress.md E). Never blocks a lane.
	pub fn note(&self, sig: &[u8]) {
		if self.tx.try_send(sig.try_into().unwrap_or([0u8; 16])).is_err() {
			self.shared.lock().unwrap().sigs_dropped += 1;
		}
	}

	/// Every window closed since this reader's last call, oldest first. seen is the
	/// reader's own place (0 at the start), so one region never takes another's window.
	pub fn windows_since(&self, seen: &mut u64) -> Vec<Window> {
		let mut shared = self.shared.lock().unwrap();
		let fresh = shared.closed - *seen;
		let kept = fresh.min(shared.recent.len() as u64);
		shared.windows_dropped += fresh - kept;
		*seen = shared.closed;
		shared.recent[shared.recent.len() - kept as usize..].to_vec()
	}

	pub fn window_secs(&self) -> u32 {
		self.shared.lock().unwrap().window_secs
	}

	pub fn state(&self) -> String {
		self.shared.lock().unwrap().state.clone()
	}

	pub fn status(&self) -> Value {
		let shared = self.shared.lock().unwrap();
		json!({
			"state": shared.state,
			"mode": shared.mode,
			"reason": shared.reason,
			"attach_errors": shared.errors,
			"interfaces": shared.interfaces,
			"skipped": shared.skipped,
			"second": shared.second,
			"last_second": shared.last,
			"window": shared.window,
			"canary_age_secs": shared.canary_age_secs,
			"devices": shared.devs,
			"signatures": shared.sigs,
			"signatures_dropped": shared.sigs_dropped,
			"window_secs": shared.window_secs,
			"windows": shared.windows,
			"windows_dropped": shared.windows_dropped,
		})
	}
}

// Where a report thread gets its closed windows and the egress state for its
// flags. Egress
// implements it; a test can feed windows by hand without attaching a BPF
// program.
pub trait Source: Send + Sync {
	fn windows(&self, seen: &mut u64) -> Vec<Window>;
	fn state(&self) -> String;
}

impl Source for Egress {
	fn windows(&self, seen: &mut u64) -> Vec<Window> {
		self.windows_since(seen)
	}

	fn state(&self) -> String {
		Egress::state(self)
	}
}

/// Start the egress thread. Returns the handle to talk to it and its thread, which the
// / daemon joins like any other. window_secs and jitter are the window clock;
// the defaults
/// are the production 300 s and ±120 s, and a test may shrink them.
pub fn spawn(mode: Mode, window_secs: u32, jitter: u32, stop: Arc<AtomicBool>) ->
	(Egress, JoinHandle<()>) {
	let (tx, rx) = sync_channel::<[u8; 16]>(SIG_QUEUE);
	let window = window_secs.clamp(2, RING);
	let jitter = jitter.min(window / 2);
	let shared = Arc::new(Mutex::new(Shared {
		state: "starting".into(),
		window_secs: window,
		..Shared::default()
	}));
	let worker = {
		let shared = shared.clone();
		thread::spawn(move || worker(mode, window, jitter, stop, rx, &shared))
	};
	(Egress { tx, shared }, worker)
}

fn off(shared: &Arc<Mutex<Shared>>, reason: String) {
	let mut shared = shared.lock().unwrap();
	shared.state = "off".into();
	shared.reason = reason;
}

fn kind_name(arphrd: u16) -> &'static str {
	match arphrd {
		netlink::ARPHRD_ETHER => "ethernet",
		netlink::ARPHRD_NONE => "raw",
		netlink::ARPHRD_LOOPBACK => "loopback",
		_ => "bytes",
	}
}

// Attach external interfaces only. Loopback and local container links
// (bridge, veth) are internal (our design notes C74); physical NICs, tunnels
// and macvlan/ipvlan are attached and counted.
pub fn hook_kind(link: &LinkInfo) -> Result<u8, String> {
	if link.name == "lo" || link.arphrd == netlink::ARPHRD_LOOPBACK {
		return Err(format!("{} is loopback", link.name));
	}
	if matches!(link.kind.as_str(), "bridge" | "veth") {
		return Err(format!("{} is internal {}", link.name, link.kind));
	}
	match link.arphrd {
		netlink::ARPHRD_ETHER => Ok(1),
		netlink::ARPHRD_NONE => Ok(2),
		_ => Ok(0),
	}
}

struct Attached {
	ifindex: u32,
	name: String,
	arphrd: u16,
	link: SchedClassifierLinkId,
}

fn worker(mode: Mode, window_secs: u32, jitter: u32, stop: Arc<AtomicBool>,
	rx: Receiver<[u8; 16]>, shared: &Arc<Mutex<Shared>>) {
	let mut nl = match Netlink::open() {
		Ok(nl) => nl,
		Err(err) => {
			off(shared, format!("netlink: {err}"));
			return;
		}
	};
	let mut bpf = match Ebpf::load(OBJECT) {
		Ok(bpf) => bpf,
		Err(err) => {
			off(shared, format!("bpf load: {err}"));
			return;
		}
	};
	let (mut iface, mut sigs, ring, devs, mut dst, mut salt, mut over) = match (
		bpf.take_map("iface"), bpf.take_map("sigs"), bpf.take_map("ring"),
		bpf.take_map("dev"), bpf.take_map("dst"), bpf.take_map("salt"), bpf.take_map("over")) {
		(Some(iface), Some(sigs), Some(ring), Some(devs), Some(dst), Some(salt), Some(over)) => (
			HashMap::try_from(iface).unwrap(),
			HashMap::try_from(sigs).unwrap(),
			PerCpuArray::try_from(ring).unwrap(),
			PerCpuHashMap::try_from(devs).unwrap(),
			HashMap::try_from(dst).unwrap(),
			aya::maps::Array::try_from(salt).unwrap(),
			PerCpuArray::try_from(over).unwrap(),
		),
		_ => {
			off(shared, "bpf object is missing a map".into());
			return;
		}
	};
	let Some(prog) = bpf.program_mut(PROGRAM) else {
		off(shared, format!("bpf object has no program {PROGRAM}"));
		return;
	};
	let prog: &mut SchedClassifier = match prog.try_into() {
		Ok(prog) => prog,
		Err(err) => {
			off(shared, format!("bpf program: {err}"));
			return;
		}
	};
	if let Err(err) = prog.load() {
		off(shared, format!("bpf load: {err}"));
		return;
	}
	let _fd_guard = ProgFdGuard;
	if let Ok(fd) = prog.fd() {
		LOADED_BPF_FD.store(fd.as_fd().as_raw_fd(), Ordering::Relaxed);
	}

	let mut attached: Map<u32, Attached> = Map::new();
	let links = nl.dump_links().unwrap_or_default();
	for link in &links {
		attach(&mut attached, &mut iface, prog, link, mode, shared);
	}
	let on = !attached.is_empty();
	{
		let mut shared = shared.lock().unwrap();
		shared.state = if on { "on" } else { "off" }.into();
		if !on && shared.reason.is_empty() {
			shared.reason = "no interface the hook can take".into();
		}
	}
	refresh(&ring, &devs, &attached, shared);

    // 4b: the window clock. The first window starts at attach time and closes
    // at a random
    // moment inside it; every later close is window_secs ± jitter after the
    // previous close,
	// so the close is never on a wall-clock grid a sender could time against.
	set_salt(&mut salt, random_u32());
	let shift = (random_u32() % (jitter + 1)) as i64;
	let mut close_at = monotonic_second() + window_secs as i64 - shift;
	let mut read_at = Instant::now();
	while !stop.load(Ordering::Relaxed) {
		while let Ok(sig) = rx.try_recv() {
			if sigs.insert(Sig(sig), 1u8, 0).is_ok() {
				shared.lock().unwrap().sigs += 1;
			}
		}
		if read_at.elapsed() >= READ_EVERY {
			refresh(&ring, &devs, &attached, shared);
			read_at = Instant::now();
			let now = monotonic_second();
			if now >= close_at {
				let close = now.max(close_at);
				close_window(&ring, &mut dst, &mut over, &mut salt, window_secs, close,
					shared);
				let drift = if jitter > 0 {
					(random_u32() % (2 * jitter + 1)) as i64 - jitter as i64
				} else { 0 };
				close_at = close + window_secs as i64 + drift;
			}
		}
		let events = match nl.events(POLL) {
			Ok(events) => events,
			Err(err) => {
				shared.lock().unwrap().errors.push(format!("netlink: {err}"));
				thread::sleep(POLL);
				continue;
			}
		};
		for event in events {
			match event.kind {
				EventKind::Added => {
					attach(&mut attached, &mut iface, prog, &event.link, mode, shared);
					if !attached.is_empty() {
						shared.lock().unwrap().state = "on".into();
					}
				}
				EventKind::Removed => {
					if let Some(gone) = attached.remove(&event.link.ifindex) {
						detach_one(prog, gone, &mut iface, shared);
						let rows = listed(&shared.lock().unwrap().interfaces, &attached);
						shared.lock().unwrap().interfaces = rows;
					}
				}
			}
		}
	}
	for gone in attached.into_values() {
		detach_one(prog, gone, &mut iface, shared);
	}
	refresh(&ring, &devs, &Map::new(), shared);
	let mut shared = shared.lock().unwrap();
	shared.state = "off".into();
	shared.interfaces = Vec::new();
	if shared.reason.is_empty() {
		shared.reason = "stopped".into();
	}
}

fn detach_one(prog: &mut SchedClassifier, gone: Attached,
	iface: &mut HashMap<MapData, u32, u8>, shared: &Arc<Mutex<Shared>>) {
	if let Err(err) = prog.detach(gone.link) {
		shared.lock().unwrap().errors.push(format!("detach {}: {err}", gone.name));
	}
	iface.remove(&gone.ifindex).ok();
}

fn attach(attached: &mut Map<u32, Attached>, iface: &mut HashMap<MapData, u32, u8>,
	prog: &mut SchedClassifier, link: &LinkInfo, mode: Mode, shared: &Arc<Mutex<Shared>>) {
	if attached.contains_key(&link.ifindex) {
		return;
	}
	let kind = match hook_kind(link) {
		Ok(kind) => kind,
		Err(why) => {
			skip(shared, &link.name, &why);
			return;
		}
	};
	let tried = match mode {
		Mode::Clsact => vec![Mode::Clsact],
		Mode::Tcx => vec![Mode::Tcx],
		Mode::Auto => vec![Mode::Tcx, Mode::Clsact],
	};
	let mut why = String::new();
	for want in tried {
		let got = if want == Mode::Tcx {
			prog.attach_with_options(&link.name, TcAttachType::Egress,
				TcAttachOptions::TcxOrder(LinkOrder::default()))
		} else {
			// EEXIST is fine: the qdisc is already there, from us or from someone else.
			let _ = qdisc_add_clsact(&link.name);
			prog.attach_with_options(&link.name, TcAttachType::Egress,
				TcAttachOptions::Netlink(NlOptions::default()))
		};
		match got {
			Ok(handle) => {
				if let Err(err) = iface.insert(link.ifindex, kind, 0) {
					prog.detach(handle).ok();
					shared.lock().unwrap().errors
						.push(format!("attach {}: iface map: {err}", link.name));
					return;
				}
				attached.insert(link.ifindex, Attached { ifindex: link.ifindex,
					name: link.name.clone(),
					arphrd: link.arphrd, link: handle });
				let mut shared = shared.lock().unwrap();
				shared.mode = if want == Mode::Tcx { "tcx" } else { "clsact" }.into();
				shared.interfaces = listed(&shared.interfaces, attached);
				return;
			}
			Err(err) => why = format!("{err}"),
		}
	}
	let mut shared = shared.lock().unwrap();
	shared.errors.push(format!("attach {}: {why}", link.name));
	shared.skipped = skipped(&shared.skipped, &link.name, &why);
}

fn listed(had_rows: &[Value], attached: &Map<u32, Attached>) -> Vec<Value> {
	let had: Map<String, Value> = had_rows.iter()
		.map(|row| (row["name"].as_str().unwrap_or_default().to_string(), row.clone()))
		.collect();
	let mut rows: Vec<Value> = attached.values().map(|one| {
		let up = had.get(&one.name).map(|row| row["attached"].as_bool().unwrap_or(false))
			.unwrap_or(false);
		json!({"name": one.name, "ifindex": one.ifindex, "kind": kind_name(one.arphrd),
			"attached": true, "replaced": !up})
	}).collect();
	rows.sort_by_key(|row| row["ifindex"].as_u64().unwrap_or(0));
	rows
}

fn skipped(had_rows: &[Value], name: &str, why: &str) -> Vec<Value> {
	let mut rows: Vec<Value> = had_rows.iter()
		.filter(|row| row["name"].as_str() != Some(name))
		.cloned().collect();
	rows.push(json!({"name": name, "why": why}));
	rows.sort_by(|a, b| a["name"].as_str().unwrap_or_default()
		.cmp(b["name"].as_str().unwrap_or_default()));
	rows
}

fn monotonic_second() -> i64 {
	let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
	// SAFETY: CLOCK_MONOTONIC into a timespec we own.
	if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
		return -1;
	}
	ts.tv_sec
}

fn row(second: i64, c: &Count) -> Value {
	json!({"second": second, "bytes": c.bytes, "packets": c.packets,
		"shred_sized": c.shred_sized, "matches": c.matches, "canary": c.canary,
		"variants": c.variants})
}

fn skip(shared: &Arc<Mutex<Shared>>, name: &str, why: &str) {
	let mut shared = shared.lock().unwrap();
	shared.skipped = skipped(&shared.skipped, name, why);
}

fn zero() -> Count {
	Count { bytes: 0, packets: 0, shred_sized: 0, matches: 0, canary: 0, variants: 0,
		sec: 0 }
}

fn add_count(dst: &mut Count, src: &Count) {
	dst.bytes += src.bytes;
	dst.packets += src.packets;
	dst.shred_sized += src.shred_sized;
	dst.matches += src.matches;
	dst.canary += src.canary;
	dst.variants += src.variants;
}

fn sum_fresh(values: &PerCpuValues<Count>, expected: u64) -> (Count, bool) {
	let mut out = zero();
	let mut any = false;
	for c in values.iter() {
		if c.sec == expected && c.packets != 0 {
			add_count(&mut out, c);
			any = true;
		}
	}
	(out, any)
}

fn sum_all(values: &PerCpuValues<Count>) -> Count {
	let mut out = zero();
	for c in values.iter() {
		add_count(&mut out, c);
	}
	out
}

fn refresh(ring: &PerCpuArray<MapData, Count>, devs: &PerCpuHashMap<MapData, u32, Count>,
	attached: &Map<u32, Attached>, shared: &Arc<Mutex<Shared>>) {
	let second = monotonic_second();
	if second < 0 {
		shared.lock().unwrap().errors.push("clock_gettime: monotonic clock".into());
		return;
	}
	let at = (second % RING as i64) as u32;
	let mut window = zero();
	let mut seen = 0u32;
	let mut canary_age = -1i64;
	for back in 0..RING {
		let expected = second - back as i64;
		if expected < 0 {
			continue;
		}
		let slot = (at + RING - back) % RING;
		let Ok(values) = ring.get(&slot, 0) else { continue };
		let (c, fresh) = sum_fresh(&values, expected as u64);
		if fresh {
			seen += 1;
		}
		if back < CANARY_WINDOW {
			add_count(&mut window, &c);
		}
		if canary_age < 0 && c.canary != 0 {
			canary_age = back as i64;
		}
	}
	let last = ring.get(&at, 0).ok().map(|values| sum_fresh(&values, second as u64).0);
	let mut rows: Vec<Value> = devs.keys().flatten().filter_map(|ifindex| {
		let values = devs.get(&ifindex, 0).ok()?;
		let c = sum_all(&values);
		let name = attached.get(&ifindex).map(|one| one.name.clone());
		Some(json!({"ifindex": ifindex, "name": name, "bytes": c.bytes,
			"packets": c.packets, "shred_sized": c.shred_sized, "matches": c.matches,
			"canary": c.canary, "variants": c.variants}))
	}).collect();
	rows.sort_by_key(|row| row["ifindex"].as_u64().unwrap_or(0));
	let mut shared = shared.lock().unwrap();
	shared.second = second;
	shared.last = last.map(|c| row(second, &c));
	shared.window = Some(json!({"seconds": seen, "bytes": window.bytes,
		"packets": window.packets, "shred_sized": window.shred_sized,
		"matches": window.matches, "canary": window.canary, "variants": window.variants}));
	shared.canary_age_secs = canary_age;
	shared.devs = rows;
}

// Close one window: read its one-second slots out of the ring, take the destination map while
// the salt of this window still keys it, then clear the map and rotate the salt so the next
// window cannot read this one's entries.
fn close_window(ring: &PerCpuArray<MapData, Count>, dst: &mut HashMap<MapData, u32, Dst>,
	over: &mut PerCpuArray<MapData, Dst>, salt: &mut aya::maps::Array<MapData, u32>,
	window_secs: u32, close: i64, shared: &Arc<Mutex<Shared>>) {
	let window = window_secs as usize;
	let start = close - window as i64 + 1;
	let mut secs: Vec<Sec> = Vec::with_capacity(window);
	let mut seconds = 0u32;
	for back in 0..window as i64 {
		let second = close - back;
		if second < 0 {
			secs.push(Sec::default());
			continue;
		}
		let slot = second.rem_euclid(RING as i64) as u32;
		let c = match ring.get(&slot, 0) {
			Ok(values) => {
				let (c, fresh) = sum_fresh(&values, second as u64);
				if fresh {
					seconds += 1;
				}
				c
			}
			Err(_) => zero(),
		};
		secs.push(Sec { bytes: c.bytes, shred_sized: c.shred_sized as u64,
			matches: c.matches as u64, canary: c.canary as u64 });
	}
	let mut top = 0u64;
	let mut dsts = 0u32;
	let keys: Vec<u32> = dst.keys().flatten().collect();
	for key in &keys {
		if let Ok(d) = dst.get(key, 0) {
			dsts += 1;
			let mut hist = d.hist;
			if d.cur > 0 {
				hist[floor::bucket(d.cur)] += 1;
			}
			let p20 = floor::dst_p20_bps(&hist, window);
			if p20 > top {
				top = p20;
			}
		}
	}
	for key in &keys {
		dst.remove(key).ok();
	}
	// C-0538: the bytes the map refused, merged across CPUs into one histogram, are one more
	// destination in the max. A flood that filled the map cannot hide a steady destination.
	let mut over_hist = [0u32; 32];
	let mut overflow = false;
	if let Ok(rows) = over.get(&0u32, 0) {
		let cpus = rows.len();
		for d in rows.iter() {
			if d.total == 0 && d.cur == 0 {
				continue;
			}
			overflow = true;
			for (k, n) in d.hist.iter().enumerate() {
				over_hist[k] += n;
			}
			if d.cur > 0 {
				over_hist[floor::bucket(d.cur)] += 1;
			}
		}
		let zeros = PerCpuValues::try_from(vec![Dst::default(); cpus]).unwrap();
		over.set(0u32, zeros, 0).ok();
	}
	if overflow {
		let p20 = floor::dst_p20_bps(&over_hist, window);
		if p20 > top {
			top = p20;
		}
	}
	set_salt(salt, random_u32());
	let p = floor::percentiles(&secs, window);
	let win = Window { start, close, t: crate::client::now(), seconds,
		host_p20_bps: p.host_p20_bps, host_p50_bps: p.host_p50_bps,
		shredsize_p20_pps: p.shredsize_p20_pps, shred_match: p.shred_match,
		top_dst_p20_bps: top, canary: p.canary, dsts, dst_overflow: overflow };
	let mut shared = shared.lock().unwrap();
	shared.push(win);
	shared.windows.push(win.row());
	if shared.windows.len() > STATUS_WINDOWS {
		shared.windows.remove(0);
	}
}

// The window salt and the close jitter only need to be unpredictable, not
// cryptographic.
fn random_u32() -> u32 {
	let mut buf = [0u8; 4];
	if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
		use std::io::Read;
		file.read_exact(&mut buf).ok();
	}
	u32::from_le_bytes(buf)
}

fn set_salt(salt: &mut aya::maps::Array<MapData, u32>, value: u32) {
	salt.set(0u32, value, 0).ok();
}

#[cfg(test)]
mod tests {
	use super::*;

	fn win(close: i64) -> Window {
		Window { start: close - 300, close, t: close, seconds: 300, host_p20_bps: 0,
			host_p50_bps: 0, shredsize_p20_pps: 0, shred_match: 0, top_dst_p20_bps: 0,
			canary: 1, dsts: 0, dst_overflow: false }
	}

	fn egress() -> Egress {
		let (tx, _rx) = std::sync::mpsc::sync_channel(1);
		Egress { tx, shared: Arc::new(Mutex::new(Shared::default())) }
	}

	// 2026-12-19 on our test host: with three paid regions each closed window reached only one
	// of them, and New York went overdue while Frankfurt was green.
	#[test]
	fn every_region_gets_every_window() {
		let egress = egress();
		let (mut fra, mut ny) = (0, 0);
		for n in 1..=3 {
			egress.shared.lock().unwrap().push(win(n * 300));
			for seen in [&mut fra, &mut ny] {
				let got: Vec<i64> = egress.windows_since(seen).iter().map(|w| w.close).collect();
				assert_eq!(got, [n * 300]);
				assert!(egress.windows_since(seen).is_empty());
			}
		}
		assert_eq!(egress.shared.lock().unwrap().windows_dropped, 0);
	}

	#[test]
	fn a_slow_region_misses_only_the_oldest_and_they_are_counted() {
		let egress = egress();
		let (mut fast, mut slow) = (0, 0);
		let n = PENDING_MAX as i64 + 2;
		for close in 1..=n {
			egress.shared.lock().unwrap().push(win(close));
			assert_eq!(egress.windows_since(&mut fast).len(), 1);
		}
		let got = egress.windows_since(&mut slow);
		assert_eq!((got.len(), got[0].close, got[PENDING_MAX - 1].close), (PENDING_MAX, 3, n));
		assert_eq!(egress.shared.lock().unwrap().windows_dropped, 2);
	}
}
