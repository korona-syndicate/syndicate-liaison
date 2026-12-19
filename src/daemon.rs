// The Liaison daemon (korona-syndicate stage 2b): it keeps the path open to each region's
// Private sender, holds the DATA keys the site hands out, decrypts the feed and writes the
// plaintext to the local output socket.
// Wire protocol: src/wire.rs. Design: MASTER-LIAISON.md 9-11.

use crate::client::{now, Client};
use crate::http;
use crate::sign::Machine;
use crate::state::{self, MachineState};
use crate::wire;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{
	AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering,
};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const REGIONS: [&str; 3] = ["ams", "fra", "ny"];
// 11: a KEEPALIVE every 5 s, and a re-HELLO when the sender stops ACKing for 15 s.
pub const KEEPALIVE_SECS: u64 = 5;
pub const ACK_STOP_SECS: u64 = 15;
// While no COOKIE has arrived, the HELLO goes out this often.
pub const HELLO_RETRY_SECS: u64 = 2;
// A key fetch is never more often than this; a lane with no keys or an unknown
// packet period waits KEY_RETRY_MIN between requests (11).
pub const KEY_FETCH_MIN: Duration = Duration::from_secs(1);
pub const KEY_RETRY_MIN: Duration = Duration::from_secs(5);
/// How long before a period ends the next period's keys are fetched (inside the site's 60 s
/// next-key window, R6: site/korona-liaison/lib.php,
/// KORONA_LIAISON_NEXT_KEY_WINDOW).
const KEY_PREFETCH_S: i64 = 45;
// Overlap for the previous period's key after rollover: covers six 5 s sender
// pulls (quasar/src/seats.rs:50 PULL_SECS) so in-flight DATA still opens.
const PREV_KEY_OVERLAP: Duration = Duration::from_secs(30);
pub const STATUS_EVERY: Duration = Duration::from_secs(2);
pub const ME_EVERY: Duration = Duration::from_secs(2);
pub const RECV_BATCH: usize = 32;
pub const RECV_TIMEOUT: Duration = Duration::from_millis(50);
pub const DATA_RCVBUF: libc::c_int = 16 * 1024 * 1024;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
	STOP.store(true, Ordering::Relaxed);
}

// systemd stops a service with SIGTERM. The daemon exits on it after the last batch.
fn install_stop() {
	unsafe {
		libc::signal(libc::SIGTERM, on_stop as *const () as libc::sighandler_t);
		libc::signal(libc::SIGINT, on_stop as *const () as libc::sighandler_t);
	}
}

#[derive(Clone, Copy, Default)]
pub struct Outputs {
	pub leader: Option<SocketAddr>,
	pub complete: Option<SocketAddr>,
}

#[derive(Clone)]
pub struct Config {
	pub site: String,
	pub dir: PathBuf,
	// Empty: every paid lease this machine holds.
	pub regions: Vec<String>,
	// region -> outputs. The key "" is the default for every region.
	pub outputs: HashMap<String, Outputs>,
	pub keepalive: Duration,
	pub ack_stop: Duration,
	// Test-only: a sender on loopback. Never set on a real box: 11 says the Liaison must
	// not send to itself.
	pub allow_loopback_sender: bool,
	pub status_file: PathBuf,
	pub status_every: Duration,
	pub me_every: Duration,
	// Test-only: how long before a period ends the next period's keys are fetched. A real run
	// uses KEY_PREFETCH_S (45 s, inside the site's 60 s window). Scaled here so a rollover test
	// runs in seconds, not minutes.
	pub key_prefetch: Duration,
	// Set this to stop the daemon. SIGTERM does the same thing (systemd's stop).
	pub stop: Arc<AtomicBool>,
	// Stage 4a: attach the egress hook (bpf/egress.c) to the real interfaces and publish its
	// counters. Off by default: a test run must not attach anything to the host's interfaces.
	pub egress: bool,
	pub egress_mode: crate::egress::Mode,
	// Stage 4b: the window clock (NOTES-4-egress.md F: 300 s, closed at a
	// random moment inside it). A test may shrink the window.
	pub window_secs: u32,
	pub window_jitter: u32,
}

impl Config {
	pub fn new(site: &str, dir: &Path) -> Self {
		Self { site: site.to_string(), dir: dir.to_path_buf(), regions: Vec::new(),
			outputs: HashMap::new(), keepalive: Duration::from_secs(KEEPALIVE_SECS),
			ack_stop: Duration::from_secs(ACK_STOP_SECS), allow_loopback_sender: false,
			status_file: dir.join("status.json"), status_every: STATUS_EVERY,
			me_every: ME_EVERY,
			key_prefetch: Duration::from_secs(KEY_PREFETCH_S as u64),
			stop: Arc::new(AtomicBool::new(false)), egress: false,
			egress_mode: crate::egress::Mode::Auto,
			window_secs: crate::egress::WINDOW_SECS as u32,
			window_jitter: crate::egress::WINDOW_JITTER as u32 }
	}

	fn outputs_for(&self, region: &str) -> Outputs {
		self.outputs.get(region).or_else(|| self.outputs.get("")).copied().unwrap_or_default()
	}
}

// liaison.toml, the subset the daemon reads: a [region] section (or none, for the default)
// and leader_out / complete_out as a quoted "ip:port". Any other key is an error at start,
// never a silent default.
pub fn read_config(path: &Path) -> Result<HashMap<String, Outputs>, String> {
	let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
	let mut out: HashMap<String, Outputs> = HashMap::new();
	let mut section = String::new();
	for pair in text.lines().enumerate() {
		let (n, line) = pair;
		let line = line.trim();
		if line.is_empty() || line.starts_with('#') {
			continue;
		}
		if let Some(name) = line.strip_prefix('[') {
			let name = name.trim_end_matches(']').trim();
			if !REGIONS.contains(&name) {
				return Err(format!("{}:{}: unknown region [{name}].", path.display(), n + 1));
			}
			section = name.to_string();
			continue;
		}
		let Some((key, raw)) = line.split_once('=') else {
			return Err(format!("{}:{}: expected key = \"ip:port\".", path.display(), n + 1));
		};
		let raw = raw.trim();
		if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 3) {
			return Err(format!("{}:{}: {} needs a quoted \"ip:port\".",
				path.display(), n + 1, key.trim()));
		}
		let value = &raw[1..raw.len() - 1];
		let addr = value.parse::<SocketAddr>()
			.map_err(|_| format!("{}:{}: {value} is not an ip:port.", path.display(), n + 1))?;
		let slot = out.entry(section.clone()).or_default();
		match key.trim() {
			"leader_out" => slot.leader = Some(addr),
			"complete_out" => slot.complete = Some(addr),
			other => return Err(format!("{}:{}: unknown key {other}.", path.display(), n + 1)),
		}
	}
	Ok(out)
}

// The sender must be a routable host: the Liaison connects to it and sends its signed
// KEEPALIVEs there. Loopback is refused unless the test flag is set.
fn sender_ok(region: &str, addr: SocketAddr, allow_loopback: bool) -> Result<(), String> {
	let ip = addr.ip();
	if ip.is_loopback() && !allow_loopback {
		return Err(format!("{region}: the sender {addr} is loopback. The Liaison would send \
			its own KEEPALIVEs to itself."));
	}
	if ip.is_unspecified() || ip.is_multicast() || link_local(&ip) {
		return Err(format!("{region}: the sender {addr} is not a routable host."));
	}
	Ok(())
}

// std::net::IpAddr has no is_link_local, so spell out both ranges: 169.254.0.0/16 and
// fe80::/10.
fn link_local(ip: &IpAddr) -> bool {
	match ip {
		IpAddr::V4(v4) => v4.is_link_local(),
		IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
	}
}

struct OutTarget {
	feed_name: &'static str,
	sock: UdpSocket,
	addr: SocketAddr,
	allowed: AtomicBool,
}

// Plaintext goes only to a local reader on this host or a container/VM on a
// local virtual link (our design notes C74), with hop limit 1. Never connect the
// output socket (C-0541): ICMP port-unreachable would poison the next send.
fn out_socket(
	region: &str,
	feed: &'static str,
	addr: SocketAddr,
) -> Result<OutTarget, String> {
	let mut nl = crate::netlink::Netlink::open_query()
		.map_err(|e| format!("{region} {feed}_out: netlink: {e}"))?;
	crate::netlink::verify_output_with(&mut nl, addr.ip()).map_err(|why| {
		format!("{region} {feed}_out {addr} is not local ({why}).")
	})?;
	let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
	let sock = UdpSocket::bind(bind)
		.map_err(|e| format!("{region} {feed}_out: {e}"))?;
	set_ttl(&sock, addr.is_ipv6())
		.map_err(|e| format!("{region} {feed}_out: {e}"))?;
	Ok(OutTarget {
		feed_name: feed,
		sock,
		addr,
		allowed: AtomicBool::new(true),
	})
}

fn update_output_allowed(
	region: &str,
	out: &OutTarget,
	check: Result<(), String>,
) -> Option<String> {
	match check {
		Ok(()) => {
			if !out.allowed.swap(true, Ordering::Relaxed) {
				Some(format!(
					"{region}: {}_out {} resumed.",
					out.feed_name, out.addr
				))
			} else {
				None
			}
		}
		Err(why) => {
			if out.allowed.swap(false, Ordering::Relaxed) {
				Some(format!(
					"{region}: {}_out {} stopped ({why}).",
					out.feed_name, out.addr
				))
			} else {
				None
			}
		}
	}
}

// Bounds how long control recv or a feed worker's MSG_WAITFORONE recvmmsg
// sleeps idle before checking timers or stop flags.
fn set_rcvtimeo(sock: &UdpSocket, every: Duration) -> Result<(), String> {
	let tv = libc::timeval {
		tv_sec: every.as_secs() as _,
		tv_usec: every.subsec_micros() as _,
	};
	let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
	let rc = unsafe {
		libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO,
			&tv as *const libc::timeval as *const libc::c_void, len)
	};
	if rc == 0 {
		Ok(())
	} else {
		Err(format!("SO_RCVTIMEO: {}", std::io::Error::last_os_error()))
	}
}

fn set_ttl(sock: &UdpSocket, v6: bool) -> Result<(), String> {
	let value: libc::c_int = 1;
	let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
	if v6 {
		let rc = unsafe {
			libc::setsockopt(
				sock.as_raw_fd(),
				libc::IPPROTO_IPV6,
				libc::IPV6_UNICAST_HOPS,
				&value as *const libc::c_int as *const libc::c_void,
				len,
			)
		};
		if rc != 0 {
			let err = std::io::Error::last_os_error();
			return Err(format!("setsockopt: {err}"));
		}
		// Cover IPv4-mapped IPv6 sends on dual-stack sockets as well.
		unsafe {
			libc::setsockopt(
				sock.as_raw_fd(),
				libc::IPPROTO_IP,
				libc::IP_TTL,
				&value as *const libc::c_int as *const libc::c_void,
				len,
			);
		}
		Ok(())
	} else {
		let rc = unsafe {
			libc::setsockopt(
				sock.as_raw_fd(),
				libc::IPPROTO_IP,
				libc::IP_TTL,
				&value as *const libc::c_int as *const libc::c_void,
				len,
			)
		};
		if rc == 0 {
			Ok(())
		} else {
			Err(format!("setsockopt: {}", std::io::Error::last_os_error()))
		}
	}
}

struct Lease {
	id: i64,
	region: String,
	mode: String,
	feeds: String,
	// A paid lease needs a Private sender to open its seat. A primed lease has
	// no seat and no sender (R11): its reports go to the site over HTTPS, so an
	// empty sender is fine.
	sender: Option<SocketAddr>,
	port: u16,
}

// The site's $wpdb hands ids back as strings (PHP has no int type for a BIGINT
// column), so read a number or a parseable string.
fn id_of(row: &Value, field: &str) -> i64 {
	match row.get(field) {
		Some(Value::Number(n)) => n.as_i64().unwrap_or_default(),
		Some(Value::String(s)) => s.parse().unwrap_or_default(),
		_ => 0,
	}
}

fn port_of(row: &Value) -> u16 {
	let n = match row.get("port") {
		Some(Value::Number(n)) => n.as_i64().unwrap_or_default(),
		Some(Value::String(s)) => s.parse().unwrap_or_default(),
		_ => 0,
	};
	u16::try_from(n).unwrap_or(0)
}

// Every lease this machine holds, paid and primed (R11): a primed lease runs
// too, because the
// 12 green windows that open the Private checkout are its keepalives and its
// reports. A primed
// lane gets no keys and no output: keys are paid-only (korona_liaison_keys),
// and a primed
// machine has no seat and no stream.
fn leases(me: &Value, cfg: &Config) -> Result<Vec<Lease>, String> {
	let mut out = Vec::new();
	for row in me.get("leases").and_then(Value::as_array).iter().flat_map(|a| a.iter()) {
		let region = row.get("region").and_then(Value::as_str).unwrap_or_default();
		let mode = row.get("mode").and_then(Value::as_str).unwrap_or_default();
		if !REGIONS.contains(&region) || (mode != "paid" && mode != "primed") {
			continue;
		}
		if !cfg.regions.is_empty() && !cfg.regions.iter().any(|want| want == region) {
			continue;
		}
		let text = row.get("sender").and_then(Value::as_str).unwrap_or_default();
		let sender = if text.is_empty() {
			// A primed lease runs without a sender: no seat, no UDP.
			if mode != "primed" {
				eprintln!("{region}: this region has no \
					Private sender yet, so it is not run.");
				continue;
			}
			None
		} else {
			let why = format!("{region}: sender {text} not ip:port.");
			let addr = text.parse::<SocketAddr>().map_err(|_| why)?;
			sender_ok(region, addr, cfg.allow_loopback_sender)?;
			Some(addr)
		};
		let feeds = row.get("feeds").and_then(Value::as_str)
			.unwrap_or("both").to_string();
		let port = if mode == "paid" { port_of(row) } else { 0 };
		let cand = Lease {
			id: id_of(row, "id"),
			region: region.to_string(),
			mode: mode.to_string(),
			feeds,
			sender,
			port,
		};
		if let Some(pos) = out.iter().position(|l: &Lease| l.region == region) {
			if out[pos].mode == "paid" && mode != "paid" {
				continue;
			}
			out[pos] = cand;
		} else {
			out.push(cand);
		}
	}
	Ok(out)
}

// The keys one lease holds. The site hands them out base64 (korona_liaison_keys), and the
// key thread replaces the whole set at once, so a lane never sees half a period.
#[derive(Clone, Default)]
struct KeySet {
	generation: u64,
	period: u32,
	ends: i64,
	prev_period: Option<u32>,
	prev_until: Option<Instant>,
	next_period: Option<u32>,
	prev: [Option<[u8; 32]>; 2],
	cur: [Option<[u8; 32]>; 2],
	next: [Option<[u8; 32]>; 2],
	fetched_at: i64,
	attempted_at: Option<Instant>,
	error: String,
	pending_check: Option<Value>,
}

#[derive(Clone)]
struct Keys {
	set: Arc<Mutex<KeySet>>,
	refresh: Arc<AtomicBool>,
	unknown_refresh: Arc<AtomicBool>,
	// The packet loop reads this instead of the lock: a new key set is one atomic load away
	// from the loop, and the loop never takes the mutex when nothing changed.
	generation: Arc<AtomicU64>,
}

impl Keys {
	fn new() -> Self {
		Self {
			set: Arc::new(Mutex::new(KeySet::default())),
			refresh: Arc::new(AtomicBool::new(false)),
			unknown_refresh: Arc::new(AtomicBool::new(false)),
			generation: Arc::new(AtomicU64::new(0)),
		}
	}
}

fn b64_key(text: &str) -> Option<[u8; 32]> {
	use base64::Engine;
	let raw = base64::engine::general_purpose::STANDARD.decode(text.trim()).ok()?;
	<[u8; 32]>::try_from(raw).ok()
}

fn keys_of(answer: &Value, field: &str) -> Option<[Option<[u8; 32]>; 2]> {
	let map = answer.get(field)?.as_object()?;
	let feed = |name: &str| map.get(name).and_then(Value::as_str).and_then(b64_key);
	let (leader, complete) = (feed("leader"), feed("complete"));
	if leader.is_none() && complete.is_none() {
		return None;
	}
	Some([leader, complete])
}

fn fetch(
	client: &Client,
	region: &str,
	keys: &Keys,
	chain: &Arc<Mutex<crate::report::Chain>>,
) {
	// R6, C77: every key request carries the latest signed report entry and
	// the answer to the previous server check program (run outside locks).
	keys.unknown_refresh.store(false, Ordering::Relaxed);
	let report = chain.lock().unwrap().newest_unsent();
	let pending = { keys.set.lock().unwrap().pending_check.clone() };
	let check_answer = pending
		.as_ref()
		.and_then(|prog| crate::check::run_program(prog).ok());
	let mut retry_check = false;
	let res = client.keys_checked(
		region,
		"paid",
		report.as_ref(),
		check_answer.as_ref(),
	);
	match res {
		Ok(answer) => {
			let cur = keys_of(&answer, "keys");
			let next = keys_of(&answer, "next_keys");
			let next_check =
				answer.get("check").filter(|v| v.is_object()).cloned();
			let mut set = keys.set.lock().unwrap();
			set.pending_check = next_check;
			set.attempted_at = Some(Instant::now());
			match cur {
				Some(cur) => {
					let new_period = answer
						.get("period")
						.and_then(Value::as_u64)
						.unwrap_or_default() as u32;
					if set.period != 0 && new_period != set.period {
						set.prev_period = Some(set.period);
						set.prev = set.cur;
						set.prev_until =
							Some(Instant::now() + PREV_KEY_OVERLAP);
					}
					set.generation += 1;
					set.period = new_period;
					set.ends = answer.get("period_ends").and_then(Value::as_i64)
						.unwrap_or_default();
					set.cur = cur;
					set.next_period = answer.get("next_period").and_then(Value::as_u64)
						.map(|p| p as u32);
					set.next = next.unwrap_or([None, None]);
					set.fetched_at = now();
					set.error = String::new();
					keys.generation.store(set.generation, Ordering::Release);
				}
				None => set.error = "The site sent no keys.".into(),
			}
		}
		Err(err) => {
			let next_check = err
				.data
				.as_ref()
				.and_then(|d| d.get("check"))
				.filter(|v| v.is_object())
				.cloned();
			let mut set = keys.set.lock().unwrap();
			if next_check.is_some() {
				set.pending_check = next_check;
				retry_check = true;
			} else if err.status == 403 {
				set.pending_check = None;
				retry_check = true;
			}
			set.error = err.message;
			set.attempted_at = Some(Instant::now());
		}
	}
	keys.refresh.store(retry_check, Ordering::Relaxed);
}

// What a key thread needs to build its client: the site, this machine's seed,
// its id, the
// region it fetches for, and how early to ask for the next period.
struct KeyJob {
	site: String,
	seed: String,
	id: i64,
	region: String,
	prefetch: Duration,
}

// One thread per lease: a key fetch is an HTTPS round trip and must never stall the packet
// loop. No lock is held across the request or the sleep (C-0495).
fn keys_loop(job: KeyJob, keys: Keys, chain: Arc<Mutex<crate::report::Chain>>,
	stop: &AtomicBool) {
	let target = match http::parse_site(&job.site) {
		Ok(target) => target,
		Err(err) => {
			keys.set.lock().unwrap().error = err;
			return;
		}
	};
	let key = match machine_from_seed(&job.seed) {
		Ok(key) => key,
		Err(err) => {
			keys.set.lock().unwrap().error = err;
			return;
		}
	};
	let client = Client::new(target, key, Some(job.id));
	let mut last_unknown = Option::<Instant>::None;
	while !stop.load(Ordering::Relaxed) {
		let (sched_due, unknown_due, min_gap, attempted) = {
			let mut set = keys.set.lock().unwrap();
			if set.prev_until.is_some_and(|until| Instant::now() >= until) {
				set.prev_period = None;
				set.prev_until = None;
				set.prev = [None, None];
				set.generation += 1;
				keys.generation.store(set.generation, Ordering::Release);
			}
			// The site offers the next period's keys only in the last 60 s of a period
			// (R6). Fetch them inside that window, 45 s before the end, so the first packet
			// of the new period already opens: the sender never re-sends a shred.
			let early = set.ends != 0
				&& set.next_period.is_none()
				&& now() >= set.ends - job.prefetch.as_secs() as i64;
			let no_keys = set.fetched_at == 0 || !set.error.is_empty();
			let sched = set.fetched_at == 0
				|| (set.ends != 0 && now() >= set.ends)
				|| early
				|| keys.refresh.load(Ordering::Relaxed);
			let unk = keys.unknown_refresh.load(Ordering::Relaxed)
				&& last_unknown
					.is_none_or(|at| at.elapsed() >= KEY_RETRY_MIN);
			let gap = if no_keys { KEY_RETRY_MIN } else { KEY_FETCH_MIN };
			(sched, unk, gap, set.attempted_at)
		};
		if (sched_due || unknown_due)
			&& attempted.is_none_or(|at| at.elapsed() >= min_gap)
		{
			if unknown_due || keys.unknown_refresh.load(Ordering::Relaxed) {
				last_unknown = Some(Instant::now());
			}
			fetch(&client, &job.region, &keys, &chain);
		}
		thread::sleep(Duration::from_millis(200));
	}
}

#[derive(Default)]
struct Counters {
	in_: AtomicU64,
	out: [AtomicU64; 2],
	// Only a wire::open authentication failure (R10).
	bad_tag: AtomicU64,
	// A plaintext send to the local reader failed: nothing left this box.
	send_errors: AtomicU64,
	unknown_period: AtomicU64,
	short: AtomicU64,
	wrong_lease: AtomicU64,
	hellos: AtomicU64,
	keepalives: AtomicU64,
	acks: AtomicU64,
	rtt_ms: AtomicI64,
}

// The lane's own copy of the keys, rebuilt only when the key thread bumps the generation.
#[derive(Default)]
struct KeyCache {
	generation: u64,
	period: u32,
	prev_period: Option<u32>,
	next_period: Option<u32>,
	prev: [Option<ring::aead::LessSafeKey>; 2],
	cur: [Option<ring::aead::LessSafeKey>; 2],
	next: [Option<ring::aead::LessSafeKey>; 2],
}

fn key_for(cache: &KeyCache, period: u32, feed: usize) -> Option<&ring::aead::LessSafeKey> {
	if period == cache.period {
		cache.cur[feed].as_ref()
	} else if Some(period) == cache.next_period {
		cache.next[feed].as_ref()
	} else if Some(period) == cache.prev_period {
		cache.prev[feed].as_ref()
	} else {
		None
	}
}

struct Lane {
	region: String,
	mode: String,
	lease: i64,
	machine: u64,
	key: Machine,
	feeds: [bool; 2],
	// Live sender address from /me, applied without restart.
	sender: Mutex<Option<SocketAddr>>,
	// Single saved DATA port from /me, applied live without restart (C69, C73).
	want_port: AtomicU16,
	bound_port: AtomicU16,
	bind_error: Mutex<String>,
	rcvbuf: AtomicU64,
	rcvbuf_warned: AtomicBool,
	// Local plaintext output: unconnected, gated live by netlink (C74).
	out: [Option<OutTarget>; 2],
	keys: Keys,
	counters: Counters,
	// The egress hook, when this run has one.
	egress: Option<Arc<crate::egress::Egress>>,
	// Set once the first KEEPALIVE left: the report thread needs it to tell a
	// missing canary from a lane that never sent one.
	keepalive_sent: Arc<AtomicBool>,
}

struct DataWorker {
	port: u16,
	v6: bool,
	stop: Arc<AtomicBool>,
	handle: JoinHandle<()>,
}

fn bind_ctrl(region: &str, v6: bool) -> Result<UdpSocket, String> {
	let bind = if v6 { "[::]:0" } else { "0.0.0.0:0" };
	let sock =
		UdpSocket::bind(bind).map_err(|e| format!("{region}: {e}"))?;
	set_rcvtimeo(&sock, RECV_TIMEOUT)?;
	Ok(sock)
}

fn canon_ip(ip: IpAddr) -> IpAddr {
	match ip {
		IpAddr::V6(v6) => {
			v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
		}
		v4 => v4,
	}
}

fn same_peer(a: SocketAddr, b: SocketAddr) -> bool {
	a.port() == b.port() && canon_ip(a.ip()) == canon_ip(b.ip())
}

fn route_source_ip(peer: SocketAddr) -> Option<IpAddr> {
	let bind = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
	let sock = UdpSocket::bind(bind).ok()?;
	sock.connect(peer).ok()?;
	sock.local_addr().ok().map(|a| canon_ip(a.ip()))
}

fn sync_ctrl(
	region: &str,
	ctrl: &mut UdpSocket,
	cur_sender: &mut SocketAddr,
	cur_src: &mut Option<IpAddr>,
	want_sender: SocketAddr,
	live_src: Option<IpAddr>,
) -> bool {
	let sender_changed = !same_peer(*cur_sender, want_sender);
	let src_changed =
		live_src.is_some() && cur_src.is_some() && live_src != *cur_src;
	if !sender_changed && !src_changed {
		if cur_src.is_none() && live_src.is_some() {
			*cur_src = live_src;
		}
		return false;
	}
	if let Ok(next) = bind_ctrl(region, want_sender.is_ipv6()) {
		*ctrl = next;
	}
	*cur_sender = want_sender;
	*cur_src = live_src.or_else(|| route_source_ip(want_sender));
	true
}

fn sync_keys(cache: &mut KeyCache, keys: &Keys) {
	if keys.generation.load(Ordering::Acquire) == cache.generation {
		return;
	}
	let (generation, period, prev_period, next_period, prev, cur, next) = {
		let set = keys.set.lock().unwrap();
		(
			set.generation,
			set.period,
			set.prev_period,
			set.next_period,
			set.prev,
			set.cur,
			set.next,
		)
	};
	cache.generation = generation;
	cache.period = period;
	cache.prev_period = prev_period;
	cache.next_period = next_period;
	cache.prev = prev.map(|key| key.map(|key| wire::key_of(&key)));
	cache.cur = cur.map(|key| key.map(|key| wire::key_of(&key)));
	cache.next = next.map(|key| key.map(|key| wire::key_of(&key)));
}

fn data(lane: &Lane, cache: &mut KeyCache, buf: &mut [u8],
	last_sig: &mut [u8; 16]) {
	lane.counters.in_.fetch_add(1, Ordering::Relaxed);
	if lane.mode != "paid" {
		return;
	}
	let Some(head) = wire::parse_header(buf) else {
		lane.counters.short.fetch_add(1, Ordering::Relaxed);
		return;
	};
	let feed = head.feed as usize;
	if feed > 1 || !lane.feeds[feed] {
		lane.counters.wrong_lease.fetch_add(1, Ordering::Relaxed);
		return;
	}
	let Some(key) = key_for(cache, head.period, feed) else {
		// Unknown key period: ask the site at most once every 5 s (11).
		lane.counters.unknown_period.fetch_add(1, Ordering::Relaxed);
		lane.keys.unknown_refresh.store(true, Ordering::Relaxed);
		return;
	};
	let Some(len) = wire::open(key, buf) else {
		lane.counters.bad_tag.fetch_add(1, Ordering::Relaxed);
		return;
	};
	let Some(out) = lane.out[feed].as_ref() else {
		lane.counters.wrong_lease.fetch_add(1, Ordering::Relaxed);
		return;
	};
	if !out.allowed.load(Ordering::Relaxed) {
		return;
	}
	let plain = &buf[wire::HEADER_LEN..wire::HEADER_LEN + len];
	match out.sock.send_to(plain, out.addr) {
		Ok(_) => {
			lane.counters.out[feed].fetch_add(1, Ordering::Relaxed);
		}
		// Nothing left, so the plaintext never reaches the egress filter.
		Err(_) => {
			lane.counters.send_errors.fetch_add(1, Ordering::Relaxed);
			return;
		}
	}
	// The shred signature is the first 16 bytes of the plaintext, and one
	// Merkle FEC set carries one signature (NOTES-4-egress.md E).
	if let Some(egress) = lane.egress.as_ref() {
		if plain.len() >= 16 && plain[..16] != *last_sig {
			*last_sig = plain[..16].try_into().unwrap();
			egress.note(last_sig);
		}
	}
}

fn drive(
	lane: Arc<Lane>,
	mut ctrl: UdpSocket,
	mut cur_sender: SocketAddr,
	cfg: Config,
) {
	let mut cur_src = route_source_ip(cur_sender);
	let mut next_src_probe = Instant::now() + Duration::from_secs(1);
	let mut worker: Option<DataWorker> = None;
	let mut seen_want = u16::MAX;
	let mut seen_v6 = cur_sender.is_ipv6();
	let mut retry_at = Option::<Instant>::None;
	let mut cookie: Option<wire::Cookie> = None;
	let mut cookie_at = Option::<Instant>::None;
	let start = Instant::now();
	let (mut next_ka, mut next_hello, mut last_ack) = (start, start, start);
	let mut last_ka_at = Option::<Instant>::None;
	let mut cbuf = [0u8; 64];

	while !cfg.stop.load(Ordering::Relaxed) {
		let want_sender = lane.sender.lock().unwrap().unwrap_or(cur_sender);
		let probe_now = Instant::now();
		let live_src = if !same_peer(cur_sender, want_sender)
			|| probe_now >= next_src_probe
		{
			next_src_probe = probe_now + Duration::from_secs(1);
			route_source_ip(want_sender)
		} else {
			cur_src
		};
		if sync_ctrl(
			&lane.region,
			&mut ctrl,
			&mut cur_sender,
			&mut cur_src,
			want_sender,
			live_src,
		) {
			cookie = None;
			cookie_at = None;
			last_ack = probe_now;
			next_ka = probe_now;
			next_hello = probe_now;
		}
		let want = lane.want_port.load(Ordering::Acquire);
		let want_v6 = cur_sender.is_ipv6();
		let due_retry = retry_at.is_some_and(|at| Instant::now() >= at);
		if want != seen_want || want_v6 != seen_v6 || due_retry {
			seen_want = want;
			seen_v6 = want_v6;
			if worker
				.as_ref()
				.is_some_and(|w| w.port != want || w.v6 != want_v6)
			{
				if let Some(old) = worker.take() {
					old.stop.store(true, Ordering::Relaxed);
					let _ = old.handle.join();
				}
			}
			let mut err_text = String::new();
			if want != 0 && worker.is_none() {
				let addr = if want_v6 {
					SocketAddr::from(([0u16; 8], want))
				} else {
					SocketAddr::from(([0, 0, 0, 0], want))
				};
				match UdpSocket::bind(addr) {
					Ok(sock) => match set_rcvtimeo(&sock, RECV_TIMEOUT) {
						Ok(()) => {
							let fd = sock.as_raw_fd();
							let mut got: libc::c_int = 0;
							let mut glen = std::mem::size_of::<libc::c_int>()
								as libc::socklen_t;
							unsafe {
								libc::setsockopt(fd, libc::SOL_SOCKET,
									libc::SO_RCVBUF,
									&DATA_RCVBUF as *const libc::c_int
										as *const libc::c_void, glen);
								libc::getsockopt(fd, libc::SOL_SOCKET,
									libc::SO_RCVBUF,
									&mut got as *mut libc::c_int
										as *mut libc::c_void, &mut glen);
							}
							// Linux doubles setsockopt(SO_RCVBUF) in getsockopt.
							let eff = (got / 2).max(0);
							lane.rcvbuf.store(eff as u64, Ordering::Relaxed);
							if eff < DATA_RCVBUF && !lane.rcvbuf_warned
								.swap(true, Ordering::Relaxed) {
								eprintln!("{}: SO_RCVBUF clamped to {eff} B \
									(wanted {DATA_RCVBUF} B; raise \
									net.core.rmem_max).", lane.region);
							}
							let stop = Arc::new(AtomicBool::new(false));
							let (w_lane, w_stop, r_stop) =
								(lane.clone(), stop.clone(), cfg.stop.clone());
							let handle = thread::spawn(move || {
								let fd = sock.as_raw_fd();
								let mut cache = KeyCache::default();
								let mut last_sig = [0u8; 16];
								let mut bufs =
									vec![[0u8; wire::MAX_PACKET]; RECV_BATCH];
								let mut iovecs: Vec<libc::iovec> = bufs
									.iter_mut()
									.map(|b| libc::iovec {
										iov_base: b.as_mut_ptr()
											as *mut libc::c_void,
										iov_len: wire::MAX_PACKET,
									})
									.collect();
								let mut msgs: Vec<libc::mmsghdr> = iovecs
									.iter_mut()
									.map(|io| {
										let mut m: libc::mmsghdr =
											unsafe { std::mem::zeroed() };
										m.msg_hdr.msg_iov = io;
										m.msg_hdr.msg_iovlen = 1;
										m
									})
									.collect();
								#[cfg(target_env = "musl")]
								let wait_one =
									libc::MSG_WAITFORONE as libc::c_uint;
								#[cfg(not(target_env = "musl"))]
								let wait_one = libc::MSG_WAITFORONE;
								while !w_stop.load(Ordering::Relaxed)
									&& !r_stop.load(Ordering::Relaxed)
								{
									sync_keys(&mut cache, &w_lane.keys);
									let n = unsafe {
										libc::recvmmsg(
											fd,
											msgs.as_mut_ptr(),
											RECV_BATCH as u32,
											wait_one,
											std::ptr::null_mut(),
										)
									};
									if n <= 0 {
										continue;
									}
									sync_keys(&mut cache, &w_lane.keys);
									for i in 0..n as usize {
										let len = msgs[i].msg_len as usize;
										let fl = msgs[i].msg_hdr.msg_flags;
										if len == 0
											|| len > wire::MAX_PACKET
											|| fl & libc::MSG_TRUNC != 0
										{
											w_lane.counters.short.fetch_add(
												1,
												Ordering::Relaxed,
											);
											continue;
										}
										let buf = &mut bufs[i][..len];
										if wire::is_control(buf) {
											w_lane.counters.short.fetch_add(
												1,
												Ordering::Relaxed,
											);
											continue;
										}
										data(
											&w_lane,
											&mut cache,
											buf,
											&mut last_sig,
										);
									}
								}
							});
							worker = Some(DataWorker {
								port: want,
								v6: want_v6,
								stop,
								handle,
							});
						}
						Err(e) => err_text = format!("{addr}: {e}"),
					},
					Err(e) => err_text = format!("{addr}: {e}"),
				}
			}
			let actual = worker.as_ref().map_or(0, |w| w.port);
			lane.bound_port.store(actual, Ordering::Relaxed);
			retry_at = if err_text.is_empty() {
				None
			} else {
				Some(Instant::now() + Duration::from_secs(1))
			};
			let mut prev = lane.bind_error.lock().unwrap();
			if *prev != err_text {
				if !err_text.is_empty() {
					eprintln!("{}: data bind failed: {err_text}", lane.region);
				}
				*prev = err_text;
			}
		}
		let at = Instant::now();
		if cookie.is_some() && at - last_ack >= cfg.ack_stop {
			// 11: sender stopped ACKing (e.g. restarted with a new secret).
			cookie = None;
			cookie_at = None;
			last_ack = at;
			next_ka = at;
			next_hello = at;
		}
		if let Some(c) = &cookie {
			if at >= next_ka {
				let ts = now().max(0) as u64;
				let packet = wire::keepalive(
					&lane.key,
					lane.lease as u64,
					ts,
					c.bucket,
					&c.cookie,
				);
				if ctrl.send_to(&packet, cur_sender).is_ok() {
					last_ka_at = Some(Instant::now());
					lane.keepalive_sent.store(true, Ordering::Relaxed);
					lane.counters.keepalives.fetch_add(1, Ordering::Relaxed);
				}
				next_ka = at + cfg.keepalive;
			}
		}
		// Renew the cookie when the 30 s bucket advances past cookie.bucket
		// (or 30 s monotonic elapses), keeping the old cookie live until the
		// new COOKIE arrives so every keepalive lands in cur or cur - 1.
		let cur_bucket = wire::bucket(now().max(0) as u64);
		let need_cookie = match (&cookie, cookie_at) {
			(Some(c), Some(t)) => {
				cur_bucket > c.bucket
					|| t.elapsed() >= Duration::from_secs(wire::BUCKET_SECONDS)
			}
			_ => true,
		};
		if need_cookie && at >= next_hello {
			let hello = wire::hello(lane.lease as u64, lane.machine);
			if ctrl.send_to(&hello, cur_sender).is_ok() {
				lane.counters.hellos.fetch_add(1, Ordering::Relaxed);
			}
			next_hello = at + Duration::from_secs(HELLO_RETRY_SECS);
		}
		if let Ok((len, from)) = ctrl.recv_from(&mut cbuf) {
			if !same_peer(from, cur_sender) {
				continue;
			}
			if let Some(got) = wire::parse_cookie(&cbuf[..len]) {
				if cookie.as_ref().is_none_or(|c| got.bucket >= c.bucket) {
					if cookie.as_ref().is_none_or(|c| got.bucket > c.bucket) {
						cookie_at = Some(Instant::now());
					}
					cookie = Some(got);
				}
			} else if let Some((lease, _)) = wire::parse_ack(&cbuf[..len]) {
				if lease == lane.lease as u64 {
					let since = last_ka_at
						.map_or(-1, |s| s.elapsed().as_millis() as i64);
					lane.counters.acks.fetch_add(1, Ordering::Relaxed);
					lane.counters.rtt_ms.store(since, Ordering::Relaxed);
					last_ack = Instant::now();
				} else {
					lane.counters.wrong_lease.fetch_add(1, Ordering::Relaxed);
				}
			}
		}
	}
	if let Some(old) = worker.take() {
		old.stop.store(true, Ordering::Relaxed);
		let _ = old.handle.join();
	}
	lane.bound_port.store(0, Ordering::Relaxed);
}

fn status_value(lanes: &[Arc<Lane>], egress: Option<&crate::egress::Egress>,
	rows: &crate::report::Rows) -> Value {
	let rows_: Vec<Value> = lanes.iter().map(|lane| {
		let c = &lane.counters;
		let keys = { lane.keys.set.lock().unwrap().clone() };
		let port = lane.bound_port.load(Ordering::Relaxed);
		let bind_err = { lane.bind_error.lock().unwrap().clone() };
		let rcvbuf = lane.rcvbuf.load(Ordering::Relaxed);
		let sender = lane
			.sender
			.lock()
			.unwrap()
			.map(|a| a.to_string())
			.unwrap_or_default();
		json!({"region": lane.region, "mode": lane.mode, "lease": lane.lease,
			"sender": sender, "port": port,
			"bind_error": bind_err, "rcvbuf": rcvbuf,
			"key_period": keys.period, "period_ends": keys.ends,
			"keys_error": keys.error,
			"keys_age": now() - keys.fetched_at,
			"last_ack_rtt_ms": c.rtt_ms.load(Ordering::Relaxed),
			"packets_in": c.in_.load(Ordering::Relaxed),
			"packets_out": {
				"leader": c.out[0].load(Ordering::Relaxed),
				"complete": c.out[1].load(Ordering::Relaxed),
			},
			"dropped": {
				"bad_tag": c.bad_tag.load(Ordering::Relaxed),
				"send": c.send_errors.load(Ordering::Relaxed),
				"unknown_period": c.unknown_period.load(Ordering::Relaxed),
				"short": c.short.load(Ordering::Relaxed),
				"wrong_lease": c.wrong_lease.load(Ordering::Relaxed),
			},
			"hellos": c.hellos.load(Ordering::Relaxed),
			"keepalives": c.keepalives.load(Ordering::Relaxed),
			"acks": c.acks.load(Ordering::Relaxed)})
	}).collect();
	json!({"version": env!("CARGO_PKG_VERSION"), "updated": now(), "lanes": rows_,
		"report": rows.value(),
		"egress": egress.map(|egress| egress.status())
			.unwrap_or(json!({"state": "off", "reason": "not enabled"}))})
}

// The status file is read by other people while the daemon runs, so it is written to a
// temporary name and renamed: a reader never sees half a file.
fn write_status(path: &Path, value: &Value) -> Result<(), String> {
	let tmp = path.with_extension("json.tmp");
	{
		let mut file = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
		file.write_all(value.to_string().as_bytes())
			.map_err(|e| format!("{}: {e}", tmp.display()))?;
	}
	std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn status_loop(lanes: Vec<Arc<Lane>>, egress: Option<Arc<crate::egress::Egress>>,
	rows: crate::report::Rows, path: PathBuf, every: Duration, stop: &AtomicBool) {
	while !stop.load(Ordering::Relaxed) {
		if let Err(err) = write_status(&path, &status_value(&lanes, egress.as_deref(), &rows)) {
			eprintln!("{err}");
		}
		thread::sleep(every);
	}
	let _ = write_status(&path, &status_value(&lanes, egress.as_deref(), &rows));
}

pub fn machine_from_seed(seed: &str) -> Result<Machine, String> {
	use base64::Engine;
	let raw = base64::engine::general_purpose::STANDARD.decode(seed.trim())
		.map_err(|_| "The machine key file is damaged.".to_string())?;
	let Ok(seed) = <[u8; 32]>::try_from(raw) else {
		return Err("The machine key file is damaged.".into());
	};
	Ok(Machine::from_seed(&seed))
}

fn machine(state: &MachineState) -> Result<Machine, String> {
	machine_from_seed(&state.seed)
}

pub fn run(cfg: &Config) -> Result<(), String> {
	run_with(cfg, None)
}

pub fn run_with(
	cfg: &Config,
	source: Option<Arc<dyn crate::egress::Source>>,
) -> Result<(), String> {
	install_stop();
	let _ = crate::check::startup_hashes();
	let Some(state) = state::load(&cfg.dir)? else {
		return Err("Not logged in. Run: syndicate-liaison login".into());
	};
	if state.site != cfg.site {
		return Err(format!("This state dir is logged in to {}.", state.site));
	}
	let Some(id) = state.machine_id else {
		return Err("Not logged in. Run: syndicate-liaison login".into());
	};
	let key = machine(&state)?;
	let client = Client::new(http::parse_site(&cfg.site)?, key.clone(), Some(id));
	let leases = leases(&client.me().map_err(|e| e.message)?, cfg)?;
	if leases.is_empty() {
		return Err("No lease to run. Run: syndicate-liaison start \
			<region>".into());
	}
	let mut lanes: Vec<Arc<Lane>> = Vec::new();
	let mut threads: Vec<JoinHandle<()>> = Vec::new();
	let (egress, report_source): (
		Option<Arc<crate::egress::Egress>>,
		Option<Arc<dyn crate::egress::Source>>,
	) = if let Some(src) = source {
		(None, Some(src))
	} else if cfg.egress {
		let (eg, thread) = crate::egress::spawn(
			cfg.egress_mode,
			cfg.window_secs,
			cfg.window_jitter,
			cfg.stop.clone(),
		);
		threads.push(thread);
		let eg = Arc::new(eg);
		let src: Arc<dyn crate::egress::Source> = eg.clone();
		(Some(eg), Some(src))
	} else {
		(None, None)
	};
	let rows = crate::report::Rows::default();
	for lease in leases {
		let paid = lease.mode == "paid";
		let want = cfg.outputs_for(&lease.region);
		let feeds = match lease.feeds.as_str() {
			"leader" => [true, false],
			"complete" => [false, true],
			_ => [true, true],
		};
		let missing = |feed: &str| format!("{}: no {feed}_out for this region. Set it in \
			liaison.toml or pass --{feed}-out.", lease.region);
		// A primed lease has no seat and no stream (R11). Under C73 a customer
		// config may supply only complete_out; if leader_out is supplied it is
		// validated and opened too.
		let l_out = if paid && feeds[0] {
			match want.leader {
				Some(a) => Some(out_socket(&lease.region, "leader", a)?),
				None if !feeds[1] => return Err(missing("leader")),
				None => None,
			}
		} else {
			None
		};
		let c_out = if paid && feeds[1] {
			let a = want.complete.ok_or_else(|| missing("complete"))?;
			Some(out_socket(&lease.region, "complete", a)?)
		} else {
			None
		};
		let out = [l_out, c_out];
		// A paid lane opens an unconnected control socket to the sender; DATA
		// sockets bind saved per-feed ports inside drive(). A primed lane
		// opens none: no seat, and the sender drops an unknown HELLO.
		let ctrl_init = if paid {
			let addr = lease.sender.expect("a paid lease always has a sender");
			let s = bind_ctrl(&lease.region, addr.is_ipv6())?;
			Some((s, addr))
		} else {
			None
		};
		let lane = Arc::new(Lane {
			region: lease.region.clone(),
			mode: lease.mode.clone(),
			lease: lease.id,
			machine: id as u64,
			key: key.clone(),
			feeds,
			sender: Mutex::new(lease.sender),
			want_port: AtomicU16::new(lease.port),
			bound_port: AtomicU16::new(0),
			bind_error: Mutex::new(String::new()),
			rcvbuf: AtomicU64::new(0),
			rcvbuf_warned: AtomicBool::new(false),
			out,
			keys: Keys::new(),
			counters: Counters::default(),
			egress: egress.clone(),
			keepalive_sent: Arc::new(AtomicBool::new(false)),
		});
		let chain = Arc::new(Mutex::new(crate::report::Chain::load(&cfg.dir, &lease.region)));
		let (region, mode) = (lease.region.clone(), lease.mode.clone());
		if paid {
			// Load initial keys before opening the DATA socket so in-flight
			// DATA on a restart opens from packet 1 (answering any restart
			// build-check challenge immediately).
			fetch(&client, &lease.region, &lane.keys, &chain);
			if lane.keys.refresh.load(Ordering::Relaxed) {
				fetch(&client, &lease.region, &lane.keys, &chain);
			}
			let job = KeyJob { site: cfg.site.clone(), seed: state.seed.clone(), id,
				region: region.clone(), prefetch: cfg.key_prefetch };
			let (keys, stop, report_chain) = (lane.keys.clone(), cfg.stop.clone(), chain.clone());
			threads.push(thread::spawn(move || keys_loop(job, keys, report_chain, &stop)));
		}
		if let Some(src) = report_source.clone() {
			// 4b: one report thread per region lease. It closes nothing itself:
			// it takes the windows the egress worker closed and turns each into
			// the next entry of this chain.
			let spec = crate::report::Spec {
				site: cfg.site.clone(),
				seed: state.seed.clone(),
				id,
				region,
				mode,
				dir: cfg.dir.clone(),
				keepalive_sent: lane.keepalive_sent.clone(),
			};
			threads.push(crate::report::spawn(
				spec,
				src,
				chain,
				rows.clone(),
				cfg.stop.clone(),
			));
		}
		if let Some((ctrl_sock, init_sender)) = ctrl_init {
			let (driven, driven_cfg) = (lane.clone(), cfg.clone());
			threads.push(thread::spawn(move || {
				drive(driven, ctrl_sock, init_sender, driven_cfg)
			}));
		}
		lanes.push(lane);
	}
	if lanes.iter().any(|l| l.out.iter().any(Option::is_some)) {
		let (mon_lanes, mon_stop) = (lanes.clone(), cfg.stop.clone());
		threads.push(thread::spawn(move || {
			let Ok(mut mon) = crate::netlink::Netlink::open_monitor() else {
				return;
			};
			let Ok(mut query) = crate::netlink::Netlink::open_query() else {
				return;
			};
			let mut first = true;
			while !mon_stop.load(Ordering::Relaxed) {
				if !first {
					let wait = Duration::from_millis(200);
					if !mon.wait_change(wait).unwrap_or(false) {
						continue;
					}
				}
				first = false;
				for lane in &mon_lanes {
					for out in lane.out.iter().flatten() {
						let ip = out.addr.ip();
						let chk = crate::netlink::verify_output_with(
							&mut query, ip,
						);
						let log =
							update_output_allowed(&lane.region, out, chk);
						if let Some(msg) = log {
							eprintln!("{msg}");
						}
					}
				}
			}
		}));
	}
	if lanes.iter().any(|l| l.mode == "paid") {
		let (site, seed, every, allow_lb) = (
			cfg.site.clone(),
			state.seed.clone(),
			cfg.me_every,
			cfg.allow_loopback_sender,
		);
		let (me_lanes, me_stop) = (lanes.clone(), cfg.stop.clone());
		threads.push(thread::spawn(move || {
			let Ok(target) = http::parse_site(&site) else { return };
			let Ok(mkey) = machine_from_seed(&seed) else { return };
			let mclient = Client::new(target, mkey, Some(id));
			let mut last = Instant::now();
			while !me_stop.load(Ordering::Relaxed) {
				if last.elapsed() >= every {
					if let Ok(me) = mclient.me() {
						let lrows = me.get("leases").and_then(Value::as_array);
						for lane in &me_lanes {
							if lane.mode != "paid" {
								continue;
							}
							let found = lrows.and_then(|arr| {
								arr.iter().find(|r| {
									let reg =
										r.get("region").and_then(Value::as_str);
									let md = r.get("mode").and_then(Value::as_str);
									reg == Some(lane.region.as_str())
										&& md == Some("paid")
										&& id_of(r, "id") == lane.lease
								})
							});
							let next_addr = found
								.and_then(|r| r.get("sender"))
								.and_then(Value::as_str)
								.and_then(|s| s.parse::<SocketAddr>().ok());
							if let Some(addr) = next_addr {
								let ok =
									sender_ok(&lane.region, addr, allow_lb);
								if ok.is_ok() {
									let mut cur = lane.sender.lock().unwrap();
									if cur.is_none_or(|c| !same_peer(c, addr))
									{
										*cur = Some(addr);
									}
								}
							}
							let want = found.map_or(0, port_of);
							lane.want_port.store(want, Ordering::Release);
						}
					}
					last = Instant::now();
				}
				thread::sleep(Duration::from_millis(50));
			}
		}));
	}
	println!("syndicate-liaison running: {}.",
		lanes.iter().map(|lane| lane.region.clone())
			.collect::<Vec<_>>().join(", "));
	let (status_lanes, status_path, status_every, status_stop) = (lanes.clone(),
		cfg.status_file.clone(), cfg.status_every, cfg.stop.clone());
	let status_egress = egress.clone();
	threads.push(thread::spawn(move || status_loop(status_lanes, status_egress, rows,
		status_path, status_every, &status_stop)));
	// SIGTERM (systemd's stop) sets the process flag. Mirror it into this run's flag so every
	// thread exits and the joins below return.
	let (watch, close) = (cfg.stop.clone(), cfg.stop.clone());
	threads.push(thread::spawn(move || {
		while !STOP.load(Ordering::Relaxed) && !watch.load(Ordering::Relaxed) {
			thread::sleep(Duration::from_millis(100));
		}
		close.store(true, Ordering::Relaxed);
	}));
	while !cfg.stop.load(Ordering::Relaxed) {
		thread::sleep(Duration::from_millis(100));
	}
	for thread in threads {
		let _ = thread.join();
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn output_stop_and_resume_emit_one_log_line_per_transition() {
		let addr: SocketAddr = "127.0.0.1:29999".parse().unwrap();
		let out = out_socket("ams", "complete", addr).unwrap();
		let mut ttl: libc::c_int = 0;
		let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
		let rc = unsafe {
			libc::getsockopt(
				out.sock.as_raw_fd(),
				libc::IPPROTO_IP,
				libc::IP_TTL,
				&mut ttl as *mut libc::c_int as *mut libc::c_void,
				&mut tlen,
			)
		};
		assert_eq!(rc, 0);
		assert_eq!(ttl, 1, "hop limit must stay 1");
		assert!(
			out.sock.peer_addr().is_err(),
			"output socket must never be connected (C-0541)"
		);
		assert!(update_output_allowed("ams", &out, Ok(())).is_none());

		let stop1 = update_output_allowed(
			"ams",
			&out,
			Err("default route is refused".into()),
		);
		let want_stop = concat!(
			"ams: complete_out 127.0.0.1:29999 ",
			"stopped (default route is refused)."
		);
		assert_eq!(stop1.as_deref(), Some(want_stop));
		assert!(!out.allowed.load(Ordering::Relaxed));
		let again = update_output_allowed(
			"ams",
			&out,
			Err("default route is refused".into()),
		);
		assert!(again.is_none(), "no duplicate log lines");

		let resume1 = update_output_allowed("ams", &out, Ok(()));
		assert_eq!(
			resume1.as_deref(),
			Some("ams: complete_out 127.0.0.1:29999 resumed.")
		);
		assert!(out.allowed.load(Ordering::Relaxed));
		assert!(update_output_allowed("ams", &out, Ok(())).is_none());
	}

	#[test]
	fn sync_ctrl_rebinds_only_on_source_or_sender_change() {
		let s1: SocketAddr = "127.0.0.1:20630".parse().unwrap();
		let s2: SocketAddr = "127.0.0.1:20631".parse().unwrap();
		let ip1: IpAddr = "127.0.0.1".parse().unwrap();
		let ip2: IpAddr = "127.0.0.2".parse().unwrap();
		let mut ctrl = bind_ctrl("ams", false).unwrap();
		let port0 = ctrl.local_addr().unwrap().port();
		let mut cur_sender = s1;
		let mut cur_src = Some(ip1);

		assert!(!sync_ctrl(
			"ams",
			&mut ctrl,
			&mut cur_sender,
			&mut cur_src,
			s1,
			Some(ip1),
		));
		assert_eq!(ctrl.local_addr().unwrap().port(), port0);

		assert!(sync_ctrl(
			"ams",
			&mut ctrl,
			&mut cur_sender,
			&mut cur_src,
			s1,
			Some(ip2),
		));
		assert_eq!(cur_src, Some(ip2));
		let port1 = ctrl.local_addr().unwrap().port();
		assert_ne!(port1, port0);

		assert!(sync_ctrl(
			"ams",
			&mut ctrl,
			&mut cur_sender,
			&mut cur_src,
			s2,
			Some(ip2),
		));
		assert_eq!(cur_sender, s2);
		assert_ne!(ctrl.local_addr().unwrap().port(), port1);
	}
}
