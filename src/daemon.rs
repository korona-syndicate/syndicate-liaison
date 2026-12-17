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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const REGIONS: [&str; 3] = ["ams", "fra", "ny"];
// 11: a KEEPALIVE every 5 s, and a re-HELLO when the sender stops ACKing for 15 s.
pub const KEEPALIVE_SECS: u64 = 5;
pub const ACK_STOP_SECS: u64 = 15;
// While no COOKIE has arrived, the HELLO goes out this often.
pub const HELLO_RETRY_SECS: u64 = 2;
// A key fetch is never more often than this, whatever asked for it (11).
pub const KEY_FETCH_MIN: Duration = Duration::from_secs(1);
/// How long before a period ends the next period's keys are fetched (inside the site's 60 s
/// next-key window, R6, korona-liaison lib KORONA_LIAISON_NEXT_KEY_WINDOW).
const KEY_PREFETCH_S: i64 = 45;
pub const STATUS_EVERY: Duration = Duration::from_secs(2);
pub const RECV_BATCH: usize = 32;
pub const RECV_TIMEOUT: Duration = Duration::from_millis(50);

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
    // random moment inside
    // it) and how long a primed batch waits before it is uploaded. A test may
    // shrink the window.
	pub window_secs: u32,
	pub window_jitter: u32,
	pub report_upload: Duration,
}

impl Config {
	pub fn new(site: &str, dir: &Path) -> Self {
		Self { site: site.to_string(), dir: dir.to_path_buf(), regions: Vec::new(),
			outputs: HashMap::new(), keepalive: Duration::from_secs(KEEPALIVE_SECS),
			ack_stop: Duration::from_secs(ACK_STOP_SECS), allow_loopback_sender: false,
			status_file: dir.join("status.json"), status_every: STATUS_EVERY,
			key_prefetch: Duration::from_secs(KEY_PREFETCH_S as u64),
			stop: Arc::new(AtomicBool::new(false)), egress: false,
			egress_mode: crate::egress::Mode::Auto,
			window_secs: crate::egress::WINDOW_SECS as u32,
			window_jitter: crate::egress::WINDOW_JITTER as u32,
			report_upload: crate::report::UPLOAD_EVERY }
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

// The plaintext goes to a local reader only, so the output must be loopback, and the packet
// leaves with a hop limit of 1: it can never be forwarded off this box.
fn out_socket(region: &str, feed: &str, addr: SocketAddr) -> Result<UdpSocket, String> {
	if !addr.ip().is_loopback() {
		return Err(format!("{region} {feed}_out {addr} is not local. The plaintext goes only \
			to 127.0.0.0/8 or ::1."));
	}
	let bind = if addr.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
	let sock = UdpSocket::bind(bind).map_err(|e| format!("{region} {feed}_out: {e}"))?;
	set_ttl(&sock, addr.is_ipv6()).map_err(|e| format!("{region} {feed}_out: {e}"))?;
	sock.connect(addr).map_err(|e| format!("{region} {feed}_out {addr}: {e}"))?;
	Ok(sock)
}

// The packet loop must never block longer than this between two timer checks.
fn set_rcvtimeo(sock: &UdpSocket, every: Duration) -> Result<(), String> {
	// `as _` on purpose: libc::time_t and libc::suseconds_t are deprecated aliases on musl,
	// and the field types are what the struct wants on each target.
	let tv = libc::timeval { tv_sec: every.as_secs() as _, tv_usec: every.subsec_micros() as _ };
	let rc = unsafe { libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO,
		&tv as *const libc::timeval as *const libc::c_void,
		std::mem::size_of::<libc::timeval>() as libc::socklen_t) };
	if rc == 0 {
		Ok(())
	} else {
		Err(format!("SO_RCVTIMEO: {}", std::io::Error::last_os_error()))
	}
}

fn set_ttl(sock: &UdpSocket, v6: bool) -> Result<(), String> {
	let value: libc::c_int = 1;
	let (level, opt) = if v6 {
		(libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
	} else {
		(libc::IPPROTO_IP, libc::IP_TTL)
	};
	let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
	let rc = unsafe { libc::setsockopt(sock.as_raw_fd(), level, opt,
		&value as *const libc::c_int as *const libc::c_void, len) };
	if rc == 0 {
		Ok(())
	} else {
		Err(format!("setsockopt: {}", std::io::Error::last_os_error()))
	}
}

struct Lease {
	id: i64,
	region: String,
	mode: String,
	feeds: String,
	sender: SocketAddr,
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
		if text.is_empty() {
			eprintln!("{region}: this region has no Private sender yet, so it is not run.");
			continue;
		}
		let sender = text.parse::<SocketAddr>()
			.map_err(|_| format!("{region}: the sender {text} is not an ip:port."))?;
		sender_ok(region, sender, cfg.allow_loopback_sender)?;
		out.push(Lease { id: row.get("id").and_then(Value::as_i64).unwrap_or_default(),
			region: region.to_string(), mode: mode.to_string(),
			feeds: row.get("feeds").and_then(Value::as_str)
				.unwrap_or("both").to_string(), sender });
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
	next_period: Option<u32>,
	cur: [Option<[u8; 32]>; 2],
	next: [Option<[u8; 32]>; 2],
	fetched_at: i64,
	error: String,
}

#[derive(Clone)]
struct Keys {
	set: Arc<Mutex<KeySet>>,
	refresh: Arc<AtomicBool>,
	// The packet loop reads this instead of the lock: a new key set is one atomic load away
	// from the loop, and the loop never takes the mutex when nothing changed.
	generation: Arc<AtomicU64>,
}

impl Keys {
	fn new() -> Self {
		Self { set: Arc::new(Mutex::new(KeySet::default())),
			refresh: Arc::new(AtomicBool::new(false)),
			generation: Arc::new(AtomicU64::new(0)) }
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

fn fetch(client: &Client, region: &str, keys: &Keys, chain: &Arc<Mutex<crate::report::Chain>>) {
    // R6: every key request carries the latest signed check. The report thread
    // owns the queue,
    // so this only reads it; a check the site stored here leaves the queue when
    // the report
	// thread sees "already recorded".
	let report = chain.lock().unwrap().newest_unsent();
	match client.keys(region, "paid", report.as_ref()) {
		Ok(answer) => {
			let cur = keys_of(&answer, "keys");
			let next = keys_of(&answer, "next_keys");
			let mut set = keys.set.lock().unwrap();
			match cur {
				Some(cur) => {
					set.generation += 1;
					set.period = answer.get("period").and_then(Value::as_u64)
						.unwrap_or_default() as u32;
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
		Err(err) => keys.set.lock().unwrap().error = err.message,
	}
	keys.refresh.store(false, Ordering::Relaxed);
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
	let mut last = Option::<Instant>::None;
	while !stop.load(Ordering::Relaxed) {
		let due = {
			let set = keys.set.lock().unwrap();
			// The site offers the next period's keys only in the last 60 s of a period
			// (R6). Fetch them inside that window, 45 s before the end, so the first packet
			// of the new period already opens: the sender never re-sends a shred.
			let early = set.ends != 0 && set.next_period.is_none()
				&& now() >= set.ends - job.prefetch.as_secs() as i64;
			set.fetched_at == 0 || (set.ends != 0 && now() >= set.ends) || early
				|| keys.refresh.load(Ordering::Relaxed)
		};
		if due && last.is_none_or(|at| at.elapsed() >= KEY_FETCH_MIN) {
			fetch(&client, &job.region, &keys, &chain);
			last = Some(Instant::now());
		}
		thread::sleep(Duration::from_millis(200));
	}
}

#[derive(Clone, Default)]
struct Counters {
	in_: u64,
	out: [u64; 2],
	bad_tag: u64,
	unknown_period: u64,
	short: u64,
	wrong_lease: u64,
	hellos: u64,
	keepalives: u64,
	acks: u64,
	rtt_ms: i64,
}

// The lane's own copy of the keys, rebuilt only when the key thread bumps the generation.
#[derive(Default)]
struct KeyCache {
	generation: u64,
	period: u32,
	next_period: Option<u32>,
	cur: [Option<ring::aead::LessSafeKey>; 2],
	next: [Option<ring::aead::LessSafeKey>; 2],
}

fn key_for(cache: &KeyCache, period: u32, feed: usize) -> Option<&ring::aead::LessSafeKey> {
	if Some(period) == cache.next_period {
		cache.next[feed].as_ref()
	} else if period == cache.period {
		cache.cur[feed].as_ref()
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
	sock: UdpSocket,
	out: [Option<UdpSocket>; 2],
	keys: Keys,
	counters: Arc<Mutex<Counters>>,
	// The egress hook, when this run has one.
	egress: Option<Arc<crate::egress::Egress>>,
    // Set once the first KEEPALIVE left: the report thread needs it to tell a
    // missing canary
	// from a lane that never sent one.
	keepalive_sent: Arc<AtomicBool>,
}

fn count(counters: &Mutex<Counters>, add: impl FnOnce(&mut Counters)) {
	add(&mut counters.lock().unwrap());
}

fn send_hello(lane: &Lane) {
	if lane.sock.send(&wire::hello(lane.lease as u64, lane.machine)).is_ok() {
		count(&lane.counters, |c| c.hellos += 1);
	}
}

fn send_keepalive(lane: &Lane, cookie: &wire::Cookie, at: &mut Option<Instant>) {
	let packet = wire::keepalive(&lane.key, lane.lease as u64, now().max(0) as u64,
		cookie.bucket, &cookie.cookie);
	if lane.sock.send(&packet).is_ok() {
		*at = Some(Instant::now());
		lane.keepalive_sent.store(true, Ordering::Relaxed);
		count(&lane.counters, |c| c.keepalives += 1);
	}
}

fn sync_keys(cache: &mut KeyCache, keys: &Keys) {
	if keys.generation.load(Ordering::Acquire) == cache.generation {
		return;
	}
	let snapshot = {
		let set = keys.set.lock().unwrap();
		(set.generation, set.period, set.next_period, set.cur, set.next)
	};
	let (generation, period, next_period, cur, next) = snapshot;
	cache.generation = generation;
	cache.period = period;
	cache.next_period = next_period;
	cache.cur = cur.map(|key| key.map(|key| wire::key_of(&key)));
	cache.next = next.map(|key| key.map(|key| wire::key_of(&key)));
}

fn data(lane: &Lane, cache: &mut KeyCache, buf: &mut [u8], last_sig: &mut [u8; 16]) {
	count(&lane.counters, |c| c.in_ += 1);
	if lane.mode != "paid" {
        // A primed lane has no seat and no stream (R11): it keeps the sender
        // warm and stops.
		return;
	}
	let Some(head) = wire::parse_header(buf) else {
		count(&lane.counters, |c| c.short += 1);
		return;
	};
	let feed = head.feed as usize;
	if feed > 1 || !lane.feeds[feed] {
		count(&lane.counters, |c| c.wrong_lease += 1);
		return;
	}
	let Some(key) = key_for(cache, head.period, feed) else {
		// An unknown key period means the period moved under us: ask the site once (11).
		count(&lane.counters, |c| c.unknown_period += 1);
		lane.keys.refresh.store(true, Ordering::Relaxed);
		return;
	};
	let Some(len) = wire::open(key, buf) else {
		count(&lane.counters, |c| c.bad_tag += 1);
		return;
	};
	let Some(out) = lane.out[feed].as_ref() else {
		count(&lane.counters, |c| c.wrong_lease += 1);
		return;
	};
	match out.send(&buf[wire::HEADER_LEN..wire::HEADER_LEN + len]) {
		Ok(_) => count(&lane.counters, |c| c.out[feed] += 1),
		Err(_) => count(&lane.counters, |c| c.bad_tag += 1),
	}
	// The shred signature is the first 16 bytes of the plaintext, and one Merkle FEC set
	// carries one signature, so this enters the LRU once per set (NOTES-4-egress.md E).
	if let Some(egress) = lane.egress.as_ref() {
		let plain = &buf[wire::HEADER_LEN..wire::HEADER_LEN + len];
		if plain.len() >= 16 && plain[..16] != *last_sig {
			*last_sig = plain[..16].try_into().unwrap();
			egress.note(last_sig);
		}
	}
}

fn drive(lane: &Lane, cfg: &Config) {
	let mut cookie: Option<wire::Cookie> = None;
	let mut cache = KeyCache::default();
	let start = Instant::now();
	let (mut next_ka, mut next_hello, mut last_ack) = (start, start, start);
	let mut last_ka_at = Option::<Instant>::None;
	let mut last_sig = [0u8; 16];
	let mut bufs = vec![[0u8; wire::MAX_PACKET]; RECV_BATCH];
	let mut iovecs: Vec<libc::iovec> = bufs.iter_mut().map(|buf| libc::iovec {
		iov_base: buf.as_mut_ptr() as *mut libc::c_void,
		iov_len: wire::MAX_PACKET as libc::size_t }).collect();
	let mut msgs: Vec<libc::mmsghdr> = iovecs.iter_mut().map(|io| {
		let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
		m.msg_hdr.msg_iov = io as *mut libc::iovec;
		m.msg_hdr.msg_iovlen = 1;
		m }).collect();

	while !cfg.stop.load(Ordering::Relaxed) {
		sync_keys(&mut cache, &lane.keys);
		let at = Instant::now();
		if at >= next_ka {
			match &cookie {
				Some(cookie) => send_keepalive(lane, cookie, &mut last_ka_at),
				None => send_hello(lane),
			}
			next_ka = at + cfg.keepalive;
		}
		if cookie.is_none() && at >= next_hello {
			send_hello(lane);
			next_hello = at + Duration::from_secs(HELLO_RETRY_SECS);
		}
		if at - last_ack >= cfg.ack_stop {
			// 11: the sender stopped ACKing. Re-HELLO and wait for a fresh COOKIE.
			send_hello(lane);
			cookie = None;
			last_ack = at;
			next_ka = at;
		}
		// The wait is bounded by SO_RCVTIMEO on the socket (set in run). The recvmmsg
		// timeout argument is not honoured here: measured on vader (kernel 7.0.0-48-generic,
		// glibc 2.43) it blocks past 50 ms forever, while SO_RCVTIMEO returns EAGAIN at 50 ms.
		let n = unsafe { libc::recvmmsg(lane.sock.as_raw_fd(), msgs.as_mut_ptr(),
			RECV_BATCH as u32, 0, std::ptr::null_mut()) };
		if n <= 0 {
			continue;
		}
		// A batch may already carry the next period's first shred, so the new keys are
		// picked up before this batch is opened, not on the next turn of the loop.
		sync_keys(&mut cache, &lane.keys);
		for i in 0..n as usize {
			let len = msgs[i].msg_len as usize;
			let flags = msgs[i].msg_hdr.msg_flags;
			if len == 0 || len > wire::MAX_PACKET || flags & libc::MSG_TRUNC != 0 {
				count(&lane.counters, |c| c.short += 1);
				continue;
			}
			let buf = &mut bufs[i][..len];
			if wire::is_control(buf) {
				if let Some(got) = wire::parse_cookie(buf) {
					cookie = Some(got);
				} else if let Some((lease, _)) = wire::parse_ack(buf) {
					if lease == lane.lease as u64 {
						let since = last_ka_at.map_or(-1, |sent| sent.elapsed().as_millis() as i64);
						count(&lane.counters, |c| {
							c.acks += 1;
							c.rtt_ms = since;
						});
						last_ack = Instant::now();
					} else {
						count(&lane.counters, |c| c.wrong_lease += 1);
					}
				}
				continue;
			}
			data(lane, &mut cache, buf, &mut last_sig);
		}
	}
}

fn status_value(lanes: &[Arc<Lane>], egress: Option<&crate::egress::Egress>,
	rows: &crate::report::Rows) -> Value {
	let rows_: Vec<Value> = lanes.iter().map(|lane| {
		let counters = { lane.counters.lock().unwrap().clone() };
		let keys = { lane.keys.set.lock().unwrap().clone() };
		json!({"region": lane.region, "mode": lane.mode, "lease": lane.lease,
			"sender": lane.sock.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
			"key_period": keys.period, "period_ends": keys.ends, "keys_error": keys.error,
			"keys_age": now() - keys.fetched_at, "last_ack_rtt_ms": counters.rtt_ms,
			"packets_in": counters.in_,
			"packets_out": {"leader": counters.out[0], "complete": counters.out[1]},
			"dropped": {"bad_tag": counters.bad_tag, "unknown_period": counters.unknown_period,
				"short": counters.short, "wrong_lease": counters.wrong_lease},
			"hellos": counters.hellos, "keepalives": counters.keepalives,
			"acks": counters.acks})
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
	install_stop();
	let Some(state) = state::load(&cfg.dir)? else {
		return Err("Not logged in. Run: korona-liaison login".into());
	};
	if state.site != cfg.site {
		return Err(format!("This state dir is logged in to {}.", state.site));
	}
	let Some(id) = state.machine_id else {
		return Err("Not logged in. Run: korona-liaison login".into());
	};
	let key = machine(&state)?;
	let client = Client::new(http::parse_site(&cfg.site)?, key.clone(), Some(id));
	let leases = leases(&client.me().map_err(|e| e.message)?, cfg)?;
	if leases.is_empty() {
		return Err("No lease to run. Run: korona-liaison start <region>".into());
	}
	let mut lanes: Vec<Arc<Lane>> = Vec::new();
	let mut threads: Vec<JoinHandle<()>> = Vec::new();
	let egress = if cfg.egress {
		let (egress, thread) = crate::egress::spawn(cfg.egress_mode, cfg.window_secs,
			cfg.window_jitter, cfg.stop.clone());
		threads.push(thread);
		Some(Arc::new(egress))
	} else {
		None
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
        // A primed lease has no seat and no stream (R11): its lane sends
        // keepalives and feeds
		// the report chain, and writes no plaintext.
		let out = [if paid && feeds[0] { Some(out_socket(&lease.region, "leader",
				want.leader.ok_or_else(|| missing("leader"))?)?) } else { None },
			if paid && feeds[1] { Some(out_socket(&lease.region, "complete",
				want.complete.ok_or_else(|| missing("complete"))?)?) } else { None }];
		let sock = UdpSocket::bind(if lease.sender.is_ipv4() { "0.0.0.0:0" } else { "[::1]:0" })
			.map_err(|e| format!("{}: {e}", lease.region))?;
		sock.connect(lease.sender)
			.map_err(|e| format!("{} sender {}: {e}", lease.region, lease.sender))?;
		set_rcvtimeo(&sock, RECV_TIMEOUT)?;
		let lane = Arc::new(Lane { region: lease.region.clone(), mode: lease.mode.clone(),
			lease: lease.id, machine: id as u64, key: key.clone(), feeds, sock, out,
			keys: Keys::new(), counters: Arc::new(Mutex::new(Counters::default())),
			egress: egress.clone(), keepalive_sent: Arc::new(AtomicBool::new(false)) });
		let chain = Arc::new(Mutex::new(crate::report::Chain::load(&cfg.dir, &lease.region)));
		let (region, mode) = (lease.region.clone(), lease.mode.clone());
		if paid {
			let job = KeyJob { site: cfg.site.clone(), seed: state.seed.clone(), id,
				region: region.clone(), prefetch: cfg.key_prefetch };
			let (keys, stop, report_chain) = (lane.keys.clone(), cfg.stop.clone(), chain.clone());
			threads.push(thread::spawn(move || keys_loop(job, keys, report_chain, &stop)));
		}
		if let Some(egress) = egress.clone() {
            // 4b: one report thread per lease. It closes nothing itself: it
            // takes the windows
            // the egress worker closed and turns each into the next entry of
            // this chain.
			let spec = crate::report::Spec { site: cfg.site.clone(), seed: state.seed.clone(),
				id, region, mode, dir: cfg.dir.clone(), upload_every: cfg.report_upload,
				keepalive_sent: lane.keepalive_sent.clone() };
			threads.push(crate::report::spawn(spec, egress, chain, rows.clone(),
				cfg.stop.clone()));
		}
		let (driven, driven_cfg) = (lane.clone(), cfg.clone());
		threads.push(thread::spawn(move || drive(&driven, &driven_cfg)));
		lanes.push(lane);
	}
	println!("korona-liaison running: {}.", lanes.iter().map(|lane| lane.region.clone())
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
