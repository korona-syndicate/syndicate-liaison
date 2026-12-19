// The daemon end to end (stage 2b, MASTER-LIAISON.md 9-11): a fake site, a fake region
// sender, the real daemon, and the plaintext at the output socket.
// The sender derives its DATA key from the master with wire::key_bytes, exactly as
// korona-quasar (stage 3) will, and the site hands the Liaison the same key base64, exactly
// as korona_liaison_keys does. tests/php_key.rs proves that key is the site's own key.

#[allow(unused_imports)]
use korona_liaison::client::{now, Client};
use korona_liaison::daemon::{self, Config, Outputs};
// egress_lab.rs includes this file whole, and the report imports belong to the
// daemon tests only.
#[allow(unused_imports)]
use korona_liaison::egress::{Source, Window};
#[allow(unused_imports)]
use korona_liaison::http;
#[allow(unused_imports)]
use korona_liaison::report::{self, Chain, Entry, Rows, Spec};
use korona_liaison::sign::{signing_string, unhex, verify, Machine};
use korona_liaison::state::{self, MachineState};
use korona_liaison::wire::{self, Header};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// RFC 8032 TEST 1 seed, the same one tests/php_cross.rs:10 pins.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
// The master secret the site holds for this machine. 64 hex chars, as korona_liaison_master
// stores it (site/korona-liaison.php).
const MASTER: &str = "ab";
const SEAT: u64 = 7;
const MACHINE_ID: i64 = 42;
const BOOT: [u8; 3] = [1, 2, 3];
// The sender's cookie secret. The Liaison only ever stores the cookie the COOKIE message
// carries (11), so the test needs it to build that message.
const SECRET: [u8; 32] = [7u8; 32];

fn b64(bytes: &[u8]) -> String {
	use base64::Engine;
	base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn machine() -> Machine {
	Machine::from_seed(unhex(SEED).as_slice().try_into().unwrap())
}

fn master() -> String {
	MASTER.repeat(32)
}

fn dir(tag: &str) -> PathBuf {
	let exe = std::env::current_exe().unwrap();
	let root = exe.parent().unwrap().parent().unwrap().join("test-tmp").join(tag);
	let _ = fs::remove_dir_all(&root);
	fs::create_dir_all(&root).unwrap();
	root
}

// What the site knows about this lease.
#[derive(Default)]
struct Site {
	sender: Mutex<String>,
	period: AtomicU64,
	ends: AtomicI64,
	offer_next: AtomicBool,
	// The site offers the next period's keys only in the last this-many seconds of a period
	// (R6, KORONA_LIAISON_NEXT_KEY_WINDOW, 60 s). 0 turns the window rule off.
	next_window: AtomicI64,
	// When > 0, /keys advances period by 1 and sets ends = now() + lazy_roll once now() >= ends
	// (korona_liaison_period_next in site/korona-liaison/lib.php:371).
	lazy_roll: AtomicI64,
	key_calls: AtomicU64,
    // The report chain as the site holds it (R5): the hash of the last entry
    // stored for this
    // machine and region. An entry already stored is refused as a replay, which
    // is how the
	// daemon reconciles an entry a keys request carried (R6).
	chain: Mutex<Vec<String>>,
	report_calls: AtomicU64,
	// Entries the site stored through a keys request instead of the report
	// route.
	report_in_keys: AtomicU64,
	// The entries the site stored, in order, as it received them. The egress lab runs the
	// site's own verdict rule over these (korona_liaison_window_verdict).
	entries: Mutex<Vec<Value>>,
	// The lease mode the site's /me answers: "" means paid. A primed lease runs the lane
	// without the sender path (bug 3), and an empty sender must not stop it (the owner:
	// "should not have to enter IP to start liaison").
	mode: Mutex<String>,
	port: AtomicU16,
	feeds: Mutex<String>,
	key_bodies: Mutex<Vec<Value>>,
	report_bodies: Mutex<Vec<Value>>,
	next_check: Mutex<Option<Value>>,
}

fn fake_site(site: Arc<Site>) -> (String, JoinHandle<()>) {
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let url = format!("http://{}", listener.local_addr().unwrap());
	let handle = thread::spawn(move || {
		for stream in listener.incoming() {
			match stream {
				Ok(mut stream) => serve(&mut stream, &site),
				Err(_) => break,
			}
		}
	});
	(url, handle)
}

fn serve(stream: &mut TcpStream, site: &Site) {
	let mut head = Vec::new();
	let mut byte = [0u8; 1];
	while !head.ends_with(b"\r\n\r\n") {
		if stream.read(&mut byte).unwrap_or(0) == 0 {
			return;
		}
		head.push(byte[0]);
	}
	let head = String::from_utf8_lossy(&head).into_owned();
	let lines: Vec<&str> = head.lines().collect();
	let headers: Vec<(String, String)> = lines[1..].iter().filter_map(|l| l.split_once(':'))
		.map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string())).collect();
	let mut body = vec![0u8; header(&headers, "content-length").parse::<usize>().unwrap_or(0)];
	if !body.is_empty() {
		stream.read_exact(&mut body).unwrap();
	}
	let mut request = lines[0].split_whitespace();
	let (method, path) = (request.next().unwrap_or(""), request.next().unwrap_or(""));
	let body = String::from_utf8_lossy(&body).into_owned();
	let (status, answer) = route(method, path, &headers, &body, site);
	let text = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
		Content-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
	let _ = stream.write_all(text.as_bytes());
	let _ = stream.flush();
}

fn header(headers: &[(String, String)], name: &str) -> String {
	headers.iter().filter_map(|(k, v)| (k == name).then_some(v.clone())).next()
		.unwrap_or_default()
}

// The site refuses a request it cannot verify, so the daemon's signing is proved too.
fn signed(method: &str, path: &str, body: &str, headers: &[(String, String)]) -> bool {
	let ts = header(headers, "x-liaison-ts").parse::<i64>().unwrap_or(0);
	let nonce = header(headers, "x-liaison-nonce");
	if ts == 0 || (now() - ts).abs() > 60 || nonce.len() < 32
		|| !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
		return false;
	}
	verify(&header(headers, "x-liaison-sig"),
		signing_string(method, path, body, ts, &nonce).as_bytes(), &machine().pubkey_b64())
}

fn keys_for(period: u32) -> Value {
	json!({"leader": b64(&wire::key_bytes(&master(), SEAT, "leader", period)),
		"complete": b64(&wire::key_bytes(&master(), SEAT, "complete", period))})
}

// The lease mode the fake site's /me answers. "" is paid, the default.
fn mode_of(site: &Site) -> String {
	let mode = site.mode.lock().unwrap().clone();
	if mode.is_empty() { "paid".to_string() } else { mode }
}

// The site's intake check (site/korona-liaison.php:261, korona_liaison_chain_ok):
// the entry must
// hash to what it claims and link to the last hash stored. A replay is refused
// with the
// "already recorded" answer the report thread reconciles; a broken link is
// refused too.
fn intake(site: &Site, entry: &Value) -> (u16, String) {
	let deny = |status: u16, error: &str| (status, json!({"ok": false, "error": error}).to_string());
	let Some(e) = Entry::load(entry) else {
		return deny(400, "bad entry");
	};
	let mut chain = site.chain.lock().unwrap();
	if chain.contains(&e.hash) {
		return deny(409, "already recorded");
	}
	if e.prev != chain.last().map(String::as_str).unwrap_or("") {
		return deny(409, "chain broken");
	}
	chain.push(e.hash.clone());
	site.entries.lock().unwrap().push(entry.clone());
	(200, json!({"ok": true, "verdict": "green", "seq": e.seq}).to_string())
}

fn route(method: &str, url: &str, headers: &[(String, String)], body: &str,
	site: &Site) -> (u16, String) {
	// The client asks for /?rest_route=/korona/v1/liaison/<name> and signs only the route.
	let Some((_, rest)) = url.split_once("rest_route=") else {
		return (404, json!({"ok": false, "error": "no rest_route"}).to_string());
	};
	let (path, _) = rest.split_once('?').unwrap_or((rest, ""));
	if !signed(method, path, body, headers) {
		return (401, json!({"ok": false, "error": "bad signature"}).to_string());
	}
	match path {
		// The real shape of the site's /me (korona_liaison_me): $wpdb rows, so every id is a
		// string, and each lease carries its region's sender and single saved dst port.
		"/korona/v1/liaison/me" => {
			let port = site.port.load(Ordering::Relaxed);
			let feeds = {
				let f = site.feeds.lock().unwrap().clone();
				if f.is_empty() { "both".to_string() } else { f }
			};
			(200, json!({"ok": true,
				"machine": {"id": MACHINE_ID.to_string()},
				"leases": [{"id": SEAT.to_string(), "region": "ams",
					"mode": mode_of(site), "feeds": feeds,
					"started_at": (now() - 60).to_string(),
					"moved_from_machine": null,
					"sender": site.sender.lock().unwrap().clone(),
					"port": port}]}).to_string())
		}
		"/korona/v1/liaison/keys" => {
			site.key_calls.fetch_add(1, Ordering::Relaxed);
            // R6: a keys request may carry the latest signed check, and the
            // site takes it in
			// the same call.
			let body: Value = serde_json::from_str(body).unwrap_or(json!({}));
			site.key_bodies.lock().unwrap().push(body.clone());
			if let Some(entry) = body.get("report") {
				site.report_in_keys.fetch_add(1, Ordering::Relaxed);
				intake(site, entry);
			}
			let roll = site.lazy_roll.load(Ordering::Relaxed);
			if roll > 0 && now() >= site.ends.load(Ordering::Relaxed) {
				site.period.fetch_add(1, Ordering::Relaxed);
				site.ends.store(now() + roll, Ordering::Relaxed);
			}
			let period = site.period.load(Ordering::Relaxed) as u32;
			let ends = site.ends.load(Ordering::Relaxed);
			let mut answer = json!({"ok": true, "seat": SEAT, "period": period,
				"period_ends": ends, "keys": keys_for(period)});
			let window = site.next_window.load(Ordering::Relaxed);
			if site.offer_next.load(Ordering::Relaxed) && (window == 0 || now() >= ends - window) {
				answer["next_period"] = json!(period + 1);
				answer["next_keys"] = json!(keys_for(period + 1));
			}
			if let Some(chk) = site.next_check.lock().unwrap().clone() {
				answer["check"] = chk;
			}
			(200, answer.to_string())
		}
		"/korona/v1/liaison/report" => {
			site.report_calls.fetch_add(1, Ordering::Relaxed);
			let body: Value = serde_json::from_str(body).unwrap_or(json!({}));
			site.report_bodies.lock().unwrap().push(body.clone());
            // The report route takes {region, mode, entry}
            // (site/korona-liaison.php:957).
			match body.get("entry") {
				Some(entry) => intake(site, entry),
				None => (400, json!({"ok": false, "error": "no entry"}).to_string()),
			}
		}
		other => (404, json!({"ok": false, "error": other}).to_string()),
	}
}

// The region sender: it answers a HELLO with a COOKIE and an ACK, answers a KEEPALIVE with
// an ACK, and checks the KEEPALIVE signature against the machine's own public key.
struct Sender {
	sock: UdpSocket,
	addr: SocketAddr,
	peer: Arc<Mutex<Option<SocketAddr>>>,
	hellos: Arc<AtomicU64>,
	cookies: Arc<AtomicU64>,
	keepalives: Arc<AtomicU64>,
	bad_sig: Arc<AtomicU64>,
	quiet: Arc<AtomicBool>,
	stop: Arc<AtomicBool>,
}

fn counter() -> Arc<AtomicU64> {
	Arc::new(AtomicU64::new(0))
}

fn fake_sender() -> Sender {
	fake_sender_at("127.0.0.1:0")
}

fn fake_sender_at(bind: &str) -> Sender {
	let sock = UdpSocket::bind(bind).unwrap();
	sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
	let addr = sock.local_addr().unwrap();
	let (peer, hellos, cookies, keepalives, bad_sig, quiet, stop) =
		(Arc::new(Mutex::new(None)), counter(), counter(), counter(), counter(),
			Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
	let talker = (sock.try_clone().unwrap(), peer.clone(), hellos.clone(), cookies.clone(),
		keepalives.clone(), bad_sig.clone(), quiet.clone(), stop.clone());
	thread::spawn(move || listen(talker.0, talker.1, talker.2, talker.3, talker.4, talker.5,
		talker.6, talker.7));
	Sender { sock, addr, peer, hellos, cookies, keepalives, bad_sig, quiet, stop }
}

fn free_port(v6: bool) -> u16 {
	let addr = if v6 {
		SocketAddr::from(([0u16; 8], 0))
	} else {
		SocketAddr::from(([0, 0, 0, 0], 0))
	};
	UdpSocket::bind(addr).unwrap().local_addr().unwrap().port()
}

#[allow(clippy::too_many_arguments)]
fn listen(sock: UdpSocket, peer: Arc<Mutex<Option<SocketAddr>>>, hellos: Arc<AtomicU64>,
	cookies: Arc<AtomicU64>, keepalives: Arc<AtomicU64>, bad_sig: Arc<AtomicU64>,
	quiet: Arc<AtomicBool>, stop: Arc<AtomicBool>) {
	let pubkey = machine().pubkey_b64();
	while !stop.load(Ordering::Relaxed) {
		let mut buf = [0u8; wire::KEEPALIVE_LEN];
		let Ok((len, from)) = sock.recv_from(&mut buf) else { continue };
		if len == wire::HELLO_LEN && buf[..4] == *b"KLH1" {
			hellos.fetch_add(1, Ordering::Relaxed);
			*peer.lock().unwrap() = Some(from);
			let bucket = wire::bucket(now() as u64);
			let mut packet = [0u8; wire::COOKIE_LEN];
			packet[..4].copy_from_slice(b"KLC1");
			packet[4..20].copy_from_slice(&wire::cookie_for(&SECRET, &from.ip(), from.port(),
				bucket));
			packet[20..].copy_from_slice(&bucket.to_le_bytes());
			let _ = sock.send_to(&packet, from);
			cookies.fetch_add(1, Ordering::Relaxed);
			send_ack(&sock, from, &buf);
		} else if len == wire::KEEPALIVE_LEN && buf[..4] == *b"KLK1" {
			keepalives.fetch_add(1, Ordering::Relaxed);
			if !verify(&b64(&buf[wire::KEEPALIVE_SIGNED..]), &buf[..wire::KEEPALIVE_SIGNED],
				&pubkey) {
				bad_sig.fetch_add(1, Ordering::Relaxed);
			}
			if !quiet.load(Ordering::Relaxed) {
				send_ack(&sock, from, &buf);
			}
		}
	}
}

// The ACK echoes the lease and the ts of what it answers (11).
fn send_ack(sock: &UdpSocket, to: SocketAddr, from: &[u8]) {
	let mut ack = [0u8; wire::ACK_LEN];
	ack[..4].copy_from_slice(b"KLA1");
	ack[4..12].copy_from_slice(&from[4..12]);
	ack[12..20].copy_from_slice(&from[12..20]);
	let _ = sock.send_to(&ack, to);
}

fn output() -> (UdpSocket, SocketAddr) {
	output_at("127.0.0.1:0")
}

fn output_at(bind: &str) -> (UdpSocket, SocketAddr) {
	let sock = UdpSocket::bind(bind).unwrap();
	let addr = sock.local_addr().unwrap();
	(sock, addr)
}

struct Rig {
	site: Arc<Site>,
	sender: Sender,
	// The output listeners, when this rig has them: Rig::unbound leaves the ports empty.
	leader: Option<UdpSocket>,
	complete: Option<UdpSocket>,
	cfg: Config,
	_site: JoinHandle<()>,
	daemon: Option<JoinHandle<()>>,
}

impl Rig {
	fn new(tag: &str) -> Self {
		Self::build(tag, true)
	}

	// A rig whose output ports have no listener: the sockets are allocated, their addresses
	// recorded in the config, then dropped, so the daemon sends into empty ports.
	fn unbound(tag: &str) -> Self {
		Self::build(tag, false)
	}

	fn build(tag: &str, bound: bool) -> Self {
		Self::build_family(tag, bound, false)
	}

	fn build_family(tag: &str, bound: bool, v6: bool) -> Self {
		let dir = dir(tag);
		let sender = if v6 { fake_sender_at("[::1]:0") } else { fake_sender() };
		let site = Arc::new(Site::default());
		*site.sender.lock().unwrap() = sender.addr.to_string();
		site.port.store(free_port(v6), Ordering::Relaxed);
		site.period.store(1, Ordering::Relaxed);
		site.ends.store(now() + 300, Ordering::Relaxed);
		let (url, site_thread) = fake_site(site.clone());
		let key = machine();
		state::save(&dir, &MachineState { site: url.clone(), seed: key.seed_b64(),
			pubkey: key.pubkey_b64(), machine_id: Some(MACHINE_ID) }).unwrap();
		let (leader, leader_addr) = if v6 { output_at("[::1]:0") } else { output() };
		let (complete, complete_addr) = if v6 { output_at("[::1]:0") } else { output() };
		// Dropping the sockets leaves both output ports with no listener.
		let (leader, complete) = if bound {
			(Some(leader), Some(complete))
		} else {
			(None, None)
		};
		let mut cfg = Config::new(&url, &dir);
		cfg.outputs.insert("ams".into(), Outputs { leader: Some(leader_addr),
			complete: Some(complete_addr) });
		// A real box refuses a loopback sender; this test's sender is on loopback.
		cfg.allow_loopback_sender = true;
		cfg.keepalive = Duration::from_millis(200);
		cfg.ack_stop = Duration::from_secs(2);
		cfg.status_every = Duration::from_millis(100);
		cfg.me_every = Duration::from_millis(100);
		Self { site, sender, leader, complete, cfg, _site: site_thread, daemon: None }
	}

	fn run(&mut self) {
		let cfg = self.cfg.clone();
		self.daemon = Some(thread::spawn(move || {
			if let Err(err) = daemon::run(&cfg) {
				eprintln!("daemon: {err}");
			}
		}));
	}

	fn stop(&mut self) {
		self.cfg.stop.store(true, Ordering::Relaxed);
		self.sender.stop.store(true, Ordering::Relaxed);
		if let Some(handle) = self.daemon.take() {
			let _ = handle.join();
		}
	}

	// The daemon must hold this period's keys and have an open path before it can open a
	// DATA packet, and the status file is only a snapshot, so wait for both.
	fn handshake(&self) {
		assert!(self.wait_for(|| self.sender.keepalives.load(Ordering::Relaxed) >= 1, 8),
			"the path never opened");
		assert!(self.wait_for(|| self.site.key_calls.load(Ordering::Relaxed) >= 1, 8),
			"no key fetch");
		assert!(self.wait_for(|| self.lane()["key_period"].as_u64() == Some(1), 8),
			"the daemon has no keys yet");
		let want = self.site.port.load(Ordering::Relaxed);
		assert!(self.wait_for(|| {
			self.lane()["port"].as_u64() == Some(want as u64)
		}, 8), "the daemon did not bind its DATA port: {}", self.lane());
	}

	// The status file is a snapshot written every status_every, so poll it, never read once.
	fn lane_is(&self, path: &str, want: u64) -> bool {
		self.wait_for(|| {
			let mut value = self.lane();
			for part in path.split('.') {
				value = value[part].clone();
			}
			value.as_u64().unwrap_or(0) >= want
		}, 8)
	}

	fn wait_for(&self, what: impl Fn() -> bool, secs: u64) -> bool {
		let until = Instant::now() + Duration::from_secs(secs);
		while Instant::now() < until {
			if what() {
				return true;
			}
			thread::sleep(Duration::from_millis(25));
		}
		false
	}

	// The rig's own listener for a feed's plaintext (0 leader, 1 complete).
	fn out(&self, feed: usize) -> &UdpSocket {
		[&self.leader, &self.complete][feed].as_ref().unwrap()
	}

	// The port the daemon writes this feed's plaintext to.
	fn out_addr(&self, feed: usize) -> SocketAddr {
		let want = self.cfg.outputs["ams"];
		[want.leader, want.complete][feed].unwrap()
	}

	// The sender learns the Liaison's address from the HELLO it answers.
	fn peer(&self) -> SocketAddr {
		assert!(self.wait_for(|| self.sender.peer.lock().unwrap().is_some(), 8),
			"the sender never saw a HELLO");
		self.sender.peer.lock().unwrap().unwrap()
	}

	fn data_dst(&self) -> SocketAddr {
		let peer = self.peer();
		let port = self.site.port.load(Ordering::Relaxed);
		SocketAddr::new(peer.ip(), port)
	}

	fn send_data(&self, period: u32, feed: &str, seq: u64, shred: &[u8]) {
		self.send_data_with(&master(), period, feed, seq, shred);
	}

	fn send_data_with(&self, master: &str, period: u32, feed: &str, seq: u64, shred: &[u8]) {
		let dst = self.data_dst();
		let key = wire::key_of(&wire::key_bytes(master, SEAT, feed, period));
		let head = Header {
			period,
			feed: if feed == "leader" { wire::LEADER } else { wire::COMPLETE },
			boot_salt: BOOT,
			seq,
		};
		let mut packet = Vec::new();
		let len = wire::seal(&key, &head, shred, &mut packet).expect("seal");
		self.sender.sock.send_to(&packet[..len], dst).expect("send");
	}

	fn read(&self, sock: &UdpSocket, timeout: Duration) -> Option<Vec<u8>> {
		sock.set_read_timeout(Some(timeout)).unwrap();
		let mut buf = vec![0u8; 2000];
		match sock.recv(&mut buf) {
			Ok(n) => {
				buf.truncate(n);
				Some(buf)
			}
			Err(_) => None,
		}
	}

	fn got(&self, sock: &UdpSocket) -> Option<Vec<u8>> {
		self.read(sock, Duration::from_secs(5))
	}

	fn nothing(&self, sock: &UdpSocket) -> bool {
		self.read(sock, Duration::from_millis(400)).is_none()
	}

	fn status(&self) -> Value {
		let path = self.cfg.status_file.clone();
		for _ in 0..120 {
			if let Ok(text) = fs::read_to_string(&path) {
				if let Ok(value) = serde_json::from_str(&text) {
					return value;
				}
			}
			thread::sleep(Duration::from_millis(50));
		}
		panic!("no status file at {}", path.display());
	}

	fn lane(&self) -> Value {
		let status = self.status();
		assert_eq!(status["lanes"].as_array().unwrap().len(), 1, "{status}");
		status["lanes"][0].clone()
	}
}

fn shred(n: usize) -> Vec<u8> {
	(0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn the_path_opens_with_hello_cookie_keepalive_and_ack() {
	let mut rig = Rig::new("open");
	rig.run();
	assert!(rig.wait_for(|| rig.sender.hellos.load(Ordering::Relaxed) >= 1, 8), "no HELLO");
	assert!(rig.wait_for(|| rig.sender.cookies.load(Ordering::Relaxed) >= 1, 8), "no COOKIE");
	assert!(rig.wait_for(|| rig.sender.keepalives.load(Ordering::Relaxed) >= 2, 8),
		"no KEEPALIVE");
	assert_eq!(rig.sender.bad_sig.load(Ordering::Relaxed), 0,
		"the KEEPALIVE signature must verify over the first 44 bytes");
	let lane = rig.lane();
	assert_eq!(lane["region"], "ams");
	assert_eq!(lane["lease"], SEAT);
	assert_eq!(lane["sender"], rig.sender.addr.to_string());
	assert!(rig.lane_is("hellos", 1));
	assert!(rig.lane_is("keepalives", 2));
	assert!(rig.lane_is("acks", 2));
	let lane = rig.lane();
	assert!(lane["last_ack_rtt_ms"].as_i64().unwrap() >= 0);
	assert_eq!(lane["keys_error"], "");
	rig.stop();
}

#[test]
fn data_is_decrypted_and_written_to_the_local_output() {
	let mut rig = Rig::new("data");
	rig.run();
	rig.handshake();
	rig.send_data(1, "leader", 1, &shred(1232));
	rig.send_data(1, "complete", 1, &shred(900));
	assert_eq!(rig.got(rig.out(0)).unwrap(), shred(1232));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(900));
	assert!(rig.lane_is("packets_out.leader", 1));
	assert!(rig.lane_is("packets_out.complete", 1));
	let lane = rig.lane();
	assert_eq!(lane["packets_out"]["leader"], 1);
	assert_eq!(lane["packets_out"]["complete"], 1);
	assert_eq!(lane["dropped"]["bad_tag"], 0);
	assert_eq!(lane["dropped"]["short"], 0);
	assert_eq!(lane["dropped"]["unknown_period"], 0);
	rig.stop();
}

// The regression: with no local reader bound to leader_out and complete_out, a connected
// output socket took the ICMP port-unreachable back into its own error state, so every other
// send failed, and the failed send was counted as dropped.bad_tag, a decrypt failure it was not.
#[test]
fn an_unbound_output_port_sends_and_never_counts_bad_tag() {
	let mut rig = Rig::unbound("unbound");
	rig.run();
	rig.handshake();
	for seq in 1..=6 {
		rig.send_data(1, "leader", seq, &shred(1232));
		rig.send_data(1, "complete", seq, &shred(900));
	}
	assert!(rig.lane_is("packets_in", 12), "the daemon did not take every packet");
	let lane = rig.lane();
	assert_eq!(lane["dropped"]["bad_tag"], 0, "{lane}");
	assert_eq!(lane["dropped"]["send"], 0, "{lane}");
	assert_eq!(lane["packets_out"]["leader"], 6, "{lane}");
	assert_eq!(lane["packets_out"]["complete"], 6, "{lane}");
	// Bind a reader on each port: the next packets arrive at once, with no stale socket error.
	let leader = UdpSocket::bind(rig.out_addr(0)).unwrap();
	let complete = UdpSocket::bind(rig.out_addr(1)).unwrap();
	rig.send_data(1, "leader", 7, &shred(1232));
	rig.send_data(1, "complete", 7, &shred(900));
	assert_eq!(rig.read(&leader, Duration::from_secs(5)).unwrap(), shred(1232));
	assert_eq!(rig.read(&complete, Duration::from_secs(5)).unwrap(), shred(900));
	assert!(rig.lane_is("packets_out.leader", 7), "the leader packet after binding was not sent");
	assert!(rig.lane_is("packets_out.complete", 7), "the complete packet after binding was not sent");
	let lane = rig.lane();
	assert_eq!(lane["dropped"]["bad_tag"], 0, "{lane}");
	assert_eq!(lane["dropped"]["send"], 0, "{lane}");
	rig.stop();
}

#[test]
fn a_packet_from_another_master_is_dropped_as_bad_tag() {
	let mut rig = Rig::new("badtag");
	rig.run();
	rig.handshake();
	rig.send_data_with(&"cd".repeat(32), 1, "leader", 1, &shred(100));
	assert!(rig.nothing(rig.out(0)), "a packet that does not authenticate must not be written");
	assert!(rig.lane_is("dropped.bad_tag", 1), "the bad tag was not counted");
	let lane = rig.lane();
	assert_eq!(lane["dropped"]["bad_tag"], 1);
	assert_eq!(lane["packets_out"]["leader"], 0);
	rig.stop();
}

#[test]
fn a_tampered_packet_is_dropped_as_bad_tag() {
	let mut rig = Rig::new("tamper");
	rig.run();
	rig.handshake();
	let dst = rig.data_dst();
	let key = wire::key_of(&wire::key_bytes(&master(), SEAT, "leader", 1));
	let head = Header { period: 1, feed: wire::LEADER, boot_salt: BOOT, seq: 2 };
	let mut packet = Vec::new();
	let len = wire::seal(&key, &head, &shred(100), &mut packet).unwrap();
	packet[wire::HEADER_LEN] ^= 1;
	rig.sender.sock.send_to(&packet[..len], dst).unwrap();
	assert!(rig.nothing(rig.out(0)));
	assert!(rig.lane_is("dropped.bad_tag", 1), "the tampered packet was not counted");
	rig.stop();
}

#[test]
fn an_unknown_key_period_asks_the_site_for_the_keys_again() {
	let mut rig = Rig::new("unknown");
	rig.run();
	rig.handshake();
	let before = rig.site.key_calls.load(Ordering::Relaxed);
	rig.send_data(77, "leader", 1, &shred(100));
	assert!(rig.wait_for(|| rig.lane()["dropped"]["unknown_period"].as_u64().unwrap_or(0) >= 1, 8));
	// 11: one fetch for it, and never more than one a second.
	assert!(rig.wait_for(|| rig.site.key_calls.load(Ordering::Relaxed) > before, 8),
		"an unknown key period must trigger one key fetch");
	assert!(rig.nothing(rig.out(0)));
	rig.stop();
}

#[test]
fn the_next_periods_keys_are_accepted_before_the_period_ends() {
	let mut rig = Rig::new("next");
	rig.site.offer_next.store(true, Ordering::Relaxed);
	rig.run();
	rig.handshake();
	let calls = rig.site.key_calls.load(Ordering::Relaxed);
	rig.send_data(2, "leader", 1, &shred(100));
	assert_eq!(rig.got(rig.out(0)).unwrap(), shred(100),
		"the next period's keys must be held before the current period ends");
	assert_eq!(rig.site.key_calls.load(Ordering::Relaxed), calls,
		"accepting the next period must not need another fetch");
	rig.stop();
}

#[test]
fn the_feed_moves_on_when_the_period_ends() {
	let mut rig = Rig::new("rollover");
	// Period 1 ends in one second, so the daemon's own timer is what moves it on.
	rig.site.ends.store(now() + 1, Ordering::Relaxed);
	rig.run();
	rig.handshake();
	rig.send_data(1, "leader", 1, &shred(100));
	assert_eq!(rig.got(rig.out(0)).unwrap(), shred(100));
	// The site moves to period 2 while the daemon's copy of period 1 runs out.
	rig.site.period.store(2, Ordering::Relaxed);
	rig.site.ends.store(now() + 300, Ordering::Relaxed);
	assert!(rig.wait_for(|| rig.site.key_calls.load(Ordering::Relaxed) >= 2, 8),
		"an ended period must trigger a fetch");
	assert!(rig.wait_for(|| rig.lane()["key_period"].as_u64() == Some(2), 8));
	rig.send_data(2, "leader", 1, &shred(200));
	assert_eq!(rig.got(rig.out(0)).unwrap(), shred(200));
	rig.stop();
}

// The site offers the next period's keys only in the last 60 s of a period (R6), and
// korona-quasar never re-sends a shred, so a rollover that waits for the period to end loses
// every shred between the end and the fetch. Scaled to seconds: period 1 ends 6 s after the
// first fetch, the site offers next_keys only in the last 2 s, and the daemon prefetches 1 s
// before the end (cfg.key_prefetch, the test override of KEY_PREFETCH_S). The sender moves to
// period 2 exactly at period_ends, so the first packet of the new period must already open.
#[test]
fn the_new_periods_first_packets_open_at_the_rollover() {
	let mut rig = Rig::new("prefetch");
	rig.site.ends.store(now() + 6, Ordering::Relaxed);
	rig.site.offer_next.store(true, Ordering::Relaxed);
	rig.site.next_window.store(2, Ordering::Relaxed);
	rig.cfg.key_prefetch = Duration::from_secs(1);
	rig.run();
	rig.handshake();
	// The first fetch is outside the window, so the daemon holds period 1 only.
	assert_eq!(rig.lane()["key_period"].as_u64(), Some(1));
	assert_eq!(rig.lane()["dropped"]["unknown_period"], 0);
	rig.send_data(1, "leader", 1, &shred(100));
	assert_eq!(rig.got(rig.out(0)).unwrap(), shred(100), "period 1 must open");
	// The sender moves to period 2 exactly when period 1 ends, and sends its first 8 shreds.
	let ends = rig.site.ends.load(Ordering::Relaxed);
	while now() < ends {
		thread::sleep(Duration::from_millis(20));
	}
	rig.site.period.store(2, Ordering::Relaxed);
	rig.site.ends.store(now() + 300, Ordering::Relaxed);
	for seq in 1..=8 {
		rig.send_data(2, "leader", seq, &shred(100));
	}
	for seq in 1..=8 {
		let got = rig.got(rig.out(0));
		assert!(got == Some(shred(100)),
			"the new period's shred {seq} never arrived decrypted: {got:?}");
	}
	let lane = rig.lane();
	assert_eq!(lane["dropped"]["unknown_period"], 0,
		"a rollover must not drop a shred: {lane}");
	rig.stop();
}

#[test]
fn a_sender_that_stops_acking_is_re_helloed() {
	let mut rig = Rig::new("rehello");
	rig.run();
	assert!(rig.wait_for(|| rig.sender.keepalives.load(Ordering::Relaxed) >= 1, 8));
	rig.sender.quiet.store(true, Ordering::Relaxed);
	let hellos = rig.sender.hellos.load(Ordering::Relaxed);
	// cfg.ack_stop is 2 s in the rig.
	assert!(rig.wait_for(|| rig.sender.hellos.load(Ordering::Relaxed) > hellos, 6),
		"a sender that stops ACKing must be re-HHELLOed");
	rig.stop();
}

#[test]
fn a_short_packet_is_counted_and_dropped() {
	let mut rig = Rig::new("short");
	rig.run();
	rig.handshake();
	let dst = rig.data_dst();
	rig.sender.sock.send_to(b"KLZ1junk", dst).unwrap();
	assert!(rig.wait_for(|| rig.lane()["dropped"]["short"].as_u64().unwrap_or(0) >= 1, 8));
	assert!(rig.nothing(rig.out(0)));
	rig.stop();
}

#[test]
fn egress_off_is_named_in_status_when_the_flag_is_absent() {
	// Stage 4a: a run without --egress still answers the question in status.json, so a
	// customer or an operator can tell "not asked for" from "asked for and failed".
	let mut rig = Rig::new("egress-off");
	rig.run();
	let egress = rig.status()["egress"].clone();
	assert_eq!(egress["state"].as_str(), Some("off"), "{egress}");
	assert_eq!(egress["reason"].as_str(), Some("not enabled"), "{egress}");
	assert!(egress.get("devices").is_none(), "{egress}");
	rig.stop();
}

#[test]
fn a_burst_of_shreds_costs_under_200_microseconds_each() {
	let mut rig = Rig::new("burst");
	rig.run();
	rig.handshake();
	let (total, chunk) = (2048usize, 32usize);
	let body = shred(1232);
	let start = Instant::now();
	for sent in (0..total).step_by(chunk) {
		for seq in sent..sent + chunk {
			rig.send_data(1, "leader", seq as u64, &body);
		}
		for _ in 0..chunk {
			assert_eq!(rig.got(rig.out(0)).unwrap(), body, "packet {sent}");
		}
	}
	let per = start.elapsed().as_micros() as usize / total;
	assert!(per < 200, "{total} packets took {} us each", per);
	assert!(rig.lane_is("packets_out.leader", total as u64), "not every packet was written");
	let lane = rig.lane();
	assert_eq!(lane["dropped"]["bad_tag"], 0);
	rig.stop();
}

fn cli(site: &str, dir: &PathBuf, extra: &[&str]) -> (i32, String) {
	let exe = env!("CARGO_BIN_EXE_syndicate-liaison");
	let out = std::process::Command::new(exe).arg("run").arg("--site").arg(site)
		.arg("--state-dir").arg(dir).args(extra).output().unwrap();
	(out.status.code().unwrap_or(-1),
		format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn a_paid_lease_with_no_sender_is_not_run() {
	let dir = dir("nosender");
	let site = Arc::new(Site::default());
	site.period.store(1, Ordering::Relaxed);
	site.ends.store(now() + 300, Ordering::Relaxed);
	let (url, _keep) = fake_site(site.clone());
	let key = machine();
	state::save(&dir, &MachineState { site: url.clone(), seed: key.seed_b64(),
		pubkey: key.pubkey_b64(), machine_id: Some(MACHINE_ID) }).unwrap();
	let (code, text) = cli(&url, &dir, &["--leader-out", "127.0.0.1:20701",
		"--complete-out", "127.0.0.1:20702"]);
	assert_eq!(code, 2);
	assert!(text.contains("no Private sender yet"), "{text}");
	assert!(text.contains("No lease to run"), "{text}");
}

#[test]
fn a_loopback_sender_is_refused_without_the_test_flag() {
	let dir = dir("loopback");
	let site = Arc::new(Site::default());
	*site.sender.lock().unwrap() = "127.0.0.1:20630".into();
	site.period.store(1, Ordering::Relaxed);
	site.ends.store(now() + 300, Ordering::Relaxed);
	let (url, _keep) = fake_site(site.clone());
	let key = machine();
	state::save(&dir, &MachineState { site: url.clone(), seed: key.seed_b64(),
		pubkey: key.pubkey_b64(), machine_id: Some(MACHINE_ID) }).unwrap();
	let (code, text) = cli(&url, &dir, &["--leader-out", "127.0.0.1:20703",
		"--complete-out", "127.0.0.1:20704"]);
	assert_eq!(code, 2);
	assert!(text.contains("is loopback"), "{text}");
}

#[test]
fn an_output_that_is_not_local_is_refused() {
	let dir = dir("remoteout");
	let site = Arc::new(Site::default());
	*site.sender.lock().unwrap() = "127.0.0.1:20631".into();
	site.period.store(1, Ordering::Relaxed);
	site.ends.store(now() + 300, Ordering::Relaxed);
	let (url, _keep) = fake_site(site.clone());
	let key = machine();
	state::save(&dir, &MachineState { site: url.clone(), seed: key.seed_b64(),
		pubkey: key.pubkey_b64(), machine_id: Some(MACHINE_ID) }).unwrap();
	// Isolate from any /etc default: an empty config so --leader-out is the only out.
	let path = dir.join("liaison.toml");
	fs::write(&path, "").unwrap();
	let (code, text) = cli(&url, &dir, &["--config", path.to_str().unwrap(),
		"--allow-loopback-sender", "--leader-out", "10.0.0.1:20705",
		"--complete-out", "127.0.0.1:20706"]);
	assert_eq!(code, 2);
	assert!(text.contains("is not local"), "{text}");
}

#[test]
fn an_own_host_address_output_is_accepted_and_delivers_plaintext() {
	let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
	let own_ip = if probe.connect("192.0.2.1:80").is_ok() {
		probe.local_addr().unwrap().ip()
	} else {
		"127.0.0.2".parse().unwrap()
	};
	let rx = UdpSocket::bind(SocketAddr::new(own_ip, 0)).unwrap();
	let dst = rx.local_addr().unwrap();
	let mut rig = Rig::new("ownaddrout");
	rig.cfg.outputs.get_mut("ams").unwrap().complete = Some(dst);
	rig.run();
	rig.handshake();
	let want = shred(1203);
	rig.send_data(1, "complete", 1, &want);
	assert_eq!(rig.got(&rx).as_deref(), Some(want.as_slice()));
	rig.stop();
}

#[test]
fn a_bad_config_line_is_named() {
	let dir = dir("badconfig");
	let path = dir.join("liaison.toml");
	fs::write(&path, "[ams]\nleader_out = \"127.0.0.1:20707\"\nbogus = \"1.2.3.4:5\"\n").unwrap();
	let (code, text) = cli("http://127.0.0.1:1", &dir, &["--config", path.to_str().unwrap()]);
	assert_eq!(code, 2);
	assert!(text.contains("liaison.toml:3: unknown key bogus"), "{text}");
}


// ---- Stage 4b: the signed report chain ----

// A window source the test feeds by hand: the report thread's contract without
// a BPF program
// and without touching the host's interfaces.
struct Feed {
	given: Mutex<Vec<Window>>,
	state: String,
}

impl Feed {
	fn new(state: &str) -> Arc<Feed> {
		Arc::new(Feed { given: Mutex::new(Vec::new()), state: state.to_string() })
	}

	fn give(&self, win: Window) {
		self.given.lock().unwrap().push(win);
	}
}

impl Source for Feed {
	fn windows(&self, seen: &mut u64) -> Vec<Window> {
		let given = self.given.lock().unwrap();
		let fresh = given[*seen as usize..].to_vec();
		*seen = given.len() as u64;
		fresh
	}

	fn state(&self) -> String {
		self.state.clone()
	}
}

fn window(seq: i64) -> Window {
	Window { start: seq * 300, close: seq * 300 + 300, t: now(),
		// t is the wall clock at the close, so the site reads a fresh window as fresh.
		seconds: 300, host_p20_bps: 1_000_000, host_p50_bps: 2_000_000,
		shredsize_p20_pps: 60, shred_match: 0, top_dst_p20_bps: 400_000, canary: 1, dsts: 3,
		dst_overflow: false }
}

fn wait_until(what: impl Fn() -> bool, secs: u64) -> bool {
	let until = Instant::now() + Duration::from_secs(secs);
	while Instant::now() < until {
		if what() {
			return true;
		}
		thread::sleep(Duration::from_millis(25));
	}
	false
}

fn report_spec(url: &str, d: &Path, mode: &str) -> Spec {
	Spec { site: url.to_string(), seed: machine().seed_b64(), id: MACHINE_ID,
		region: "ams".into(), mode: mode.into(), dir: d.to_path_buf(),
		keepalive_sent: Arc::new(AtomicBool::new(true)) }
}

#[test]
fn the_report_chain_is_uploaded_and_a_restart_continues_it() {
	let site = Arc::new(Site::default());
	let (url, _site) = fake_site(site.clone());
	let d = dir("report-chain");
	let feed = Feed::new("on");
	let rows = Rows::default();
	let stop = Arc::new(AtomicBool::new(false));
	let chain = Arc::new(Mutex::new(Chain::load(&d, "ams")));
	let handle = report::spawn(report_spec(&url, &d, "paid"),
		feed.clone(), chain.clone(), rows.clone(), stop.clone());
	feed.give(window(1));
	feed.give(window(2));
	assert!(wait_until(|| site.chain.lock().unwrap().len() == 2, 8),
		"the site stored {} of the two entries", site.chain.lock().unwrap().len());
	stop.store(true, Ordering::Relaxed);
	handle.join().unwrap();
    // The chain file is what a restart reads, and it must carry both entries'
    // state.
	let stored: Value = serde_json::from_str(&fs::read_to_string(d.join("report-ams.json"))
		.unwrap()).unwrap();
	assert_eq!(stored["seq"], 2);
	assert_eq!(stored["unsent"].as_array().unwrap().len(), 0);
	assert_eq!(stored["chain_break"], false);
	// Restart: a new process, so a new window source, and a chain from the file that
	// continues the same one.
	let feed = Feed::new("on");
	let stop = Arc::new(AtomicBool::new(false));
	let chain = Arc::new(Mutex::new(Chain::load(&d, "ams")));
	assert_eq!(chain.lock().unwrap().seq(), 2);
	let handle = report::spawn(report_spec(&url, &d, "paid"),
		feed.clone(), chain.clone(), rows.clone(), stop.clone());
	feed.give(window(3));
	assert!(wait_until(|| site.chain.lock().unwrap().len() == 3, 8),
		"the restarted thread did not continue the chain");
	stop.store(true, Ordering::Relaxed);
	handle.join().unwrap();
}

#[test]
fn an_entry_a_keys_request_carried_is_reconciled_as_already_recorded() {
	let site = Arc::new(Site::default());
	let (url, _site) = fake_site(site.clone());
	let d = dir("report-keys");
	let chain = Arc::new(Mutex::new(Chain::load(&d, "ams")));
	{
		let mut c = chain.lock().unwrap();
		c.push(&window(1), vec![], false);
		c.save(&d);
	}
    // R6: the keys request carries the newest unsent entry, and the site stores
    // it there.
	let client = Client::new(http::parse_site(&url).unwrap(), machine(), Some(MACHINE_ID));
	let carried = chain.lock().unwrap().newest_unsent();
	let answer = client.keys("ams", "paid", carried.as_ref()).unwrap();
	assert!(answer["ok"].as_bool().unwrap());
	assert_eq!(site.report_in_keys.load(Ordering::Relaxed), 1);
    // The report thread then posts the same entry and must read the site's
    // "already
    // recorded" as proof it landed, dropping it from the queue without breaking
    // the chain.
	let feed = Feed::new("on");
	let rows = Rows::default();
	let stop = Arc::new(AtomicBool::new(false));
	let handle = report::spawn(report_spec(&url, &d, "paid"),
		feed, chain.clone(), rows.clone(), stop.clone());
	assert!(wait_until(|| chain.lock().unwrap().unsent() == 0, 8),
		"the already-recorded entry stayed in the queue");
	assert!(!chain.lock().unwrap().broken());
	assert_eq!(site.chain.lock().unwrap().len(), 1);
	assert!(site.report_calls.load(Ordering::Relaxed) >= 1);
	stop.store(true, Ordering::Relaxed);
	handle.join().unwrap();
}

#[test]
fn test_l7_primed_lease_uploads_each_window_when_it_closes() {
	let site = Arc::new(Site::default());
	let (url, _site) = fake_site(site.clone());
	let d = dir("report-primed");
	let feed = Feed::new("on");
	let rows = Rows::default();
	let stop = Arc::new(AtomicBool::new(false));
	let chain = Arc::new(Mutex::new(Chain::load(&d, "ams")));
	let handle = report::spawn(
		report_spec(&url, &d, "primed"),
		feed.clone(),
		chain.clone(),
		rows.clone(),
		stop.clone(),
	);
	feed.give(window(1));
	assert!(
		wait_until(
			|| site.chain.lock().unwrap().len() == 1
				&& chain.lock().unwrap().unsent() == 0,
			4
		),
		"first green primed window did not upload when it closed"
	);
	feed.give(window(2));
	assert!(
		wait_until(
			|| site.chain.lock().unwrap().len() == 2
				&& chain.lock().unwrap().unsent() == 0,
			4
		),
		"second green primed window did not upload when it closed"
	);
	let lib = concat!(
		env!("CARGO_MANIFEST_DIR"),
		"/../site/korona-liaison/lib.php"
	);
	let entries_json =
		serde_json::to_string(&*site.entries.lock().unwrap()).unwrap();
	let out = std::process::Command::new("php")
		.args([
			"-r",
			"require $argv[1]; $e = json_decode($argv[2], true); \
			 echo korona_liaison_gate_open([$e[0]], 'primed', time()) ? 'open' : 'closed';",
			lib,
			&entries_json,
		])
		.output()
		.unwrap();
	assert_eq!(String::from_utf8_lossy(&out.stdout), "open");
	stop.store(true, Ordering::Relaxed);
	handle.join().unwrap();
}

// Bug 3 (live 2026-12-17): a primed lane ran the HELLO/KEEPALIVE path and the sender
// counted 5 unknown_seat drops. quasar lists only paid green Private leases, so a
// primed lane must never send UDP to the sender: its reports go to the site over HTTPS.
#[test]
fn a_primed_lane_sends_no_udp_to_the_sender() {
	let mut rig = Rig::new("primed-no-udp");
	*rig.site.mode.lock().unwrap() = "primed".to_string();
	rig.run();
	// Several keepalive intervals: a paid lane would have sent HELLOs and KEEPALIVEs by now.
	thread::sleep(Duration::from_millis(1200));
	assert_eq!(rig.sender.hellos.load(Ordering::Relaxed), 0, "a primed lane sent a HELLO");
	assert_eq!(rig.sender.keepalives.load(Ordering::Relaxed), 0, "a primed lane sent a KEEPALIVE");
	assert_eq!(rig.site.key_calls.load(Ordering::Relaxed), 0, "a primed lane fetched keys");
	let lane = rig.lane();
	assert_eq!(lane["mode"], "primed");
	assert_eq!(lane["lease"], SEAT, "the primed lane lost its lease id");
	rig.stop();
}

// the owner 2026-12-17: "shouldn't have to turn on the shreds to start liaison.
// should not have to enter IP to start liaison": a primed lease with no sender in
// the region must still run its lane.
#[test]
fn a_primed_lease_without_a_sender_still_runs() {
	let mut rig = Rig::new("primed-no-sender");
	*rig.site.mode.lock().unwrap() = "primed".to_string();
	*rig.site.sender.lock().unwrap() = String::new();
	rig.run();
	let lane = rig.lane();
	assert_eq!(lane["mode"], "primed");
	assert_eq!(lane["lease"], SEAT);
	assert_eq!(lane["sender"], "");
	assert_eq!(rig.sender.hellos.load(Ordering::Relaxed), 0);
	rig.stop();
}

// C69, C73: DATA arrives only on the single saved dst port; the ephemeral
// control socket ignores DATA, and the DATA socket rejects control magics.
#[test]
fn data_arrives_only_on_saved_port_and_control_port_ignores_data() {
	let mut rig = Rig::new("saved-port-only");
	rig.run();
	rig.handshake();
	let ctrl_peer = rig.peer();
	let dst = rig.data_dst();
	assert_ne!(ctrl_peer.port(), dst.port());

	let ckey = wire::key_of(&wire::key_bytes(&master(), SEAT, "complete", 1));
	let head = Header { period: 1, feed: wire::COMPLETE, boot_salt: BOOT, seq: 1 };
	let mut pkt = Vec::new();
	let len = wire::seal(&ckey, &head, &shred(512), &mut pkt).unwrap();

	// 1. Sealed DATA sent to the ephemeral control port is ignored.
	rig.sender.sock.send_to(&pkt[..len], ctrl_peer).unwrap();
	assert!(rig.nothing(rig.out(1)), "control socket must never decrypt DATA");
	assert_eq!(rig.lane()["packets_in"], 0);

	// 2. A control packet (KEEPALIVE-sized KLK1) sent to the DATA port is dropped
	//    as short without triggering a key refresh.
	let calls_before = rig.site.key_calls.load(Ordering::Relaxed);
	let fake_ctrl = wire::keepalive(&machine(), SEAT, 1_765_000_000, 1, &[0u8; 16]);
	rig.sender.sock.send_to(&fake_ctrl, dst).unwrap();
	assert!(rig.lane_is("dropped.short", 1));
	thread::sleep(Duration::from_millis(250));
	assert_eq!(rig.site.key_calls.load(Ordering::Relaxed), calls_before,
		"control magic on DATA port must not trigger unknown_period key refresh");

	// 3. DATA sent to the saved port opens cleanly (wire feed byte preserved).
	rig.send_data(1, "complete", 2, &shred(700));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(700));
	rig.stop();
}

// C69, C73: changing port on /me rebinds live with no restart, and port 0 unbinds.
#[test]
fn live_port_change_rebinds_without_restart_and_zero_port_unbinds() {
	let mut rig = Rig::new("live-rebind");
	let old_port = rig.site.port.load(Ordering::Relaxed);
	rig.run();
	rig.handshake();
	rig.send_data(1, "complete", 1, &shred(400));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(400));

	let holder = UdpSocket::bind("0.0.0.0:0").unwrap();
	let next_port = holder.local_addr().unwrap().port();
	drop(holder);
	rig.site.port.store(next_port, Ordering::Relaxed);
	assert!(rig.wait_for(|| {
		rig.lane()["port"].as_u64() == Some(next_port as u64)
	}, 8), "new port never bound: {}", rig.lane());
	assert!(UdpSocket::bind(("0.0.0.0", old_port)).is_ok(),
		"old port {old_port} stayed bound");

	rig.send_data(1, "complete", 2, &shred(420));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(420));

	// Turning the feed off (port 0) unbinds DATA while control ACKs continue.
	rig.site.port.store(0, Ordering::Relaxed);
	assert!(rig.wait_for(|| rig.lane()["port"].as_u64() == Some(0), 8),
		"port did not unbind to 0: {}", rig.lane());
	assert!(UdpSocket::bind(("0.0.0.0", next_port)).is_ok(),
		"port {next_port} stayed bound after unbind");
	let acks = rig.lane()["acks"].as_u64().unwrap_or(0);
	assert!(rig.wait_for(|| rig.lane()["acks"].as_u64().unwrap_or(0) > acks, 4),
		"control ACKs stopped when DATA port was 0");
	rig.stop();
}

// C69: an IPv6 sender ([::1]) binds [::]:<port> for DATA and keeps control on IPv6.
#[test]
fn ipv6_sender_binds_v6_wildcard_port_and_delivers_data() {
	let mut rig = Rig::build_family("ipv6-data", true, true);
	rig.run();
	rig.handshake();
	assert!(rig.peer().is_ipv6());
	assert!(rig.data_dst().is_ipv6());
	rig.send_data(1, "complete", 1, &shred(768));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(768));
	rig.stop();
}

// Cross-check PHP korona_liaison_lease_port output against the Rust daemon's /me parser.
#[test]
fn php_lease_port_matches_daemon_me_parsing() {
	let lib = concat!(env!("CARGO_MANIFEST_DIR"), "/../site/korona-liaison/lib.php");
	let cp = free_port(false);
	let code = format!(
		"require $argv[1]; \
		 $p = korona_liaison_lease_port(\
		   ['mode' => 'paid', 'feeds' => 'complete'], \
		   ['tier' => 'private', 'complete_on' => 1, \
		    'complete_dst' => '46.110.44.82:{cp}']); \
		 echo json_encode(['port' => $p]);"
	);
	let out = std::process::Command::new("php").args(["-r", &code, lib]).output().unwrap();
	assert!(out.status.success(), "php: {}", String::from_utf8_lossy(&out.stderr));
	let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
	assert_eq!(parsed["port"].as_u64(), Some(cp as u64));

	let mut rig = Rig::new("php-port");
	rig.site.port.store(parsed["port"].as_u64().unwrap() as u16, Ordering::Relaxed);
	rig.run();
	rig.handshake();
	rig.send_data(1, "complete", 1, &shred(333));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(333));
	rig.stop();
}

// C72 Stage 1 speed fix: at a low packet rate (1 packet every 5 ms, never filling
// RECV_BATCH = 32), recvmmsg with flags = 0 blocked every shred until SO_RCVTIMEO
// (50,000 us); MSG_WAITFORONE relays each shred as soon as it arrives.
#[test]
fn low_rate_shreds_relay_immediately_with_msg_waitforone() {
	let mut rig = Rig::new("waitforone-low-rate");
	rig.run();
	rig.handshake();
	assert!(rig.lane()["rcvbuf"].as_u64().unwrap_or(0) > 0,
		"SO_RCVBUF was not recorded: {}", rig.lane());
	// Warm the path with one shred before timing.
	rig.send_data(1, "complete", 1, &shred(1228));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(1228));

	let mut samples_us = Vec::with_capacity(20);
	let payload = shred(1228);
	for seq in 2..=21 {
		thread::sleep(Duration::from_millis(5));
		let t0 = Instant::now();
		rig.send_data(1, "complete", seq, &payload);
		let got = rig.got(rig.out(1)).expect("shred must arrive");
		let us = t0.elapsed().as_micros() as u64;
		assert_eq!(got, payload);
		samples_us.push(us);
	}
	samples_us.sort_unstable();
	let p50 = samples_us[samples_us.len() / 2];
	let p95 = samples_us[samples_us.len() * 19 / 20];
	// Old flags = 0 held every single low-rate packet for >= 50,000 us (SO_RCVTIMEO).
	assert!(p50 < 5_000, "low-rate p50 {p50} us (samples {samples_us:?})");
	assert!(p95 < 15_000, "low-rate p95 {p95} us (samples {samples_us:?})");
	rig.stop();
}

// Live gap bug 1 (the sender + our build host 0.6.0, 2026-12-17): korona-quasar accepts a cookie only
// for cur and cur - 1 30 s buckets and expires the learned seat after LEASE_STOP = 15 s,
// while NY <-> AMS RTT (~75 ms) exceeds RECV_TIMEOUT (50 ms). Across >2 cookie buckets
// with the real 5 s keepalive cadence, Liaison must renew its cookie proactively so
// bad_cookie is 0 and the learned seat never expires.
#[test]
fn cookie_renews_before_expiry_across_two_buckets_with_zero_bad_cookie() {
	let d = dir("cookie-two-buckets");
	let ctrl_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
	ctrl_sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
	let sender_addr = ctrl_sock.local_addr().unwrap();
	let data_port = free_port(false);

	let site = Arc::new(Site::default());
	*site.sender.lock().unwrap() = sender_addr.to_string();
	site.port.store(data_port, Ordering::Relaxed);
	site.period.store(51, Ordering::Relaxed);
	site.ends.store(now() + 600, Ordering::Relaxed);
	let (url, _site_thread) = fake_site(site.clone());
	let key = machine();
	state::save(
		&d,
		&MachineState {
			site: url.clone(),
			seed: key.seed_b64(),
			pubkey: key.pubkey_b64(),
			machine_id: Some(MACHINE_ID),
		},
	)
	.unwrap();
	let (complete_out, complete_addr) = output();
	complete_out
		.set_read_timeout(Some(Duration::from_millis(100)))
		.unwrap();

	let bad_cookie = counter();
	let accepted_ka = counter();
	let seat_expiries = counter();
	let learned = Arc::new(AtomicBool::new(false));
	let sender_stop = Arc::new(AtomicBool::new(false));

	let (bc_w, ka_w, exp_w, lrn_w, st_w) = (
		bad_cookie.clone(),
		accepted_ka.clone(),
		seat_expiries.clone(),
		learned.clone(),
		sender_stop.clone(),
	);
	let send_sock = ctrl_sock.try_clone().unwrap();
	let sender_ctrl = thread::spawn(move || {
		let pubkey = machine().pubkey_b64();
		let mut last_seen = Option::<Instant>::None;
		let lease_stop = Duration::from_secs(15);
		while !st_w.load(Ordering::Relaxed) {
			let mut buf = [0u8; wire::KEEPALIVE_LEN];
			if let Ok((len, from)) = ctrl_sock.recv_from(&mut buf) {
				let cur = wire::bucket(now().max(0) as u64);
				if len == wire::HELLO_LEN && buf[..4] == *b"KLH1" {
					let mut pkt = [0u8; wire::COOKIE_LEN];
					pkt[..4].copy_from_slice(b"KLC1");
					pkt[4..20].copy_from_slice(&wire::cookie_for(
						&SECRET,
						&from.ip(),
						from.port(),
						cur,
					));
					pkt[20..].copy_from_slice(&cur.to_le_bytes());
					let reply_sock = ctrl_sock.try_clone().unwrap();
					// Simulate NY <-> AMS ~75 ms WAN RTT (> RECV_TIMEOUT = 50 ms).
					thread::spawn(move || {
						thread::sleep(Duration::from_millis(75));
						let _ = reply_sock.send_to(&pkt, from);
					});
				} else if len == wire::KEEPALIVE_LEN && buf[..4] == *b"KLK1" {
					let b = u64::from_le_bytes(buf[20..28].try_into().unwrap());
					let got_c: [u8; 16] = buf[28..wire::KEEPALIVE_SIGNED].try_into().unwrap();
					let want = wire::cookie_for(&SECRET, &from.ip(), from.port(), b);
					let prev = wire::cookie_for(
						&SECRET,
						&from.ip(),
						from.port(),
						b.wrapping_sub(1),
					);
					let bucket_ok = b == cur || b == cur.wrapping_sub(1);
					if !bucket_ok || (got_c != want && got_c != prev) {
						bc_w.fetch_add(1, Ordering::Relaxed);
					} else if verify(
						&b64(&buf[wire::KEEPALIVE_SIGNED..]),
						&buf[..wire::KEEPALIVE_SIGNED],
						&pubkey,
					) {
						ka_w.fetch_add(1, Ordering::Relaxed);
						last_seen = Some(Instant::now());
						lrn_w.store(true, Ordering::Relaxed);
						send_ack(&ctrl_sock, from, &buf);
					}
				}
			}
			if lrn_w.load(Ordering::Relaxed)
				&& last_seen.is_some_and(|t| t.elapsed() >= lease_stop)
			{
				lrn_w.store(false, Ordering::Relaxed);
				exp_w.fetch_add(1, Ordering::Relaxed);
			}
		}
	});

	let (lrn_d, st_d) = (learned.clone(), sender_stop.clone());
	let sender_data = thread::spawn(move || {
		let key = wire::key_of(&wire::key_bytes(&master(), SEAT, "complete", 51));
		let dst: SocketAddr = format!("127.0.0.1:{data_port}").parse().unwrap();
		let payload = shred(1203);
		let mut seq = 1u64;
		let mut pkt = Vec::new();
		while !st_d.load(Ordering::Relaxed) {
			if lrn_d.load(Ordering::Relaxed) {
				let head = Header {
					period: 51,
					feed: wire::COMPLETE,
					boot_salt: BOOT,
					seq,
				};
				let len = wire::seal(&key, &head, &payload, &mut pkt).unwrap();
				let _ = send_sock.send_to(&pkt[..len], dst);
				seq += 1;
			}
			thread::sleep(Duration::from_millis(50));
		}
	});

	let mut cfg = Config::new(&url, &d);
	cfg.outputs.insert(
		"ams".into(),
		Outputs { leader: None, complete: Some(complete_addr) },
	);
	cfg.allow_loopback_sender = true;
	cfg.keepalive = Duration::from_secs(daemon::KEEPALIVE_SECS);
	cfg.ack_stop = Duration::from_secs(daemon::ACK_STOP_SECS);
	cfg.status_every = Duration::from_millis(200);
	cfg.me_every = Duration::from_secs(2);
	let d_cfg = cfg.clone();
	let daemon_h = thread::spawn(move || {
		let _ = daemon::run(&d_cfg);
	});

	assert!(
		wait_until(|| learned.load(Ordering::Relaxed), 10),
		"sender never learned seat"
	);
	let b0 = wire::bucket(now().max(0) as u64);
	// Cross two full 30 s bucket edges (into b0 + 2) plus >15 s (LEASE_STOP) and run >60 s.
	let min_end = Instant::now() + Duration::from_secs(62);
	let bucket2_end = ((b0 + 2) * wire::BUCKET_SECONDS + 17) as i64;
	let mut last_pkt = Instant::now();
	let mut max_gap_ms = 0u64;
	let mut rcv = [0u8; 2000];
	while Instant::now() < min_end || now() < bucket2_end {
		if complete_out.recv(&mut rcv).is_ok() {
			let gap = last_pkt.elapsed().as_millis() as u64;
			max_gap_ms = max_gap_ms.max(gap);
			last_pkt = Instant::now();
		}
	}

	cfg.stop.store(true, Ordering::Relaxed);
	sender_stop.store(true, Ordering::Relaxed);
	let _ = daemon_h.join();
	let _ = sender_ctrl.join();
	let _ = sender_data.join();

	let bc = bad_cookie.load(Ordering::Relaxed);
	let exp = seat_expiries.load(Ordering::Relaxed);
	let ka = accepted_ka.load(Ordering::Relaxed);
	assert_eq!(bc, 0, "sender saw {bc} bad_cookie drops across >2 buckets");
	assert_eq!(exp, 0, "learned seat expired {exp} times (max gap {max_gap_ms} ms)");
	assert!(max_gap_ms < 1_000, "stream gap {max_gap_ms} ms across bucket rollover");
	assert!(ka >= 10, "expected >=10 accepted keepalives, got {ka}");
}

// Live gap bug 2 (our build host 0.6.0, 2026-12-17: dropped.unknown_period = 16,798): at
// period_ends Liaison calls /keys, advancing the site lazily from period 50 to 51, while
// korona-quasar keeps sealing with period 50 until its next 5 s agent/consumers pull
// (~2.7 s on the sender). Liaison must hold period 51 before any DATA uses it AND keep
// period 50 for the overlap so unknown_period is 0 and no packet is lost.
#[test]
fn period_rollover_keeps_previous_key_while_sender_polls_so_unknown_period_is_zero() {
	let mut rig = Rig::new("rollover-overlap");
	rig.site.period.store(50, Ordering::Relaxed);
	rig.site.ends.store(now() + 5, Ordering::Relaxed);
	rig.site.offer_next.store(true, Ordering::Relaxed);
	rig.site.next_window.store(3, Ordering::Relaxed);
	rig.site.lazy_roll.store(180, Ordering::Relaxed);
	rig.cfg.key_prefetch = Duration::from_secs(2);
	rig.run();
	assert!(rig.wait_for(|| rig.sender.keepalives.load(Ordering::Relaxed) >= 1, 8));
	assert!(rig.wait_for(|| rig.lane()["key_period"].as_u64() == Some(50), 8));
	let want_port = rig.site.port.load(Ordering::Relaxed) as u64;
	assert!(rig.wait_for(|| rig.lane()["port"].as_u64() == Some(want_port), 8));

	let dst = rig.data_dst();
	let send_sock = rig.sender.sock.try_clone().unwrap();
	let site_ref = rig.site.clone();
	let stop_send = Arc::new(AtomicBool::new(false));
	let stop_w = stop_send.clone();

	// Stream DATA every 10 ms; sender polls site.period only every 2,700 ms (reproducing
	// korona-quasar's 2.69 s pull lag after Liaison's /keys call moved the site 50 -> 51).
	let writer = thread::spawn(move || {
		let k50 = wire::key_of(&wire::key_bytes(&master(), SEAT, "complete", 50));
		let k51 = wire::key_of(&wire::key_bytes(&master(), SEAT, "complete", 51));
		let mut sender_period = 50u32;
		let mut next_pull = Instant::now() + Duration::from_millis(2700);
		let mut seq = 0u64;
		let mut pkt = Vec::new();
		let body = shred(1203);
		while !stop_w.load(Ordering::Relaxed) {
			if Instant::now() >= next_pull {
				sender_period = site_ref.period.load(Ordering::Relaxed) as u32;
				next_pull = Instant::now() + Duration::from_millis(2700);
			}
			seq += 1;
			let key = if sender_period == 50 { &k50 } else { &k51 };
			let head = Header {
				period: sender_period,
				feed: wire::COMPLETE,
				boot_salt: BOOT,
				seq,
			};
			let len = wire::seal(key, &head, &body, &mut pkt).unwrap();
			let _ = send_sock.send_to(&pkt[..len], dst);
			thread::sleep(Duration::from_millis(10));
		}
		(seq, sender_period)
	});

	let out_sock = rig.out(1).try_clone().unwrap();
	out_sock
		.set_read_timeout(Some(Duration::from_millis(100)))
		.unwrap();
	let mut received = 0u64;
	let mut max_gap_ms = 0u64;
	let mut last_rx = Instant::now();
	let run_until = Instant::now() + Duration::from_secs(10);
	let mut rbuf = [0u8; 2000];
	while Instant::now() < run_until {
		if let Ok(n) = out_sock.recv(&mut rbuf) {
			assert_eq!(n, 1203);
			if received > 0 {
				max_gap_ms = max_gap_ms.max(last_rx.elapsed().as_millis() as u64);
			}
			last_rx = Instant::now();
			received += 1;
		}
	}
	stop_send.store(true, Ordering::Relaxed);
	let (sent, final_sender_period) = writer.join().unwrap();
	// Drain any tail packets already queued in loopback buffer.
	while let Ok(n) = out_sock.recv(&mut rbuf) {
		assert_eq!(n, 1203);
		received += 1;
	}

	let lane = rig.lane();
	rig.stop();
	assert_eq!(lane["key_period"].as_u64(), Some(51), "daemon never rolled to 51: {lane}");
	assert_eq!(final_sender_period, 51, "sender never pulled period 51");
	assert_eq!(
		lane["dropped"]["unknown_period"].as_u64(),
		Some(0),
		"unknown_period drops during rollover: {lane}"
	);
	assert_eq!(lane["dropped"]["bad_tag"].as_u64(), Some(0), "{lane}");
	assert_eq!(
		received, sent,
		"lost {} packets across rollover (max gap {max_gap_ms} ms)",
		sent.saturating_sub(received)
	);
	assert!(max_gap_ms < 250, "stream gap {max_gap_ms} ms during period rollover");
}

#[test]
fn signed_build_hashes_and_check_programs_flow_on_keys_and_reports() {
	let mut rig = Rig::new("c77check");
	let nonce1 = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
	let good_prog = json!({
		"v": 1,
		"nonce": nonce1,
		"max_ms": 200,
		"ops": [
			{"op": "exe_range", "dst": 1, "off": 0, "len": 64, "mode": "sha256"},
			{"op": "mem_text", "dst": 2, "off": 0, "len": 64},
			{"op": "uname_release", "dst": 3},
			{"op": "hmac", "dst": 4, "key": 0, "in": [1, 2, 3]}
		],
		"out": 4,
		"export": [3]
	});
	*rig.site.next_check.lock().unwrap() = Some(good_prog.clone());
	rig.site.ends.store(now() + 2, Ordering::Relaxed);
	rig.site.lazy_roll.store(300, Ordering::Relaxed);
	rig.run();
	rig.handshake();

	// Wait for the period rollover key call, which must carry check_answer for good_prog.
	assert!(
		rig.wait_for(|| rig.site.key_calls.load(Ordering::Relaxed) >= 2, 8),
		"second /keys call did not fire"
	);
	let expected = korona_liaison::check::run_program(&good_prog).unwrap();
	let hashes = korona_liaison::check::startup_hashes();
	{
		let bodies = rig.site.key_bodies.lock().unwrap();
		assert_eq!(bodies[0]["exe_sha256"].as_str(), Some(hashes.exe_sha256.as_str()));
		assert_eq!(bodies[0]["bpf_sha256"].as_str(), Some(hashes.bpf_sha256.as_str()));
		assert_eq!(bodies[1]["exe_sha256"].as_str(), Some(hashes.exe_sha256.as_str()));
		assert_eq!(bodies[1]["check_answer"]["nonce"], json!(nonce1));
		assert_eq!(bodies[1]["check_answer"]["out"], expected["out"]);
	}

	// Now issue a forbidden-primitive program on the next /keys response: Liaison must refuse
	// to run it and send NO check_answer.
	*rig.site.next_check.lock().unwrap() = Some(json!({
		"v": 1,
		"nonce": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		"ops": [{"op": "exec", "dst": 1}],
		"out": 1
	}));
	let prev_calls = rig.site.key_calls.load(Ordering::Relaxed);
	// Trigger an unknown-period refresh twice: once to receive the forbidden check, once to
	// verify the next request carries no check_answer.
	rig.send_data(99, "complete", 1, &shred(200));
	assert!(rig.wait_for(
		|| rig.site.key_calls.load(Ordering::Relaxed) > prev_calls,
		8
	));
	thread::sleep(Duration::from_millis(1200));
	rig.send_data(99, "complete", 2, &shred(200));
	assert!(rig.wait_for(
		|| rig.site.key_calls.load(Ordering::Relaxed) >= prev_calls + 2,
		8
	));
	{
		let bodies = rig.site.key_bodies.lock().unwrap();
		let last = bodies.last().unwrap();
		assert!(
			last.get("check_answer").is_none(),
			"forbidden primitive must produce no check_answer: {last}"
		);
	}
	rig.stop();
}

fn mini_check_prog(nonce: &str) -> Value {
	json!({
		"v": 1,
		"nonce": nonce,
		"max_ms": 200,
		"ops": [
			{"op": "uname_release", "dst": 1},
			{"op": "hmac", "dst": 2, "key": 0, "in": [1]}
		],
		"out": 2,
		"export": [1]
	})
}

fn read_http_req(stream: &mut TcpStream) -> Option<(String, String, String)> {
	let mut head = Vec::new();
	let mut byte = [0u8; 1];
	while !head.ends_with(b"\r\n\r\n") {
		if stream.read(&mut byte).unwrap_or(0) == 0 {
			return None;
		}
		head.push(byte[0]);
	}
	let head_str = String::from_utf8_lossy(&head).into_owned();
	let lines: Vec<&str> = head_str.lines().collect();
	let headers: Vec<(String, String)> = lines[1..]
		.iter()
		.filter_map(|l| l.split_once(':'))
		.map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
		.collect();
	let len = header(&headers, "content-length")
		.parse::<usize>()
		.unwrap_or(0);
	let mut body = vec![0u8; len];
	if !body.is_empty() {
		stream.read_exact(&mut body).ok()?;
	}
	let mut req = lines[0].split_whitespace();
	let method = req.next().unwrap_or("").to_string();
	let url = req.next().unwrap_or("").to_string();
	let (_, rest) = url.split_once("rest_route=")?;
	let (path, _) = rest.split_once('?').unwrap_or((rest, ""));
	let body_str = String::from_utf8_lossy(&body).into_owned();
	if !signed(&method, path, &body_str, &headers) {
		return None;
	}
	Some((method, path.to_string(), body_str))
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &Value) {
	let s = body.to_string();
	let text = format!(
		"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
		 Content-Length: {}\r\nConnection: close\r\n\r\n{s}",
		s.len()
	);
	let _ = stream.write_all(text.as_bytes());
	let _ = stream.flush();
}

#[test]
fn test_l1_no_keys_polls_at_most_every_five_seconds_and_recovers_from_checkless_403() {
	let d = dir("l1-recovery");
	let sender = fake_sender();
	let data_port = free_port(false);
	let phase = Arc::new(AtomicU64::new(0));
	let calls_in_403 = Arc::new(AtomicU64::new(0));
	let period_now = Arc::new(AtomicU64::new(1));
	let nonce1 = "1111111111111111111111111111111111111111111111111111111111111111";
	let nonce2 = "2222222222222222222222222222222222222222222222222222222222222222";

	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let url = format!("http://{}", listener.local_addr().unwrap());
	let sender_str = sender.addr.to_string();
	let (ph_s, c403_s, per_s) =
		(phase.clone(), calls_in_403.clone(), period_now.clone());
	thread::spawn(move || {
		for stream in listener.incoming().flatten() {
			let mut stream = stream;
			let Some((_, path, body)) = read_http_req(&mut stream) else {
				write_http_json(&mut stream, 401, &json!({"ok": false}));
				continue;
			};
			match path.as_str() {
				"/korona/v1/liaison/me" => {
					write_http_json(
						&mut stream,
						200,
						&json!({
							"ok": true,
							"machine": {"id": MACHINE_ID.to_string()},
							"leases": [{
								"id": SEAT.to_string(),
								"region": "ams",
								"mode": "paid",
								"feeds": "complete",
								"started_at": (now() - 60).to_string(),
								"moved_from_machine": null,
								"sender": sender_str,
								"port": data_port
							}]
						}),
					);
				}
				"/korona/v1/liaison/keys" => {
					let p = ph_s.load(Ordering::Relaxed);
					let b: Value =
						serde_json::from_str(&body).unwrap_or(json!({}));
					if p == 0 {
						write_http_json(
							&mut stream,
							200,
							&json!({
								"ok": true,
								"seat": SEAT,
								"period": 1,
								"period_ends": now() + 1,
								"keys": keys_for(1),
								"check": mini_check_prog(nonce1)
							}),
						);
					} else if p == 1 {
						// Overdue 403 WITHOUT "check" field!
						c403_s.fetch_add(1, Ordering::Relaxed);
						write_http_json(
							&mut stream,
							403,
							&json!({
								"ok": false,
								"error": "No keys while the lease is overdue."
							}),
						);
					} else {
						// Site green again, DB rotated away from nonce1 to nonce2,
						// only issues nonce2 if client dropped stale nonce1 (or on 403 without check).
						let got_nonce = b
							.get("check_answer")
							.and_then(|a| a.get("nonce"))
							.and_then(Value::as_str);
						if got_nonce == Some(nonce2) {
							per_s.store(2, Ordering::Relaxed);
							write_http_json(
								&mut stream,
								200,
								&json!({
									"ok": true,
									"seat": SEAT,
									"period": 2,
									"period_ends": now() + 300,
									"keys": keys_for(2),
									"check": mini_check_prog(nonce2)
								}),
							);
						} else if got_nonce.is_none() {
							write_http_json(
								&mut stream,
								403,
								&json!({
									"ok": false,
									"error": "Missing build check answer.",
									"check": mini_check_prog(nonce2)
								}),
							);
						} else {
							write_http_json(
								&mut stream,
								403,
								&json!({
									"ok": false,
									"error": "Check nonce mismatch or replay."
								}),
							);
						}
					}
				}
				_ => write_http_json(&mut stream, 404, &json!({"ok": false})),
			}
		}
	});

	let key = machine();
	state::save(
		&d,
		&MachineState {
			site: url.clone(),
			seed: key.seed_b64(),
			pubkey: key.pubkey_b64(),
			machine_id: Some(MACHINE_ID),
		},
	)
	.unwrap();
	let (complete_out, complete_addr) = output();
	let mut cfg = Config::new(&url, &d);
	cfg.outputs.insert(
		"ams".into(),
		Outputs { leader: None, complete: Some(complete_addr) },
	);
	cfg.allow_loopback_sender = true;
	cfg.keepalive = Duration::from_millis(200);
	cfg.status_every = Duration::from_millis(100);
	cfg.me_every = Duration::from_millis(200);
	let run_cfg = cfg.clone();
	let dh = thread::spawn(move || {
		let _ = daemon::run(&run_cfg);
	});

	assert!(wait_until(|| sender.keepalives.load(Ordering::Relaxed) >= 1, 8));
	phase.store(1, Ordering::Relaxed);
	assert!(
		wait_until(|| calls_in_403.load(Ordering::Relaxed) >= 1, 8),
		"first overdue 403 never arrived"
	);
	let first_403_count = calls_in_403.load(Ordering::Relaxed);
	thread::sleep(Duration::from_millis(3800));
	let during_403 = calls_in_403.load(Ordering::Relaxed) - first_403_count;
	assert_eq!(
		during_403, 0,
		"lane with no keys polled {during_403} extra times inside 3.8 s (must wait 5 s)"
	);

	// Now green again: must recover alone from checkless 403 without restart.
	phase.store(2, Ordering::Relaxed);
	assert!(
		wait_until(|| period_now.load(Ordering::Relaxed) == 2, 14),
		"lane never recovered from 403 without check"
	);
	// Wait for status.json to reflect period 2 and decrypt a period-2 packet.
	assert!(wait_until(
		|| {
			fs::read_to_string(&cfg.status_file)
				.ok()
				.and_then(|s| serde_json::from_str::<Value>(&s).ok())
				.and_then(|v| v["lanes"][0]["key_period"].as_u64())
				== Some(2)
		},
		4
	));
	let peer = sender.peer.lock().unwrap().unwrap();
	let k2 = wire::key_of(&wire::key_bytes(&master(), SEAT, "complete", 2));
	let head = Header {
		period: 2,
		feed: wire::COMPLETE,
		boot_salt: BOOT,
		seq: 1,
	};
	let mut pkt = Vec::new();
	let len = wire::seal(&k2, &head, &shred(512), &mut pkt).unwrap();
	sender
		.sock
		.send_to(&pkt[..len], SocketAddr::new(peer.ip(), data_port))
		.unwrap();
	complete_out
		.set_read_timeout(Some(Duration::from_secs(3)))
		.unwrap();
	let mut rbuf = vec![0u8; 1024];
	let n = complete_out.recv(&mut rbuf).expect("period 2 packet must open");
	assert_eq!(&rbuf[..n], shred(512).as_slice());

	cfg.stop.store(true, Ordering::Relaxed);
	sender.stop.store(true, Ordering::Relaxed);
	let _ = dh.join();
}

#[test]
fn test_l3_paid_wins_when_region_has_paid_and_primed_leases() {
	let d = dir("l3-paid-wins");
	let sender = fake_sender();
	let data_port = free_port(false);
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let url = format!("http://{}", listener.local_addr().unwrap());
	let sender_str = sender.addr.to_string();
	thread::spawn(move || {
		for stream in listener.incoming().flatten() {
			let mut stream = stream;
			let Some((_, path, _)) = read_http_req(&mut stream) else {
				write_http_json(&mut stream, 401, &json!({"ok": false}));
				continue;
			};
			match path.as_str() {
				"/korona/v1/liaison/me" => write_http_json(
					&mut stream,
					200,
					&json!({
						"ok": true,
						"machine": {"id": MACHINE_ID.to_string()},
						"leases": [
							{
								"id": "6",
								"region": "ams",
								"mode": "primed",
								"feeds": "both",
								"started_at": (now() - 120).to_string(),
								"moved_from_machine": null,
								"sender": sender_str,
								"port": 0
							},
							{
								"id": SEAT.to_string(),
								"region": "ams",
								"mode": "paid",
								"feeds": "complete",
								"started_at": (now() - 60).to_string(),
								"moved_from_machine": null,
								"sender": sender_str,
								"port": data_port
							},
							{
								"id": "9",
								"region": "ams",
								"mode": "primed",
								"feeds": "both",
								"started_at": (now() - 10).to_string(),
								"moved_from_machine": null,
								"sender": sender_str,
								"port": 0
							}
						]
					}),
				),
				"/korona/v1/liaison/keys" => write_http_json(
					&mut stream,
					200,
					&json!({
						"ok": true,
						"seat": SEAT,
						"period": 1,
						"period_ends": now() + 300,
						"keys": keys_for(1)
					}),
				),
				_ => write_http_json(&mut stream, 404, &json!({"ok": false})),
			}
		}
	});

	let key = machine();
	state::save(
		&d,
		&MachineState {
			site: url.clone(),
			seed: key.seed_b64(),
			pubkey: key.pubkey_b64(),
			machine_id: Some(MACHINE_ID),
		},
	)
	.unwrap();
	let (_complete_out, complete_addr) = output();
	let mut cfg = Config::new(&url, &d);
	cfg.outputs.insert(
		"ams".into(),
		Outputs { leader: None, complete: Some(complete_addr) },
	);
	cfg.allow_loopback_sender = true;
	cfg.status_every = Duration::from_millis(100);
	let run_cfg = cfg.clone();
	let dh = thread::spawn(move || {
		let _ = daemon::run(&run_cfg);
	});

	assert!(wait_until(|| cfg.status_file.exists(), 8));
	let st: Value =
		serde_json::from_str(&fs::read_to_string(&cfg.status_file).unwrap())
			.unwrap();
	let lanes = st["lanes"].as_array().unwrap();
	cfg.stop.store(true, Ordering::Relaxed);
	sender.stop.store(true, Ordering::Relaxed);
	let _ = dh.join();

	assert_eq!(lanes.len(), 1, "expected 1 ams lane (paid wins), got {lanes:?}");
	assert_eq!(lanes[0]["mode"], "paid");
	assert_eq!(lanes[0]["lease"], SEAT);
}

#[test]
fn test_l5_unknown_period_asks_at_most_every_five_seconds_and_service_mode_0700() {
	let unit_path = concat!(
		env!("CARGO_MANIFEST_DIR"),
		"/deploy/syndicate-liaison.service"
	);
	let unit = fs::read_to_string(unit_path).unwrap();
	assert!(
		unit.lines().any(|l| l.trim() == "StateDirectoryMode=0700"),
		"service file missing StateDirectoryMode=0700"
	);

	let mut rig = Rig::new("l5-unknown-rate");
	rig.run();
	rig.handshake();
	let before = rig.site.key_calls.load(Ordering::Relaxed);

	// First unknown-period packet triggers one refresh.
	rig.send_data(77, "complete", 1, &shred(128));
	assert!(rig.wait_for(
		|| rig.site.key_calls.load(Ordering::Relaxed) == before + 1,
		6
	));
	let after_first = rig.site.key_calls.load(Ordering::Relaxed);

	// Flood unknown-period packets for 3.6 s: must trigger ZERO additional /keys calls.
	for i in 0..18u64 {
		rig.send_data(78 + (i as u32), "complete", 2 + i, &shred(128));
		thread::sleep(Duration::from_millis(200));
	}
	let calls_after_flood = rig.site.key_calls.load(Ordering::Relaxed);
	rig.stop();
	assert_eq!(
		calls_after_flood, after_first,
		"unknown-period flood triggered {} extra /keys calls inside 3.6 s",
		calls_after_flood - after_first
	);
}

#[test]
fn test_l6_control_socket_follows_sender_and_source_ip_change_without_steady_gap() {
	let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
	let alt_ip = match probe.connect("192.0.2.1:80") {
		Ok(()) if !probe.local_addr().unwrap().ip().is_loopback() => {
			probe.local_addr().unwrap().ip()
		}
		_ => "127.0.0.2".parse().unwrap(),
	};
	let mut rig = Rig::new("l6-ctrl-follow");
	rig.run();
	rig.handshake();
	assert_eq!(rig.peer().ip().to_string(), "127.0.0.1");
	rig.send_data(1, "complete", 1, &shred(300));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(300));

	// Steady state across several /me polls: no extra HELLOs or socket resets.
	let hellos_before = rig.sender.hellos.load(Ordering::Relaxed);
	thread::sleep(Duration::from_millis(550));
	assert_eq!(
		rig.sender.hellos.load(Ordering::Relaxed),
		hellos_before,
		"control socket reset while nothing changed"
	);
	rig.send_data(1, "complete", 2, &shred(300));
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(300));

	// Switch /me sender to sender2 on alt_ip (changing both sender addr and route source IP).
	let sender2 = fake_sender_at(&format!("{alt_ip}:0"));
	*rig.site.sender.lock().unwrap() = sender2.addr.to_string();
	assert!(
		rig.wait_for(|| sender2.keepalives.load(Ordering::Relaxed) >= 1, 6),
		"control socket never switched to new sender {}",
		sender2.addr
	);
	assert!(
		rig.wait_for(
			|| rig.lane()["sender"].as_str() == Some(&sender2.addr.to_string()),
			4
		),
		"status.json sender did not update"
	);
	assert_eq!(sender2.bad_sig.load(Ordering::Relaxed), 0);
	let peer2 = sender2.peer.lock().unwrap().unwrap();
	if !alt_ip.is_loopback() {
		assert_eq!(
			peer2.ip(),
			alt_ip,
			"control socket remained pinned to old source IP 127.0.0.1"
		);
	}
	let port = rig.site.port.load(Ordering::Relaxed);
	let k1 = wire::key_of(&wire::key_bytes(&master(), SEAT, "complete", 1));
	let head = Header {
		period: 1,
		feed: wire::COMPLETE,
		boot_salt: BOOT,
		seq: 3,
	};
	let mut pkt = Vec::new();
	let len = wire::seal(&k1, &head, &shred(320), &mut pkt).unwrap();
	sender2
		.sock
		.send_to(&pkt[..len], SocketAddr::new(peer2.ip(), port))
		.unwrap();
	assert_eq!(rig.got(rig.out(1)).unwrap(), shred(320));
	sender2.stop.store(true, Ordering::Relaxed);
	rig.stop();
}

#[test]
fn three_paid_regions_report_every_window_and_one_overdue_region_recovers_alone()
{
	let d = dir("three-regions-overdue-recovery");
	let regs = [("ams", 71u64), ("fra", 72u64), ("ny", 73u64)];
	let senders = [fake_sender(), fake_sender(), fake_sender()];
	let data_ports = [free_port(false), free_port(false), free_port(false)];
	let outs = [output(), output(), output()];

	struct RegSite {
		seat: u64,
		sender: String,
		port: u16,
		period: AtomicU64,
		ends: AtomicI64,
		overdue: AtomicBool,
		check_nonce: Mutex<Option<String>>,
		nonce_seq: AtomicU64,
		chain: Mutex<Vec<String>>,
		reports: AtomicU64,
	}

	let reg_map: Arc<std::collections::HashMap<String, RegSite>> = Arc::new(
		regs.iter()
			.enumerate()
			.map(|(i, (r, seat))| {
				(
					r.to_string(),
					RegSite {
						seat: *seat,
						sender: senders[i].addr.to_string(),
						port: data_ports[i],
						period: AtomicU64::new(1),
						ends: AtomicI64::new(now() + 2),
						overdue: AtomicBool::new(false),
						check_nonce: Mutex::new(None),
						nonce_seq: AtomicU64::new(0),
						chain: Mutex::new(Vec::new()),
						reports: AtomicU64::new(0),
					},
				)
			})
			.collect(),
	);

	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let url = format!("http://{}", listener.local_addr().unwrap());
	let site_regs = reg_map.clone();
	thread::spawn(move || {
		for stream in listener.incoming().flatten() {
			let mut stream = stream;
			let Some((_, path, body)) = read_http_req(&mut stream) else {
				write_http_json(&mut stream, 401, &json!({"ok": false}));
				continue;
			};
			match path.as_str() {
				"/korona/v1/liaison/me" => {
					let mut leases = Vec::new();
					for (r, _) in [
						("ams", 71u64),
						("fra", 72u64),
						("ny", 73u64),
					] {
						let st = &site_regs[r];
						leases.push(json!({
							"id": st.seat.to_string(),
							"region": r,
							"mode": "paid",
							"feeds": "complete",
							"started_at": (now() - 60).to_string(),
							"moved_from_machine": null,
							"sender": st.sender,
							"port": st.port
						}));
					}
					write_http_json(
						&mut stream,
						200,
						&json!({
							"ok": true,
							"machine": {"id": MACHINE_ID.to_string()},
							"leases": leases
						}),
					);
				}
				"/korona/v1/liaison/report" => {
					let b: Value =
						serde_json::from_str(&body).unwrap_or(json!({}));
					let r = b["region"].as_str().unwrap_or("");
					let Some(st) = site_regs.get(r) else {
						write_http_json(
							&mut stream,
							400,
							&json!({"ok": false, "error": "bad region"}),
						);
						continue;
					};
					let Some(entry_val) = b.get("entry") else {
						write_http_json(
							&mut stream,
							400,
							&json!({"ok": false, "error": "no entry"}),
						);
						continue;
					};
					let Some(e) = Entry::load(entry_val) else {
						write_http_json(
							&mut stream,
							400,
							&json!({"ok": false, "error": "bad entry"}),
						);
						continue;
					};
					let mut ch = st.chain.lock().unwrap();
					if ch.contains(&e.hash) {
						write_http_json(
							&mut stream,
							409,
							&json!({"ok": false, "error": "already recorded"}),
						);
						continue;
					}
					if e.prev != ch.last().map(String::as_str).unwrap_or("") {
						write_http_json(
							&mut stream,
							409,
							&json!({"ok": false, "error": "chain broken"}),
						);
						continue;
					}
					ch.push(e.hash.clone());
					st.reports.fetch_add(1, Ordering::Relaxed);
					st.overdue.store(false, Ordering::Relaxed);
					write_http_json(
						&mut stream,
						200,
						&json!({"ok": true, "verdict": "green", "seq": e.seq}),
					);
				}
				"/korona/v1/liaison/keys" => {
					let b: Value =
						serde_json::from_str(&body).unwrap_or(json!({}));
					let r = b["region"].as_str().unwrap_or("");
					let Some(st) = site_regs.get(r) else {
						write_http_json(
							&mut stream,
							400,
							&json!({"ok": false, "error": "bad region"}),
						);
						continue;
					};
					if let Some(entry_val) = b.get("report") {
						if let Some(e) = Entry::load(entry_val) {
							let mut ch = st.chain.lock().unwrap();
							if !ch.contains(&e.hash)
								&& e.prev
									== ch
										.last()
										.map(String::as_str)
										.unwrap_or("")
							{
								ch.push(e.hash.clone());
								st.reports.fetch_add(1, Ordering::Relaxed);
								st.overdue.store(false, Ordering::Relaxed);
							}
						}
					}
					let seq = st.nonce_seq.fetch_add(1, Ordering::Relaxed) + 1;
					let next_nonce = format!("{:064x}", st.seat * 10_000 + seq);
					let next_prog = mini_check_prog(&next_nonce);
					let want = st.check_nonce.lock().unwrap().clone();
					let got = b
						.get("check_answer")
						.and_then(|a| a.get("nonce"))
						.and_then(Value::as_str)
						.map(str::to_string);
					*st.check_nonce.lock().unwrap() = Some(next_nonce);
					if want.is_none() || got != want {
						write_http_json(
							&mut stream,
							403,
							&json!({
								"ok": false,
								"error": "Missing build check answer.",
								"check": next_prog
							}),
						);
						continue;
					}
					if now() >= st.ends.load(Ordering::Relaxed) {
						st.period.fetch_add(1, Ordering::Relaxed);
						st.ends.store(now() + 2, Ordering::Relaxed);
					}
					if st.overdue.load(Ordering::Relaxed) {
						write_http_json(
							&mut stream,
							403,
							&json!({
								"ok": false,
								"error": "No keys while the lease is overdue.",
								"check": next_prog
							}),
						);
						continue;
					}
					let per = st.period.load(Ordering::Relaxed) as u32;
					let k = b64(&wire::key_bytes(
						&master(),
						st.seat,
						"complete",
						per,
					));
					write_http_json(
						&mut stream,
						200,
						&json!({
							"ok": true,
							"seat": st.seat,
							"period": per,
							"period_ends": st.ends.load(Ordering::Relaxed),
							"keys": {"complete": k},
							"check": next_prog
						}),
					);
				}
				_ => write_http_json(&mut stream, 404, &json!({"ok": false})),
			}
		}
	});

	let key = machine();
	state::save(
		&d,
		&MachineState {
			site: url.clone(),
			seed: key.seed_b64(),
			pubkey: key.pubkey_b64(),
			machine_id: Some(MACHINE_ID),
		},
	)
	.unwrap();

	let mut cfg = Config::new(&url, &d);
	for (i, (r, _)) in regs.iter().enumerate() {
		cfg.outputs.insert(
			(*r).into(),
			Outputs { leader: None, complete: Some(outs[i].1) },
		);
		outs[i]
			.0
			.set_read_timeout(Some(Duration::from_secs(3)))
			.unwrap();
	}
	cfg.allow_loopback_sender = true;
	cfg.keepalive = Duration::from_millis(200);
	cfg.status_every = Duration::from_millis(100);
	cfg.me_every = Duration::from_millis(200);
	cfg.key_prefetch = Duration::ZERO;

	let feed = Feed::new("on");
	let run_cfg = cfg.clone();
	let run_feed = feed.clone();
	let dh = thread::spawn(move || {
		let _ = daemon::run_with(&run_cfg, Some(run_feed));
	});

	// Wait for all 3 regions to complete handshake and bind DATA ports.
	for (i, snd) in senders.iter().enumerate() {
		assert!(
			wait_until(
				|| snd.keepalives.load(Ordering::Relaxed) >= 1,
				8
			),
			"region {i} never sent keepalive"
		);
	}
	assert!(wait_until(
		|| {
			fs::read_to_string(&cfg.status_file)
				.ok()
				.and_then(|s| serde_json::from_str::<Value>(&s).ok())
				.and_then(|v| {
					let arr = v["lanes"].as_array()?;
					(arr.len() == 3
						&& arr.iter().all(|l| {
							l["port"].as_u64().unwrap_or(0) > 0
								&& l["key_period"].as_u64().unwrap_or(0) >= 1
						}))
					.then_some(())
				})
				.is_some()
		},
		8
	));

	let deliver_ok = |idx: usize, reg: &str, seq: u64| -> bool {
		let st = &reg_map[reg];
		let per = st.period.load(Ordering::Relaxed) as u32;
		let peer = senders[idx].peer.lock().unwrap().unwrap();
		let k = wire::key_of(&wire::key_bytes(&master(), st.seat, "complete", per));
		let head = Header {
			period: per,
			feed: wire::COMPLETE,
			boot_salt: BOOT,
			seq,
		};
		let mut pkt = Vec::new();
		let want = shred(400 + idx);
		let len = wire::seal(&k, &head, &want, &mut pkt).unwrap();
		senders[idx]
			.sock
			.send_to(&pkt[..len], SocketAddr::new(peer.ip(), st.port))
			.unwrap();
		let mut rbuf = vec![0u8; 1024];
		outs[idx]
			.0
			.recv(&mut rbuf)
			.map(|n| &rbuf[..n] == want.as_slice())
			.unwrap_or(false)
	};

	// Window 1 and Window 2: all 3 regions report both windows and relay DATA.
	for w in 1..=2 {
		feed.give(window(w));
		assert!(
			wait_until(
				|| ["ams", "fra", "ny"]
					.iter()
					.all(|r| reg_map[*r].reports.load(Ordering::Relaxed) == w as u64),
				6
			),
			"not all 3 regions reported window {w}"
		);
		for (i, (r, _)) in regs.iter().enumerate() {
			assert!(deliver_ok(i, r, w as u64), "{r} failed DATA at window {w}");
		}
	}

	// Mark fra overdue and force fra's period to expire so fra loses keys on rollover,
	// while ams and ny keep rolling periods and delivering DATA uninterrupted.
	reg_map["fra"].overdue.store(true, Ordering::Relaxed);
	reg_map["fra"].ends.store(now() - 1, Ordering::Relaxed);
	assert!(
		wait_until(
			|| {
				fs::read_to_string(&cfg.status_file)
					.ok()
					.and_then(|s| serde_json::from_str::<Value>(&s).ok())
					.and_then(|v| {
						v["lanes"]
							.as_array()?
							.iter()
							.find(|l| l["region"] == "fra")?["keys_error"]
							.as_str()
							.map(|e| e.contains("overdue"))
					})
					== Some(true)
			},
			8
		),
		"fra never saw overdue refusal"
	);

	// While fra is overdue, ams and ny roll to a new period and never stop delivering.
	for (i, r) in [(0usize, "ams"), (2usize, "ny")] {
		let old_p = reg_map[r].period.load(Ordering::Relaxed);
		reg_map[r].ends.store(now() - 1, Ordering::Relaxed);
		assert!(
			wait_until(
				|| {
					fs::read_to_string(&cfg.status_file)
						.ok()
						.and_then(|s| serde_json::from_str::<Value>(&s).ok())
						.and_then(|v| {
							v["lanes"]
								.as_array()?
								.iter()
								.find(|l| l["region"] == r)?["key_period"]
								.as_u64()
						})
						.unwrap_or(0)
						> old_p
				},
				8
			),
			"{r} failed to roll period while fra was overdue"
		);
		assert!(deliver_ok(i, r, 10), "{r} stopped delivering while fra was overdue");
	}

	// Window 3 closes -> all 3 report window 3 -> fra clears overdue and recovers keys alone!
	let fra_old_p = reg_map["fra"].period.load(Ordering::Relaxed);
	reg_map["fra"].ends.store(now() - 1, Ordering::Relaxed);
	feed.give(window(3));
	assert!(
		wait_until(
			|| ["ams", "fra", "ny"]
				.iter()
				.all(|r| reg_map[*r].reports.load(Ordering::Relaxed) == 3),
			6
		),
		"not all 3 regions reported window 3"
	);
	assert!(
		wait_until(
			|| {
				fs::read_to_string(&cfg.status_file)
					.ok()
					.and_then(|s| serde_json::from_str::<Value>(&s).ok())
					.and_then(|v| {
						let l = v["lanes"]
							.as_array()?
							.iter()
							.find(|l| l["region"] == "fra")?;
						(l["keys_error"].as_str() == Some("")
							&& l["key_period"].as_u64().unwrap_or(0) >= fra_old_p)
							.then_some(())
					})
					.is_some()
			},
			10
		),
		"fra did not recover keys alone after window 3"
	);

	// Window 4: all 3 regions report window 4 and all 3 deliver DATA!
	feed.give(window(4));
	assert!(
		wait_until(
			|| ["ams", "fra", "ny"]
				.iter()
				.all(|r| reg_map[*r].reports.load(Ordering::Relaxed) == 4),
			6
		),
		"not all 3 regions reported window 4"
	);
	for (i, (r, _)) in regs.iter().enumerate() {
		assert!(deliver_ok(i, r, 20), "{r} failed DATA after fra recovery");
	}

	cfg.stop.store(true, Ordering::Relaxed);
	for s in &senders {
		s.stop.store(true, Ordering::Relaxed);
	}
	let _ = dh.join();
}
