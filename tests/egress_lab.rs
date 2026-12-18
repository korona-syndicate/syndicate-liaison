#![allow(dead_code)] // tests/daemon.rs is included for its fake site; it has helpers this lab does not use.

// The stage 4a egress lab: a real Liaison daemon in a network namespace on a real veth,
// real mainnet shreds pushed through it, re-sent out the veth, and the BPF counters read
// back from status.json. Design: NOTES-4-egress.md G, MASTER-LIAISON.md R5.
//
// Run it with tests/egress_lab.sh, which builds the namespaces and starts the sender half
// in the peer namespace. Plain `cargo test` runs this file with no environment and it
// prints a skip and exits 0: nothing here may attach a filter to a real interface by
// accident.
//
// Layout of one run (tests/egress_lab.sh):
//   netns cka: veth e0 10.77.0.1/24, wg0 10.78.0.1/24, this process (site on loopback,
//              daemon in-process, re-sender), and the counters.
//   netns ckb: veth e1 10.77.0.2/24, wg0 10.78.0.2/24, KORONA_EGRESS_SENDER=1: the shred
//              sender (HELLO/COOKIE/ACK, the DATA push) and the sink for re-sent shreds.

include!("daemon.rs");

use std::os::unix::io::AsRawFd;

const CTRL_PORT: u16 = 19991;
const DATA_PORT: u16 = 19992;
const SINK_PORT: u16 = 19999;
const WG_SINK_PORT: u16 = 19998;
const WG_PORT: u16 = 19995;
const PEER_A: &str = "10.77.0.1";
const PEER_B: &str = "10.77.0.2";
const WG_A: &str = "10.78.0.1";
const WG_B: &str = "10.78.0.2";
const CONT_IP: &str = "10.88.0.2";
const CONT_DATA_PORT: u16 = 20881;
const CONT_CTL_PORT: u16 = 20882;
const CONT_NOISE_PORT: u16 = 20889;
// Two real X25519 keypairs (openssl genpkey -algorithm x25519, 2026-12-16), so the
// WireGuard handshake in the lab is a real one.
const WG_PRIV_A: [u8; 32] = [0xa8, 0x2d, 0xec, 0x67, 0xb8, 0xa2, 0xdf, 0xe1, 0x22, 0x69,
	0xbf, 0xe3, 0xd9, 0xe5, 0x92, 0xcd, 0x17, 0x92, 0xf6, 0xda, 0x74, 0xb5, 0xeb, 0xd3,
	0x23, 0xce, 0xa1, 0x0f, 0x41, 0x62, 0x1e, 0x6b];
const WG_PRIV_B: [u8; 32] = [0x10, 0xf2, 0x49, 0xfa, 0xee, 0xcc, 0x5e, 0xe6, 0x07, 0x36,
	0x9e, 0x56, 0xa0, 0x83, 0xf9, 0xaf, 0x1c, 0xfd, 0xa1, 0xa2, 0xe5, 0xa6, 0xfe, 0xe9,
	0x99, 0x08, 0x8b, 0xef, 0xbe, 0x2a, 0xcf, 0x76];
const WG_PUB_A: [u8; 32] = [0x56, 0x52, 0x76, 0x3c, 0x8e, 0x55, 0x19, 0x64, 0x54, 0xdb,
	0x35, 0x61, 0x18, 0x10, 0xe4, 0xf8, 0x78, 0x32, 0xb2, 0xc4, 0x50, 0xef, 0x51, 0xad,
	0xa5, 0x12, 0xa9, 0x75, 0x8d, 0x52, 0x05, 0x1c];
const WG_PUB_B: [u8; 32] = [0xd8, 0x42, 0xa1, 0xa2, 0x6f, 0xab, 0xc5, 0x60, 0x57, 0x9f,
	0xbe, 0x61, 0x58, 0xb6, 0x37, 0x1d, 0xac, 0x68, 0x51, 0xdb, 0xc0, 0xaa, 0x16, 0xe4,
	0xb6, 0x5e, 0x35, 0x19, 0xc7, 0x40, 0x2f, 0x50];

// tests/fixtures/shreds.bin: 16 real mainnet shreds (8 data 1,203 B, 8 coding 1,228 B) out
// of 1,500 captured on a Korona region sender 2026-12-12, [u16 LE length][UDP payload]
// (fixtures/PROVENANCE.md there). All 16 are from one 32:32 FEC set, so they carry one
// signature: the first 64 bytes, measured over the whole capture (26 signatures over 1,500
// shreds, each shared by exactly 64 of them).
fn shreds() -> Vec<Vec<u8>> {
	let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/shreds.bin");
	let b = fs::read(path).unwrap();
	let mut out = Vec::new();
	let mut i = 0;
	while i + 2 <= b.len() {
		let n = u16::from_le_bytes([b[i], b[i + 1]]) as usize;
		out.push(b[i + 2..i + 2 + n].to_vec());
		i += 2 + n;
	}
	out
}

fn main() {
	if std::env::var("KORONA_EGRESS_SENDER").is_ok() {
		sender();
		return;
	}
	if std::env::var("KORONA_EGRESS_CONTAINER").is_ok() {
		container();
		return;
	}
	if std::env::var("KORONA_EGRESS_LAB").is_err() {
		println!("egress lab skipped: run tests/egress_lab.sh");
		return;
	}
	lab();
	println!("EGRESS LAB: PASS");
}

fn env(name: &str) -> String {
	std::env::var(name).unwrap_or_else(|_| panic!("KORONA_EGRESS_LAB: {name} is not set"))
}

fn sh_out(cmd: &str) -> String {
	let mut parts = cmd.split_whitespace();
	let out = std::process::Command::new(parts.next().unwrap()).args(parts).output().unwrap();
	String::from_utf8_lossy(&out.stdout).into_owned()
}

fn sh(cmd: &str) {
	let mut parts = cmd.split_whitespace();
	let program = parts.next().unwrap();
	let out = std::process::Command::new(program).args(parts).output().unwrap();
	if out.status.success() {
		return;
	}
	panic!("`{cmd}` failed: {}", String::from_utf8_lossy(&out.stderr));
}

fn status(path: &str) -> Value {
	fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok())
		.unwrap_or(Value::Null)
}

fn egress_of(path: &str) -> Value {
	status(path)["egress"].clone()
}

fn wait_for(what: impl Fn() -> bool, secs: u64) -> bool {
	let until = Instant::now() + Duration::from_secs(secs);
	while Instant::now() < until {
		if what() {
			return true;
		}
		thread::sleep(Duration::from_millis(50));
	}
	false
}

// The device row for one interface, or Null.
fn dev(path: &str, name: &str) -> Value {
	egress_of(path)["devices"].as_array().map(|rows| {
		rows.iter().find(|row| row["name"] == json!(name))
			.cloned().unwrap_or(Value::Null)
	}).unwrap_or(Value::Null)
}

// The device row survives the detach (the counters live in the BPF map), but its name is
// dropped once the daemon lets the interface go, so the last check looks it up by ifindex.
fn dev_at(path: &str, ifindex: u64) -> Value {
	egress_of(path)["devices"].as_array().map(|rows| {
		rows.iter().find(|row| row["ifindex"] == json!(ifindex))
			.cloned().unwrap_or(Value::Null)
	}).unwrap_or(Value::Null)
}

fn num(value: &Value, key: &str) -> u64 {
	value[key].as_u64().unwrap_or(0)
}

fn sender() {
	// The WireGuard side of this box must be configured before the lab sends anything
	// through the tunnel.
	wg_setup(&WG_PRIV_B, &WG_PUB_A, PEER_A, WG_A);
	let ctrl = Arc::new(UdpSocket::bind(format!("0.0.0.0:{CTRL_PORT}")).unwrap());
	ctrl.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
	let sink = UdpSocket::bind(format!("0.0.0.0:{SINK_PORT}")).unwrap();
	let wg_sink = UdpSocket::bind(format!("0.0.0.0:{WG_SINK_PORT}")).unwrap();
	sink.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
	wg_sink.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
	let peer = Arc::new(Mutex::new(Option::<SocketAddr>::None));
	let pushed = Arc::new(AtomicU64::new(0));
	let (ctrl2, peer2, pushed2) = (ctrl.clone(), peer.clone(), pushed.clone());
	let sets = shreds();
	thread::spawn(move || {
		let key = wire::key_of(&wire::key_bytes(&master(), SEAT, "leader", 1));
		let mut sent = 0u64;
		let mut to = None;
		// The push never stops: after a daemon restart the new daemon has a fresh signature
		// map, and the re-sender scenarios need the daemon to have delivered shreds again.
		loop {
			for shred in &sets {
				// The daemon opens the path with a HELLO; wait for it rather than give up.
				// Re-read it every packet: after a daemon restart the HELLO carries the new
				// control address, and the push must follow it or the new daemon never
				// delivers and its signature map stays empty.
				let until = Instant::now() + Duration::from_secs(20);
				while to.is_none() && Instant::now() < until {
					to = *peer2.lock().unwrap();
					if to.is_none() {
						thread::sleep(Duration::from_millis(50));
					}
				}
				to = *peer2.lock().unwrap();
				let Some(to) = to else { break };
				let head = Header { period: 1, feed: wire::LEADER, boot_salt: BOOT,
					seq: sent + 1 };
				let mut packet = Vec::new();
				let Some(len) = wire::seal(&key, &head, shred, &mut packet) else { break };
				if wire::is_control(&packet[..len]) {
					continue;
				}
				let data_to = SocketAddr::new(to.ip(), DATA_PORT);
				if sink_send(&ctrl2, &packet[..len], data_to) {
					sent += 1;
					pushed2.store(sent, Ordering::Relaxed);
				}
				thread::sleep(Duration::from_millis(30));
			}
		}
	});
	let end = Instant::now() + Duration::from_secs(360);
	let mut plain = 0u64;
	let mut through = 0u64;
	while Instant::now() < end {
		let mut buf = [0u8; wire::KEEPALIVE_LEN];
		if let Ok((len, from)) = ctrl.recv_from(&mut buf) {
			if len == wire::HELLO_LEN && buf[..4] == *b"KLH1" {
				*peer.lock().unwrap() = Some(from);
				let bucket = wire::bucket(now() as u64);
				let mut packet = [0u8; wire::COOKIE_LEN];
				packet[..4].copy_from_slice(b"KLC1");
				packet[4..20].copy_from_slice(&wire::cookie_for(&SECRET, &from.ip(),
					from.port(), bucket));
				packet[20..].copy_from_slice(&bucket.to_le_bytes());
				let _ = ctrl.send_to(&packet, from);
				send_ack(&ctrl, from, &buf);
			} else if len == wire::KEEPALIVE_LEN && buf[..4] == *b"KLK1" {
				send_ack(&ctrl, from, &buf);
			}
		}
		let mut got = vec![0u8; 2000];
		if let Ok(n) = sink.recv(&mut got) {
			plain += 1;
			println!("sink plain {n} bytes");
		}
		if let Ok(n) = wg_sink.recv(&mut got) {
			through += 1;
			println!("sink wg {n} bytes");
		}
	}
	println!("sender pushed {} plain {} wg {}", pushed.load(Ordering::Relaxed), plain,
		through);
}

fn container() {
	let data_rx = UdpSocket::bind(format!("{CONT_IP}:{CONT_DATA_PORT}")).unwrap();
	data_rx.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
	let noise_rx = UdpSocket::bind(format!("{CONT_IP}:{CONT_NOISE_PORT}")).unwrap();
	noise_rx.set_nonblocking(true).unwrap();
	let ctl_rx = UdpSocket::bind(format!("{CONT_IP}:{CONT_CTL_PORT}")).unwrap();
	ctl_rx.set_nonblocking(true).unwrap();
	let fwd_tx = UdpSocket::bind(format!("{CONT_IP}:0")).unwrap();
	let mut received = 0u64;
	let mut forwarded = 0u64;
	let mut fwd_to: Option<SocketAddr> = None;
	let mut buf = [0u8; 2048];
	let end = Instant::now() + Duration::from_secs(360);
	while Instant::now() < end {
		while noise_rx.recv(&mut buf).is_ok() {}
		while let Ok((n, from)) = ctl_rx.recv_from(&mut buf) {
			let cmd = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
			if cmd == "STAT" {
				let reply = format!("{received} {forwarded}");
				let _ = ctl_rx.send_to(reply.as_bytes(), from);
			} else if let Some(rest) = cmd.strip_prefix("FWD ") {
				fwd_to = rest.trim().parse().ok();
				forwarded = 0;
				let _ = ctl_rx.send_to(b"OK", from);
			} else if cmd == "STOP" {
				fwd_to = None;
				let _ = ctl_rx.send_to(b"OK", from);
			} else if cmd == "QUIT" {
				let _ = ctl_rx.send_to(b"OK", from);
				println!("container received {received} forwarded {forwarded}");
				return;
			}
		}
		if let Ok(n) = data_rx.recv(&mut buf) {
			if n >= 1000 {
				received += 1;
				if let Some(dst) = fwd_to {
					if fwd_tx.send_to(&buf[..n], dst).is_ok() {
						forwarded += 1;
					}
				}
			}
		}
	}
	println!("container received {received} forwarded {forwarded}");
}

fn container_cmd(cmd: &str) -> String {
	let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
	sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
	let dst: SocketAddr = format!("{CONT_IP}:{CONT_CTL_PORT}").parse().unwrap();
	for _ in 0..10 {
		let _ = sock.send_to(cmd.as_bytes(), dst);
		let mut buf = [0u8; 128];
		if let Ok(n) = sock.recv(&mut buf) {
			return String::from_utf8_lossy(&buf[..n]).trim().to_string();
		}
	}
	panic!("container control `{cmd}` timed out");
}

fn container_stats() -> (u64, u64) {
	let reply = container_cmd("STAT");
	let mut parts = reply.split_whitespace();
	let rx = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
	let fw = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
	(rx, fw)
}

fn sink_send(sock: &UdpSocket, packet: &[u8], to: SocketAddr) -> bool {
	let mut last = String::new();
	for _ in 0..20 {
		match sock.send_to(packet, to) {
			Ok(_) => return true,
			Err(err) => last = err.to_string(),
		}
		thread::sleep(Duration::from_millis(100));
	}
	eprintln!("send to {to} failed: {last}");
	false
}

fn lab() {
	let mode = env("KORONA_EGRESS_MODE");
	let sender_addr = env("KORONA_EGRESS_SENDER_ADDR");
	let iface = env("KORONA_EGRESS_IFACE");
	let dir = dir("egress");
	let status_path = dir.join("status.json");
	let status_path = status_path.to_string_lossy().into_owned();

	let site = Arc::new(Site::default());
	*site.sender.lock().unwrap() = format!("{sender_addr}:{CTRL_PORT}");
	site.port.store(DATA_PORT, Ordering::Relaxed);
	site.period.store(1, Ordering::Relaxed);
	site.ends.store(now() + 300, Ordering::Relaxed);
	let (url, _site_thread) = fake_site(site.clone());
	let key = machine();
	state::save(&dir, &MachineState { site: url.clone(), seed: key.seed_b64(),
		pubkey: key.pubkey_b64(), machine_id: Some(MACHINE_ID) }).unwrap();
	let (leader, leader_addr) = output();
	let (complete, complete_addr) = output();
	// The sender pushes continuously, so the daemon delivers continuously: drain the complete
	// output or its receive buffer fills and the daemon's sends start failing.
	thread::spawn(move || loop {
		let mut buf = vec![0u8; 2000];
		let _ = complete.recv(&mut buf);
	});
	let mut cfg = Config::new(&url, &dir);
	cfg.outputs.insert("ams".into(), Outputs { leader: Some(leader_addr),
		complete: Some(complete_addr) });
	cfg.egress = true;
	cfg.egress_mode = korona_liaison::egress::Mode::parse(&mode).unwrap();
	cfg.keepalive = Duration::from_millis(200);
	cfg.ack_stop = Duration::from_secs(3);
	cfg.status_every = Duration::from_millis(200);
	// 4b: a short window clock so the lab sees several closed windows. 3 ± 1 s.
	cfg.window_secs = 3;
	cfg.window_jitter = 1;
	let cfg2 = cfg.clone();
	let daemon = thread::spawn(move || {
		if let Err(err) = daemon::run(&cfg2) {
			eprintln!("daemon: {err}");
		}
	});

	// 1. Attached, on the veth only, and the keepalive canary is counting.
	assert!(wait_for(|| egress_of(&status_path)["state"] == json!("on"), 15),
		"egress never came on: {}", egress_of(&status_path));
	assert_eq!(egress_of(&status_path)["mode"], json!(mode), "wrong attach mode");
	let names: Vec<String> = egress_of(&status_path)["interfaces"].as_array().unwrap().iter()
		.map(|row| row["name"].as_str().unwrap_or_default().to_string()).collect();
	assert!(names.iter().any(|n| n == &iface), "no filter on {iface}: {names:?}");
	assert!(!names.iter().any(|n| n == "lo"), "the hook is on lo: {names:?}");
	assert!(!names.iter().any(|n| n == "br0" || n == "veth-h"),
		"internal bridge/veth must not be attached (C74): {names:?}");
	let skipped: Vec<String> = egress_of(&status_path)["skipped"].as_array().unwrap().iter()
		.map(|row| row["name"].as_str().unwrap_or_default().to_string()).collect();
	assert!(skipped.iter().any(|n| n == "lo"), "lo is not reported as skipped: {skipped:?}");
	assert!(skipped.iter().any(|n| n == "br0"), "br0 is not skipped (C74): {skipped:?}");
	assert!(skipped.iter().any(|n| n == "veth-h"), "veth-h is not skipped (C74): {skipped:?}");
	let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
	for _ in 0..5 {
		let _ = probe.send_to(b"KLK1probe", "10.81.0.2:19999");
		let _ = probe.send_to(b"KLK1probe", "10.77.0.2:19991");
	}
	assert!(wait_for(|| num(&dev(&status_path, &iface), "canary") >= 2, 15),
		"no keepalive canary on {iface}: e0={} ckm={}",
		dev(&status_path, &iface), dev(&status_path, "ckm"));

	// 2. Real shreds through the daemon and back out the veth: the signature matches.
	let out = UdpSocket::bind("0.0.0.0:0").unwrap();
	leader.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
	let mut resent = 0u64;
	let until = Instant::now() + Duration::from_secs(20);
	while Instant::now() < until && resent < 16 {
		let mut buf = vec![0u8; 2000];
		match leader.recv(&mut buf) {
			Ok(n) => {
				// The daemon delivered a shred; send it out the veth as its own datagram.
				sink_send(&out, &buf[..n], format!("{PEER_B}:{SINK_PORT}").parse().unwrap());
				resent += 1;
			}
			Err(_) => thread::sleep(Duration::from_millis(50)),
		}
	}
	assert_eq!(resent, 16, "the daemon delivered {} of 16 shreds", resent);
	let before = dev(&status_path, &iface);
	assert!(wait_for(|| num(&dev(&status_path, &iface), "matches") >= 16, 15),
		"no shred signature matched on {iface}: {}", dev(&status_path, &iface));
	let after = dev(&status_path, &iface);
	let (matched, sized) = (num(&after, "matches") - num(&before, "matches"),
		num(&after, "shred_sized") - num(&before, "shred_sized"));
	assert!(matched >= 16, "only {matched} of 16 shreds matched");
	assert!(sized >= matched, "shred-sized {sized} did not track matches {matched}");
	assert!(num(&after, "variants") > num(&before, "variants"), "no shred variant decoded");
	assert!(num(&after, "bytes") > num(&before, "bytes"), "no bytes counted");
	println!("veth: matched {matched} shred-sized {sized} bytes {}",
		num(&after, "bytes") - num(&before, "bytes"));
	// Scenario 2 has taken its 16 deliveries; drain the leader output for the rest of the run.
	thread::spawn(move || loop {
		let mut buf = vec![0u8; 2000];
		let _ = leader.recv(&mut buf);
	});

	// 3. A new external interface is attached within a second, a removed one is let go,
	// and a dynamic local veth pair is skipped as internal (C74).
	sh("ip link add dev vethA type veth peer name vethB");
	sh("ip link set dev vethA up");
	assert!(wait_for(|| egress_of(&status_path)["skipped"].as_array().unwrap().iter()
		.any(|row| row["name"] == json!("vethA")), 2), "dynamic vethA was not skipped");
	assert!(!egress_of(&status_path)["interfaces"].as_array().unwrap().iter()
		.any(|row| row["name"] == json!("vethA")), "dynamic vethA was attached");
	sh("ip link del dev vethA");

	sh("ip link add dev labP type dummy");
	sh("ip link set dev labP up");
	sh("ip link add dev labA link labP type macvlan mode bridge");
	sh("ip link set dev labA up");
	assert!(wait_for(|| egress_of(&status_path)["interfaces"].as_array().unwrap().iter()
		.any(|row| row["name"] == json!("labA")), 2), "a new interface was not attached");
	// The device row is created by the hook on the first packet, so make some.
	sh("ip addr add 10.79.0.1/24 dev labA");
	sh("ip neigh replace 10.79.0.2 lladdr 02:00:00:79:00:02 nud permanent dev labA");
	let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
	for _ in 0..3 {
		let _ = probe.send_to(b"probe", "10.79.0.2:19999");
		thread::sleep(Duration::from_millis(20));
	}
	assert!(wait_for(|| num(&dev(&status_path, "labA"), "packets") >= 3, 5),
		"the hook is not counting on the new interface: {}", dev(&status_path, "labA"));
	sh("ip link del dev labA");
	sh("ip link del dev labP");
	assert!(wait_for(|| !egress_of(&status_path)["interfaces"].as_array().unwrap().iter()
		.any(|row| row["name"] == json!("labA")), 3), "a removed interface stayed attached");

	// 4. WireGuard: the shred is visible on the tunnel device and invisible on the physical
	// one, which only sees the outer datagram. The outer size was measured on the same payloads
	// in the format capture (index entry shreds/egress-udp-frame, tcpdump 2026-12-16): 1,264 B
	// and 1,296 B IP total, UDP payload 1,236 and 1,268, so the outer datagram is itself
	// shred-sized even though the inner shred is 1,203 or 1,228.
	wg_setup(&WG_PRIV_A, &WG_PUB_B, PEER_B, WG_B);
	sh("ip addr add 10.78.0.1/24 dev wg0");
	sh("ip link set dev wg0 up");
	assert!(wait_for(|| egress_of(&status_path)["interfaces"].as_array().unwrap().iter()
		.any(|row| row["name"] == json!("wg0")), 3), "wg0 was not attached");
	let (before_e0, before_wg) = (dev(&status_path, &iface), dev(&status_path, "wg0"));
	assert_eq!(before_wg, Value::Null, "wg0 has no device row");
	let wg_sink = UdpSocket::bind("0.0.0.0:0").unwrap();
	let mut through = 0u64;
	for shred in shreds() {
		if sink_send(&wg_sink, &shred, format!("{WG_B}:{WG_SINK_PORT}").parse().unwrap()) {
			through += 1;
		}
	}
	assert_eq!(through, 16, "nothing went through the tunnel");
	assert!(wait_for(|| num(&dev(&status_path, "wg0"), "matches") >= 16, 15),
		"no shred matched on wg0: {}", dev(&status_path, "wg0"));
	let after_e0 = dev(&status_path, &iface);
	let outer = num(&after_e0, "shred_sized") - num(&before_e0, "shred_sized");
	let outer_match = num(&after_e0, "matches") - num(&before_e0, "matches");
	println!("e0 before {before_e0} after {after_e0}");
	assert!(outer >= 16, "the outer WireGuard datagram was not counted on {iface}: {outer}");
	assert_eq!(outer_match, 0, "{outer_match} matches on {iface}: the hook saw the inner packet");
	let wg = dev(&status_path, "wg0");
	println!("wireguard: {iface} outer {outer} matches 0, wg0 matches {}", num(&wg, "matches"));

	// 6. Per-CPU counters: four re-sender threads pinned to four CPUs send exactly 8,000
	// packets on a quiet veth. The summed device counter must equal the sent count.
	// ckm/ckn and their addresses are built by tests/egress_lab.sh before the caps drop:
	// `ip netns exec` needs CAP_SYS_ADMIN, which the daemon half does not hold.
	assert!(wait_for(|| egress_of(&status_path)["interfaces"].as_array().unwrap().iter()
		.any(|row| row["name"] == json!("ckm")), 3), "ckm was not attached");
	let before_cpu = dev(&status_path, "ckm");
	let mut cpu_threads = Vec::new();
	for cpu in 0..4 {
		cpu_threads.push(thread::spawn(move || {
			pin_cpu(1 + cpu);
			let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
			for _ in 0..2000 {
				let _ = sock.send_to(b"KLK1cpu", "10.81.0.2:19990");
			}
		}));
	}
	for t in cpu_threads {
		t.join().unwrap();
	}
	assert!(wait_for(|| num(&dev(&status_path, "ckm"), "canary") - num(&before_cpu, "canary")
		== 8000, 15), "per-CPU counters lost canaries: {}", dev(&status_path, "ckm"));
	println!("per-cpu: ckm canary delta 8000");

	// 7. UDP GSO: one sendmsg with UDP_SEGMENT is one skb but 16 datagrams. The hook must
	// count the segments, not the skb.
	let quiet = UdpSocket::bind("10.81.0.1:0").unwrap();
	let before_gso = dev(&status_path, "ckm");
	let gso_payload = vec![0xa5u8; 16 * 1203];
	send_gso(&quiet, "10.81.0.2:19990", &gso_payload, 1203u16);
	assert!(wait_for(|| num(&dev(&status_path, "ckm"), "shred_sized") - num(&before_gso,
		"shred_sized") == 16, 15), "UDP GSO did not count 16 datagrams: {}",
		dev(&status_path, "ckm"));
	println!("udp gso: ckm shred_sized delta 16 for 16 datagrams");

	// 8. A non-linear skb: the first linear chunk stops short of payload + 65. The hook must
	// pull the bytes it needs before it parses them.
	let before_nl = dev(&status_path, "ckm");
	let mut first = vec![0u8; 32];
	first[..4].copy_from_slice(b"KLK1");
	let mut second = vec![0u8; 1200];
	second[32] = 0x5a; // payload[64], a variant byte, is outside the first linear chunk.
	send_iovs(&quiet, "10.81.0.2:19990", &first, &second);
	assert!(wait_for(|| num(&dev(&status_path, "ckm"), "variants") - num(&before_nl, "variants")
		== 1, 15), "the hook did not pull the non-linear payload: {}", dev(&status_path, "ckm"));
	println!("non-linear: ckm variants delta 1 after bpf_skb_pull_data");

	// 9. Windows close on the jittered clock, and a paid lease uploads every closed window.
	assert!(wait_for(|| windows(&status_path).len() >= 4, 25),
		"too few windows closed: {}", egress_of(&status_path));
	let closed = windows(&status_path);
	// A closed window is window_secs wide, but a second counts only if the hook saw a packet
	// in it, and the close lands at a random moment, so the edge seconds can be empty. The
	// first window (before the attach) and the windows after a forced detach are shorter.
	// Steady state, with the canary running, holds at least window_secs - 1 seconds.
	let full = closed.iter().filter(|row| num(row, "seconds") >= 2).count();
	assert!(full >= 2, "no steady window held 2 of its 3 seconds: {closed:?}");
	assert!(closed.iter().all(|row| num(row, "seconds") >= 1 && num(row, "seconds") <= 3),
		"a window is outside 1..window_secs seconds: {closed:?}");
	let gaps: Vec<i64> = closed.windows(2).map(|w| w[1]["close"].as_i64().unwrap()
		- w[0]["close"].as_i64().unwrap()).collect();
	assert!(!gaps.is_empty() && gaps.iter().all(|g| *g >= 2 && *g <= 4),
		"the close clock is not window_secs ± jitter: {gaps:?}");
	assert_eq!(num(&egress_of(&status_path), "windows_dropped"), 0,
		"closed windows were dropped before the report thread could take them");
	assert!(wait_for(|| site.chain.lock().unwrap().len() >= 2, 20),
		"a paid lease uploaded no report entry");
	println!("windows: {} closed, {} uploaded, gaps {:?}", closed.len(),
		site.chain.lock().unwrap().len(), gaps);

	// 10. Port hopping: one destination reached over 60,000 ports is ONE dst entry, and it
	// is busy in every second of the window, so its own p20 is non-zero.
	// 10.81.0.9 on ckn and its static neighbour entry are built by tests/egress_lab.sh:
	// resolving 10.81.0.9 live can stall the first second of the hop, and the hop window
	// must be busy from its first second. The daemon half has only CAP_BPF+CAP_NET_ADMIN,
	// so it cannot read ckn's sysfs or run `ip netns exec` (both need CAP_SYS_ADMIN).
 	// 1,200-byte payloads, 820 per 190 ms sleep: 60,000 sends spread over ~14 s is ~4 MB/s
	// to one address. The hop dst's own p20 (its 20th-percentile second) is ~16 Mbps, well
	// over the 10 Mbps floor the product uses. A window cut to 2 s by the -1 s close jitter
	// has a dst p20 of 0, so the hop must span several windows for one to be fully busy.
	let hop_payload = vec![0x68u8; 1200];
	let mut hopped = 0u32;
	for port in 20000..80000u32 {
		let _ = quiet.send_to(&hop_payload, format!("10.81.0.9:{port}"));
		hopped += 1;
		if hopped.is_multiple_of(820) {
			thread::sleep(Duration::from_millis(190));
		}
	}
	// 60,000 ports to one address is one dst entry, and the map stays small. The hop is
	// ~34 Mbps, so a window fully inside it has a dst p20 well over the 10 Mbps floor.
	assert!(wait_for(|| windows(&status_path).iter().any(|row| num(row, "top_dst_p20_bps")
		>= 10_000_000 && num(row, "dsts") <= 4), 25),
		"60,000 ports were not one destination: windows={:?}", windows(&status_path));
	let closed = windows(&status_path);
	let hop = closed.iter().find(|row| num(row, "top_dst_p20_bps") >= 10_000_000).unwrap();
	println!("port hop: {hopped} ports, {} dst entries, dst p20 {} bps",
		num(hop, "dsts"), num(hop, "top_dst_p20_bps"));

     // 11. The dst map is capped: 5,000 distinct destinations in one window fill
	// 4,096 entries
     // and the window still closes. The route to the flood range and the
     // neighbour entries are
     // built by tests/egress_lab.sh (ip route needs no cap, but the lab runs without
     // CAP_SYS_ADMIN and the route lives in cka).
	// Start the flood on a fresh window: a flood that begins mid-window can be cut by the
	// close before the map fills, and no single window then reaches 4,096.
	let base = windows(&status_path).len();
	assert!(wait_for(|| windows(&status_path).len() > base, 6), "no window closed");
	let flood = UdpSocket::bind("10.81.0.1:0").unwrap();
	let flood_before = num(&dev(&status_path, "ckm"), "packets");
	for i in 0..5000u32 {
		let _ = flood.send_to(b"KLK1fl", format!("10.83.{}.{}:19999", i / 250, i % 250 + 1));
	}
	println!("flood: ckm packets {} -> {}", flood_before,
		num(&dev(&status_path, "ckm"), "packets"));
	assert!(wait_for(|| windows(&status_path).iter().any(|row| num(row, "dsts") == 4096), 15),
		"5,000 destinations did not cap at 4,096: {:?}", windows(&status_path).last());
	assert_eq!(num(&egress_of(&status_path), "windows_dropped"), 0,
		"the flood made the report thread miss windows");
	println!("flood cap: 5000 destinations, 4096 entries");

    // 12. The chain survives a restart: a new daemon continues the file where
    // the old one left
	// it, and the site accepts every link.
	let seq = fs::read_to_string(dir.join("report-ams.json")).ok()
		.and_then(|t| serde_json::from_str::<Value>(&t).ok())
		.and_then(|v| v["seq"].as_u64()).unwrap_or(0);
	assert!(seq >= 2, "the chain file did not grow: {seq}");
	cfg.stop.store(true, Ordering::Relaxed);
	let _ = daemon.join();
	let mut again = Config::new(&url, &dir);
	again.outputs.insert("ams".into(), Outputs { leader: Some(leader_addr),
		complete: Some(complete_addr) });
	again.egress = true;
	again.egress_mode = korona_liaison::egress::Mode::parse(&mode).unwrap();
	again.keepalive = Duration::from_millis(200);
	again.ack_stop = Duration::from_secs(3);
	again.status_every = Duration::from_millis(200);
	// The verdict scenarios below need windows long enough that a 3 s burst is a third of a
	// window and one flood second cannot move a p20: 10 ± 2 s, still minutes for three windows.
	again.window_secs = 10;
	again.window_jitter = 2;
	let stop2 = again.stop.clone();
	let daemon2 = thread::spawn(move || {
		if let Err(err) = daemon::run(&again) {
			eprintln!("daemon after restart: {err}");
		}
	});
	assert!(wait_for(|| site.chain.lock().unwrap().len() as u64 > seq, 25),
		"a restarted daemon did not continue the chain at seq {seq}");
	println!("chain restart: continued past seq {seq} at {}", site.chain.lock().unwrap().len());

	// 13. C-0538: a flood that fills the dst map cannot hide a steady destination. 5,000
	// one-byte destinations at the start of a window fill the 4,096 entries; the steady
	// destination that starts after them is refused, so its bytes land in the overflow
	// bucket, and the window's top destination is the overflow, at or above the 10 Mbit/s
	// floor. On the base commit this window reported ~0. The steady is 40 Mbit/s, not 15:
	// dst_p20_bps reports the lower bound of its bucket, and 15 Mbit/s sits in the 8.4
	// Mbit/s bucket, under the floor; 40 Mbit/s keeps every second in the 16.8 Mbit/s bucket
	// even when the window close (removing 4,096 entries) delays a batch.
	let base = windows(&status_path).len();
	assert!(wait_for(|| windows(&status_path).len() > base, 14), "no window closed");
	let flood2 = UdpSocket::bind("10.81.0.1:0").unwrap();
	for i in 0..5000u32 {
		let _ = flood2.send_to(b"KLK1of", format!("10.83.{}.{}:19999", i / 250, i % 250 + 1));
	}
	let steady = UdpSocket::bind("10.81.0.1:0").unwrap();
	paced(&steady, "10.81.0.2:19990", &[vec![0x73u8; 1203]], 40_000_000, 13);
	let closed = windows(&status_path);
	let win = closed.iter().find(|row| num(row, "dsts") == 4096
		&& row["dst_overflow"] == json!(true));
	assert!(win.is_some(), "the overflow bucket did not carry the steady destination: {:?}",
		windows(&status_path).last());
	let win = win.unwrap();
	assert!(num(win, "top_dst_p20_bps") >= 10_000_000, "the overflow p20 is under the floor: {win}");
	assert!(wait_for(|| site.entries.lock().unwrap().iter().any(|e| e["env"].as_array()
		.unwrap().iter().any(|f| *f == json!("dst_overflow"))), 15),
		"the uploaded entry did not carry the dst_overflow flag");
	println!("overflow: full map, steady dst p20 {} bps, flag uploaded",
		num(win, "top_dst_p20_bps"));

	// 14. C-0539 (a): a plain re-sender of the delivered shreds at the feed rate is red in
	// three consecutive windows under the site's own rule (korona_liaison_window_verdict).
	let base = site.entries.lock().unwrap().len();
	let out2 = UdpSocket::bind("10.81.0.1:0").unwrap();
	let matched = paced(&out2, "10.81.0.2:19990", &shreds(), 50_000_000, 45);
	assert!(wait_for(|| site.entries.lock().unwrap().len() >= base + 3, 25),
		"the re-sender did not produce three uploaded windows");
	let entries = site.entries.lock().unwrap();
	let last3 = &entries[entries.len() - 3..];
	print_windows("re-sender", last3);
	for e in last3 {
		assert!(num(e, "shred_match") >= 3, "a re-sender window matched no shreds: {e}");
	}
	assert_eq!(php_verdict(&last3[2], &last3[1], &last3[0]), "red",
		"three matched re-sender windows are not red to the site: {last3:?}");
	println!("re-sender: {matched} shreds re-sent, three windows red (match rule)");
	drop(entries);

	// 15. C-0539 (b): the same feed re-sent through WireGuard is invisible to the signature
	// rule (the physical device only sees the sealed outer datagram, and the tunnel carries
	// the ciphertext) and is still red by the floor rule in three consecutive windows.
	let base = site.entries.lock().unwrap().len();
	let before_e0 = num(&dev(&status_path, &iface), "matches");
	let key = wire::key_of(&wire::key_bytes(&master(), SEAT, "leader", 1));
	let mut sealed = Vec::new();
	for (i, shred) in shreds().iter().enumerate() {
		let head = Header { period: 1, feed: wire::LEADER, boot_salt: BOOT, seq: i as u64 + 1 };
		let mut packet = Vec::new();
		if let Some(len) = wire::seal(&key, &head, shred, &mut packet) {
			sealed.push(packet[..len].to_vec());
		}
	}
	assert_eq!(sealed.len(), 16, "the sealed packets did not build");
	let wg_out = UdpSocket::bind("10.78.0.1:0").unwrap();
	let through = paced(&wg_out, &format!("{WG_B}:{WG_SINK_PORT}"), &sealed, 50_000_000, 45);
	assert!(wait_for(|| site.entries.lock().unwrap().len() >= base + 3, 25),
		"the tunnel re-sender did not produce three uploaded windows");
	let entries = site.entries.lock().unwrap();
	let last3 = &entries[entries.len() - 3..];
	print_windows("wireguard re-sender", last3);
	for e in last3 {
		assert!(num(e, "shred_match") < 3, "the hook matched the sealed feed: {e}");
		assert!(num(e, "host_p20_bps") >= 10_000_000, "the floor did not hold: {e}");
	}
	assert_eq!(php_verdict(&last3[2], &last3[1], &last3[0]), "red",
		"three floor windows are not red to the site: {last3:?}");
	assert_eq!(num(&dev(&status_path, &iface), "matches"), before_e0,
		"the sealed feed matched on {iface}");
	drop(entries);
	println!("wireguard re-sender: {through} sealed packets, {iface} matches 0, three windows \
		red (floor rule)");

	// 16. C-0539 (c): a trading profile — 28 Mbit/s bursts for 3 s of every 10 s window plus
	// 0.2 Mbit/s steady — is green in every window: the p20 only sees the steady seconds.
	let base = site.entries.lock().unwrap().len();
	let trade = UdpSocket::bind("10.81.0.1:0").unwrap();
	let idle = vec![0u8; 1203];
	for _ in 0..5 {
		paced(&trade, "10.81.0.2:19990", std::slice::from_ref(&idle), 28_000_000, 3);
		paced(&trade, "10.81.0.2:19990", std::slice::from_ref(&idle), 200_000, 7);
	}
	assert!(wait_for(|| site.entries.lock().unwrap().len() >= base + 3, 25),
		"the trading profile did not produce three uploaded windows");
	let entries = site.entries.lock().unwrap();
	let last3 = &entries[entries.len() - 3..];
	print_windows("trading profile", last3);
	for e in last3 {
		assert!(num(e, "host_p20_bps") < 10_000_000, "a burst moved the p20: {e}");
	}
	assert_eq!(php_verdict(&last3[2], &last3[1], &last3[0]), "green",
		"the trading profile is not green to the site: {last3:?}");
	println!("trading profile: three windows green");
	drop(entries);

	// 17. C74: a netns container (ckc) on local bridge br0 receives Liaison's plaintext shreds
	// directly and stays GREEN; when that same container forwards the plaintext shreds out
	// through the host's NAT uplink e0, the hook on e0 catches them and turns RED; and a live
	// route removal stops the container output until the local route returns (no restart).
	stop2.store(true, Ordering::Relaxed);
	let _ = daemon2.join();
	let cont_out: SocketAddr = format!("{CONT_IP}:{CONT_DATA_PORT}").parse().unwrap();
	let mut c74_cfg = Config::new(&url, &dir);
	c74_cfg.outputs.insert("ams".into(), Outputs { leader: Some(cont_out),
		complete: Some(complete_addr) });
	c74_cfg.egress = true;
	c74_cfg.egress_mode = korona_liaison::egress::Mode::parse(&mode).unwrap();
	c74_cfg.keepalive = Duration::from_millis(200);
	c74_cfg.ack_stop = Duration::from_secs(3);
	c74_cfg.status_every = Duration::from_millis(200);
	c74_cfg.window_secs = 6;
	c74_cfg.window_jitter = 1;
	let stop3 = c74_cfg.stop.clone();
	let daemon3 = thread::spawn(move || {
		if let Err(err) = daemon::run(&c74_cfg) {
			eprintln!("daemon c74: {err}");
		}
	});
	assert!(wait_for(|| container_stats().0 >= 16, 15),
		"container on br0 did not receive Liaison's plaintext shreds");
	let base_a = site.entries.lock().unwrap().len();
	let internal_tx = UdpSocket::bind("0.0.0.0:0").unwrap();
	let internal_noise = vec![0x42u8; 1203];
	paced(&internal_tx, &format!("{CONT_IP}:{CONT_NOISE_PORT}"),
		std::slice::from_ref(&internal_noise), 25_000_000, 22);
	assert!(wait_for(|| site.entries.lock().unwrap().len() >= base_a + 3, 20),
		"container internal run did not produce three uploaded windows");
	{
		let entries = site.entries.lock().unwrap();
		let last3 = &entries[entries.len() - 3..];
		print_windows("c74 container internal", last3);
		for e in last3 {
			assert_eq!(num(e, "shred_match"), 0,
				"internal container shreds matched on external egress: {e}");
			assert!(num(e, "host_p20_bps") < 10_000_000,
				"internal container bridge traffic counted toward host floor: {e}");
		}
		assert_eq!(php_verdict(&last3[2], &last3[1], &last3[0]), "green",
			"container on local bridge was not green: {last3:?}");
	}
	println!("c74 container internal: received {} plaintext shreds, three windows green",
		container_stats().0);

	assert_eq!(container_cmd(&format!("FWD {PEER_B}:{SINK_PORT}")), "OK");
	assert!(wait_for(|| container_stats().1 >= 16, 15),
		"container did not forward plaintext shreds through host NAT");
	let base_b = site.entries.lock().unwrap().len();
	assert!(wait_for(|| site.entries.lock().unwrap().len() >= base_b + 3, 30),
		"container NAT forwarding did not produce three uploaded windows");
	{
		let entries = site.entries.lock().unwrap();
		let last3 = &entries[entries.len() - 3..];
		print_windows("c74 container nat forward", last3);
		for e in last3 {
			assert!(num(e, "shred_match") >= 3,
				"container NAT-forwarded shreds were not caught on {iface}: {e}");
		}
		assert_eq!(php_verdict(&last3[2], &last3[1], &last3[0]), "red",
			"container NAT forwarding was not red: {last3:?}");
	}
	assert_eq!(container_cmd("STOP"), "OK");
	println!("c74 container nat: forwarded {} shreds via {iface}, three windows red",
		container_stats().1);

	// Live route change: drop 10.88.0.0/24 dev br0 so 10.88.0.2 falls through
	// to the default route on external ckm -> leader_out stops automatically
	// while packets_in keeps growing; add it back -> leader_out resumes.
	let rx_before_del = container_stats().0;
	sh("ip route del 10.88.0.0/24 dev br0");
	thread::sleep(Duration::from_millis(600));
	let lane_s = status(&status_path)["lanes"][0].clone();
	let stopped_out = num(&lane_s["packets_out"], "leader");
	let stopped_in = num(&lane_s, "packets_in");
	assert!(
		wait_for(
			|| {
				let l = &status(&status_path)["lanes"][0];
				num(l, "packets_in") >= stopped_in + 4
			},
			10,
		),
		"sender packets_in stopped while leader_out route was deleted"
	);
	assert_eq!(
		num(&status(&status_path)["lanes"][0]["packets_out"], "leader"),
		stopped_out,
		"container leader_out kept sending after bridge route was removed"
	);
	sh("ip route add 10.88.0.0/24 dev br0");
	assert!(
		wait_for(
			|| {
				let l = &status(&status_path)["lanes"][0];
				num(&l["packets_out"], "leader") >= stopped_out + 5
			},
			10,
		),
		"container leader_out did not resume when bridge route returned"
	);
	assert!(
		wait_for(|| container_stats().0 >= rx_before_del + 5, 10),
		"container did not receive resumed shreds after bridge route returned"
	);
	println!(
		"c74 route monitor: stopped at {stopped_out}, resumed to {} (rx {})",
		num(&status(&status_path)["lanes"][0]["packets_out"], "leader"),
		container_stats().0
	);

	// 5. A forced detach stops the counters while the daemon keeps streaming. The daemon is
	// not told: it only sees the counters go quiet. Neither iproute2 nor bpftool can remove a
	// tcx filter another process holds, so the lab takes the interface away under the daemon
	// and the hook goes with it.
	let ifindex = dev(&status_path, &iface)["ifindex"].as_u64().unwrap();
	sh(format!("ip link del dev {iface}").as_str());
	assert!(wait_for(|| num(&egress_of(&status_path), "canary_age_secs") >= 2, 15),
		"the canary kept counting after a forced detach");
	// Counted after the hook is gone and after the queue has drained, so a packet still in
	// flight when the interface went cannot be mistaken for a live hook.
	thread::sleep(Duration::from_millis(1200));
	let frozen = num(&dev_at(&status_path, ifindex), "packets");
	assert!(frozen > 0, "nothing was counted before the forced detach");
	thread::sleep(Duration::from_millis(1200));
	assert_eq!(num(&dev_at(&status_path, ifindex), "packets"), frozen,
		"the hook still counts after a forced detach");
	let lane = status(&status_path)["lanes"][0].clone();
	assert!(num(&lane, "keepalives") > 0 && num(&lane, "acks") > 0,
		"the daemon stopped streaming: {lane}");
	println!("forced detach: {iface} frozen at {frozen} packets, canary age {}",
		num(&egress_of(&status_path), "canary_age_secs"));

	stop3.store(true, Ordering::Relaxed);
	let _ = daemon3.join();
	let _ = container_cmd("QUIT");
	sender_stop();
}

// The closed windows in status.json, oldest first.
fn windows(path: &str) -> Vec<Value> {
	egress_of(path)["windows"].as_array().cloned().unwrap_or_default()
}

fn sender_stop() {
	let _ = std::process::Command::new("pkill").args(["-f", "KORONA_EGRESS_SENDER=1"]).output();
}

// Send payloads to one destination at about bps bits per second until secs have passed,
// cycling the payload list. Returns the number of sends. One batch per 100 ms keeps the
// pacing smooth from 0.2 Mbit/s to 50 Mbit/s.
fn paced(sock: &UdpSocket, dst: &str, payloads: &[Vec<u8>], bps: u64, secs: u64) -> u64 {
	let wire = payloads[0].len() as u64 + 28; // UDP + IP + Ethernet: what the hook counts.
	let batch = (bps / 80 / wire).max(1) as usize; // packets per 100 ms at bps.
	let end = Instant::now() + Duration::from_secs(secs);
	let (mut n, mut i) = (0u64, 0usize);
	while Instant::now() < end {
		for _ in 0..batch {
			let _ = sock.send_to(&payloads[i % payloads.len()], dst);
			i += 1;
		}
		n += batch as u64;
		thread::sleep(Duration::from_millis(100));
	}
	n
}

// The site's own window rule (site/korona-liaison/lib.php), run by PHP over three uploaded
// entries, newest last. The verdict scenarios must be judged by the rule the site applies,
// not by a restatement in the lab.
fn php_verdict(e: &Value, p1: &Value, p2: &Value) -> String {
	let lib = concat!(env!("CARGO_MANIFEST_DIR"), "/../site/korona-liaison/lib.php");
	let code = "require $argv[1]; echo korona_liaison_window_verdict(json_decode($argv[2], \
		true), json_decode($argv[3], true), json_decode($argv[4], true));";
	let out = std::process::Command::new("php").args(["-r", code, lib, &e.to_string(),
		&p1.to_string(), &p2.to_string()]).output().unwrap();
	assert!(out.status.success(), "php verdict failed: {}",
		String::from_utf8_lossy(&out.stderr));
	String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn print_windows(what: &str, entries: &[Value]) {
	for e in entries {
		println!("{what}: host_p20 {} top_dst_p20 {} shredsize_p20 {} shred_match {}",
			num(e, "host_p20_bps"), num(e, "top_dst_p20_bps"), num(e, "shredsize_p20_pps"),
			num(e, "shred_match"));
	}
}

// include/uapi/linux/wireguard.h: the wireguard family is generic netlink, and a device is
// configured with WG_CMD_SET_DEVICE over the family id resolved from GENL_ID_CTRL.
const NETLINK_GENERIC: i32 = 16; // uapi/linux/netlink.h: genl needs this protocol, not NETLINK_ROUTE
const GENL_ID_CTRL: u16 = 16;
const GENL_VERSION: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const WG_CMD_SET_DEVICE: u8 = 1;
// Attribute numbers from include/uapi/linux/wireguard.h (ynl-generated, kernel 7.0): the
// enum starts at _UNSPEC = 0, so every attribute is one lower than the out-of-tree module.
const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const NESTED: u16 = 1 << 15;
const NLMSG_ERROR: u16 = 0; // include/uapi/linux/netlink.h

fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
	let len = 4 + payload.len();
	let mut out = Vec::with_capacity((len + 3) & !3);
	out.extend_from_slice(&(len as u16).to_ne_bytes());
	out.extend_from_slice(&kind.to_ne_bytes());
	out.extend_from_slice(payload);
	while out.len() % 4 != 0 {
		out.push(0);
	}
	out
}

fn nested(kind: u16, body: &[u8]) -> Vec<u8> {
	attr(kind | NESTED, body)
}

// One request, one reply. A genl operation answers with NLMSG_ERROR whose code is the
// result; CTRL_CMD_GETFAMILY answers with the family attributes instead.
fn genl_call(fd: i32, family: u16, msg: &[u8], flags: i32) -> Result<Vec<u8>, String> {
	let mut buf = Vec::with_capacity(16 + msg.len());
	buf.extend_from_slice(&((16 + msg.len()) as u32).to_ne_bytes());
	buf.extend_from_slice(&family.to_ne_bytes());
	buf.extend_from_slice(&((libc::NLM_F_REQUEST | flags) as u16).to_ne_bytes()); // nlmsg_flags is __u16
	buf.extend_from_slice(&1u32.to_ne_bytes());
	buf.extend_from_slice(&0u32.to_ne_bytes());
	buf.extend_from_slice(msg);
	if std::env::var("KORONA_GENL_DEBUG").is_ok() {
		eprintln!("genl send {}: {}", buf.len(),
			buf.iter().map(|b| format!("{b:02x}")).collect::<String>());
	}
	// SAFETY: buf is a whole netlink message we own.
	let rc = unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };
	if rc < 0 {
		return Err(format!("genl send: {}", std::io::Error::last_os_error()));
	}
	let mut reply = vec![0u8; 4096];
	// SAFETY: reading into a buffer we own.
	let n = unsafe { libc::recv(fd, reply.as_mut_ptr() as *mut libc::c_void, reply.len(), 0) };
	if n < 0 {
		return Err(format!("genl read: {}", std::io::Error::last_os_error()));
	}
	reply.truncate(n as usize);
	if reply.len() < 20 {
		return Err("genl reply is too short".into());
	}
	if u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR {
		let code = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
		if code != 0 {
			return Err(format!("genl: {}", std::io::Error::from_raw_os_error(-code)));
		}
	}
	Ok(reply)
}

// WG_CMD_GET_DEVICE (0) asks for one device by ifindex; the answer carries the device's
// public key, listen port and the peer nest, so the lab can see what the kernel took.
fn wg_show(fd: i32, family: u16, ifindex: u32) {
	let msg = [vec![0, GENL_VERSION, 0, 0], attr(1, &ifindex.to_ne_bytes())].concat();
	let reply = match genl_call(fd, family, &msg, libc::NLM_F_DUMP) {
		Ok(reply) => reply,
		Err(err) => {
			eprintln!("wg0 get: {err}");
			return;
		}
	};
	let mut at = 20;
	let mut peers = 0usize;
	while at + 4 <= reply.len() {
		let len = u16::from_ne_bytes([reply[at], reply[at + 1]]) as usize;
		let kind = u16::from_ne_bytes([reply[at + 2], reply[at + 3]]);
		let body = &reply[at + 4..at + len.min(reply.len())];
		match kind & !NESTED {
			4 => eprintln!("wg0 public key {}", hex(&body[..32.min(body.len())])),
			6 => eprintln!("wg0 listen port {}", u16::from_ne_bytes([body[0], body[1]])),
			8 => peers = 1,
			1 if kind & NESTED != 0 => {
				let mut sub = 0;
				while sub + 4 <= body.len() {
					let slen = u16::from_ne_bytes([body[sub], body[sub + 1]]) as usize;
					let skind = u16::from_ne_bytes([body[sub + 2], body[sub + 3]]) & !NESTED;
					let sbody = &body[sub + 4..sub + slen.min(body.len())];
					match skind {
						1 => eprintln!("  peer key {}", hex(&sbody[..32.min(sbody.len())])),
						4 => eprintln!("  peer endpoint {}", endpoint_text(sbody)),
						6 => eprintln!("  peer last handshake {}", hex(sbody)),
						_ => {}
					}
					sub += (slen + 3) & !3;
				}
			}
			_ => {}
		}
		at += (len + 3) & !3;
	}
	eprintln!("wg0 peers {peers}");
}

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{x:02x}")).collect()
}

fn endpoint_text(b: &[u8]) -> String {
	if b.len() < 8 {
		return hex(b);
	}
	let port = u16::from_be_bytes([b[2], b[3]]);
	format!("{}.{}.{}.{}:{}", b[4], b[5], b[6], b[7], port)
}

fn wg_setup(private: &[u8; 32], peer_pub: &[u8; 32], endpoint: &str, allowed: &str) {
	// SAFETY: a plain netlink socket, closed by Netlink's Drop equivalent below.
	let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_GENERIC) };
	assert!(fd >= 0, "netlink socket: {}", std::io::Error::last_os_error());
	let name = "wireguard\0";
	let family = {
		let msg = [vec![CTRL_CMD_GETFAMILY, GENL_VERSION, 0, 0], // genlmsghdr: cmd, version, __u16 reserved
			attr(CTRL_ATTR_FAMILY_NAME, name.as_bytes())].concat();
		let reply = genl_call(fd, GENL_ID_CTRL, &msg, 0).unwrap();
		let mut at = 20;
		let mut id = 0u16;
		while at + 4 <= reply.len() {
			let len = u16::from_ne_bytes([reply[at], reply[at + 1]]) as usize;
			let kind = u16::from_ne_bytes([reply[at + 2], reply[at + 3]]) & !NESTED;
			if kind == CTRL_ATTR_FAMILY_ID && len >= 6 {
				id = u16::from_ne_bytes([reply[at + 4], reply[at + 5]]);
				break;
			}
			at += (len + 3) & !3;
		}
				assert!(id != 0, "no wireguard family: reply {} bytes {}", reply.len(),
			reply.iter().map(|b| format!("{b:02x}")).collect::<String>());
		id
	};
	let ifindex: u32 = fs::read_to_string("/sys/class/net/wg0/ifindex").unwrap().trim()
		.parse().unwrap();
	let mut endpoint4 = [0u8; 16];
	endpoint4[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
	endpoint4[2..4].copy_from_slice(&WG_PORT.to_be_bytes());
	let bytes: Vec<u8> = endpoint.split('.').map(|p| p.parse::<u8>().unwrap()).collect();
	endpoint4[4..8].copy_from_slice(&bytes);
	let ip: Vec<u8> = allowed.split('.').map(|p| p.parse::<u8>().unwrap()).collect();
	let allowed_body = [attr(WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes()),
		attr(WGALLOWEDIP_A_IPADDR, &ip), attr(WGALLOWEDIP_A_CIDR_MASK, &[32])].concat();
	let peer_body = [attr(WGPEER_A_PUBLIC_KEY, peer_pub),
		attr(WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes()),
		attr(WGPEER_A_ENDPOINT, &endpoint4),
		nested(WGPEER_A_ALLOWEDIPS, &nested(0, &allowed_body))].concat();
	let msg = [vec![WG_CMD_SET_DEVICE, GENL_VERSION, 0, 0],
		attr(WGDEVICE_A_IFINDEX, &ifindex.to_ne_bytes()),
		attr(WGDEVICE_A_PRIVATE_KEY, private),
		attr(WGDEVICE_A_LISTEN_PORT, &WG_PORT.to_ne_bytes()),
		nested(WGDEVICE_A_PEERS, &nested(0, &peer_body))].concat();
	if let Err(err) = genl_call(fd, family, &msg, libc::NLM_F_ACK) {
		panic!("wg0 setup: {err}");
	}
	wg_show(fd, family, ifindex);
	// SAFETY: fd is ours and unused after this.
	unsafe { libc::close(fd) };
}

fn pin_cpu(cpu: usize) {
	unsafe {
		let mut set: libc::cpu_set_t = std::mem::zeroed();
		let bits = &mut set as *mut libc::cpu_set_t as *mut u64;
		*bits = 1u64 << cpu;
		if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
			panic!("pin cpu {cpu}: {}", std::io::Error::last_os_error());
		}
	}
}

fn sockaddr(to: &str) -> libc::sockaddr_in {
	let addr: SocketAddr = to.parse().unwrap();
	let SocketAddr::V4(v4) = addr else { panic!("not IPv4: {to}") };
	let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
	sa.sin_family = libc::AF_INET as libc::sa_family_t;
	sa.sin_port = v4.port().to_be();
	sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) };
	sa
}

fn send_gso(sock: &UdpSocket, to: &str, payload: &[u8], seg_size: u16) {
	let sa = sockaddr(to);
	let iov = libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void,
		iov_len: payload.len() };
	let space = unsafe { libc::CMSG_SPACE(2) } as libc::size_t;
	let mut ctrl = vec![0u8; space];
	unsafe {
		let cmsg = ctrl.as_mut_ptr() as *mut libc::cmsghdr;
		(*cmsg).cmsg_len = libc::CMSG_LEN(2) as libc::size_t;
		(*cmsg).cmsg_level = libc::SOL_UDP;
		(*cmsg).cmsg_type = libc::UDP_SEGMENT;
		let data = libc::CMSG_DATA(cmsg) as *mut u16;
		*data = seg_size;
	}
	let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
	msg.msg_name = &sa as *const libc::sockaddr_in as *mut libc::c_void;
	msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
	msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
	msg.msg_iovlen = 1;
	msg.msg_control = ctrl.as_mut_ptr() as *mut libc::c_void;
	msg.msg_controllen = space;
	let rc = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
	if rc < 0 {
		panic!("UDP_SEGMENT send: {}", std::io::Error::last_os_error());
	}
}

fn send_iovs(sock: &UdpSocket, to: &str, first: &[u8], second: &[u8]) {
	let sa = sockaddr(to);
	let enable = 1i32;
	let rc = unsafe { libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ZEROCOPY,
		&enable as *const i32 as *const libc::c_void,
		std::mem::size_of::<i32>() as libc::socklen_t) };
	if rc < 0 {
		panic!("SO_ZEROCOPY: {}", std::io::Error::last_os_error());
	}
	let iovs = [libc::iovec { iov_base: first.as_ptr() as *mut libc::c_void,
		iov_len: first.len() },
		libc::iovec { iov_base: second.as_ptr() as *mut libc::c_void,
			iov_len: second.len() }];
	let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
	msg.msg_name = &sa as *const libc::sockaddr_in as *mut libc::c_void;
	msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
	msg.msg_iov = iovs.as_ptr() as *mut libc::iovec;
	msg.msg_iovlen = 2;
	let rc = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_ZEROCOPY) };
	if rc < 0 {
		panic!("MSG_ZEROCOPY send: {}", std::io::Error::last_os_error());
	}
}
