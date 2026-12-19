// A fake koronasyndicate site on loopback. It checks the ?rest_route= value, the
// X-Liaison-* headers and the signature with the same rule as
// site/korona-liaison/lib.php, so a green run proves the client speaks the
// server's language, and the CLI runs against it end to end.

use korona_liaison::client::now;
use korona_liaison::sign::{signing_string, verify};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread::{self, JoinHandle};

const BIN: &str = env!("CARGO_BIN_EXE_syndicate-liaison");
// The real value: site/korona-liaison.php:16 KORONA_LIAISON_VERIFY_URL.
const VERIFY_URL: &str = "https://www.koronasyndicate.com/link/";
const REGIONS: [&str; 3] = ["ams", "fra", "ny"];

enum Flow { Approve, NeverApproves }

fn tmp(tag: &str) -> PathBuf {
	let exe = std::env::current_exe().unwrap();
	let dir = exe.parent().unwrap().parent().unwrap().join("test-tmp").join(tag);
	let _ = fs::remove_dir_all(&dir);
	fs::create_dir_all(&dir).unwrap();
	dir
}

fn fake(flow: Flow) -> (String, JoinHandle<()>) {
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let port = listener.local_addr().unwrap().port();
	let handle = thread::spawn(move || {
		let (mut last_pub, mut polls) = (String::new(), 0usize);
		for stream in listener.incoming() {
			let mut stream = stream.unwrap();
			serve(&mut stream, &mut last_pub, &mut polls, &flow);
		}
	});
	(format!("http://127.0.0.1:{port}"), handle)
}

fn serve(stream: &mut TcpStream, last_pub: &mut String, polls: &mut usize, flow: &Flow) {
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
	let mut body = vec![0u8; get(&headers, "content-length").parse::<usize>().unwrap_or(0)];
	if !body.is_empty() {
		stream.read_exact(&mut body).unwrap();
	}
	let mut request = lines[0].split_whitespace();
	let (method, path) = (request.next().unwrap_or(""), request.next().unwrap_or(""));
	let body = String::from_utf8_lossy(&body).into_owned();
	let (status, answer) = route(method, path, &headers, &body, last_pub, polls, flow);
	let text = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
		Content-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
	let _ = stream.write_all(text.as_bytes());
	let _ = stream.flush();
}

fn get(headers: &[(String, String)], name: &str) -> String {
	headers.iter().filter_map(|(k, v)| (k == name).then_some(v.clone())).next().unwrap_or_default()
}

fn signature_ok(method: &str, route: &str, body: &str, headers: &[(String, String)], pubkey: &str) -> bool {
	let ts = get(headers, "x-liaison-ts").parse::<i64>().unwrap_or(0);
	let nonce = get(headers, "x-liaison-nonce");
	if ts == 0 || (now() - ts).abs() > 60 || nonce.len() < 32
		|| !nonce.bytes().all(|b| b.is_ascii_hexdigit()) || pubkey.is_empty() {
		return false;
	}
	verify(&get(headers, "x-liaison-sig"), signing_string(method, route, body, ts, &nonce).as_bytes(), pubkey)
}

fn json_str(body: &str, key: &str) -> String {
	serde_json::from_str::<Value>(body).ok().and_then(|v| v.get(key)
		.and_then(Value::as_str).map(str::to_string)).unwrap_or_default()
}

fn route(method: &str, path: &str, headers: &[(String, String)], body: &str,
	last_pub: &mut String, polls: &mut usize, flow: &Flow) -> (u16, String) {
	let deny = |status: u16, text: &str| (status, json!({"ok": false, "error": text}).to_string());
	let Some((_, rest)) = path.split_once("rest_route=") else {
		return deny(404, "No rest_route in the URL.");
	};
	let (route, query) = match rest.split_once('&') {
		Some((route, query)) => (route, query),
		None => (rest, ""),
	};
	let signed = matches!(route, "/korona/v1/liaison/lease/start" | "/korona/v1/liaison/lease/release"
		| "/korona/v1/liaison/me" | "/korona/v1/liaison/status");
	let known = match route {
		"/korona/v1/liaison/device/start" | "/korona/v1/liaison/token/login" => json_str(body, "pubkey"),
		_ => last_pub.clone(),
	};
	if !signature_ok(method, route, body, headers, &known) {
		return deny(401, "Bad signature.");
	}
	if signed && get(headers, "x-liaison-machine").is_empty() {
		return deny(403, "Unknown machine.");
	}
	match route {
		"/korona/v1/liaison/device/start" => {
			*last_pub = known;
			*polls = 0;
			let expires = if matches!(flow, Flow::Approve) { 60 } else { 3 };
			(200, json!({"ok": true, "device_code": "ab".repeat(32), "user_code": "ABCD-EFGH",
				"verify_url": VERIFY_URL, "interval": 1, "expires_in": expires}).to_string())
		}
		"/korona/v1/liaison/device/poll" => {
			*polls += 1;
			if matches!(flow, Flow::Approve) && *polls >= 3 {
				(200, json!({"status": "approved", "machine_id": 42}).to_string())
			} else {
				(200, json!({"status": "pending", "interval": 1}).to_string())
			}
		}
		"/korona/v1/liaison/token/login" => {
			if json_str(body, "token") == "bad-token" {
				return deny(401, "Unknown token.");
			}
			*last_pub = known;
			*polls += 1;
			let id = 42 + *polls as i64;
			(200, json!({"ok": true, "machine_id": id}).to_string())
		}
		"/korona/v1/liaison/lease/start" => {
			let want: Value = serde_json::from_str(body).unwrap();
			if !REGIONS.contains(&want["region"].as_str().unwrap_or("")) {
				return deny(400, "Unknown region.");
			}
			if want["mode"] == "paid" {
				return deny(403, "A paid lease needs a Private seat. Prime this region, then buy it.");
			}
			(200, json!({"ok": true, "action": "start", "lease": {"id": "7",
				"region": want["region"], "mode": want["mode"], "feeds": want["feeds"]}}).to_string())
		}
		"/korona/v1/liaison/lease/release" => (200, json!({"ok": true, "released": true}).to_string()),
		"/korona/v1/liaison/me" => (200, json!({"ok": true,
			"machine": {"id": "42", "label": "test box"},
			"leases": [{"id": "7", "region": "ams", "mode": "primed", "feeds": "both",
				"started_at": "1765000000", "moved_from_machine": null}]}).to_string()),
		"/korona/v1/liaison/status" => {
			if !query.contains("region=ams") {
				return deny(400, "Unknown region.");
			}
			(200, json!({"ok": true, "verdict": "green", "key_period": 3,
				"period_ends": now() + 120, "next_key_open": false, "gate_open": true,
				"chain_break": false, "windows": 12}).to_string())
		}
		_ => deny(404, "Unknown route."),
	}
}

fn run(dir: &Path, site: &str, args: &[&str]) -> Output {
	let mut cmd = Command::new(BIN);
	cmd.args(["--site", site, "--state-dir", dir.to_str().unwrap()]);
	cmd.args(args);
	cmd.output().unwrap()
}

fn text(out: &Output) -> String {
	format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn code(out: &Output) -> i32 {
	out.status.code().unwrap()
}

#[test]
fn login_device_code_flow_stores_the_machine_and_the_key_rights() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("login");
	let got = run(&dir, &site, &["login"]);
	assert!(got.status.success(), "{}", text(&got));
	assert_eq!(String::from_utf8_lossy(&got.stdout),
		format!("To log in, open {VERIFY_URL} on any device and enter the code: ABCD-EFGH\n\
			Logged in. Machine 42.\n"));
	let key = dir.join("machine.json");
	assert_eq!(fs::metadata(&dir).unwrap().permissions_mode(), 0o700);
	assert_eq!(fs::metadata(&key).unwrap().permissions_mode(), 0o600);
	let state: Value = serde_json::from_str(&fs::read_to_string(&key).unwrap()).unwrap();
	assert_eq!(state["machine_id"], 42);
	assert_eq!(state["site"], site);
	assert_eq!(state["v"], 1);
}

#[test]
fn a_second_login_refuses_without_force() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("login-twice");
	assert!(run(&dir, &site, &["login"]).status.success());
	let again = run(&dir, &site, &["login"]);
	assert_eq!(code(&again), 2);
	assert!(text(&again).contains("Already logged in as machine 42. Use --force"), "{}", text(&again));
	let forced = run(&dir, &site, &["login", "--force"]);
	assert!(forced.status.success(), "{}", text(&forced));
}

#[test]
fn prime_is_signed_and_a_refused_lease_exits_1() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("lease");
	assert!(run(&dir, &site, &["login"]).status.success());
	let primed = run(&dir, &site, &["prime", "ams"]);
	assert_eq!(String::from_utf8_lossy(&primed.stdout), "Primed ams. Lease start, id 7.\n");
	let paid = run(&dir, &site, &["start", "ams"]);
	assert_eq!(code(&paid), 1);
	assert!(text(&paid).contains("A paid lease needs a Private seat."), "{}", text(&paid));
	let bad = run(&dir, &site, &["prime", "xx"]);
	assert_eq!(code(&bad), 1);
	assert!(text(&bad).contains("Unknown region."), "{}", text(&bad));
}

#[test]
fn status_prints_the_verdict_and_release_covers_both_modes() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("status");
	assert!(run(&dir, &site, &["login"]).status.success());
	let got = run(&dir, &site, &["status"]);
	assert_eq!(String::from_utf8_lossy(&got.stdout),
		"Machine 42.\nams primed: green, gate open, 12 windows.\n");
	let other = run(&dir, &site, &["status", "ny"]);
	assert_eq!(String::from_utf8_lossy(&other.stdout), "Machine 42.\nNo leases.\n");
	let released = run(&dir, &site, &["release", "ams"]);
	assert_eq!(String::from_utf8_lossy(&released.stdout),
		"Released ams primed: yes.\nReleased ams paid: yes.\n");
}

#[test]
fn token_login_stores_the_machine_id() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("token");
	let file = dir.join("token.txt");
	fs::write(&file, "t0ken-value\n").unwrap();
	let got = run(&dir, &site, &["login", "--token-file", file.to_str().unwrap()]);
	assert!(got.status.success(), "{}", text(&got));
	assert_eq!(String::from_utf8_lossy(&got.stdout), "Logged in. Machine 43.\n");
	let empty = dir.join("empty.txt");
	fs::write(&empty, "").unwrap();
	let got = run(&dir, &site, &["login", "--token-file", empty.to_str().unwrap(), "--force"]);
	assert_eq!(code(&got), 2);
	assert!(text(&got).contains("The token file is empty."), "{}", text(&got));
}

#[test]
fn whoami_reports_the_local_identity() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("whoami");
	let fresh = run(&dir, &site, &["whoami"]);
	assert_eq!(code(&fresh), 2);
	assert!(text(&fresh).contains("No machine key"), "{}", text(&fresh));
	assert!(run(&dir, &site, &["login"]).status.success());
	let known = run(&dir, &site, &["whoami"]);
	assert_eq!(code(&known), 0);
	assert!(text(&known).contains("Machine 42."), "{}", text(&known));
}

#[test]
fn the_poll_loop_stops_at_expires_in() {
	let (site, _keep) = fake(Flow::NeverApproves);
	let dir = tmp("expire");
	let got = run(&dir, &site, &["login"]);
	assert_eq!(code(&got), 1);
	assert!(text(&got).contains("The code expired."), "{}", text(&got));
	let state = fs::read_to_string(dir.join("machine.json")).unwrap();
	assert!(state.contains("\"machine_id\":null"), "{state}");
}

#[test]
fn local_errors_exit_2_and_no_request_is_made() {
	let dir = tmp("usage");
	let got = run(&dir, "ftp://x.test", &["login"]);
	assert_eq!(code(&got), 2);
	assert!(text(&got).contains("must start with https://"), "{}", text(&got));
	let got = Command::new(BIN).args(["--state-dir", dir.to_str().unwrap()]).output().unwrap();
	assert_eq!(code(&got), 2);
	assert!(text(&got).contains("Usage: syndicate-liaison"), "{}", text(&got));
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("usage2");
	assert!(run(&dir, &site, &["login"]).status.success());
	let got = run(&dir, &site, &["release", "ams", "--mode", "bogus"]);
	assert_eq!(code(&got), 2);
	assert!(text(&got).contains("Unknown mode: bogus"), "{}", text(&got));
	let got = run(&dir, &site, &["prime"]);
	assert_eq!(code(&got), 2);
	assert!(text(&got).contains("Which region?"), "{}", text(&got));
}

#[test]
fn test_l2_login_force_rotates_key_clears_chains_and_preserves_state_on_failure() {
	let (site, _keep) = fake(Flow::Approve);
	let dir = tmp("login-force-l2");
	let tok = dir.join("token.txt");
	let bad_tok = dir.join("bad.txt");
	fs::write(&tok, "t0ken-value\n").unwrap();
	fs::write(&bad_tok, "bad-token\n").unwrap();

	let first = run(&dir, &site, &["login", "--token-file", tok.to_str().unwrap()]);
	assert!(first.status.success(), "{}", text(&first));
	let key_path = dir.join("machine.json");
	let orig_raw = fs::read_to_string(&key_path).unwrap();
	let orig: Value = serde_json::from_str(&orig_raw).unwrap();
	assert_eq!(orig["machine_id"], 43);

	let chain_ams = dir.join("report-ams.json");
	let chain_fra = dir.join("report-fra.json");
	fs::write(&chain_ams, "{\"v\":1,\"seq\":5}").unwrap();
	fs::write(&chain_fra, "{\"v\":1,\"seq\":3}").unwrap();

	// Refused token login must leave machine.json and report-*.json untouched.
	let refused_out = run(
		&dir,
		&site,
		&["login", "--token-file", bad_tok.to_str().unwrap(), "--force"],
	);
	assert_eq!(code(&refused_out), 1);
	assert_eq!(fs::read_to_string(&key_path).unwrap(), orig_raw);
	assert_eq!(fs::read_to_string(&chain_ams).unwrap(), "{\"v\":1,\"seq\":5}");
	assert_eq!(fs::read_to_string(&chain_fra).unwrap(), "{\"v\":1,\"seq\":3}");

	// Expired device-code login on another site? Same site with NeverApproves:
	// test local failure (missing token file) also leaves everything untouched.
	let missing = dir.join("missing.txt");
	let local_fail = run(
		&dir,
		&site,
		&["login", "--token-file", missing.to_str().unwrap(), "--force"],
	);
	assert_eq!(code(&local_fail), 2);
	assert_eq!(fs::read_to_string(&key_path).unwrap(), orig_raw);
	assert!(chain_ams.exists() && chain_fra.exists());

	// Successful login --force rotates keypair, stores new machine_id, removes chains.
	let forced = run(
		&dir,
		&site,
		&["login", "--token-file", tok.to_str().unwrap(), "--force"],
	);
	assert!(forced.status.success(), "{}", text(&forced));
	let next: Value =
		serde_json::from_str(&fs::read_to_string(&key_path).unwrap()).unwrap();
	assert_eq!(next["machine_id"], 44);
	assert_ne!(next["pubkey"], orig["pubkey"]);
	assert_ne!(next["seed"], orig["seed"]);
	assert!(!chain_ams.exists(), "report-ams.json was not removed");
	assert!(!chain_fra.exists(), "report-fra.json was not removed");
	assert!(run(&dir, &site, &["status"]).status.success());
}

#[test]
fn test_l4_chunk_size_overflow_cannot_wrap_or_panic() {
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let port = listener.local_addr().unwrap().port();
	let srv = thread::spawn(move || {
		let payloads = [
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
			 ffffffffffffffff\r\nabcd\r\n0\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
			 ffffffffffffffec\r\nabcd\r\n0\r\n\r\n",
		];
		for raw in payloads {
			if let Ok((mut s, _)) = listener.accept() {
				let mut buf = [0u8; 512];
				let _ = s.read(&mut buf);
				let _ = s.write_all(raw.as_bytes());
				let _ = s.flush();
			}
		}
	});
	let target =
		korona_liaison::http::parse_site(&format!("http://127.0.0.1:{port}"))
			.unwrap();
	let r1 = korona_liaison::http::call(&target, "GET", "/", "", &[]);
	let r2 = korona_liaison::http::call(&target, "GET", "/", "", &[]);
	let _ = srv.join();
	assert!(r1.is_err(), "usize::MAX chunk size must error");
	assert!(r2.is_err(), "near-usize::MAX chunk size must error");
}

trait Mode {
	fn permissions_mode(&self) -> u32;
}

impl Mode for fs::Metadata {
	fn permissions_mode(&self) -> u32 {
		use std::os::unix::fs::PermissionsExt;
		self.permissions().mode() & 0o777
	}
}
