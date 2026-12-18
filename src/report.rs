// The signed, hash-chained report log (korona-syndicate stage 4b): one entry per closed
// window, each entry the sha256 of its canonical JSON, each entry linked to the previous by
// its hash. Paid leases upload every entry at once; a primed lease uploads a batch hourly and
// a red entry at once (MASTER-LIAISON.md 4.5, R5, R6, R11). The site's side of the same chain
// is site/korona-liaison/lib.php (korona_liaison_canonical, korona_liaison_chain_ok).
//
// A broken chain is surfaced in status.json and the upload stops: the daemon never resets the
// chain on its own, because a reset is what a tamper would look like from here.

use crate::client::{ApiError, Client, now};
use crate::egress::{Source, Window};
use crate::env;
use crate::floor::Run;
use crate::sign::sha256_hex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

// R6: a primed lease's batch age. The site calls a primed report overdue at 3900 s
// (lib.php KORONA_LIAISON_OVERDUE), so the batch goes out at an hour.
pub const UPLOAD_EVERY: Duration = Duration::from_secs(3600);
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_millis(500);

/// One report entry. The field names and the canonical form are the site's (lib.php
/// KORONA_LIAISON_ENTRY_NUMS and korona_liaison_canonical): keys sorted, no spaces, integers,
/// env a list of strings, prev a string, and "hash" never part of the hashed form.
#[derive(Clone)]
pub struct Entry {
	pub seq: u64,
	pub t: i64,
	pub window: i64,
	pub host_p20_bps: u64,
	pub host_p50_bps: u64,
	pub top_dst_p20_bps: u64,
	pub shredsize_p20_pps: u64,
	pub shred_match: u64,
	pub env: Vec<String>,
	pub prev: String,
	pub hash: String,
}

impl Entry {
	pub fn canonical(&self) -> String {
		let env = self.env.iter().map(|flag| json!(flag).to_string()).collect::<Vec<_>>().join(",");
		format!("{{\"env\":[{env}],\"host_p20_bps\":{},\"host_p50_bps\":{},\"prev\":\"{}\",\
			\"seq\":{},\"shred_match\":{},\"shredsize_p20_pps\":{},\"t\":{},\
			\"top_dst_p20_bps\":{},\"window\":{}}}",
			self.host_p20_bps, self.host_p50_bps, self.prev, self.seq, self.shred_match,
			self.shredsize_p20_pps, self.t, self.top_dst_p20_bps, self.window)
	}

	pub fn hash_of(&self) -> String {
		sha256_hex(self.canonical().as_bytes())
	}

	// The body the site's intake reads
	// (site/korona-liaison.php korona_liaison_intake).
	pub fn value(&self) -> Value {
		json!({"seq": self.seq, "t": self.t, "window": self.window,
			"host_p20_bps": self.host_p20_bps, "host_p50_bps": self.host_p50_bps,
			"top_dst_p20_bps": self.top_dst_p20_bps, "shredsize_p20_pps": self.shredsize_p20_pps,
			"shred_match": self.shred_match, "env": self.env, "prev": self.prev,
			"hash": self.hash})
	}

	pub fn load(value: &Value) -> Option<Entry> {
		let text = |key: &str| value.get(key).and_then(Value::as_str)
			.unwrap_or_default().to_string();
		let num = |key: &str| value.get(key).and_then(Value::as_i64).unwrap_or_default();
		let env = value.get("env").and_then(Value::as_array).map(|rows| {
			rows.iter().map(|row| row.as_str().unwrap_or_default().to_string()).collect()
		}).unwrap_or_default();
		let entry = Entry { seq: num("seq") as u64, t: num("t"), window: num("window"),
			host_p20_bps: num("host_p20_bps") as u64, host_p50_bps: num("host_p50_bps") as u64,
			top_dst_p20_bps: num("top_dst_p20_bps") as u64,
			shredsize_p20_pps: num("shredsize_p20_pps") as u64,
			shred_match: num("shred_match") as u64, env, prev: text("prev"), hash: text("hash") };
		if entry.seq == 0 {
			return None;
		}
		if entry.hash != entry.hash_of() {
			// A stored entry that no longer hashes to itself is damage, not a chain link.
			return None;
		}
		Some(entry)
	}
}

/// The chain of one (machine, region): the next seq, the hash of the last entry built, and the
/// entries the site does not have yet. One file per region, 0600, written by rename.
pub struct Chain {
	region: String,
	seq: u64,
	prev: String,
	unsent: Vec<Entry>,
	red_last: bool,
	chain_break: bool,
	last_upload: Option<Value>,
}

impl Chain {
	pub fn load(dir: &Path, region: &str) -> Self {
		let mut chain = Chain { region: region.to_string(), seq: 0, prev: String::new(),
			unsent: Vec::new(), red_last: false, chain_break: false, last_upload: None };
		let Ok(text) = fs::read_to_string(chain.path(dir)) else { return chain };
		let Ok(value) = serde_json::from_str::<Value>(&text) else {
			chain.chain_break = true;
			chain.last_upload = Some(json!({"error": "the report file is damaged"}));
			return chain;
		};
		chain.seq = value.get("seq").and_then(Value::as_u64).unwrap_or_default();
		chain.prev = value.get("prev").and_then(Value::as_str).unwrap_or_default().to_string();
		chain.red_last = value.get("red_last").and_then(Value::as_bool).unwrap_or(false);
		chain.chain_break = value.get("chain_break").and_then(Value::as_bool).unwrap_or(false);
		chain.last_upload = value.get("last_upload").cloned();
		chain.unsent = value.get("unsent").and_then(Value::as_array).map(|rows| {
			rows.iter().filter_map(Entry::load).collect()
		}).unwrap_or_default();
		chain
	}

	fn path(&self, dir: &Path) -> PathBuf {
		dir.join(format!("report-{}.json", self.region))
	}

	pub fn save(&self, dir: &Path) {
		let value = json!({"v": 1, "seq": self.seq, "prev": self.prev, "red_last": self.red_last,
			"chain_break": self.chain_break, "last_upload": self.last_upload,
			"unsent": self.unsent.iter().map(Entry::value).collect::<Vec<_>>()});
		let path = self.path(dir);
		let tmp = path.with_extension("json.tmp");
		{
			let Ok(mut file) = fs::File::create(&tmp) else { return };
			#[cfg(unix)]
			{
				use std::os::unix::fs::PermissionsExt;
				file.set_permissions(fs::Permissions::from_mode(0o600)).ok();
			}
			file.write_all(value.to_string().as_bytes()).ok();
		}
		fs::rename(&tmp, &path).ok();
	}

	pub fn push(&mut self, win: &Window, flags: Vec<String>, red: bool) {
		self.seq += 1;
		let mut entry = Entry { seq: self.seq, t: win.t, window: win.start,
			host_p20_bps: win.host_p20_bps, host_p50_bps: win.host_p50_bps,
			top_dst_p20_bps: win.top_dst_p20_bps, shredsize_p20_pps: win.shredsize_p20_pps,
			shred_match: win.shred_match, env: flags, prev: self.prev.clone(),
			hash: String::new() };
		entry.hash = entry.hash_of();
		self.prev = entry.hash.clone();
		self.red_last = red;
		self.unsent.push(entry);
	}

	/// The newest entry the site does not have yet. A keys request may carry it (R6), and the
	/// report thread owns the queue, so a keys call that stored it is reconciled by the
	/// "already recorded" answer, never by a second writer here.
	pub fn newest_unsent(&self) -> Option<Value> {
		self.unsent.last().map(Entry::value)
	}

	// What a test and status.json read: how far the chain got, how much of it the site does
	// not have, and whether it is broken.
	pub fn seq(&self) -> u64 {
		self.seq
	}

	pub fn unsent(&self) -> usize {
		self.unsent.len()
	}

	pub fn broken(&self) -> bool {
		self.chain_break
	}

	pub fn row(&self) -> Value {
		json!({"region": self.region, "seq": self.seq, "chain_head": self.prev,
			"unsent": self.unsent.len(), "red_last": self.red_last,
			"chain_break": self.chain_break, "last_upload": self.last_upload})
	}
}

/// status.json "report": one row per region the daemon reports for.
#[derive(Clone, Default)]
pub struct Rows(pub Arc<Mutex<HashMap<String, Value>>>);

impl Rows {
	pub fn set(&self, region: &str, row: Value) {
		self.0.lock().unwrap().insert(region.to_string(), row);
	}

	pub fn value(&self) -> Vec<Value> {
		let mut rows: Vec<Value> = self.0.lock().unwrap().values().cloned().collect();
		rows.sort_by(|a, b| a["region"].as_str().unwrap_or_default()
			.cmp(b["region"].as_str().unwrap_or_default()));
		rows
	}
}

pub struct Spec {
	pub site: String,
	pub seed: String,
	pub id: i64,
	pub region: String,
	pub mode: String,
	pub dir: PathBuf,
	pub upload_every: Duration,
	// Set once the lane has sent its first KEEPALIVE: without one, a zero canary count means
	// nothing.
	pub keepalive_sent: Arc<AtomicBool>,
}

/// The report thread for one lease. The chain is shared with the keys loop so a keys request
/// can carry the newest unsent entry (R6).
pub fn spawn(spec: Spec, egress: Arc<dyn Source>, chain: Arc<Mutex<Chain>>, rows: Rows,
	stop: Arc<AtomicBool>) -> JoinHandle<()> {
	thread::spawn(move || report_loop(spec, egress, chain, rows, &stop))
}

fn report_loop(spec: Spec, egress: Arc<dyn Source>, chain: Arc<Mutex<Chain>>, rows: Rows,
	stop: &AtomicBool) {
	let target = match crate::http::parse_site(&spec.site) {
		Ok(target) => target,
		Err(err) => {
			rows.set(&spec.region, json!({"region": spec.region, "error": err}));
			return;
		}
	};
	let key = match crate::daemon::machine_from_seed(&spec.seed) {
		Ok(key) => key,
		Err(err) => {
			rows.set(&spec.region, json!({"region": spec.region, "error": err}));
			return;
		}
	};
	let client = Client::new(target, key, Some(spec.id));
	let mut run = Run::default();
	let mut backoff = RETRY_FIRST;
	while !stop.load(Ordering::Relaxed) {
		for win in egress.windows() {
			run.push(win.host_p20_bps);
			let red = run.red(win.shred_match, win.host_p20_bps);
			let flags = flags_of(egress.as_ref(), &win, &spec.keepalive_sent);
			let row = {
				let mut chain = chain.lock().unwrap();
				chain.push(&win, flags, red);
				chain.save(&spec.dir);
				chain.row()
			};
			rows.set(&spec.region, row);
		}
		let due = {
			let chain = chain.lock().unwrap();
			!chain.unsent.is_empty() && !chain.chain_break && (spec.mode == "paid"
				|| chain.red_last
				|| now() - chain.unsent[0].t >= spec.upload_every.as_secs() as i64)
		};
		if due {
			match upload(&client, &spec, &chain, &rows) {
				Ok(()) => backoff = RETRY_FIRST,
				Err(_) => {
					thread::sleep(backoff);
					backoff = (backoff * 2).min(RETRY_MAX);
				}
			}
		}
		thread::sleep(TICK);
	}
}

// Send every queued entry, oldest first (the chain order the site checks). The report thread
// is the only writer of the queue.
fn upload(client: &Client, spec: &Spec, chain: &Arc<Mutex<Chain>>,
	rows: &Rows) -> Result<(), ApiError> {
	let mut err = Option::<ApiError>::None;
	loop {
		let entry = { chain.lock().unwrap().unsent.first().cloned() };
		let Some(entry) = entry else { break };
		let outcome = client.report(&spec.region, &spec.mode, &entry.value());
		let mut chain = chain.lock().unwrap();
		match outcome {
			Ok(answer) => {
				chain.unsent.remove(0);
				chain.last_upload = Some(json!({"at": now(), "ok": true,
					"verdict": answer.get("verdict").cloned().unwrap_or(Value::Null)}));
			}
			Err(error) if error.message.to_lowercase().contains("already recorded") => {
				// A keys request stored this entry (R6): it is on the site, so it leaves the queue.
				chain.unsent.remove(0);
				chain.last_upload = Some(json!({"at": now(), "ok": true, "via": "keys"}));
			}
			Err(error) if error.status == 409 => {
				// The site says the chain is broken. Stop and surface it; never reset it here.
				chain.chain_break = true;
				chain.last_upload = Some(json!({"at": now(), "ok": false, "error": error.message}));
				err = Some(error);
			}
			Err(error) if error.status == 400 => {
				// The entry itself was refused: the site never stored it, so the next entry
				// would break the chain against the site's head. Same handling as a break.
				chain.chain_break = true;
				chain.last_upload = Some(json!({"at": now(), "ok": false, "error": error.message}));
				err = Some(error);
			}
			Err(error) => {
				// 403 (lease red) and every transport error: keep the queue, try again later.
				chain.last_upload = Some(json!({"at": now(), "ok": false, "error": error.message}));
				err = Some(error);
			}
		}
		chain.save(&spec.dir);
		rows.set(&spec.region, chain.row());
		if err.is_some() || chain.chain_break {
			break;
		}
	}
	err.map_or(Ok(()), Err)
}

fn flags_of(egress: &dyn Source, win: &Window, keepalive_sent: &AtomicBool) -> Vec<String> {
	let mut flags = env::flags();
	if egress.state() != "on" {
		flags.push("egress_off".into());
	}
	if keepalive_sent.load(Ordering::Relaxed) && win.canary == 0 {
		flags.push("canary_missing".into());
	}
	if win.dst_overflow {
		flags.push("dst_overflow".into());
	}
	flags
}

#[cfg(test)]
mod tests {
	use super::*;

	fn entry(seq: u64) -> Entry {
		let mut e = Entry { seq, t: 1_765_000_000 + seq as i64 * 300, window: 1_765_000_000,
			host_p20_bps: 1234, host_p50_bps: 5678, top_dst_p20_bps: 999,
			shredsize_p20_pps: 7, shred_match: 0, env: vec!["vm".into()],
			prev: String::new(), hash: String::new() };
		e.hash = e.hash_of();
		e
	}

	#[test]
	fn the_canonical_form_is_the_site_order_with_no_spaces() {
		let e = entry(3);
		assert_eq!(e.canonical(), concat!(
			r#"{"env":["vm"],"host_p20_bps":1234,"host_p50_bps":5678,"prev":"","#,
			r#""seq":3,"shred_match":0,"shredsize_p20_pps":7,"t":1765000900,"#,
			r#""top_dst_p20_bps":999,"window":1765000000}"#));
	}

	#[test]
	fn an_entry_survives_the_report_file_round_trip() {
		let dir = std::env::temp_dir().join("korona-report-round");
		fs::remove_dir_all(&dir).ok();
		fs::create_dir_all(&dir).unwrap();
		let mut chain = Chain::load(&dir, "ams");
		let win = Window { start: 100, close: 400, t: 1_765_000_000, seconds: 300,
			host_p20_bps: 1, host_p50_bps: 2, shredsize_p20_pps: 3, shred_match: 4,
			top_dst_p20_bps: 5, canary: 6, dsts: 7, dst_overflow: false };
		chain.push(&win, vec!["sriov".into()], true);
		chain.save(&dir);
		let again = Chain::load(&dir, "ams");
		assert_eq!(again.seq, 1);
		assert_eq!(again.prev, chain.prev);
		assert_eq!(again.unsent.len(), 1);
		assert_eq!(again.unsent[0].hash, chain.unsent[0].hash);
		assert!(again.red_last);
		fs::remove_dir_all(&dir).ok();
	}

	#[test]
	fn a_restart_continues_the_chain() {
		let dir = std::env::temp_dir().join("korona-report-chain");
		fs::remove_dir_all(&dir).ok();
		fs::create_dir_all(&dir).unwrap();
		let win = Window { start: 0, close: 0, t: 1_765_000_000, seconds: 300,
			host_p20_bps: 0, host_p50_bps: 0, shredsize_p20_pps: 0, shred_match: 0,
			top_dst_p20_bps: 0, canary: 0, dsts: 0, dst_overflow: false };
		let mut chain = Chain::load(&dir, "ny");
		chain.push(&win, vec![], false);
		let first = chain.prev.clone();
		chain.save(&dir);
		let mut again = Chain::load(&dir, "ny");
		again.push(&win, vec![], false);
		assert_eq!(again.seq, 2);
		assert_eq!(again.unsent[1].prev, first);
		assert_eq!(again.prev, again.unsent[1].hash);
		fs::remove_dir_all(&dir).ok();
	}

	#[test]
	fn a_damaged_report_file_is_a_break_not_a_reset() {
		let dir = std::env::temp_dir().join("korona-report-damaged");
		fs::remove_dir_all(&dir).ok();
		fs::create_dir_all(&dir).unwrap();
		fs::write(dir.join("report-ams.json"), b"{not json").unwrap();
		let chain = Chain::load(&dir, "ams");
		assert!(chain.chain_break);
		assert_eq!(chain.seq, 0);
		fs::remove_dir_all(&dir).ok();
	}
}
