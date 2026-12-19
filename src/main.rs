// syndicate-liaison: the customer-side command line (korona-syndicate 2a, 2b).
// login, prime, start, release, status, whoami, run. Exit 0 ok, 1 refused by the
// site, 2 usage or local error.

use korona_liaison::client::{self, ApiError, Client};
use korona_liaison::daemon::{self, Config};
use korona_liaison::http;
use korona_liaison::sign::Machine;
use korona_liaison::state::{self, MachineState};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::exit;
use std::thread::sleep;
use std::time::Duration;

const DEFAULT_SITE: &str = "https://www.koronasyndicate.com";
const DEFAULT_DIR: &str = "/var/lib/syndicate-liaison";
const DEFAULT_CONFIG: &str = "/etc/syndicate-liaison/liaison.toml";
const MODES: [&str; 2] = ["primed", "paid"];

struct Args {
	cmd: String,
	region: Option<String>,
	site: String,
	dir: PathBuf,
	token_file: Option<PathBuf>,
	label: String,
	feeds: String,
	mode: Option<String>,
	force: bool,
	regions: Vec<String>,
	config: Option<PathBuf>,
	leader_out: Option<String>,
	complete_out: Option<String>,
	keepalive_secs: Option<u64>,
	ack_timeout_secs: Option<u64>,
	status_file: Option<PathBuf>,
	allow_loopback_sender: bool,
	egress: bool,
	egress_mode: String,
}

fn main() {
	exit(run());
}

fn run() -> i32 {
	let args = match parse() {
		Ok(args) => args,
		Err(err) => {
			if !err.is_empty() {
				eprintln!("{err}");
			}
			return 2;
		}
	};
	match args.cmd.as_str() {
		"login" => login(&args),
		"prime" => lease(&args, "primed"),
		"start" => lease(&args, "paid"),
		"release" => release(&args),
		"status" => status(&args),
		"whoami" => whoami(&args),
		"run" => run_cmd(&args),
		"help" => {
			usage();
			0
		}
		other => {
			eprintln!("Unknown command: {other}");
			usage();
			2
		}
	}
}

fn usage() {
	println!("Usage: syndicate-liaison login [--token-file PATH] \
		[--label NAME]");
	println!("       syndicate-liaison prime <ams|fra|ny>");
	println!("       syndicate-liaison start <region> \
		[--feeds leader|complete|both]");
	println!("       syndicate-liaison release <region> [--mode primed|paid]");
	println!("       syndicate-liaison status [region]");
	println!("       syndicate-liaison whoami");
	println!("       syndicate-liaison run [--region R] [--config PATH]");
	println!("Options: --site URL (default {DEFAULT_SITE}), --state-dir PATH \
		(default {DEFAULT_DIR}), --force");
	println!("run: --config PATH (default {DEFAULT_CONFIG}), --leader-out \"ip:port\", \
		--complete-out \"ip:port\"");
	println!("run: --status-file PATH (default {DEFAULT_DIR}/status.json)");
	println!("run: --egress attaches the egress counters to every real interface,");
	println!("       --egress-mode auto|tcx|clsact (default auto), needs CAP_BPF and");
	println!("       CAP_NET_ADMIN.");
}

// The daemon. The output sockets come from the config file and the flags; a flag wins for
// every region this run covers.
fn run_cmd(args: &Args) -> i32 {
	let mut outputs = match &args.config {
		Some(path) => match daemon::read_config(path) {
			Ok(outputs) => outputs,
			Err(e) => return err(e),
		},
		None if default_config_exists() => match daemon::read_config(DEFAULT_CONFIG.as_ref()) {
			Ok(outputs) => outputs,
			Err(e) => return err(e),
		},
		None => HashMap::new(),
	};
	let mut names: Vec<String> = args.regions.clone();
	if let Some(region) = &args.region {
		names.push(region.clone());
	}
	names.push(String::new());
	for name in &names {
		let slot = outputs.entry(name.clone()).or_default();
		for pair in [(&args.leader_out, &mut slot.leader),
			(&args.complete_out, &mut slot.complete)] {
			let (text, slot) = pair;
			let Some(text) = text else { continue; };
			match text.parse::<SocketAddr>() {
				Ok(addr) => *slot = Some(addr),
				Err(_) => return err(format!("{text} is not an ip:port.")),
			}
		}
	}
	let mut cfg = Config::new(&args.site, &args.dir);
	cfg.regions = names[..names.len() - 1].to_vec();
	cfg.outputs = outputs;
	cfg.allow_loopback_sender = args.allow_loopback_sender;
	cfg.egress = args.egress;
	cfg.egress_mode = match korona_liaison::egress::Mode::parse(&args.egress_mode) {
		Ok(mode) => mode,
		Err(why) => return err(why),
	};
	if let Some(secs) = args.keepalive_secs {
		cfg.keepalive = Duration::from_secs(secs.max(1));
	}
	if let Some(secs) = args.ack_timeout_secs {
		cfg.ack_stop = Duration::from_secs(secs.max(1));
	}
	if let Some(path) = &args.status_file {
		cfg.status_file = path.clone();
	}
	match daemon::run(&cfg) {
		Ok(()) => 0,
		Err(e) => err(e),
	}
}

fn default_config_exists() -> bool {
	fs::metadata(DEFAULT_CONFIG).is_ok()
}

fn value(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
	it.next().ok_or_else(|| format!("{flag} needs a value"))
}

// $wpdb returns every id as a string: read a number or a parseable string.
fn id_of(row: &Value) -> Option<i64> {
	match row.get("id") {
		Some(Value::Number(n)) => n.as_i64(),
		Some(Value::String(s)) => s.parse().ok(),
		_ => None,
	}
}

fn secs(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<u64, String> {
	value(it, flag)?
		.parse::<u64>()
		.map_err(|_| format!("{flag} needs a number of seconds."))
}

fn parse() -> Result<Args, String> {
	let mut a = Args { cmd: String::new(), region: None, site: DEFAULT_SITE.into(),
		dir: DEFAULT_DIR.into(), token_file: None, label: String::new(),
		feeds: "both".into(), mode: None, force: false, regions: Vec::new(),
		config: None, leader_out: None, complete_out: None, keepalive_secs: None,
		ack_timeout_secs: None, status_file: None, allow_loopback_sender: false,
		egress: false, egress_mode: String::new() };
	let mut it = std::env::args().skip(1);
	while let Some(arg) = it.next() {
		match arg.as_str() {
			"--site" => a.site = value(&mut it, "--site")?,
			"--state-dir" => a.dir = value(&mut it, "--state-dir")?.into(),
			"--token-file" => a.token_file = Some(value(&mut it, "--token-file")?.into()),
			"--label" => a.label = value(&mut it, "--label")?,
			"--feeds" => a.feeds = value(&mut it, "--feeds")?,
			"--mode" => a.mode = Some(value(&mut it, "--mode")?),
			"--region" => a.regions.push(value(&mut it, "--region")?),
			"--config" => a.config = Some(value(&mut it, "--config")?.into()),
			"--leader-out" => a.leader_out = Some(value(&mut it, "--leader-out")?),
			"--complete-out" => a.complete_out = Some(value(&mut it, "--complete-out")?),
			"--keepalive-secs" => a.keepalive_secs = Some(secs(&mut it, "--keepalive-secs")?),
			"--ack-timeout-secs" => a.ack_timeout_secs = Some(secs(&mut it, "--ack-timeout-secs")?),
			"--status-file" => a.status_file = Some(value(&mut it, "--status-file")?.into()),
			"--allow-loopback-sender" => a.allow_loopback_sender = true,
			"--egress" => a.egress = true,
			"--egress-mode" => a.egress_mode = value(&mut it, "--egress-mode")?,
			"--force" => a.force = true,
			"--help" | "-h" => a.cmd = "help".into(),
			_ if a.cmd.is_empty() => a.cmd = arg,
			_ if a.region.is_none() => a.region = Some(arg),
			_ => return Err(format!("Unexpected argument: {arg}")),
		}
	}
	if a.cmd.is_empty() {
		usage();
		return Err(String::new());
	}
	Ok(a)
}

fn err(text: impl AsRef<str>) -> i32 {
	eprintln!("{}", text.as_ref());
	2
}

fn refused(error: ApiError) -> i32 {
	eprintln!("{}", error.message);
	if error.status >= 400 {
		1
	} else {
		2
	}
}

fn other_site(site: &str) -> String {
	format!("This state dir is logged in to {site}. Use a different --state-dir.")
}

fn logged_in(args: &Args) -> Result<Client, String> {
	let Some(state) = state::load(&args.dir)? else {
		return Err("Not logged in. Run: syndicate-liaison login".into());
	};
	if state.site != args.site {
		return Err(other_site(&state.site));
	}
	let Some(id) = state.machine_id else {
		return Err("Not logged in. Run: syndicate-liaison login".into());
	};
	Ok(Client::new(http::parse_site(&args.site)?, machine(&state)?, Some(id)))
}

fn machine(state: &MachineState) -> Result<Machine, String> {
	let raw = base64_decode(&state.seed).ok_or("The machine key file is damaged.".to_string())?;
	let Ok(seed) = <[u8; 32]>::try_from(raw) else {
		return Err("The machine key file is damaged.".into());
	};
	Ok(Machine::from_seed(&seed))
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
	use base64::Engine;
	base64::engine::general_purpose::STANDARD.decode(text.trim()).ok()
}


fn login(args: &Args) -> i32 {
	let site = match http::parse_site(&args.site) {
		Ok(site) => site,
		Err(e) => return err(e),
	};
	let token = match &args.token_file {
		Some(path) => {
			let raw = match fs::read_to_string(path) {
				Ok(raw) => raw.trim().to_string(),
				Err(e) => return err(format!("{}: {e}", path.display())),
			};
			if raw.is_empty() {
				return err("The token file is empty.");
			}
			Some(raw)
		}
		None => None,
	};
	let stored = match state::load(&args.dir) {
		Ok(stored) => stored,
		Err(e) => return err(e),
	};
	if let Some(state) = &stored {
		if state.site != args.site {
			return err(other_site(&state.site));
		}
		if let Some(id) = state.machine_id {
			if !args.force {
				return err(format!(
					"Already logged in as machine {id}. \
					 Use --force to log in again."
				));
			}
		}
	}
	let (state, key, clear_chains) = match &stored {
		Some(_) if args.force => {
			let key = match Machine::generate() {
				Ok(key) => key,
				Err(e) => return err(e),
			};
			let fresh = MachineState {
				site: args.site.clone(),
				seed: key.seed_b64(),
				pubkey: key.pubkey_b64(),
				machine_id: None,
			};
			(fresh, key, true)
		}
		Some(state) => match machine(state) {
			Ok(key) => (state.clone(), key, false),
			Err(e) => return err(e),
		},
		None => {
			let key = match Machine::generate() {
				Ok(key) => key,
				Err(e) => return err(e),
			};
			let fresh = MachineState {
				site: args.site.clone(),
				seed: key.seed_b64(),
				pubkey: key.pubkey_b64(),
				machine_id: None,
			};
			if let Err(e) = state::save(&args.dir, &fresh) {
				return err(e);
			}
			(fresh, key, args.force)
		}
	};
	let client = Client::new(site, key, state.machine_id);
	if let Some(token) = &token {
		let info = client::machine_info(&args.label);
		return match client.token_login(token, &info) {
			Ok(answer) => finish_login(args, &state, &answer, clear_chains),
			Err(e) => refused(e),
		};
	}
	let start = match client.device_start(&client::machine_info(&args.label)) {
		Ok(start) => start,
		Err(e) => return refused(e),
	};
	let text = |key: &str| {
		start
			.get(key)
			.and_then(Value::as_str)
			.unwrap_or_default()
			.to_string()
	};
	let (code, user, url) =
		(text("device_code"), text("user_code"), text("verify_url"));
	if code.is_empty() || user.is_empty() || url.is_empty() {
		return err("The site did not return a device code.");
	}
	let raw_int = start.get("interval").and_then(Value::as_i64).unwrap_or(5);
	let interval = raw_int.max(1) as u64;
	let expires = start.get("expires_in").and_then(Value::as_i64).unwrap_or(900);
	println!("To log in, open {url} on any device and enter the code: {user}");
	let deadline = client::now() + expires;
	loop {
		sleep(Duration::from_secs(interval));
		if client::now() >= deadline {
			return err_status("The code expired. Run login again.", 1);
		}
		let poll = match client.device_poll(&code) {
			Ok(poll) => poll,
			Err(e) => return refused(e),
		};
		match poll.get("status").and_then(Value::as_str) {
			Some("pending") => {}
			Some("approved") => {
				return finish_login(args, &state, &poll, clear_chains);
			}
			Some("denied") => {
				return err_status("The login was denied on the site.", 1);
			}
			_ => return err_status("The code expired. Run login again.", 1),
		}
	}
}

fn err_status(text: &str, code: i32) -> i32 {
	eprintln!("{text}");
	code
}

fn finish_login(
	args: &Args,
	state: &MachineState,
	answer: &Value,
	clear_chains: bool,
) -> i32 {
	let Some(id) = answer.get("machine_id").and_then(Value::as_i64) else {
		return err("The site did not return a machine id.");
	};
	let done = MachineState { machine_id: Some(id), ..state.clone() };
	if let Err(e) = state::save(&args.dir, &done) {
		return err(e);
	}
	if clear_chains {
		let entries = match fs::read_dir(&args.dir) {
			Ok(entries) => entries,
			Err(e) => return err(format!("{}: {e}", args.dir.display())),
		};
		for entry in entries.flatten() {
			let name = entry.file_name();
			let Some(s) = name.to_str() else { continue };
			if s.starts_with("report-")
				&& (s.ends_with(".json") || s.ends_with(".json.tmp"))
			{
				let p = entry.path();
				if let Err(e) = fs::remove_file(&p) {
					return err(format!("{}: {e}", p.display()));
				}
			}
		}
	}
	println!("Logged in. Machine {id}.");
	if clear_chains {
		println!("If Liaison is running, restart it: sudo systemctl restart syndicate-liaison");
	}
	0
}

fn lease(args: &Args, mode: &str) -> i32 {
	let client = match logged_in(args) {
		Ok(client) => client,
		Err(e) => return err(e),
	};
	let Some(region) = args.region.as_ref() else {
		return err("Which region? ams, fra or ny.");
	};
	let feeds = if mode == "primed" { "both" } else { args.feeds.as_str() };
	match client.lease_start(region, mode, feeds) {
		Ok(answer) => {
			let action = answer.get("action").and_then(Value::as_str).unwrap_or("started");
			// $wpdb rows: the site returns the lease id as a string.
			let id = answer.get("lease").and_then(id_of).unwrap_or_default();
			if mode == "primed" {
				println!("Primed {region}. Lease {action}, id {id}.");
			} else {
				println!("Started {region} as paid ({feeds}). \
					Lease {action}, id {id}.");
			}
			0
		}
		Err(e) => refused(e),
	}
}

fn release(args: &Args) -> i32 {
	let client = match logged_in(args) {
		Ok(client) => client,
		Err(e) => return err(e),
	};
	let Some(region) = args.region.as_ref() else {
		return err("Which region? ams, fra or ny.");
	};
	let modes: Vec<&str> = match &args.mode {
		Some(mode) if MODES.contains(&mode.as_str()) => vec![mode.as_str()],
		Some(mode) => return err(format!("Unknown mode: {mode}. primed or paid.")),
		None => MODES.to_vec(),
	};
	let mut code = 0;
	for mode in modes {
		match client.lease_release(region, mode) {
			Ok(answer) => {
				let got = answer.get("released").and_then(Value::as_bool).unwrap_or(false);
				println!("Released {region} {mode}: {}.", if got { "yes" } else { "no" });
			}
			Err(e) => code = refused(e),
		}
	}
	code
}

fn status(args: &Args) -> i32 {
	let client = match logged_in(args) {
		Ok(client) => client,
		Err(e) => return err(e),
	};
	let me = match client.me() {
		Ok(me) => me,
		Err(e) => return refused(e),
	};
	let machine = me.get("machine").unwrap_or(&Value::Null);
	let id = id_of(machine).unwrap_or_default();
	println!("Machine {id}.");
	let want = args.region.clone();
	let leases = me.get("leases").and_then(Value::as_array);
	let all = leases.iter().flat_map(|a| a.iter());
	let leases: Vec<&Value> = all.filter(|l| want.as_ref().is_none_or(|region|
		l.get("region").and_then(Value::as_str) == Some(region.as_str()))).collect();
	if leases.is_empty() {
		println!("No leases.");
		return 0;
	}
	for lease in leases {
		let region = lease.get("region").and_then(Value::as_str).unwrap_or_default();
		let mode = lease.get("mode").and_then(Value::as_str).unwrap_or_default();
		match client.status(region, mode) {
			Ok(answer) => {
				let verdict = answer.get("verdict").and_then(Value::as_str).unwrap_or("unknown");
				let gate = answer.get("gate_open").and_then(Value::as_bool).unwrap_or(false);
				let windows = answer.get("windows").and_then(Value::as_i64).unwrap_or_default();
				println!("{region} {mode}: {verdict}, gate {}, {windows} windows.",
					if gate { "open" } else { "closed" });
			}
			Err(e) => return refused(e),
		}
	}
	0
}

fn whoami(args: &Args) -> i32 {
	let stored = match state::load(&args.dir) {
		Ok(stored) => stored,
		Err(e) => return err(e),
	};
	match stored {
		Some(state) if state.machine_id.is_some() => {
			println!("Machine {}. Site {}.", state.machine_id.unwrap(), state.site);
			0
		}
		Some(_) => err("Machine key ready, not logged in yet."),
		None => err(format!("No machine key in {}. \
			Run: syndicate-liaison login", args.dir.display())),
	}
}
