// The machine state: the key pair and the machine id the site gave us.
// Dir 0700, key file 0600 (4.2: "in the TPM if present, else a 0600 file").

use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const KEY_FILE: &str = "machine.json";

#[derive(Clone)]
pub struct MachineState {
	pub site: String,
	pub seed: String,
	pub pubkey: String,
	pub machine_id: Option<i64>,
}

impl MachineState {
	fn json(&self) -> String {
		json!({"v": 1, "site": self.site, "seed": self.seed, "pubkey": self.pubkey,
			"machine_id": self.machine_id}).to_string()
	}
}

fn path(dir: &Path) -> PathBuf {
	dir.join(KEY_FILE)
}

fn io(what: &str, err: std::io::Error) -> String {
	format!("{what}: {err}")
}

pub fn load(dir: &Path) -> Result<Option<MachineState>, String> {
	let text = match fs::read_to_string(path(dir)) {
		Ok(text) => text,
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(err) => return Err(io(&dir.display().to_string(), err)),
	};
	let value: Value = serde_json::from_str(&text)
		.map_err(|_| format!("{} is not a valid machine file.", dir.display()))?;
	Ok(Some(MachineState {
		site: value["site"].as_str().unwrap_or_default().to_string(),
		seed: value["seed"].as_str().unwrap_or_default().to_string(),
		pubkey: value["pubkey"].as_str().unwrap_or_default().to_string(),
		machine_id: value.get("machine_id").and_then(Value::as_i64),
	}))
}

pub fn save(dir: &Path, state: &MachineState) -> Result<(), String> {
	fs::create_dir_all(dir).map_err(|e| io(&dir.display().to_string(), e))?;
	fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
		.map_err(|e| io(&dir.display().to_string(), e))?;
	let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
		.open(path(dir)).map_err(|e| io(&path(dir).display().to_string(), e))?;
	file.write_all(state.json().as_bytes()).map_err(|e| io(&path(dir).display().to_string(), e))?;
	file.flush().map_err(|e| io(&path(dir).display().to_string(), e))
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::os::unix::fs::PermissionsExt;

	fn dir(tag: &str) -> PathBuf {
		let exe = std::env::current_exe().unwrap();
		let root = exe.parent().unwrap().parent().unwrap().join("test-tmp").join(tag);
		let _ = fs::remove_dir_all(&root);
		fs::create_dir_all(&root).unwrap();
		root
	}

	#[test]
	fn key_file_is_0600_and_dir_is_0700() {
		let dir = dir("state");
		let state = MachineState { site: "https://x.test".into(), seed: "AA".into(),
			pubkey: "BB".into(), machine_id: Some(42) };
		save(&dir, &state).unwrap();
		assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
		assert_eq!(fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777, 0o600);
		let back = load(&dir).unwrap().unwrap();
		assert_eq!((back.site.as_str(), back.seed.as_str(), back.pubkey.as_str(), back.machine_id),
			("https://x.test", "AA", "BB", Some(42)));
	}

	#[test]
	fn a_missing_file_is_no_state_and_a_broken_one_is_an_error() {
		let dir = dir("state-missing");
		assert!(load(&dir).unwrap().is_none());
		fs::write(path(&dir), "not json").unwrap();
		assert!(load(&dir).is_err());
	}
}
