// The signed Liaison client. Every call goes to
// https://www.koronasyndicate.com/?rest_route=/korona/v1/liaison/<route> (R9:
// plain permalinks, a bare /wp-json path 301s), and the route in the signing
// string is that REST route (wp-mu/korona-liaison/lib.php:87).

use crate::http::{self, Reply, Target};
use crate::sign::{nonce, signing_string, Machine};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ROUTE_BASE: &str = "/korona/v1/liaison/";

pub fn now() -> i64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Debug)]
pub struct ApiError {
	pub status: u16,
	pub message: String,
}

impl ApiError {
	pub fn transport(message: String) -> Self {
		Self { status: 0, message }
	}
}

pub struct Client {
	site: Target,
	key: Machine,
	machine_id: Option<i64>,
}

impl Client {
	pub fn new(site: Target, key: Machine, machine_id: Option<i64>) -> Self {
		Self { site, key, machine_id }
	}

	pub fn pubkey_b64(&self) -> String {
		self.key.pubkey_b64()
	}

	fn call(&self, method: &str, route: &str, query: &str, body: &str) -> Result<Reply, ApiError> {
		let ts = now();
		let nonce = nonce().map_err(ApiError::transport)?;
		let sig = self.key.sign_b64(signing_string(method, route, body, ts, &nonce).as_bytes());
		let mut headers = vec![("x-liaison-ts".into(), ts.to_string()),
			("x-liaison-nonce".into(), nonce), ("x-liaison-sig".into(), sig)];
		if let Some(id) = self.machine_id {
			headers.push(("x-liaison-machine".into(), id.to_string()));
		}
		http::call(&self.site, method, &format!("/?rest_route={route}{query}"), body, &headers)
			.map_err(ApiError::transport)
	}

	fn json(&self, method: &str, route: &str, query: &str, body: &str) -> Result<Value, ApiError> {
		let reply = self.call(method, route, query, body)?;
		let value: Value = serde_json::from_str(&reply.body).map_err(|_| {
			ApiError::transport(format!("The site answered with no JSON ({}).", reply.status))
		})?;
		if reply.status >= 400 {
			let text = value.get("error").and_then(Value::as_str)
				.or_else(|| value.get("message").and_then(Value::as_str))
				.unwrap_or(&reply.body);
			return Err(ApiError { status: reply.status, message: text.to_string() });
		}
		Ok(value)
	}

	pub fn device_start(&self, info: &Value) -> Result<Value, ApiError> {
		let body = json!({"pubkey": self.pubkey_b64(), "info": info}).to_string();
		self.json("POST", &format!("{ROUTE_BASE}device/start"), "", &body)
	}

	pub fn device_poll(&self, device_code: &str) -> Result<Value, ApiError> {
		let body = json!({"device_code": device_code}).to_string();
		self.json("POST", &format!("{ROUTE_BASE}device/poll"), "", &body)
	}

	pub fn token_login(&self, token: &str, info: &Value) -> Result<Value, ApiError> {
		let body = json!({"token": token, "pubkey": self.pubkey_b64(), "info": info}).to_string();
		self.json("POST", &format!("{ROUTE_BASE}token/login"), "", &body)
	}

	pub fn lease_start(&self, region: &str, mode: &str, feeds: &str) -> Result<Value, ApiError> {
		let body = json!({"region": region, "mode": mode, "feeds": feeds}).to_string();
		self.json("POST", &format!("{ROUTE_BASE}lease/start"), "", &body)
	}

	pub fn lease_release(&self, region: &str, mode: &str) -> Result<Value, ApiError> {
		let body = json!({"region": region, "mode": mode}).to_string();
		self.json("POST", &format!("{ROUTE_BASE}lease/release"), "", &body)
	}

	pub fn me(&self) -> Result<Value, ApiError> {
		self.json("GET", &format!("{ROUTE_BASE}me"), "", "")
	}

	pub fn status(&self, region: &str, mode: &str) -> Result<Value, ApiError> {
		let query = format!("&region={region}&mode={mode}");
		self.json("GET", &format!("{ROUTE_BASE}status"), &query, "")
	}

    // POST liaison/keys {region, mode, report?}, signed (R6): the DATA keys for
    // the current key
    // period, base64, and the next period's in the last 60 s. Every key request
    // may carry the
	// latest signed check (R6), which the site takes in the same call.
	pub fn keys(&self, region: &str, mode: &str,
		report: Option<&Value>) -> Result<Value, ApiError> {
		let mut body = json!({"region": region, "mode": mode});
		if let Some(entry) = report {
			body["report"] = entry.clone();
		}
		self.json("POST", &format!("{ROUTE_BASE}keys"), "", &body.to_string())
	}

    // POST liaison/report {region, mode, entry}, signed (R5): one entry of the
    // hash chain.
	// The site answers the verdict it gave the window.
	pub fn report(&self, region: &str, mode: &str, entry: &Value) -> Result<Value, ApiError> {
		let body = json!({"region": region, "mode": mode, "entry": entry}).to_string();
		self.json("POST", &format!("{ROUTE_BASE}report"), "", &body)
	}
}

// The machine info sent at login (4.2): hostname, kernel release, whether a TPM
// resource node exists, and the binary version. Nothing else: no IPs, no process lists.
fn proc_text(path: &str) -> String {
	fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

pub fn machine_info(label: &str) -> Value {
	let mut info = json!({"hostname": proc_text("/proc/sys/kernel/hostname"),
		"kernel": proc_text("/proc/sys/kernel/osrelease"),
		"tpm": Path::new("/dev/tpmrm0").exists(), "version": env!("CARGO_PKG_VERSION")});
	if !label.is_empty() {
		info["label"] = json!(label);
	}
	info
}
