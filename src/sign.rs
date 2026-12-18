// The machine key and the string it signs. Both must match the server's own
// rules in site/korona-liaison/lib.php (korona_liaison_signing_string and
// korona_liaison_verify); tests/php_cross.rs proves it against PHP.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;

pub fn sha256_hex(bytes: &[u8]) -> String {
	let mut hash = Sha256::new();
	hash.update(bytes);
	hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
	(0..text.len() / 2).map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap()).collect()
}

// METHOD, route, sha256(body) hex, ts and nonce, one per line
// (lib.php:87 korona_liaison_signing_string). The route is the rest_route value.
pub fn signing_string(method: &str, route: &str, body: &str, ts: i64, nonce: &str) -> String {
	format!("{}\n{}\n{}\n{}\n{}", method.to_uppercase(), route,
		sha256_hex(body.as_bytes()), ts, nonce)
}

fn random<const N: usize>() -> Result<[u8; N], String> {
	let mut raw = [0u8; N];
	let mut file = File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?;
	file.read_exact(&mut raw).map_err(|e| format!("/dev/urandom: {e}"))?;
	Ok(raw)
}

// The request nonce: 16 or more random bytes as hex (lib.php:80 korona_liaison_nonce).
pub fn nonce() -> Result<String, String> {
	Ok(hex(&random::<16>()?))
}

#[derive(Clone)]
pub struct Machine {
	seed: [u8; 32],
	key: SigningKey,
}

impl Machine {
	pub fn generate() -> Result<Self, String> {
		Ok(Self::from_seed(&random::<32>()?))
	}

	pub fn from_seed(seed: &[u8; 32]) -> Self {
		Self { seed: *seed, key: SigningKey::from_bytes(seed) }
	}

	pub fn seed_b64(&self) -> String {
		STANDARD.encode(self.seed)
	}

	pub fn pubkey_bytes(&self) -> [u8; 32] {
		self.key.verifying_key().to_bytes()
	}

	pub fn pubkey_b64(&self) -> String {
		STANDARD.encode(self.pubkey_bytes())
	}

	pub fn sign_bytes(&self, msg: &[u8]) -> [u8; 64] {
		self.key.sign(msg).to_bytes()
	}

	pub fn sign_b64(&self, msg: &[u8]) -> String {
		STANDARD.encode(self.sign_bytes(msg))
	}
}

// The same check as korona_liaison_verify: a wrong length is a refusal, never a panic.
pub fn verify(sig_b64: &str, msg: &[u8], pubkey_b64: &str) -> bool {
	let (raw_sig, raw_key) = (STANDARD.decode(sig_b64.trim()), STANDARD.decode(pubkey_b64.trim()));
	let (Ok(sig), Ok(pubkey)) = (raw_sig, raw_key) else {
		return false;
	};
	let (Ok(sig), Ok(pubkey)) = (Signature::from_slice(&sig), <[u8; 32]>::try_from(pubkey)) else {
		return false;
	};
	VerifyingKey::from_bytes(&pubkey)
		.map(|vk| vk.verify_strict(msg, &sig).is_ok())
		.unwrap_or(false)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn signing_string_is_method_route_body_hash_ts_nonce() {
		let body = r#"{"region":"ams","mode":"primed","feeds":"both"}"#;
		// sha256 of the body, pinned from php hash('sha256', ...) on our build host 2026-12-16.
		let hash = "0cda5c7bd1f9d66a25cbbe9c0eadcbb0fabb535776ba8a1829a599d453018b47";
		assert_eq!(signing_string("post", "/korona/v1/liaison/lease/start", body,
			1_765_000_000, "00112233445566778899aabbccddeeff"),
			format!("POST\n/korona/v1/liaison/lease/start\n{hash}\n1765000000\n\
				00112233445566778899aabbccddeeff"));
	}

	#[test]
	fn verify_refuses_a_wrong_length_or_key() {
		let m = Machine::from_seed(&[7u8; 32]);
		let sig = m.sign_b64(b"x");
		assert!(verify(&sig, b"x", &m.pubkey_b64()));
		assert!(!verify(&sig[..60], b"x", &m.pubkey_b64()));
		assert!(!verify(&sig, b"y", &m.pubkey_b64()));
		assert!(!verify(&sig, b"x", "not base64 !"));
	}
}
