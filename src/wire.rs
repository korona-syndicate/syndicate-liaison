// Wire protocol v1 (MASTER-LIAISON.md 11). All integers little-endian, one UDP socket
// on each side: the Liaison's and the region sender's Private socket. The DATA key must
// equal korona_liaison_key in site/korona-liaison/lib.php:230; tests/php_key.rs proves
// it against PHP.

use crate::sign::Machine;
use ring::{aead, hkdf, hmac};
use std::net::IpAddr;

pub const HELLO_LEN: usize = 20;
pub const COOKIE_LEN: usize = 28;
pub const KEEPALIVE_LEN: usize = 108;
// The Ed25519 signature covers the first 44 bytes of a KEEPALIVE.
pub const KEEPALIVE_SIGNED: usize = 44;
pub const ACK_LEN: usize = 20;
pub const HEADER_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
// A Solana shred is at most 1232 bytes (korona-vortex src/net.rs:10), plus header and tag.
pub const MAX_PACKET: usize = 1232 + HEADER_LEN + TAG_LEN;
pub const LEADER: u8 = 0;
pub const COMPLETE: u8 = 1;
// The cookie bucket: unix_seconds / 30.
pub const BUCKET_SECONDS: u64 = 30;

fn put_u64(b: &mut [u8], at: usize, v: u64) {
	b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get_u32(b: &[u8], at: usize) -> Option<u32> {
	Some(u32::from_le_bytes(b[at..at + 4].try_into().ok()?))
}

fn get_u64(b: &[u8], at: usize) -> Option<u64> {
	Some(u64::from_le_bytes(b[at..at + 8].try_into().ok()?))
}

// HELLO Liaison -> sender: "KLH1" | lease_id u64 | machine_id u64.
pub fn hello(lease: u64, machine: u64) -> [u8; HELLO_LEN] {
	let mut b = [0u8; HELLO_LEN];
	b[..4].copy_from_slice(b"KLH1");
	put_u64(&mut b, 4, lease);
	put_u64(&mut b, 12, machine);
	b
}

// COOKIE sender -> Liaison: "KLC1" | cookie[16] | bucket u64.
pub struct Cookie {
	pub cookie: [u8; 16],
	pub bucket: u64,
}

pub fn parse_cookie(b: &[u8]) -> Option<Cookie> {
	if b.len() != COOKIE_LEN || b[..4] != *b"KLC1" {
		return None;
	}
	Some(Cookie { cookie: b[4..20].try_into().ok()?, bucket: get_u64(b, 20)? })
}

// KEEPALIVE Liaison -> sender every 5 s: "KLK1" | lease | ts | bucket | cookie[16] |
// sig[64], the signature over the first 44 bytes with the machine key from enrolment.
pub fn keepalive(key: &Machine, lease: u64, ts: u64, bucket: u64,
	cookie: &[u8; 16]) -> [u8; KEEPALIVE_LEN] {
	let mut b = [0u8; KEEPALIVE_LEN];
	b[..4].copy_from_slice(b"KLK1");
	put_u64(&mut b, 4, lease);
	put_u64(&mut b, 12, ts);
	put_u64(&mut b, 20, bucket);
	b[28..KEEPALIVE_SIGNED].copy_from_slice(cookie);
	let sig = key.sign_bytes(&b[..KEEPALIVE_SIGNED]);
	b[KEEPALIVE_SIGNED..].copy_from_slice(&sig);
	b
}

// ACK sender -> Liaison: "KLA1" | lease | ts (the ts we sent, echoed).
pub fn parse_ack(b: &[u8]) -> Option<(u64, u64)> {
	if b.len() != ACK_LEN || b[..4] != *b"KLA1" {
		return None;
	}
	Some((get_u64(b, 4)?, get_u64(b, 12)?))
}

// The DATA header: key_period u32 | feed u8 (0 leader, 1 complete) | boot_salt[3] | seq u64.
pub struct Header {
	pub period: u32,
	pub feed: u8,
	pub boot_salt: [u8; 3],
	pub seq: u64,
}

pub fn parse_header(b: &[u8]) -> Option<Header> {
	if b.len() < HEADER_LEN + TAG_LEN {
		return None;
	}
	Some(Header { period: get_u32(b, 0)?, feed: b[4],
		boot_salt: b[5..8].try_into().ok()?, seq: get_u64(b, 8)? })
}

// A DATA packet is whatever is not a control message: the control magics are 4 ASCII
// letters and a key_period is a small counter, so no DATA header can read as one.
pub fn is_control(b: &[u8]) -> bool {
	b.len() >= 4 && (b[..4] == *b"KLC1" || b[..4] == *b"KLA1"
		|| b[..4] == *b"KLH1" || b[..4] == *b"KLK1")
}

struct Len32;

impl hkdf::KeyType for Len32 {
	fn len(&self) -> usize {
		32
	}
}

// The protocol label keeps its first name: renaming it needs the sender
// (quasar/src/private.rs) and the site (site/korona-liaison/lib.php) in the
// same release. It is a wire contract, not the name of this program.
// The DATA key, exactly korona_liaison_key (lib.php:230): HKDF-SHA256 over the 64 hex
// characters of the master as ASCII text, empty salt, info
// "korona-liaison|<seat>|<feed>|<period>", 32 bytes. ring zero-pads an empty HMAC key to
// the block length, which is RFC 5869's empty-salt rule and what PHP's hash_hkdf does.
pub fn key_bytes(master: &str, seat: u64, feed: &str, period: u32) -> [u8; 32] {
	let info = format!("korona-liaison|{seat}|{feed}|{period}");
	let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(master.as_bytes());
	let mut out = [0u8; 32];
	prk.expand(&[info.as_bytes()], Len32).expect("32 is under the HKDF limit")
		.fill(&mut out).expect("the output is 32 bytes");
	out
}

pub fn key_of(bytes: &[u8; 32]) -> aead::LessSafeKey {
	aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, bytes)
		.expect("the key is 32 bytes"))
}

// The AES-GCM IV: feed | boot_salt | seq. The AAD is the 16-byte header.
fn iv_of(head: &Header) -> [u8; 12] {
	let mut iv = [0u8; 12];
	iv[0] = head.feed;
	iv[1..4].copy_from_slice(&head.boot_salt);
	iv[4..12].copy_from_slice(&head.seq.to_le_bytes());
	iv
}

// Decrypt one DATA packet in place: the buffer is header | ciphertext | tag. On success
// the plaintext sits at HEADER_LEN..HEADER_LEN+len and len is returned.
pub fn open(key: &aead::LessSafeKey, buf: &mut [u8]) -> Option<usize> {
	let head = parse_header(buf)?;
	let nonce = aead::Nonce::try_assume_unique_for_key(&iv_of(&head)).ok()?;
	let (header, body) = buf.split_at_mut(HEADER_LEN);
	key.open_in_place(nonce, aead::Aad::from(&header[..HEADER_LEN]), body)
		.ok().map(|plain| plain.len())
}

// Encrypt one DATA packet, the sender's side of the same rule (11). Used by the tests and
// by korona-quasar in stage 3. `out` is rebuilt as header | ciphertext | tag and its length
// is returned.
pub fn seal(key: &aead::LessSafeKey, head: &Header, shred: &[u8],
	out: &mut Vec<u8>) -> Option<usize> {
	out.clear();
	out.extend_from_slice(&head.period.to_le_bytes());
	out.push(head.feed);
	out.extend_from_slice(&head.boot_salt);
	out.extend_from_slice(&head.seq.to_le_bytes());
	let mut body = out.split_off(HEADER_LEN);
	body.extend_from_slice(shred);
	let nonce = aead::Nonce::try_assume_unique_for_key(&iv_of(head)).ok()?;
	key.seal_in_place_append_tag(nonce, aead::Aad::from(&out[..]), &mut body).ok()?;
	out.extend_from_slice(&body);
	Some(out.len())
}

// The sender's cookie rule (11): the first 16 bytes of HMAC-SHA256(cookie_secret,
// src_ip (16 bytes, IPv4 as ::ffff:a.b.c.d) | src_port u16 | bucket u64). The Liaison
// never computes one: it stores what the COOKIE message carries. The tests' fake sender
// and korona-quasar (stage 3) both use this.
pub fn bucket(now: u64) -> u64 {
	now / BUCKET_SECONDS
}

pub fn ip16(ip: &IpAddr) -> [u8; 16] {
	match ip {
		IpAddr::V4(v4) => {
			let mut b = [0u8; 16];
			b[10..12].copy_from_slice(&[0xff, 0xff]);
			b[12..16].copy_from_slice(&v4.octets());
			b
		}
		IpAddr::V6(v6) => v6.octets(),
	}
}

pub fn cookie_for(secret: &[u8; 32], ip: &IpAddr, port: u16, bucket: u64) -> [u8; 16] {
	let mut msg = [0u8; 26];
	msg[..16].copy_from_slice(&ip16(ip));
	msg[16..18].copy_from_slice(&port.to_le_bytes());
	msg[18..].copy_from_slice(&bucket.to_le_bytes());
	let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), &msg);
	tag.as_ref()[..16].try_into().unwrap()
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::sign::{unhex, Machine};

	// RFC 8032 TEST 1 seed, the same fixed key tests/php_cross.rs:10 uses.
	const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
	// A 64 hex character master, the shape korona_liaison_master() accepts.
	const MASTER: &str = "ab";

	fn machine() -> Machine {
		Machine::from_seed(unhex(SEED).as_slice().try_into().unwrap())
	}

	fn master() -> String {
		MASTER.repeat(32)
	}

	#[test]
	fn hello_is_magic_lease_and_machine() {
		let b = hello(7, 42);
		assert_eq!(b.len(), HELLO_LEN);
		assert_eq!(&b[..4], b"KLH1");
		assert_eq!(&b[4..12], &7u64.to_le_bytes());
		assert_eq!(&b[12..], &42u64.to_le_bytes());
	}

	#[test]
	fn cookie_and_ack_parse_byte_for_byte_and_reject_the_rest() {
		let mut b = [0u8; COOKIE_LEN];
		b[..4].copy_from_slice(b"KLC1");
		b[4..20].copy_from_slice(&[3u8; 16]);
		b[20..].copy_from_slice(&58_833_333u64.to_le_bytes());
		let cookie = parse_cookie(&b).unwrap();
		assert_eq!(cookie.cookie, [3u8; 16]);
		assert_eq!(cookie.bucket, 58_833_333);
		assert!(parse_cookie(&b[..27]).is_none());
		b[0] = b'X';
		assert!(parse_cookie(&b).is_none());

		let mut a = [0u8; ACK_LEN];
		a[..4].copy_from_slice(b"KLA1");
		a[4..12].copy_from_slice(&7u64.to_le_bytes());
		a[12..].copy_from_slice(&1_765_000_000u64.to_le_bytes());
		assert_eq!(parse_ack(&a), Some((7, 1_765_000_000)));
		assert!(parse_ack(&a[..19]).is_none());
	}

	#[test]
	fn keepalive_is_108_bytes_and_signs_only_the_first_44() {
		let key = machine();
		let cookie = [9u8; 16];
		let b = keepalive(&key, 7, 1_765_000_000, 58_833_333, &cookie);
		assert_eq!(b.len(), KEEPALIVE_LEN);
		assert_eq!(&b[..4], b"KLK1");
		assert_eq!(&b[4..12], &7u64.to_le_bytes());
		assert_eq!(&b[12..20], &1_765_000_000u64.to_le_bytes());
		assert_eq!(&b[20..28], &58_833_333u64.to_le_bytes());
		assert_eq!(&b[28..KEEPALIVE_SIGNED], &cookie);
		// The signature is over the first 44 bytes only: the sender verifies exactly that
		// span (11), and a byte outside it is not covered.
		assert!(crate::sign::verify(&b64(&b[44..]), &b[..KEEPALIVE_SIGNED], &key.pubkey_b64()));
		// Every byte of the first 44 is covered, and the signature is the last 64 bytes.
		for at in [0usize, 4, 12, 20, 28, 43] {
			let mut tampered = b;
			tampered[at] ^= 1;
			assert!(!crate::sign::verify(&b64(&tampered[44..]), &tampered[..KEEPALIVE_SIGNED],
				&key.pubkey_b64()), "byte {at} must be covered by the signature");
		}
		assert_eq!(b[KEEPALIVE_SIGNED..].len(), 64);
	}

	#[test]
	fn data_header_is_period_feed_salt_and_seq() {
		let head = Header { period: 3, feed: COMPLETE, boot_salt: [1, 2, 3], seq: 9 };
		let mut buf = vec![0u8; HEADER_LEN + TAG_LEN];
		buf[..4].copy_from_slice(&head.period.to_le_bytes());
		buf[4] = head.feed;
		buf[5..8].copy_from_slice(&head.boot_salt);
		buf[8..16].copy_from_slice(&head.seq.to_le_bytes());
		let got = parse_header(&buf).unwrap();
		assert_eq!((got.period, got.feed, got.boot_salt, got.seq), (3, 1, [1, 2, 3], 9));
		assert!(parse_header(&buf[..31]).is_none());
		// A DATA header is never read as a control message, and a control message always is.
		assert!(!is_control(&buf));
		assert!(is_control(&hello(1, 1)));
		let mut cookie = [0u8; COOKIE_LEN];
		cookie[..4].copy_from_slice(b"KLC1");
		assert!(is_control(&cookie));
	}

	#[test]
	fn a_sealed_packet_opens_to_the_same_bytes() {
		let key = key_of(&key_bytes(&master(), 7, "leader", 3));
		let head = Header { period: 3, feed: LEADER, boot_salt: [7, 8, 9], seq: 4 };
		let shred: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
		let mut packet = Vec::new();
		let len = seal(&key, &head, &shred, &mut packet).unwrap();
		assert_eq!(len, shred.len() + HEADER_LEN + TAG_LEN);
		assert_eq!(packet.len(), len);
		// The header is sent in the clear and the body is not the shred.
		assert_eq!(&packet[..4], &3u32.to_le_bytes());
		assert_ne!(&packet[HEADER_LEN..HEADER_LEN + 8], &shred[..8]);
		let mut buf = packet.clone();
		let plain_len = open(&key, &mut buf[..len]).unwrap();
		assert_eq!(plain_len, shred.len());
		assert_eq!(&buf[HEADER_LEN..HEADER_LEN + plain_len], shred.as_slice());
		// A wrong key is a dropped packet, never a plaintext.
		let wrong = key_of(&key_bytes(&master(), 7, "leader", 4));
		assert!(open(&wrong, &mut packet[..len]).is_none());
	}

	#[test]
	fn the_iv_and_the_aad_are_part_of_the_packet() {
		// Same key and seq but a different boot_salt must not open: the IV is in the header.
		let key = key_of(&key_bytes(&master(), 7, "complete", 2));
		let head = Header { period: 2, feed: COMPLETE, boot_salt: [1, 1, 1], seq: 5 };
		let mut packet = Vec::new();
		let len = seal(&key, &head, b"shred", &mut packet).unwrap();
		packet[5] = 2;
		assert!(open(&key, &mut packet[..len]).is_none());
	}

	#[test]
	fn cookie_is_hmac_over_ip_port_and_bucket() {
		let secret = [5u8; 32];
		let ip = "192.0.2.7".parse::<IpAddr>().unwrap();
		let a = cookie_for(&secret, &ip, 20630, 58_833_333);
		assert_eq!(a.len(), 16);
		assert_eq!(a, cookie_for(&secret, &ip, 20630, 58_833_333));
		assert_ne!(a, cookie_for(&secret, &ip, 20631, 58_833_333));
		assert_ne!(a, cookie_for(&secret, &ip, 20630, 58_833_334));
		assert_ne!(a, cookie_for(&secret, &"2001:db8::7".parse().unwrap(), 20630, 58_833_333));
		// IPv4 is written as ::ffff:a.b.c.d (11).
		let v4 = ip16(&ip);
		assert_eq!(&v4[..10], &[0u8; 10]);
		assert_eq!(&v4[10..12], &[0xff, 0xff]);
		assert_eq!(&v4[12..], &[192, 0, 2, 7]);
		assert_eq!(ip16(&"2001:db8::7".parse::<IpAddr>().unwrap())[15], 7);
		assert_eq!(bucket(1_765_000_000), 1_765_000_000 / 30);
	}

	#[test]
	fn key_bytes_are_stable_and_differ_per_seat_feed_and_period() {
		let master = master();
		let a = key_bytes(&master, 7, "leader", 3);
		assert_eq!(a, key_bytes(&master, 7, "leader", 3));
		for case in [(8, "leader", 3), (7, "complete", 3), (7, "leader", 4)] {
			let (seat, feed, period) = case;
			assert_ne!(a, key_bytes(&master, seat, feed, period));
		}
	}

	fn b64(bytes: &[u8]) -> String {
		use base64::Engine;
		base64::engine::general_purpose::STANDARD.encode(bytes)
	}
}
