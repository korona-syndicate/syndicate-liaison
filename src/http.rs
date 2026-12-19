// A small blocking HTTP/1.1 client: https through rustls (ring, no OpenSSL, so
// the musl build is static) and plain http only for a loopback test site.
// 10 s timeouts, one connection per call, no retries.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Target {
	pub host: String,
	pub port: u16,
	pub plain: bool,
}

pub struct Reply {
	pub status: u16,
	pub body: String,
}

pub fn parse_site(site: &str) -> Result<Target, String> {
	let (rest, plain) = match site.strip_prefix("https://") {
		Some(rest) => (rest, false),
		None => match site.strip_prefix("http://") {
			Some(rest) => (rest, true),
			None => return Err("The site must start with https:// or http://.".into()),
		},
	};
	let head = rest.split('/').next().expect("split always yields a part");
	let (host, port) = match head.rsplit_once(':') {
		Some((host, port)) => (host.to_string(),
			port.parse::<u16>().map_err(|_| format!("Bad port in {site}."))?),
		None => (head.to_string(), if plain { 80 } else { 443 }),
	};
	if host.is_empty() {
		return Err("The site has no host.".into());
	}
	if plain && !(host == "localhost" || host == "::1" || host.starts_with("127.")) {
		return Err("Plain http is only allowed for a loopback test site.".into());
	}
	Ok(Target { host, port, plain })
}

pub fn call(target: &Target, method: &str, path: &str, body: &str,
	headers: &[(String, String)]) -> Result<Reply, String> {
	let request = request_text(target, method, path, body, headers);
	let raw = if target.plain { plain_io(target, &request)? } else { tls_io(target, &request)? };
	parse_response(&raw)
}

fn request_text(target: &Target, method: &str, path: &str, body: &str,
	headers: &[(String, String)]) -> String {
	let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\n\
		User-Agent: syndicate-liaison/{}\r\nAccept: application/json\r\n\
		Content-Type: application/json\r\nContent-Length: {}\r\n\
		Connection: close\r\n", target.host, env!("CARGO_PKG_VERSION"), body.len());
	for header in headers {
		out.push_str(&format!("{}: {}\r\n", header.0, header.1));
	}
	out.push_str("\r\n");
	out.push_str(body);
	out
}

fn connect(target: &Target) -> Result<TcpStream, String> {
	let host = &target.host;
	let addr = (host.as_str(), target.port).to_socket_addrs()
		.map_err(|e| io(host, e))?.next().ok_or_else(|| format!("Cannot resolve {host}."))?;
	let stream = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| io(host, e))?;
	stream.set_read_timeout(Some(TIMEOUT)).map_err(|e| io(host, e))?;
	stream.set_write_timeout(Some(TIMEOUT)).map_err(|e| io(host, e))?;
	Ok(stream)
}

fn io(what: &str, err: std::io::Error) -> String {
	format!("{what}: {err}")
}

fn plain_io(target: &Target, request: &str) -> Result<Vec<u8>, String> {
	let mut stream = connect(target)?;
	stream.write_all(request.as_bytes()).map_err(|e| io(&target.host, e))?;
	let mut raw = Vec::new();
	stream.read_to_end(&mut raw).map_err(|e| io(&target.host, e))?;
	Ok(raw)
}

fn tls_io(target: &Target, request: &str) -> Result<Vec<u8>, String> {
	let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
	// ring, not aws-lc-rs: ring builds static for musl with no cmake or nasm.
	// rustls marks ring's provider deprecated only for having no post-quantum
	// suites (0.23.48); rustls itself still uses it internally.
	#[allow(deprecated)]
	let provider = rustls::crypto::ring::default_provider();
	let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
		.with_safe_default_protocol_versions().map_err(|e| format!("TLS setup: {e}"))?
		.with_root_certificates(roots).with_no_client_auth();
	let name = rustls::pki_types::ServerName::try_from(target.host.clone())
		.map_err(|_| format!("{} is not a TLS host name.", target.host))?;
	let mut conn = rustls::ClientConnection::new(Arc::new(config), name)
		.map_err(|e| format!("TLS to {}: {e}", target.host))?;
	let mut socket = connect(target)?;
	let mut stream = rustls::Stream::new(&mut conn, &mut socket);
	stream.write_all(request.as_bytes()).map_err(|e| io(&target.host, e))?;
	stream.flush().map_err(|e| io(&target.host, e))?;
	let mut raw = Vec::new();
	stream.read_to_end(&mut raw).map_err(|e| io(&target.host, e))?;
	Ok(raw)
}

fn parse_response(raw: &[u8]) -> Result<Reply, String> {
	let end = find(raw, b"\r\n\r\n").ok_or("The site sent no HTTP headers.")?;
	let head = std::str::from_utf8(&raw[..end]).map_err(|_| "Bad HTTP header bytes.")?;
	let mut lines = head.lines();
	let status = lines.next().and_then(|l| l.split_whitespace().nth(1))
		.and_then(|s| s.parse::<u16>().ok()).ok_or("Bad HTTP status line.")?;
	let (mut chunked, mut len) = (false, None);
	for line in lines {
		let Some((name, value)) = line.split_once(':') else { continue };
		match name.trim().to_ascii_lowercase().as_str() {
			"transfer-encoding" => chunked = value.trim() == "chunked",
			"content-length" => len = value.trim().parse::<usize>().ok(),
			_ => {}
		}
	}
	let mut body = raw[end + 4..].to_vec();
	if chunked {
		body = dechunk(&body)?;
	} else if let Some(n) = len {
		body.truncate(n);
	}
	Ok(Reply { status, body: String::from_utf8_lossy(&body).into_owned() })
}

fn dechunk(body: &[u8]) -> Result<Vec<u8>, String> {
	let (mut out, mut at) = (Vec::new(), 0);
	loop {
		let nl = find(&body[at..], b"\r\n").ok_or("Bad chunk size.")? + at;
		let text = std::str::from_utf8(&body[at..nl]).map_err(|_| "Bad chunk size.")?;
		let head = text.split(';').next().expect("split always yields a part");
		let size = usize::from_str_radix(head, 16).map_err(|_| "Bad chunk size.")?;
		if size == 0 {
			return Ok(out);
		}
		let data = nl + 2;
		let end = data
			.checked_add(size)
			.and_then(|n| n.checked_add(2))
			.filter(|&n| n <= body.len())
			.ok_or_else(|| "Truncated chunk.".to_string())?;
		out.extend_from_slice(&body[data..end - 2]);
		at = end;
	}
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
	hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn site_parsing() {
		let t = parse_site("https://www.koronasyndicate.com").unwrap();
		assert_eq!((t.host.as_str(), t.port, t.plain), ("www.koronasyndicate.com", 443, false));
		let t = parse_site("http://127.0.0.1:8080/").unwrap();
		assert_eq!((t.host.as_str(), t.port, t.plain), ("127.0.0.1", 8080, true));
		assert!(parse_site("http://example.com").is_err());
		assert!(parse_site("ftp://x").is_err());
		assert!(parse_site("https://").is_err());
	}

	#[test]
	fn response_parsing_plain_and_chunked() {
		let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345678").unwrap();
		assert_eq!((r.status, r.body.as_str()), (200, "12345"));
		let r = parse_response(b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n\
			4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n").unwrap();
		assert_eq!((r.status, r.body.as_str()), (403, "abcdef"));
		assert!(parse_response(b"nonsense").is_err());
		assert!(parse_response(
			b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
			  ffffffffffffffff\r\nabcd\r\n0\r\n\r\n"
		)
		.is_err());
	}
}
