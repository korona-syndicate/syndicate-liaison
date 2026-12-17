// A NETLINK_ROUTE socket, hand-rolled on libc: aya has no netlink dependency, and the
// daemon needs to know which interfaces exist and when one appears or goes away
// (NOTES-4-egress.md section F, "interface discovery").
//
// libc does not export the netlink structs on Linux (only on Android), so the layouts here
// are from the kernel uapi headers, cited per constant, and are tested against a real
// RTM_GETLINK dump captured on vader 2026-12-16: tests/netlink.rs runs this parser on
// tests/fixtures/rtnetlink-rtm_getlink-vader.bin, the same bytes as the format index entry
// linux/rtnetlink-link-dump.

use std::io;
use std::os::unix::io::RawFd;
use std::time::Duration;

// include/uapi/linux/netlink.h
const NETLINK_ROUTE: libc::c_int = 0;
const NLMSG_ERROR: u16 = 0;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300; // NLM_F_ROOT 0x100 | NLM_F_MATCH 0x200
const NLMSG_HDRLEN: usize = 16; // sizeof(struct nlmsghdr)

// include/uapi/linux/rtnetlink.h
const IFLA_UNSPEC: u16 = 0;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINK: u16 = 5;

// include/uapi/linux/if_arp.h
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_NONE: u16 = 0xfffe;
pub const ARPHRD_LOOPBACK: u16 = 772;

/// One interface as the kernel described it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
	pub ifindex: u32,
	pub name: String,
	/// ARPHRD_* from `ifinfomsg.ifi_type`: 1 for Ethernet, 0xfffe for a tunnel device
	/// with no L2 header (WireGuard).
	pub arphrd: u16,
	/// IFLA_LINK: for a veth, the ifindex of its peer; 0 when there is none.
	pub peer: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
	Added,
	Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkEvent {
	pub kind: EventKind,
	pub link: LinkInfo,
}

pub struct Netlink {
	fd: RawFd,
	seq: u32,
	// Bytes read but not yet parsed, so a partial message is not lost between calls.
	buf: Vec<u8>,
	pos: usize,
}

fn align4(n: usize) -> usize {
	(n + 3) & !3
}

fn u16_at(b: &[u8], at: usize) -> u16 {
	u16::from_ne_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
	u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl Netlink {
	pub fn open() -> io::Result<Netlink> {
		// SAFETY: plain netlink socket, no shared state.
		let fd = unsafe {
			libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE)
		};
		if fd < 0 {
			return Err(io::Error::last_os_error());
		}
		// struct sockaddr_nl: family, pad, pid, groups (netlink.h).
		let mut addr: [u8; 12] = [0; 12];
		addr[0..2].copy_from_slice(&(libc::AF_NETLINK as u16).to_ne_bytes());
		addr[4..8].copy_from_slice(&0u32.to_ne_bytes()); // pid 0: the kernel picks one
		// RTMGRP_LINK so the kernel sends us RTM_NEWLINK and RTM_DELLINK.
		addr[8..12].copy_from_slice(&(libc::RTMGRP_LINK as u32).to_ne_bytes());
		// SAFETY: addr is a 12-byte sockaddr_nl, the size the kernel expects.
		let rc = unsafe {
			libc::bind(
				fd,
				addr.as_ptr() as *const libc::sockaddr,
				addr.len() as libc::socklen_t,
			)
		};
		if rc < 0 {
			// SAFETY: fd is ours and unused after this.
			unsafe { libc::close(fd) };
			return Err(io::Error::last_os_error());
		}
		Ok(Netlink { fd, seq: 1, buf: Vec::new(), pos: 0 })
	}

	/// Every interface the kernel knows about, from one RTM_GETLINK dump.
	pub fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
		let mut req = [0u8; NLMSG_HDRLEN + 16]; // nlmsghdr + struct ifinfomsg
		let len = req.len() as u32;
		req[0..4].copy_from_slice(&len.to_ne_bytes());
		req[4..6].copy_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
		req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
		req[8..12].copy_from_slice(&self.seq.to_ne_bytes());
		req[12..16].copy_from_slice(&0u32.to_ne_bytes());
		// struct ifinfomsg (rtnetlink.h): family u8, pad, type u16, index i32, flags, change.
		req[16] = libc::AF_UNSPEC as u8;
		// SAFETY: req is a well-formed nlmsghdr followed by an ifinfomsg.
		let rc = unsafe {
			libc::send(self.fd, req.as_ptr() as *const libc::c_void, req.len(), 0)
		};
		if rc < 0 {
			return Err(io::Error::last_os_error());
		}
		self.seq += 1;
		let mut links = Vec::new();
		loop {
			for msg in self.read_messages()? {
				match msg {
					Message::Done => return Ok(links),
					Message::Link(link) => links.push(link.info),
					Message::Error(code) => {
						return Err(io::Error::from_raw_os_error(code))
					}
					Message::Other => {}
				}
			}
		}
	}

	/// The next RTM_NEWLINK or RTM_DELLINK, or None when `wait` passed with nothing to say.
	/// All the link events the kernel sent in one read: a veth pair is added or removed as
	/// two messages in the same datagram, so a batch must not be cut short.
	pub fn events(&mut self, wait: Duration) -> io::Result<Vec<LinkEvent>> {
		let mut pfd = libc::pollfd {
			fd: self.fd,
			events: libc::POLLIN,
			revents: 0,
		};
		// SAFETY: pfd is a single pollfd the kernel fills in.
		let rc = unsafe { libc::poll(&mut pfd, 1, wait.as_millis() as libc::c_int) };
		if rc < 0 {
			let err = io::Error::last_os_error();
			if err.raw_os_error() == Some(libc::EINTR) {
				return Ok(Vec::new());
			}
			return Err(err);
		}
		if rc == 0 {
			return Ok(Vec::new());
		}
		Ok(self.take_events())
	}

	/// Turn whatever is buffered into link events, oldest first.
	fn take_events(&mut self) -> Vec<LinkEvent> {
		let mut out = Vec::new();
		for msg in self.read_messages().unwrap_or_default() {
			if let Message::Link(link) = msg {
				out.push(LinkEvent {
					kind: if link.removed { EventKind::Removed } else { EventKind::Added },
					link: link.info,
				});
			}
		}
		out
	}

	fn read_messages(&mut self) -> io::Result<Vec<Message>> {
		let mut out = Vec::new();
		let mut buf = vec![0u8; 65536];
		// SAFETY: reading into a 64 KiB buffer we own.
		let n = unsafe {
			libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
		};
		if n < 0 {
			let err = io::Error::last_os_error();
			if err.raw_os_error() == Some(libc::EINTR) {
				return Ok(out);
			}
			return Err(err);
		}
		self.buf = buf[..n as usize].to_vec();
		self.pos = 0;
		out.extend(messages(&self.buf, &mut self.pos));
		Ok(out)
	}
}

/// Walk the whole netlink messages in `buf`, moving `pos` past each one and stopping at the
/// first one that is not complete.
fn messages(buf: &[u8], pos: &mut usize) -> Vec<Message> {
	let mut out = Vec::new();
	while *pos + NLMSG_HDRLEN <= buf.len() {
		let len = u32_at(buf, *pos) as usize;
		let kind = u16_at(buf, *pos + 4);
		if len < NLMSG_HDRLEN || *pos + len > buf.len() {
			break;
		}
		let body = &buf[*pos..*pos + len];
		out.push(match kind {
			NLMSG_DONE => Message::Done,
			NLMSG_ERROR => Message::Error(i32::from_ne_bytes([
				body[NLMSG_HDRLEN],
				body[NLMSG_HDRLEN + 1],
				body[NLMSG_HDRLEN + 2],
				body[NLMSG_HDRLEN + 3],
			])),
			libc::RTM_NEWLINK | libc::RTM_DELLINK => {
				Message::Link(parse_link(body, kind == libc::RTM_DELLINK))
			}
			_ => Message::Other,
		});
		*pos += align4(len);
	}
	out
}

/// The interfaces a captured RTM_GETLINK dump names, in the order the kernel sent them.
/// The tests feed the real capture at tests/fixtures/rtnetlink-rtm_getlink-vader.bin.
pub fn links_from_dump(bytes: &[u8]) -> Vec<LinkInfo> {
	let mut pos = 0;
	messages(bytes, &mut pos).into_iter().filter_map(|msg| match msg {
		Message::Link(link) => Some(link.info),
		_ => None,
	}).collect()
}

impl Drop for Netlink {
	fn drop(&mut self) {
		// SAFETY: the fd was opened by open() and is not used elsewhere.
		unsafe { libc::close(self.fd) };
	}
}

struct ParsedLink {
	info: LinkInfo,
	removed: bool,
}

enum Message {
	Link(ParsedLink),
	Done,
	Error(i32),
	// A message we do not care about (RTM_GETLINK dumps carry none of these).
	Other,
}

fn parse_link(body: &[u8], removed: bool) -> ParsedLink {
	let mut link = LinkInfo { ifindex: 0, name: String::new(), arphrd: 0, peer: 0 };
	if body.len() >= NLMSG_HDRLEN + 16 {
		link.arphrd = u16_at(body, NLMSG_HDRLEN + 2);
		link.ifindex = u32_at(body, NLMSG_HDRLEN + 4);
	}
	let mut at = align4(NLMSG_HDRLEN + 16);
	while at + 4 <= body.len() {
		let rta_len = u16_at(body, at) as usize;
		let rta_type = u16_at(body, at + 2);
		if rta_len < 4 || at + rta_len > body.len() {
			break;
		}
		let payload = &body[at + 4..at + rta_len];
		match rta_type {
			IFLA_IFNAME => {
				let end = payload.iter().position(|c| *c == 0).unwrap_or(payload.len());
				link.name = String::from_utf8_lossy(&payload[..end]).into_owned();
			}
			IFLA_LINK if payload.len() >= 4 => link.peer = u32_at(payload, 0),
			_ if rta_type == IFLA_UNSPEC => {}
			_ => {}
		}
		at += align4(rta_len);
	}
	ParsedLink { info: link, removed }
}
