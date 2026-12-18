// A NETLINK_ROUTE socket, hand-rolled on libc: aya has no netlink dependency,
// and the daemon needs to know which interfaces exist, when one appears or
// goes away, and how the kernel routes each plaintext output destination
// (NOTES-4-egress.md section F; our design notes C74).
//
// libc does not export the netlink structs on Linux (only on Android), so the
// layouts here come from the kernel uapi headers, cited per constant, and are
// tested against real RTM_GETLINK and RTM_GETROUTE captures on our build host in
// tests/netlink.rs.

use std::io;
use std::net::IpAddr;
use std::os::unix::io::RawFd;
use std::time::Duration;

// include/uapi/linux/netlink.h:9,62-75,112-115,258-260
const NETLINK_ROUTE: libc::c_int = 0;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300; // NLM_F_ROOT 0x100 | NLM_F_MATCH 0x200
const NLMSG_HDRLEN: usize = 16; // sizeof(struct nlmsghdr)
const NLA_TYPE_MASK: u16 = 0x3fff; // ~(NLA_F_NESTED | NLA_F_NET_BYTEORDER)

// include/uapi/linux/if_link.h:300-324,1111-1114
const IFLA_UNSPEC: u16 = 0;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;

// include/uapi/linux/rtnetlink.h:38-45,263-264,345,372-376,763-775
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
const RTM_F_FIB_MATCH: u32 = 0x2000;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTMGRP_LINK_MASK: u32 = 1;
const RTMGRP_IPV4_IFADDR_MASK: u32 = 0x10;
const RTMGRP_IPV4_ROUTE_MASK: u32 = 0x40;
const RTMGRP_IPV6_IFADDR_MASK: u32 = 0x100;
const RTMGRP_IPV6_ROUTE_MASK: u32 = 0x400;
const MONITOR_GROUPS: u32 = RTMGRP_LINK_MASK
	| RTMGRP_IPV4_IFADDR_MASK
	| RTMGRP_IPV4_ROUTE_MASK
	| RTMGRP_IPV6_IFADDR_MASK
	| RTMGRP_IPV6_ROUTE_MASK;

// include/uapi/linux/if_arp.h:30,90-95
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_NONE: u16 = 0xfffe;
pub const ARPHRD_LOOPBACK: u16 = 772;

/// One interface as the kernel described it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
	pub ifindex: u32,
	pub name: String,
	/// ARPHRD_* from `ifinfomsg.ifi_type`.
	pub arphrd: u16,
	/// IFLA_LINK: for a veth, the ifindex of its peer; 0 when there is none.
	pub peer: u32,
	/// IFLA_MASTER: bridge ifindex when enslaved to a bridge; 0 otherwise.
	pub master: u32,
	/// IFLA_LINKINFO -> IFLA_INFO_KIND ("bridge", "veth", "wireguard", ...);
	/// empty for physical NICs and loopback.
	pub kind: String,
}

/// Kernel FIB route lookup answer from `RTM_GETROUTE` with `RTM_F_FIB_MATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteMatch {
	pub family: u8,
	pub dst_len: u8,
	pub rtm_type: u8,
	pub oif: u32,
	pub has_gateway: bool,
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

fn canon_ip(ip: IpAddr) -> IpAddr {
	match ip {
		IpAddr::V6(v6) => {
			v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
		}
		v4 => v4,
	}
}

impl Netlink {
	pub fn open() -> io::Result<Netlink> {
		Self::open_groups(RTMGRP_LINK_MASK)
	}

	/// Unicast query socket with no multicast subscriptions.
	pub fn open_query() -> io::Result<Netlink> {
		Self::open_groups(0)
	}

	/// Multicast monitor for link, IPv4/IPv6 address and route changes.
	pub fn open_monitor() -> io::Result<Netlink> {
		Self::open_groups(MONITOR_GROUPS)
	}

	fn open_groups(groups: u32) -> io::Result<Netlink> {
		// SAFETY: plain netlink socket, no shared state.
		let fd = unsafe {
			libc::socket(
				libc::AF_NETLINK,
				libc::SOCK_RAW | libc::SOCK_CLOEXEC,
				NETLINK_ROUTE,
			)
		};
		if fd < 0 {
			return Err(io::Error::last_os_error());
		}
		// struct sockaddr_nl: family, pad, pid, groups (netlink.h).
		let mut addr: [u8; 12] = [0; 12];
		addr[0..2].copy_from_slice(&(libc::AF_NETLINK as u16).to_ne_bytes());
		addr[4..8].copy_from_slice(&0u32.to_ne_bytes());
		addr[8..12].copy_from_slice(&groups.to_ne_bytes());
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
		let mut req = [0u8; NLMSG_HDRLEN + 16];
		let len = req.len() as u32;
		req[0..4].copy_from_slice(&len.to_ne_bytes());
		req[4..6].copy_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
		req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
		req[8..12].copy_from_slice(&self.seq.to_ne_bytes());
		req[12..16].copy_from_slice(&0u32.to_ne_bytes());
		req[16] = libc::AF_UNSPEC as u8;
		// SAFETY: req is a well-formed nlmsghdr followed by an ifinfomsg.
		let rc = unsafe {
			libc::send(
				self.fd,
				req.as_ptr() as *const libc::c_void,
				req.len(),
				0,
			)
		};
		if rc < 0 {
			return Err(io::Error::last_os_error());
		}
		self.seq = self.seq.wrapping_add(1);
		let mut links = Vec::new();
		loop {
			for msg in self.read_messages()? {
				match msg {
					Message::Done => return Ok(links),
					Message::Link(link) => links.push(link.info),
					Message::Error(code) if code != 0 => {
						return Err(io::Error::from_raw_os_error(code.abs()));
					}
					Message::Error(_) | Message::Route(_) | Message::Other => {}
				}
			}
		}
	}

	/// Kernel FIB lookup (`RTM_GETROUTE` + `RTM_F_FIB_MATCH`) for one IP.
	pub fn route_get(&mut self, ip: IpAddr) -> io::Result<RouteMatch> {
		let (family, raw, bit_len) = match canon_ip(ip) {
			IpAddr::V4(v4) => {
				(libc::AF_INET as u8, v4.octets().to_vec(), 32u8)
			}
			IpAddr::V6(v6) => {
				(libc::AF_INET6 as u8, v6.octets().to_vec(), 128u8)
			}
		};
		let rta_len = 4 + raw.len();
		let total = NLMSG_HDRLEN + 12 + rta_len;
		let mut req = vec![0u8; total];
		req[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
		req[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
		req[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
		req[8..12].copy_from_slice(&self.seq.to_ne_bytes());
		req[16] = family;
		req[17] = bit_len;
		req[24..28].copy_from_slice(&RTM_F_FIB_MATCH.to_ne_bytes());
		req[28..30].copy_from_slice(&(rta_len as u16).to_ne_bytes());
		req[30..32].copy_from_slice(&RTA_DST.to_ne_bytes());
		req[32..32 + raw.len()].copy_from_slice(&raw);
		// SAFETY: req is a well-formed nlmsghdr + rtmsg + RTA_DST attribute.
		let rc = unsafe {
			libc::send(
				self.fd,
				req.as_ptr() as *const libc::c_void,
				req.len(),
				0,
			)
		};
		if rc < 0 {
			return Err(io::Error::last_os_error());
		}
		self.seq = self.seq.wrapping_add(1);
		loop {
			for msg in self.read_messages()? {
				match msg {
					Message::Route(route) => return Ok(route),
					Message::Error(code) => {
						let errno =
							if code < 0 { -code } else { libc::EINVAL };
						return Err(io::Error::from_raw_os_error(errno));
					}
					Message::Done | Message::Link(_) | Message::Other => {}
				}
			}
		}
	}

	/// Wait up to `wait` for link, address or route multicast notifications.
	pub fn wait_change(&mut self, wait: Duration) -> io::Result<bool> {
		let mut pfd = libc::pollfd {
			fd: self.fd,
			events: libc::POLLIN,
			revents: 0,
		};
		let ms = wait.as_millis() as libc::c_int;
		// SAFETY: pfd is a single pollfd the kernel fills in.
		let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
		if rc < 0 {
			let err = io::Error::last_os_error();
			if err.raw_os_error() == Some(libc::EINTR) {
				return Ok(false);
			}
			return Err(err);
		}
		if rc == 0 {
			return Ok(false);
		}
		let mut scratch = [0u8; 16384];
		let mut saw = false;
		loop {
			// SAFETY: non-blocking drain into a stack buffer we own.
			let n = unsafe {
				libc::recv(
					self.fd,
					scratch.as_mut_ptr() as *mut libc::c_void,
					scratch.len(),
					libc::MSG_DONTWAIT,
				)
			};
			if n > 0 {
				saw = true;
				continue;
			}
			if n < 0 {
				let err = io::Error::last_os_error();
				match err.raw_os_error() {
					Some(libc::EINTR) => continue,
					Some(libc::ENOBUFS) => {
						saw = true;
						continue;
					}
					Some(libc::EAGAIN) => break,
					_ => return Err(err),
				}
			}
			break;
		}
		Ok(saw)
	}

	/// Next RTM_NEWLINK or RTM_DELLINK batch, or empty after `wait`.
	pub fn events(&mut self, wait: Duration) -> io::Result<Vec<LinkEvent>> {
		let mut pfd = libc::pollfd {
			fd: self.fd,
			events: libc::POLLIN,
			revents: 0,
		};
		let ms = wait.as_millis() as libc::c_int;
		// SAFETY: pfd is a single pollfd the kernel fills in.
		let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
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

	fn take_events(&mut self) -> Vec<LinkEvent> {
		let mut out = Vec::new();
		for msg in self.read_messages().unwrap_or_default() {
			if let Message::Link(link) = msg {
				let kind = if link.removed {
					EventKind::Removed
				} else {
					EventKind::Added
				};
				out.push(LinkEvent { kind, link: link.info });
			}
		}
		out
	}

	fn read_messages(&mut self) -> io::Result<Vec<Message>> {
		let mut out = Vec::new();
		let mut buf = vec![0u8; 65536];
		// SAFETY: reading into a 64 KiB buffer we own.
		let n = unsafe {
			libc::read(
				self.fd,
				buf.as_mut_ptr() as *mut libc::c_void,
				buf.len(),
			)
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
			NLMSG_ERROR if body.len() >= NLMSG_HDRLEN + 4 => {
				Message::Error(i32::from_ne_bytes([
					body[NLMSG_HDRLEN],
					body[NLMSG_HDRLEN + 1],
					body[NLMSG_HDRLEN + 2],
					body[NLMSG_HDRLEN + 3],
				]))
			}
			libc::RTM_NEWLINK | libc::RTM_DELLINK => {
				Message::Link(parse_link(body, kind == libc::RTM_DELLINK))
			}
			RTM_NEWROUTE => {
				let mut route = RouteMatch {
					family: 0,
					dst_len: 0,
					rtm_type: 0,
					oif: 0,
					has_gateway: false,
				};
				if body.len() >= NLMSG_HDRLEN + 12 {
					route.family = body[NLMSG_HDRLEN];
					route.dst_len = body[NLMSG_HDRLEN + 1];
					route.rtm_type = body[NLMSG_HDRLEN + 7];
					let mut at = align4(NLMSG_HDRLEN + 12);
					while at + 4 <= body.len() {
						let rlen = u16_at(body, at) as usize;
						let rtype = u16_at(body, at + 2) & NLA_TYPE_MASK;
						if rlen < 4 || at + rlen > body.len() {
							break;
						}
						let p = &body[at + 4..at + rlen];
						match rtype {
							RTA_OIF if p.len() >= 4 => route.oif = u32_at(p, 0),
							RTA_GATEWAY if !p.is_empty() => {
								route.has_gateway = true;
							}
							_ => {}
						}
						at += align4(rlen);
					}
				}
				Message::Route(route)
			}
			_ => Message::Other,
		});
		*pos += align4(len);
	}
	out
}

/// The interfaces a captured RTM_GETLINK dump names, in kernel order.
pub fn links_from_dump(bytes: &[u8]) -> Vec<LinkInfo> {
	let mut pos = 0;
	messages(bytes, &mut pos)
		.into_iter()
		.filter_map(|msg| match msg {
			Message::Link(link) => Some(link.info),
			_ => None,
		})
		.collect()
}

/// Parse one captured `RTM_GETROUTE` reply message.
pub fn route_from_reply(bytes: &[u8]) -> io::Result<RouteMatch> {
	let mut pos = 0;
	for msg in messages(bytes, &mut pos) {
		match msg {
			Message::Route(route) => return Ok(route),
			Message::Error(code) => {
				let errno = if code < 0 { -code } else { libc::EINVAL };
				return Err(io::Error::from_raw_os_error(errno));
			}
			_ => {}
		}
	}
	Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no route message"))
}

/// C74 output destination check from the kernel's FIB route and link table:
/// allow loopback, host-local addresses (`RTN_LOCAL`), and direct routes over
/// local container/VM virtual links (`bridge`, `veth`); refuse default routes,
/// gateway hops, physical NICs, tunnels, and `macvlan`/`ipvlan`/`macvtap`.
pub fn check_output_route(
	ip: IpAddr,
	route: &RouteMatch,
	links: &[LinkInfo],
) -> Result<(), String> {
	let ip = canon_ip(ip);
	if ip.is_unspecified() || ip.is_multicast() {
		return Err(format!("{ip} is not a unicast host address"));
	}
	if let IpAddr::V4(v4) = ip {
		if v4.is_broadcast() {
			return Err(format!("{ip} is broadcast"));
		}
	}
	if route.rtm_type == RTN_LOCAL {
		return Ok(());
	}
	if route.rtm_type != RTN_UNICAST {
		return Err(format!(
			"route type {} is not local or unicast",
			route.rtm_type
		));
	}
	if route.dst_len == 0 {
		return Err("default route is refused".into());
	}
	if route.has_gateway {
		return Err("gateway route is refused".into());
	}
	let Some(oif) = links.iter().find(|l| l.ifindex == route.oif) else {
		return Err(format!("unknown output ifindex {}", route.oif));
	};
	if oif.arphrd == ARPHRD_LOOPBACK {
		return Ok(());
	}
	match oif.kind.as_str() {
		"veth" => Ok(()),
		"bridge" => {
			for port in links.iter().filter(|l| l.master == oif.ifindex) {
				let ext = port.arphrd != ARPHRD_LOOPBACK
					&& (port.kind.is_empty()
						|| !matches!(
							port.kind.as_str(),
							"veth" | "tun" | "tap"
						));
				if ext {
					let pkind = if port.kind.is_empty() {
						"physical"
					} else {
						port.kind.as_str()
					};
					return Err(format!(
						"bridge {} enslaves external {} ({pkind})",
						oif.name, port.name
					));
				}
			}
			Ok(())
		}
		"" => Err(format!("route leaves over physical NIC {}", oif.name)),
		other => {
			Err(format!("route leaves over {other} interface {}", oif.name))
		}
	}
}

/// Live C74 output check using an open query `Netlink` socket.
pub fn verify_output_with(nl: &mut Netlink, ip: IpAddr) -> Result<(), String> {
	let ip = canon_ip(ip);
	let links = nl.dump_links().map_err(|e| format!("netlink links: {e}"))?;
	let route = nl.route_get(ip).map_err(|e| format!("netlink route: {e}"))?;
	check_output_route(ip, &route, &links)
}

impl Drop for Netlink {
	fn drop(&mut self) {
		// SAFETY: the fd was opened by open_groups() and is not used elsewhere.
		unsafe { libc::close(self.fd) };
	}
}

struct ParsedLink {
	info: LinkInfo,
	removed: bool,
}

enum Message {
	Link(ParsedLink),
	Route(RouteMatch),
	Done,
	Error(i32),
	Other,
}

fn cstr_of(payload: &[u8]) -> String {
	let end = payload.iter().position(|c| *c == 0).unwrap_or(payload.len());
	String::from_utf8_lossy(&payload[..end]).into_owned()
}

fn parse_link(body: &[u8], removed: bool) -> ParsedLink {
	let mut link = LinkInfo {
		ifindex: 0,
		name: String::new(),
		arphrd: 0,
		peer: 0,
		master: 0,
		kind: String::new(),
	};
	if body.len() >= NLMSG_HDRLEN + 16 {
		link.arphrd = u16_at(body, NLMSG_HDRLEN + 2);
		link.ifindex = u32_at(body, NLMSG_HDRLEN + 4);
	}
	let mut at = align4(NLMSG_HDRLEN + 16);
	while at + 4 <= body.len() {
		let rta_len = u16_at(body, at) as usize;
		let rta_type = u16_at(body, at + 2) & NLA_TYPE_MASK;
		if rta_len < 4 || at + rta_len > body.len() {
			break;
		}
		let payload = &body[at + 4..at + rta_len];
		match rta_type {
			IFLA_IFNAME => link.name = cstr_of(payload),
			IFLA_LINK if payload.len() >= 4 => link.peer = u32_at(payload, 0),
			IFLA_MASTER if payload.len() >= 4 => {
				link.master = u32_at(payload, 0);
			}
			IFLA_LINKINFO => {
				let mut sub = 0;
				while sub + 4 <= payload.len() {
					let slen = u16_at(payload, sub) as usize;
					let stype = u16_at(payload, sub + 2) & NLA_TYPE_MASK;
					if slen < 4 || sub + slen > payload.len() {
						break;
					}
					if stype == IFLA_INFO_KIND {
						link.kind = cstr_of(&payload[sub + 4..sub + slen]);
						break;
					}
					sub += align4(slen);
				}
			}
			_ if rta_type == IFLA_UNSPEC => {}
			_ => {}
		}
		at += align4(rta_len);
	}
	ParsedLink { info: link, removed }
}
