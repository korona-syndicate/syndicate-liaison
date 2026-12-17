// The layouts in src/netlink.rs are hand-rolled from the kernel uapi headers, so they are
// tested against a real capture, not against a typed guess: tests/fixtures/
// rtnetlink-rtm_getlink-vader.bin is the bytes a NETLINK_ROUTE socket got back for one
// RTM_GETLINK dump on vader 2026-12-16, in netns ckfmt, where the only interfaces were lo,
// a WireGuard tunnel and one end of a veth pair. Same bytes as the format index entry
// linux/rtnetlink-link-dump.

use korona_liaison::netlink::{ARPHRD_ETHER, ARPHRD_LOOPBACK, ARPHRD_NONE, links_from_dump};

const FIXTURE: &[u8] = include_bytes!("fixtures/rtnetlink-rtm_getlink-vader.bin");

#[test]
fn a_real_dump_names_every_interface_with_its_kind_and_peer() {
	let links = links_from_dump(FIXTURE);
	let got: Vec<(u32, &str, u16, u32)> = links
		.iter()
		.map(|l| (l.ifindex, l.name.as_str(), l.arphrd, l.peer))
		.collect();
	// ifindex 21 is the veth's other end, which lives in the peer netns and so is not in
	// this dump; IFLA_LINK (attr 5) is what names it.
	assert_eq!(
		got,
		vec![
			(1, "lo", ARPHRD_LOOPBACK, 0),
			(2, "wg0", ARPHRD_NONE, 0),
			(22, "f0", ARPHRD_ETHER, 21),
		]
	);
}

#[test]
fn the_done_marker_ends_the_dump_and_is_not_a_link() {
	// The capture ends with a 20-byte NLMSG_DONE; three links and nothing else means the
	// parser stopped at it instead of reading a link out of it.
	assert_eq!(FIXTURE.len(), 4492);
	assert_eq!(links_from_dump(FIXTURE).len(), 3);
}

#[test]
fn a_dump_cut_off_mid_message_yields_only_the_whole_messages_before_it() {
	// The kernel splits a large dump over several reads, so a parser that guessed at a
	// partial message would invent an interface. Cut inside the wg0 message.
	let cut = 1488 + 700;
	let links = links_from_dump(&FIXTURE[..cut]);
	assert_eq!(links.len(), 1);
	assert_eq!(links[0].name, "lo");
}
