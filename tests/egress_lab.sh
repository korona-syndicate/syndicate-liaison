#!/usr/bin/env bash
# The stage 4a/4b + C74 egress lab harness: isolated network namespaces on our build host,
# macvlan uplinks (e0/e1, ckm/ckn) over a private wire namespace, a WireGuard pair,
# and a local container namespace (ckc) attached to cka via br0 + veth with host NAT.
# Everything it creates is removed on exit, including on a failure.
#
# usage: tests/egress_lab.sh            both attach modes
#        KORONA_EGRESS_MODES=clsact tests/egress_lab.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

A=cka
B=ckb
C=ckc
P=ckp
MODES=${KORONA_EGRESS_MODES:-"tcx clsact"}
WORK_TMP=$(mktemp -d "${KORONA_EGRESS_SCRATCH:-/tmp}/egress-lab.XXXXXX")

cleanup_ns() {
	ip netns del "$A" 2>/dev/null
	ip netns del "$B" 2>/dev/null
	ip netns del "$C" 2>/dev/null
	ip netns del "$P" 2>/dev/null
	ip link del dev labA 2>/dev/null
	ip link del dev labB 2>/dev/null
	ip link del dev labP 2>/dev/null
}

cleanup() {
	cleanup_ns
	rm -rf "$WORK_TMP" 2>/dev/null
}
trap cleanup EXIT
cleanup_ns

timeout 900 cargo test --locked --test egress_lab --no-run --message-format=json 2>/dev/null |
	python3 -c '
import json, sys
exe = ""
for line in sys.stdin:
	try:
		msg = json.loads(line)
	except ValueError:
		continue
	if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "egress_lab":
		exe = msg.get("executable") or exe
print(exe)
' > "$WORK_TMP/bin"
bin=$(cat "$WORK_TMP/bin")
if [ -z "$bin" ] || [ ! -x "$bin" ]; then
	echo "egress_lab did not build" >&2
	exit 1
fi

fail=0
for mode in $MODES; do
	echo "== mode $mode =="
	cleanup_ns
	ip netns add "$A" || exit 1
	ip netns add "$B" || exit 1
	ip netns add "$C" || exit 1
	ip netns add "$P" || exit 1

	# External uplinks e0/e1 and ckm/ckn are macvlan-bridge ports on dummy parents in ckp
	# so their IFLA_INFO_KIND is "macvlan" (external under C74, never internal veth) while
	# touching zero links in the host root namespace.
	ip netns exec "$P" ip link add dev wire0 type dummy || exit 1
	ip netns exec "$P" ip link set dev wire0 mtu 1500 up || exit 1
	ip netns exec "$P" ip link add dev e0 link wire0 type macvlan mode bridge || exit 1
	ip netns exec "$P" ip link add dev e1 link wire0 type macvlan mode bridge || exit 1
	ip netns exec "$P" ip link set dev e0 netns "$A" || exit 1
	ip netns exec "$P" ip link set dev e1 netns "$B" || exit 1

	for pair in "$A e0 10.77.0.1" "$B e1 10.77.0.2"; do
		set -- $pair
		ip netns exec "$1" ip link set dev "$2" up
		ip netns exec "$1" ip link set dev "$2" mtu 1400
		ip netns exec "$1" ip addr add "$3/24" dev "$2"
	done
	ip netns exec "$A" ip link set dev lo up
	ip netns exec "$B" ip link set dev lo up
	ip netns exec "$C" ip link set dev lo up

	# MTU 1400 so the outer WireGuard datagram for a 1,228 B shred (1,330 B) still fits.
	for ns in "$A" "$B"; do
		ip netns exec "$ns" ip link add dev wg0 type wireguard || exit 1
		ip netns exec "$ns" ip link set dev wg0 mtu 1400
	done
	ip netns exec "$B" ip addr add 10.78.0.2/24 dev wg0
	ip netns exec "$B" ip link set dev wg0 up

	# The per-CPU and flood scenarios (lab 6, 10, 11) need ckm/ckn, their addresses,
	# the flood route and the static neighbour entries.
	ip netns exec "$P" ip link add dev wire1 type dummy || exit 1
	ip netns exec "$P" ip link set dev wire1 mtu 1500 up || exit 1
	ip netns exec "$P" ip link add dev ckm link wire1 type macvlan mode bridge || exit 1
	ip netns exec "$P" ip link add dev ckn link wire1 type macvlan mode bridge || exit 1
	ip netns exec "$P" ip link set dev ckm netns "$A" || exit 1
	ip netns exec "$P" ip link set dev ckn netns "$B" || exit 1
	ip netns exec "$A" ip link set dev ckm up
	ip netns exec "$A" ip addr add 10.81.0.1/24 dev ckm
	ip netns exec "$B" ip link set dev ckn up
	ip netns exec "$B" ip addr add 10.81.0.2/24 dev ckn
	ip netns exec "$B" ip addr add 10.81.0.9/24 dev ckn
	ip netns exec "$A" ip route add 10.83.0.0/16 dev ckm || exit 1
	ip netns exec "$A" ip route add default via 10.81.0.2 dev ckm || exit 1
	mac=$(ip netns exec "$B" cat /sys/class/net/ckn/address)
	ip netns exec "$A" bash -c "for i in \$(seq 0 4999); do ip neigh replace \
 10.83.\$((i/250)).\$((i%250+1)) lladdr $mac nud permanent dev ckm; done" || exit 1
	ip netns exec "$A" ip neigh replace 10.81.0.9 lladdr $mac nud permanent dev ckm || exit 1

	# C74 local container ckc attached to cka via local bridge br0 + veth pair, with host
	# NAT MASQUERADE out external uplink e0 when ckc forwards traffic off-box.
	ip netns exec "$A" ip link add dev br0 type bridge || exit 1
	ip netns exec "$A" ip addr add 10.88.0.1/24 dev br0 || exit 1
	ip netns exec "$A" ip link set dev br0 up || exit 1
	ip link add dev veth-h netns "$A" type veth peer name veth-c netns "$C" || exit 1
	ip netns exec "$A" ip link set dev veth-h master br0 up || exit 1
	ip netns exec "$C" ip addr add 10.88.0.2/24 dev veth-c || exit 1
	ip netns exec "$C" ip link set dev veth-c up || exit 1
	ip netns exec "$C" ip route add default via 10.88.0.1 dev veth-c || exit 1
	ip netns exec "$A" sysctl -qw net.ipv4.ip_forward=1 || exit 1
	ip netns exec "$A" nft 'add table ip nat; add chain ip nat postrouting { type nat hook postrouting priority 100 ; }; add rule ip nat postrouting ip saddr 10.88.0.0/24 oifname "e0" masquerade' || exit 1

	setsid ip netns exec "$B" env KORONA_EGRESS_SENDER=1 "$bin" </dev/null \
		>"$WORK_TMP/sender.log" 2>&1 &
	sender=$!
	setsid ip netns exec "$C" env KORONA_EGRESS_CONTAINER=1 "$bin" </dev/null \
		>"$WORK_TMP/container.log" 2>&1 &
	container=$!
	sleep 1
	# The daemon half runs with exactly the capabilities of syndicate-liaison.service
	# (AmbientCapabilities=CAP_BPF CAP_NET_ADMIN): the BPF program must load with
	# only those two. A verifier that needs CAP_PERFMON for a pointer trick fails here.
	ip netns exec "$A" setpriv --bounding-set -all,+bpf,+net_admin \
		--inh-caps -all,+bpf,+net_admin --ambient-caps -all,+bpf,+net_admin \
		--regid 0 --clear-groups env KORONA_EGRESS_LAB=1 KORONA_EGRESS_MODE="$mode" \
		KORONA_EGRESS_SENDER_ADDR=10.77.0.2 KORONA_EGRESS_IFACE=e0 "$bin"
	rc=$?
	kill "$sender" "$container" 2>/dev/null
	wait "$sender" "$container" 2>/dev/null
	echo "-- sender --"
	cat "$WORK_TMP/sender.log"
	echo "-- container --"
	cat "$WORK_TMP/container.log"
	if [ "$rc" -ne 0 ]; then
		echo "mode $mode failed (exit $rc)" >&2
		fail=1
	fi
done
cleanup_ns
if ip netns list | grep -qE "^(cka|ckb|ckc|ckp)"; then
	echo "lab namespaces survived teardown" >&2
	exit 1
fi
[ "$fail" -eq 0 ] && echo "EGRESS LAB: PASS ($MODES)"
exit $fail
