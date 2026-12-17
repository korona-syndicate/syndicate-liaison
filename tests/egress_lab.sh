#!/usr/bin/env bash
# The stage 4a egress lab harness: two network namespaces on vader, a veth pair, a
# WireGuard pair, the daemon half in one namespace and the shred sender half in the other.
# Everything it creates is removed on exit, including on a failure.
#
# usage: tests/egress_lab.sh            both attach modes
#        KORONA_EGRESS_MODES=clsact tests/egress_lab.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

A=cka
B=ckb
MODES=${KORONA_EGRESS_MODES:-"tcx clsact"}

cleanup() {
	ip netns del "$A" 2>/dev/null
	ip netns del "$B" 2>/dev/null
}
trap cleanup EXIT
cleanup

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
' > /tmp/egress-lab-bin
bin=$(cat /tmp/egress-lab-bin)
if [ -z "$bin" ] || [ ! -x "$bin" ]; then
	echo "egress_lab did not build" >&2
	exit 1
fi

fail=0
for mode in $MODES; do
	echo "== mode $mode =="
	cleanup
	ip netns add "$A" || exit 1
	ip netns add "$B" || exit 1
	ip link add dev e0 netns "$A" type veth peer name e1 netns "$B" || exit 1
	for pair in "$A e0 10.77.0.1" "$B e1 10.77.0.2"; do
		set -- $pair
		ip netns exec "$1" ip link set dev "$2" up
		ip netns exec "$1" ip link set dev "$2" mtu 1400
		ip netns exec "$1" ip addr add "$3/24" dev "$2"
	done
	ip netns exec "$A" ip link set dev lo up
	ip netns exec "$B" ip link set dev lo up
	# MTU 1400 so the outer WireGuard datagram for a 1,228 B shred (1,330 B) still fits.
	for ns in "$A" "$B"; do
		ip netns exec "$ns" ip link add dev wg0 type wireguard || exit 1
		ip netns exec "$ns" ip link set dev wg0 mtu 1400
	done
	ip netns exec "$B" ip addr add 10.78.0.2/24 dev wg0
	ip netns exec "$B" ip link set dev wg0 up
	setsid ip netns exec "$B" env KORONA_EGRESS_SENDER=1 "$bin" </dev/null \
		>/tmp/egress-sender.log 2>&1 &
	sender=$!
	sleep 1
	ip netns exec "$A" env KORONA_EGRESS_LAB=1 KORONA_EGRESS_MODE="$mode" \
		KORONA_EGRESS_SENDER_ADDR=10.77.0.2 KORONA_EGRESS_IFACE=e0 "$bin"
	rc=$?
	kill "$sender" 2>/dev/null
	wait "$sender" 2>/dev/null
	echo "-- sender --"
	cat /tmp/egress-sender.log
	if [ "$rc" -ne 0 ]; then
		echo "mode $mode failed (exit $rc)" >&2
		fail=1
	fi
done
cleanup
if ip netns list | grep -qE "^(cka|ckb)"; then
	echo "lab namespaces survived teardown" >&2
	exit 1
fi
[ "$fail" -eq 0 ] && echo "EGRESS LAB: PASS ($MODES)"
exit $fail
