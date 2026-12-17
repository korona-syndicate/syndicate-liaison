// The Liaison egress hook (korona-syndicate stage 4a): count what leaves this box, per
// second and per device, and notice the shreds among it. Attached TC egress on every
// non-lo interface the daemon finds, never on lo. It never drops: it always returns
// TC_ACT_OK. Design: NOTES-4-egress.md F and G, MASTER-LIAISON.md R5.
//
// Built by build-repro.sh with clang -O2 -g -target bpfel, embedded in the binary with
// include_bytes! (src/egress.rs). No libbpf headers here: the helpers are declared the way
// clang's BPF back end turns them into direct helper calls (measured on vader 2026-12-16,
// clang 21.1.8: the call is emitted as `call 0x1`, which is what aya-obj 0.3.0 expects).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/ipv6.h>
#include <linux/types.h>
#include <linux/udp.h>

#define SEC(name) __attribute__((used, section(name)))
#define __uint(name, val) int (*name)[val]

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
	(void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
	__u64 flags) = (void *)BPF_FUNC_map_update_elem;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static long (*bpf_skb_pull_data)(struct __sk_buff *ctx, __u32 len) =
	(void *)BPF_FUNC_skb_pull_data;

// skb->protocol and ethhdr.h_proto are __be16, so every protocol compare is against the
// byte-swapped constant (measured: an IPv4 frame reads ctx->protocol as 0x0008 on bpfel).
#define BE16(x) __builtin_bswap16(x)

// NOTES-4-egress.md F: the shred-size band is on the L4 payload, and it covers merkle data
// 1,203 B and merkle code 1,228 B, the 1,232 B padding, and a WireGuard outer datagram
// (1,251 B and 1,276 B).
#define SHRED_MIN 1180
#define SHRED_MAX 1350
#define SIG_LEN 16
#define RING 300
#define SIGS 131072
#define DEVS 64
#define DSTS 4096
#define DST_BUCKETS 32

// The ring is 300 slots in the map, but the test loader can override this global to a
// smaller lap (KORONA_EGRESS_TEST_RING in tests/egress_ring_lap.rs) so a stale slot is
// reachable in seconds instead of 300.
volatile const __u32 ring_size SEC(".rodata") = RING;

// What one counter holds. The ring is host-wide per second (4b reads the 300 of them for
// host_p20); the device map is the same shape, cumulative per interface. sec is the
// monotonic second the slot was last stamped, so a reader can tell a fresh slot from the
// same slot one lap older.
struct count {
	__u64 bytes;
	__u32 packets;
	__u32 shred_sized;
	__u32 matches;
	__u32 canary;
	__u32 variants;
	__u64 sec;
};

// ifindex -> device kind, written by the daemon when it attaches and removed when it
// detaches. A packet reaching the hook on an interface that is not here is not counted:
// this is how lo is kept out and how a stale filter cannot keep counting after a detach.
// 0 = bytes only (no L3 parse), 1 = ARPHRD_ETHER (an L2 header is on the packet),
// 2 = ARPHRD_NONE (raw L3, WireGuard).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u8));
	__uint(max_entries, DEVS);
} iface SEC(".maps");

// Per-CPU so a multi-queue NIC or a multi-threaded re-sender cannot lose an update by
// writing the same slot from two CPUs at once. The daemon sums the CPUs.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct count));
	__uint(max_entries, RING);
} ring SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct count));
	__uint(max_entries, DEVS);
} dev SEC(".maps");

// The 16-byte prefixes of the shred signatures the daemon delivered (NOTES-4-egress.md E:
// one Merkle FEC set carries one signature, so 16 bytes is enough, and 131,072 entries
// covers a whole 5-minute check window of one Leader feed).
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(key_size, SIG_LEN);
	__uint(value_size, sizeof(__u8));
	__uint(max_entries, SIGS);
} sigs SEC(".maps");

// Stage 4b: one entry per destination address, so top_dst_p20_bps can be
// derived without
// storing any address (R9). The key is hash(destination) ^ salt, ports are
// ignored, so a
// destination hopping 60,000 UDP ports is still one entry. hist[k] counts the
// seconds whose
// per-destination byte count fell in [2^k, 2^(k+1)), which is how the daemon
// takes the 20th
// percentile of a destination's seconds without keeping 300 numbers per
// destination.
// Plain HASH, not LRU: an evicted entry would silently drop a destination's
// window. When the
// map is full a new destination is refused and only the tracked ones are
// reported.
struct dst {
	__u64 sec;
	__u64 cur;
	__u64 total;
	__u64 max_second;
	__u32 hist[DST_BUCKETS];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct dst));
	__uint(max_entries, DSTS);
} dst SEC(".maps");

// The window salt, written by the daemon before every window (index 0). The
// same destination
// is a different key in every window, so a window never reads another window's
// entry.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
	__uint(max_entries, 1);
} salt SEC(".maps");

// C-0538: the bytes of destinations the window map refused because it was full, as one
// overflow destination with the same per-second histogram rules as a tracked one. A junk
// flood that fills the map at the start of a window cannot hide a steady re-send to a real
// destination that starts after it: those bytes land here and the daemon takes the max of
// the largest tracked destination and this one. Per-CPU, one entry, stamped with the
// monotonic second exactly like a dst entry.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct dst));
	__uint(max_entries, 1);
} over SEC(".maps");

static __u32 dst_bucket(__u64 bytes)
{
	if (bytes == 0)
		return 0;
	__u32 k = 63 - (__u32)__builtin_clzll(bytes);
	return k >= DST_BUCKETS ? DST_BUCKETS - 1 : k;
}

// One counted second of one destination: fold the second that just closed into its
// histogram bucket, then add these bytes to the second that is open.
static void dst_stamp(struct dst *d, __u64 sec, __u64 len)
{
	if (d->sec != sec) {
		if (d->cur)
			d->hist[dst_bucket(d->cur)]++;
		d->sec = sec;
		d->cur = 0;
	}
	d->cur += len;
	d->total += len;
	if (d->cur > d->max_second)
		d->max_second = d->cur;
}

static void add(struct count *c, __u64 bytes, __u32 packets, __u32 sized, __u32 match,
	__u32 canary, __u32 variant)
{
	c->bytes += bytes;
	c->packets += packets;
	c->shred_sized += sized;
	c->matches += match;
	c->canary += canary;
	c->variants += variant;
}

// The variant byte of a merkle shred (shred-forensics src/shred.rs:49-67): the low nibble
// is the proof size and the high nibble is the class. A random payload byte almost never
// decodes, which is what keeps a QUIC datagram out of the variant counter.
static int is_variant(__u8 v)
{
	if (v == 0x5a || v == 0xa5)
		return 1;
	if ((v & 0x0f) > 7)
		return 0;
	__u8 hi = v & 0xf0;
	return hi == 0x40 || hi == 0x60 || hi == 0x70 || hi == 0x80 || hi == 0x90 || hi == 0xb0;
}

// FNV-1a over the destination address only, then the window salt. No port, no
// source, no
// address: the daemon can never recover an address from a key.
static __u32 dst_hash(const __u8 *ip, int v6)
{
	__u32 h = 0x811c9dc5u;
	int n = v6 ? 16 : 4;
	for (int i = 0; i < n; i++) {
		h ^= ip[i];
		h *= 0x01000193u;
	}
	__u32 zkey = 0;
	__u32 *s = bpf_map_lookup_elem(&salt, &zkey);
	if (s)
		h ^= *s;
	return h ? h : 1;
}

// Inspect the first UDP datagram in the skb. Packet pointers are kept inside this function:
// the verifier does not let a packet pointer cross a function boundary. For a GSO skb the
// inspected length is the first segment's payload. The destination address is
// hashed here and
// only the hash leaves the function.
static void inspect(struct __sk_buff *ctx, __u8 kind, __u32 *sized, __u32 *match,
	__u32 *canary, __u32 *variant, __u32 *dkey)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	void *l3 = data;
	__u16 proto;
	__u32 segs = ctx->gso_segs;
	__u32 len = 0;

	if (kind == 1) {
		struct ethhdr *eth = data;
		if ((void *)(eth + 1) > end)
			return;
		proto = eth->h_proto;
		l3 = (void *)(eth + 1);
		if (proto == BE16(ETH_P_8021Q) || proto == BE16(ETH_P_8021AD)) {
			__be16 *inner = (void *)(l3 + 4);
			if ((void *)(inner + 1) > end)
				return;
			proto = *inner;
			l3 = (void *)(l3 + 4);
		}
	} else {
		proto = (__u16)ctx->protocol;
	}

	if (proto == BE16(ETH_P_IP)) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > end)
			return;
		int ihl = (ip->ihl & 0x0f) * 4;
		if (ihl < 20 || ip->protocol != IPPROTO_UDP)
			return;
		*dkey = dst_hash((__u8 *)&ip->daddr, 0);
		if (segs <= 1) {
			int total = __builtin_bswap16(ip->tot_len);
			if (total < ihl + 8 || total > 65535)
				return;
			len = total - ihl - 8;
		} else {
			len = ctx->gso_size;
			if (len < 8)
				return;
		}
		void *udp = l3 + ihl;
		if (udp + 8 > end)
			return;
		void *payload = udp + 8;
		if (len >= SHRED_MIN && len <= SHRED_MAX)
			*sized = segs > 1 ? segs : 1;
		if (len > 0 && payload + 4 <= end) {
			__u8 *p = payload;
			*canary = p[0] == 'K' && p[1] == 'L' && p[2] == 'K' && p[3] == '1';
			if (len > 64 && payload + 65 <= end)
				*variant = is_variant(p[64]);
			if (len >= SIG_LEN && payload + SIG_LEN <= end) {
				if (bpf_map_lookup_elem(&sigs, p))
					*match = 1;
			}
		}
		return;
	}
	if (proto == BE16(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > end)
			return;
		if (ip6->nexthdr != IPPROTO_UDP)
			return;
		void *udp = l3 + sizeof(*ip6);
		if (udp + 8 > end)
			return;
		if (segs <= 1) {
			__u32 l4 = __builtin_bswap16(ip6->payload_len);
			if (l4 < 8)
				return;
			len = l4 - 8;
		} else {
			len = ctx->gso_size;
			if (len < 8)
				return;
		}
		void *payload = udp + 8;
		if (len >= SHRED_MIN && len <= SHRED_MAX)
			*sized = segs > 1 ? segs : 1;
		if (len > 0 && payload + 4 <= end) {
			__u8 *p = payload;
			*canary = p[0] == 'K' && p[1] == 'L' && p[2] == 'K' && p[3] == '1';
			if (len > 64 && payload + 65 <= end)
				*variant = is_variant(p[64]);
			if (len >= SIG_LEN && payload + SIG_LEN <= end) {
				if (bpf_map_lookup_elem(&sigs, p))
					*match = 1;
			}
		}
	}
}

SEC("classifier")
int egress_hook(struct __sk_buff *ctx)
{
	__u32 ifindex = ctx->ifindex;
	__u8 *kind = bpf_map_lookup_elem(&iface, &ifindex);
	if (!kind)
		return TC_ACT_OK;

	__u64 sec = bpf_ktime_get_ns() / 1000000000ULL;
	__u32 slots = ring_size;
	if (slots == 0 || slots > RING)
		slots = RING;
	__u32 slot = (__u32)(sec % slots);
	struct count *host = bpf_map_lookup_elem(&ring, &slot);
	if (!host)
		return TC_ACT_OK;
	if (host->sec != sec) {
		struct count fresh = {};
		fresh.sec = sec;
		*host = fresh;
	}

	struct count *per = bpf_map_lookup_elem(&dev, &ifindex);
	if (per && per->sec != sec)
		per->sec = sec;

	__u32 segs = ctx->gso_segs;
	__u32 packets = segs > 1 ? segs : 1;
	if (*kind == 0) {
		add(host, ctx->len, packets, 0, 0, 0, 0);
		if (per) {
			add(per, ctx->len, packets, 0, 0, 0, 0);
		} else {
			struct count fresh = { .bytes = ctx->len, .packets = packets, .sec = sec };
			if (bpf_map_update_elem(&dev, &ifindex, &fresh, BPF_ANY) < 0)
				return TC_ACT_OK;
		}
		return TC_ACT_OK;
	}

	// A non-linear skb can stop short of the bytes the hook needs. Pull the headers plus
	// the 65 payload bytes once, then re-read data/data_end before parsing.
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	__u32 linear = (__u32)((char *)end - (char *)data);
	__u32 want = 160;
	if (ctx->len < want)
		want = ctx->len;
	if (linear < want) {
		if (bpf_skb_pull_data(ctx, want) != 0)
			return TC_ACT_OK;
	}

	__u32 sized = 0, match = 0, canary = 0, variant = 0, dkey = 0;
	inspect(ctx, *kind, &sized, &match, &canary, &variant, &dkey);

	// Per-destination window histogram. dkey is 0 when no L3 header was parsed (kind 0).
	if (dkey) {
		struct dst *d = bpf_map_lookup_elem(&dst, &dkey);
		if (d) {
			dst_stamp(d, sec, ctx->len);
		} else {
			struct dst fresh = {};
			fresh.sec = sec;
			fresh.cur = ctx->len;
			fresh.total = ctx->len;
			fresh.max_second = ctx->len;
			// C-0538: a refused insert means the window map is full. The bytes still
			// count, as the overflow destination, so a flood cannot hide a real one.
			if (bpf_map_update_elem(&dst, &dkey, &fresh, BPF_NOEXIST) < 0) {
				__u32 okey = 0;
				struct dst *o = bpf_map_lookup_elem(&over, &okey);
				if (o)
					dst_stamp(o, sec, ctx->len);
			}
		}
	}

	add(host, ctx->len, packets, sized, match, canary, variant);
	if (per) {
		add(per, ctx->len, packets, sized, match, canary, variant);
	} else {
		struct count fresh = { .bytes = ctx->len, .packets = packets, .shred_sized = sized,
			.matches = match, .canary = canary, .variants = variant, .sec = sec };
		if (bpf_map_update_elem(&dev, &ifindex, &fresh, BPF_ANY) < 0)
			return TC_ACT_OK;
	}
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
