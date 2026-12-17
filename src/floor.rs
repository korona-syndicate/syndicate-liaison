// The window math for the Liaison egress reports (korona-syndicate stage 4b): the percentiles
// of a window's one-second counts, the 20th percentile of a single destination derived from its
// bucket histogram, and the red rule the daemon applies locally so a primed lease can upload on
// its own red. Design: NOTES-4-egress.md F, and the same rules the site applies in
// wp-mu/korona-liaison/lib.php (korona_liaison_window_verdict).

pub const FLOOR_BPS: u64 = 10_000_000; // lib.php KORONA_LIAISON_FLOOR_BPS
pub const SHRED_MATCH_RED: u64 = 3; // lib.php KORONA_LIAISON_SHRED_MATCH_RED
pub const FLOOR_RUN: usize = 3; // lib.php KORONA_LIAISON_FLOOR_RUN

#[derive(Clone, Copy, Default)]
pub struct Sec {
	pub bytes: u64,
	pub shred_sized: u64,
	pub matches: u64,
	pub canary: u64,
}

#[derive(Clone, Copy)]
pub struct Percentiles {
	pub host_p20_bps: u64,
	pub host_p50_bps: u64,
	pub shredsize_p20_pps: u64,
	pub shred_match: u64,
	pub canary: u64,
}

// NOTES-4-egress.md F: host_p20 is the 60th smallest of the 300 one-second byte counts
// (index 300*20/100), and a second with no egress is a zero that belongs to the sample.
pub fn percentiles(secs: &[Sec], window: usize) -> Percentiles {
	let mut bytes: Vec<u64> = secs.iter().map(|s| s.bytes).collect();
	let mut sized: Vec<u64> = secs.iter().map(|s| s.shred_sized).collect();
	bytes.sort_unstable();
	sized.sort_unstable();
	let mut match_total = 0u64;
	let mut canary = 0u64;
	for s in secs {
		match_total += s.matches;
		canary += s.canary;
	}
	Percentiles {
		host_p20_bps: bytes[pick(window)] * 8,
		host_p50_bps: bytes[pick50(window)] * 8,
		shredsize_p20_pps: sized[pick(window)],
		shred_match: match_total,
		canary,
	}
}

fn pick(window: usize) -> usize {
	window * 20 / 100
}

fn pick50(window: usize) -> usize {
	window * 50 / 100
}

// floor(log2(bytes)), clamped to the 16 buckets of struct dst in bpf/egress.c.
pub fn bucket(bytes: u64) -> usize {
	if bytes == 0 {
		return 0;
	}
	(63 - bytes.leading_zeros() as usize).min(31)
}

// The 20th percentile of one destination's per-second byte counts, from its bucket histogram
// (the caller folds the still-open second into it first). A window has `window` seconds, and a
// second with no traffic to this destination is a zero, so a destination seen in fewer than
// window - 60 of them has p20 = 0. Inside a bucket the lower edge is used, which never
// overstates a destination. Returns bits per second.
pub fn dst_p20_bps(hist: &[u32; 32], window: usize) -> u64 {
	let samples: u64 = hist.iter().map(|h| *h as u64).sum();
	let zeros = window as i64 - samples as i64;
	let index = pick(window) as i64;
	if zeros > index {
		return 0;
	}
	let mut need = index - zeros + 1;
	for (k, count) in hist.iter().enumerate() {
		need -= *count as i64;
		if need <= 0 {
			return (1u64 << k) * 8;
		}
	}
	0
}

// The consecutive-window counter behind the floor half of the red rule.
#[derive(Default)]
pub struct Run {
	floor_run: usize,
}

impl Run {
	pub fn push(&mut self, host_p20_bps: u64) {
		self.floor_run = if host_p20_bps >= FLOOR_BPS { self.floor_run + 1 } else { 0 };
	}

	// lib.php korona_liaison_window_verdict: red when the window matched 3 or more shreds, or
	// when host_p20 sat at or over the floor for 3 windows in a row.
	pub fn red(&self, shred_match: u64, host_p20_bps: u64) -> bool {
		shred_match >= SHRED_MATCH_RED
			|| (host_p20_bps >= FLOOR_BPS && self.floor_run >= FLOOR_RUN)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn secs(bytes: &[u64]) -> Vec<Sec> {
		bytes.iter().map(|b| Sec { bytes: *b, shred_sized: *b / 1250, matches: 0, canary: 0 })
			.collect()
	}

	#[test]
	fn p20_is_the_60th_smallest_of_300() {
		// 240 seconds at 1 MB and 60 seconds at 100 MB: index 60 is still a 1 MB second.
		let mut v = vec![1_000_000u64; 240];
		v.extend(std::iter::repeat_n(100_000_000, 60));
		let p = percentiles(&secs(&v), 300);
		assert_eq!(p.host_p20_bps, 8_000_000);
		assert_eq!(p.host_p50_bps, 8_000_000);
	}

	#[test]
	fn a_sustained_floor_crossing_is_caught_by_p20() {
		// 250 seconds over 10 Mbps and 50 under: the 60th smallest is still over the floor.
		let mut v = vec![1_300_000u64; 250];
		v.extend(std::iter::repeat_n(100_000u64, 50));
		let p = percentiles(&secs(&v), 300);
		assert!(p.host_p20_bps >= FLOOR_BPS);
	}

	#[test]
	fn a_trading_burst_leaves_p20_low() {
		// 60 of 300 seconds at 28 Mbps, the rest idle: 240 zeros, so p20 is zero.
		let mut v = vec![0u64; 240];
		v.extend(std::iter::repeat_n(3_500_000u64, 60));
		let p = percentiles(&secs(&v), 300);
		assert_eq!(p.host_p20_bps, 0);
	}

	#[test]
	fn dst_p20_counts_the_zero_seconds_of_the_window() {
		let mut hist = [0u32; 32];
		// A destination busy for 239 of 300 seconds, each second 1 MB: the 60th smallest
		// (index 60) is still a zero second, so the destination has no floor at all.
		hist[bucket(1_000_000)] = 239;
		assert_eq!(dst_p20_bps(&hist, 300), 0);
		hist[bucket(1_000_000)] = 240;
		// 240 traffic seconds is the first count where index 60 is a traffic second: the
		// bucket edge 2^19, which never overstates it.
		assert_eq!(dst_p20_bps(&hist, 300), (1u64 << 19) * 8);
	}

	#[test]
	fn dst_p20_walks_the_buckets() {
		let mut hist = [0u32; 32];
		// 200 seconds at 1 KB and 100 at 10 MB: index 60 falls in the 1 KB bucket.
		hist[bucket(1_000)] = 200;
		hist[bucket(10_000_000)] = 100;
		assert_eq!(dst_p20_bps(&hist, 300), (1u64 << bucket(1_000)) * 8);
	}

	#[test]
	fn the_run_rule_mirrors_the_php_verdict() {
		let mut run = Run::default();
		for _ in 0..2 {
			run.push(FLOOR_BPS);
			assert!(!run.red(0, FLOOR_BPS));
		}
		run.push(FLOOR_BPS);
		assert!(run.red(0, FLOOR_BPS));
		run.push(0);
		assert!(!run.red(0, 0));
		// Three matched shreds are red on their own, whatever the floor run says.
		let mut quiet = Run::default();
		quiet.push(0);
		assert!(quiet.red(SHRED_MATCH_RED, 0));
	}
}
