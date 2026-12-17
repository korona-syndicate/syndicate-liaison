// The report chain must be byte-identical to what the site computes. This proves the client's
// canonical JSON, entry hash and chain links against the site's own code:
// wp-mu/korona-liaison/lib.php (korona_liaison_canonical, korona_liaison_entry_hash,
// korona_liaison_chain_ok).

use korona_liaison::report::Entry;
use std::path::Path;
use std::process::Command;

fn lib() -> String {
	Path::new(env!("CARGO_MANIFEST_DIR")).join("../wp-mu/korona-liaison/lib.php")
		.to_string_lossy().into_owned()
}

fn php(code: &str, env: &[(&str, String)]) -> String {
	let mut cmd = Command::new("php");
	cmd.arg("-r").arg(code);
	for pair in env {
		cmd.env(pair.0, &pair.1);
	}
	let out = cmd.output().expect("php is needed for this test");
	assert!(out.status.success(), "php: {}", String::from_utf8_lossy(&out.stderr));
	String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn entry(seq: u64, prev: &str) -> Entry {
	Entry { seq, t: 1_765_000_000 + seq as i64 * 300, window: 1_765_000_000 + seq as i64 * 300,
		host_p20_bps: 9_900_000 + seq, host_p50_bps: 12_000_000 + seq,
		top_dst_p20_bps: 4_100_000 + seq, shredsize_p20_pps: 60 + seq, shred_match: 0,
		env: vec!["vm".into(), "container".into()], prev: prev.to_string(),
		hash: String::new() }
}

// The entry as the site would receive it: the intake field names, as JSON.
fn json_of(e: &Entry) -> String {
	e.value().to_string()
}

#[test]
fn php_and_rust_canonicalise_and_hash_the_same_entry() {
	let e = entry(1, "");
	let lib = lib();
	let env: Vec<(&str, String)> = vec![("LIB", lib.clone()), ("ENTRY", json_of(&e))];
	let canonical = "require getenv('LIB'); $e = json_decode(getenv('ENTRY'), true); \
		echo korona_liaison_canonical($e);";
	assert_eq!(php(canonical, &env), e.canonical());
	let hash = "require getenv('LIB'); $e = json_decode(getenv('ENTRY'), true); \
		echo korona_liaison_entry_hash($e);";
	assert_eq!(php(hash, &env), e.hash_of());
}

#[test]
fn php_accepts_our_chain_and_refuses_a_broken_link() {
	let lib = lib();
	let mut prev = String::new();
	for seq in 1..=3 {
		let mut e = entry(seq, &prev);
		e.hash = e.hash_of();
		let env: Vec<(&str, String)> = vec![("LIB", lib.clone()), ("ENTRY", json_of(&e)),
			("PREV", prev.clone())];
		let check = "require getenv('LIB'); $e = json_decode(getenv('ENTRY'), true); \
			var_dump(korona_liaison_chain_ok($e, getenv('PREV')));";
		assert_eq!(php(check, &env), "bool(true)", "entry {seq} must chain");
		prev = e.hash.clone();
	}
	// The same entry with its numbers changed no longer hashes to what it claims.
	let mut tampered = entry(4, &prev);
	tampered.host_p20_bps = 99_000_000;
	tampered.hash = entry(4, &prev).hash_of();
	let env: Vec<(&str, String)> = vec![("LIB", lib.clone()), ("ENTRY", json_of(&tampered)),
		("PREV", prev.clone())];
	let check = "require getenv('LIB'); $e = json_decode(getenv('ENTRY'), true); \
		var_dump(korona_liaison_chain_ok($e, getenv('PREV')));";
	assert_eq!(php(check, &env), "bool(false)");
}

#[test]
fn the_php_verdict_and_the_rust_run_rule_agree() {
	// Three windows at the floor are red on the third, in both languages.
	let lib = lib();
	let mut entries = Vec::new();
	for seq in 1..=3u64 {
		let mut e = entry(seq, "");
		e.host_p20_bps = 10_000_000;
		e.hash = e.hash_of();
		entries.push(e);
	}
	let mut verdicts = Vec::new();
	for i in 0..3 {
		let env: Vec<(&str, String)> = vec![("LIB", lib.clone()),
			("E0", json_of(&entries[i])),
			("E1", entries.get(i.wrapping_sub(1)).map(json_of).unwrap_or_default()),
			("E2", entries.get(i.wrapping_sub(2)).map(json_of).unwrap_or_default())];
		verdicts.push(php("require getenv('LIB'); $e = json_decode(getenv('E0'), true); \
			$p1 = json_decode(getenv('E1'), true); $p2 = json_decode(getenv('E2'), true); \
			echo korona_liaison_window_verdict($e, is_array($p1) ? $p1 : [], \
			is_array($p2) ? $p2 : []);", &env));
	}
	let mut run = korona_liaison::floor::Run::default();
	let rust: Vec<bool> = (1..=3).map(|_| {
		run.push(10_000_000);
		run.red(0, 10_000_000)
	}).collect();
	// The PHP verdict of the third window is red exactly when the run rule says red.
	assert_eq!(verdicts[2], "red");
	assert!(rust[2]);
	assert!(!rust[0] && !rust[1]);
}
