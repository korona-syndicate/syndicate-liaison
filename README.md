# Syndicate Liaison

The program a Korona Syndicate customer runs on a receiving server to use a Private
license. This repository holds its full source, so you can read exactly what it does and
rebuild it to check that our binary matches.

## What it does

- Logs the machine in to your Korona Syndicate account with a device code or a token, and
  signs every request with a key made on this machine.
- Opens the encrypted path to the region sender, decrypts the shred feed with keys our
  server hands out, and writes the shreds only to local addresses (127.0.0.0/8 or ::1).
- Counts outbound traffic on this machine's network interfaces, in 5-minute windows,
  with a small eBPF program (bpf/egress.c).
- Sends a signed, hash-chained report for each window: traffic percentiles, a count of
  re-sent shreds and a few environment flags.

## What it does not do

- It never sends us packet contents, destination IP addresses or ports.
- It never writes decrypted shreds to a network address other than this machine.
- It reads nothing on the machine beyond what the source here shows.

## Verify the binary

You need the Rust toolchain named in rust-toolchain.toml, the
x86_64-unknown-linux-musl target and clang (for the eBPF object).

    ./build-repro.sh

It builds the same commit twice and prints the sha256 of the static binary. Compare it
with the sha256 we publish for that version.

## Tests

`cargo test` runs the unit and daemon tests. The egress lab (tests/egress_lab.sh) needs
root and network namespaces. Two tests (egress_lab, report_chain) also check our server's
rules against its own code, which is not in this repository, so they need that code next
to this folder and will not pass on their own.

## Rights

See NOTICE. The source is published for review and verification only.
