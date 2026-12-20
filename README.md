# Syndicate Liaison

The program a Korona Syndicate customer runs on a receiving server to use a Private
license. It opens the encrypted feed on your server and reports that the feed stays there.

This repository holds its full source, so you can read exactly what it does.

## Install

For 64-bit Intel or AMD Linux with systemd: Ubuntu, Debian, Fedora, RHEL, Rocky, AlmaLinux,
Arch and others. Linux 5.8 or newer.

```bash
curl -fsSL https://raw.githubusercontent.com/korona-syndicate/syndicate-liaison/main/install.sh | sudo bash
```

The [script](install.sh) downloads the binary, checks its sha256, and installs the binary,
a config file and a systemd service. It starts nothing. Then:

```bash
sudo syndicate-liaison login                       # shows a code: approve it in My Account
sudo syndicate-liaison prime ams                   # your region: ams, fra or ny
sudo systemctl enable --now syndicate-liaison      # runs now and after every restart
```

Once the **Liaison** tab of
[My Account](https://www.koronasyndicate.com/account/#liaison) shows it reporting green,
order the Private license. Then turn the feed on:

```bash
sudo syndicate-liaison start ams
sudo systemctl restart syndicate-liaison
```

Decrypted shreds go to `127.0.0.1:20708`. Change that in
`/etc/syndicate-liaison/liaison.toml`.

To look at it: `systemctl status syndicate-liaison` or `journalctl -u syndicate-liaison -f`.

To remove it:

```bash
curl -fsSL https://raw.githubusercontent.com/korona-syndicate/syndicate-liaison/main/install.sh | sudo bash -s -- --remove
```

Prefer to do it by hand? The binary and its sha256 are on the
[releases branch](https://github.com/korona-syndicate/syndicate-liaison/tree/releases), and
the service file is [deploy/syndicate-liaison.service](deploy/syndicate-liaison.service).

## What it does

- Logs the machine in to your Korona Syndicate account with a device code or a token, and
  signs every request with a key made on this machine.
- Opens the encrypted path to the region sender, decrypts the shred feed with keys our
  server hands out, and writes the shreds only to addresses on this machine, its containers
  and its virtual machines.
- Counts outbound traffic on this machine's network interfaces, in 5-minute windows,
  with a small eBPF program (bpf/egress.c) attached to each real interface and tunnel.
- Sends a signed, hash-chained report for each window: outbound rates for the whole server,
  a count of re-sent shreds, and flags for a virtual machine, a container, a network card
  passed through to a guest, and huge pages.
- Sends the host name, the kernel version, whether a TPM exists and its own version when you
  log in.
- Proves it is an official build (below).

## What it does not do

- It never sends us packet contents, destination IP addresses or ports.
- It never writes decrypted shreds to another machine.
- It reads nothing on the machine beyond what the source here shows.

## Verify the binary

install.sh checks the sha256 of the download. To build it yourself you need the Rust
toolchain named in rust-toolchain.toml, the x86_64-unknown-linux-musl target and clang 21
(for the eBPF object).

```bash
./build-repro.sh
```

It builds the same commit twice in one folder and checks that both files are identical. In
0.6.3 the folder's path still reaches the compiler, so a build in your folder is the same
program with different symbol names, and its sha256 differs from ours. A build that is not
ours gets no keys, so run the binary we publish.

## Build verification and read-only check primitives

At start, `syndicate-liaison` computes the SHA-256 of its own executable (`/proc/self/exe`)
and of the embedded egress eBPF object bytes it loads into the kernel. Both hashes are sent
inside the signed body of every `/korona/v1/liaison/keys` and `/korona/v1/liaison/report`
request. Builds that are not on the Korona allowlist receive no keys (`unknown_build`).

Each `/korona/v1/liaison/keys` response also carries a small single-use check program run by
the bounded read-only interpreter in `src/check.rs`. Only these seven public read-only
primitives exist:

- `exe_range`: read or SHA-256 hash a byte range `[off, off + len)` of `/proc/self/exe`.
- `mem_text`: SHA-256 hash a byte range `[off, off + len)` of this process's own `r-xp`
  executable text mapping via `/proc/self/maps` and `/proc/self/mem`.
- `bpf_info`: query the kernel `tag`, `id`, `xlated_prog_len` and `jited_prog_len` of the
  egress eBPF program loaded by this process (`BPF_OBJ_GET_INFO_BY_FD`).
- `uname_release`: read the host Linux kernel release string (`uname`).
- `elapsed_us`: measure monotonic microseconds elapsed since an earlier step in the same
  check program.
- `sha256`: SHA-256 combine of length-prefixed VM registers.
- `hmac`: HMAC-SHA256 combine of length-prefixed VM registers under a key register.

Hard limits enforced on every check program:

- At most 16 registers (`reg[0]` holds the single-use nonce; at most 4,096 bytes per
  register, at most 256 raw executable bytes in a register).
- At most 32 instructions per program.
- At most 65,536 bytes read in one step and 262,144 bytes read across a program.
- At most 200 ms thread CPU time and 250 ms wall time.

Any unknown primitive or limit violation aborts the program and sends no answer. No
primitive can read other files, write to disk or memory mappings, execute commands, or open
network sockets.

## Tests

`cargo test` runs the unit and daemon tests. The egress lab (tests/egress_lab.sh) needs
root and network namespaces. Some tests also check our server's rules against its own code,
which is not in this repository, so those will not pass on their own.

## Rights

See NOTICE. The source is published for review and verification only. Customers run the
binary under the [Feed Terms](https://www.koronasyndicate.com/feed-terms/).
