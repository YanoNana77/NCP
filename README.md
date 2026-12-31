# NekoChannelProject (Nちゃんねる)

*NCP is a future oriented chat software!*
**This is an experimental program.**

Keyless, decentralized channel chat over a Kademlia DHT with end-to-end encryption.
Your private key is your identity — no accounts, no servers.

## Contents

- `bin/ncpd` — the node daemon (runs a full DHT node, UDP transport).
- `bin/ncp`  — the command-line client (identity management + quick ops).

Both are statically-linked, single-file, no runtime dependencies.

## Quick start

### 1. Generate an identity (write down the recovery phrase!)

```sh
bin/ncp gen
```

This prints a 24-word BIP-39 recovery phrase and your public key (`npub1...`).
**The phrase is the ONLY way to recover your identity if you lose it — store it safe.**

### 2. Run a node

```sh
# New node (prints a fresh recovery phrase):
bin/ncpd --listen 0.0.0.0:5000

# Or restore an existing identity:
bin/ncpd --listen 0.0.0.0:5000 --mnemonic "word word ... word"

# With a persistent database and a channel it serves:
bin/ncpd --listen 0.0.0.0:5000 --db ./ncp.db --channels <hex-channel-id>

# As a relay that bootstraps to a known peer:
bin/ncpd --listen 0.0.0.0:5000 --bootstrap 1.2.3.4:5000
```

### 3. Handy client commands

```sh
bin/ncp info --mnemonic "word ... word"   # show derived keys / node id
bin/ncp addr --pubkey <hex-or-npub>       # encode/decode an address
bin/ncp run  --listen 0.0.0.0:5000        # start a node (same as ncpd)
bin/ncp ping 1.2.3.4:5000                 # keepalive ping to a peer (reports RTT)
```

## Options reference

**ncpd**
| flag | meaning |
|---|---|
| `--listen ADDR` | UDP bind address (default `0.0.0.0:5000`) |
| `--mnemonic WORDS` | restore identity from a BIP-39 phrase |
| `--db PATH` | SQLite database file (default: in-memory) |
| `--bootstrap ADDR,...` | bootstrap node endpoints |
| `--channels ID,...` | channel ids this node serves/anchors |
| `--help` | show help |

**ncp** subcommands: `gen`, `info`, `addr`, `run`, `ping`, `help`.

## Two-node demo (local)

```sh
# Terminal 1 — a node that waits for inbound connections:
bin/ncpd --listen 127.0.0.1:5001 --mnemonic "alpha shrug mercy ... wing"

# Terminal 2 — a node that connects to the first:
bin/ncp run --listen 127.0.0.1:5002 --mnemonic "alpha shrug mercy ... wing" --bootstrap 127.0.0.1:5001
```

Both logs will show `peers connected: 1` once the signed HELLO handshake completes.

## Notes

- **NAT hole-punching is not wired yet** — direct IPv6 / public-IPv4 UDP works;
  the relay/bootstrap path is what to use across NATs for now.
- Identity material never leaves the machine; nothing is uploaded.
- Ctrl-C stops a running node cleanly.

## Build from source

```sh
cargo build --release --bins   # produces ./target/release/ncpd and ./ncp
```

Requires the Rust toolchain (rustc/cargo 1.101+). See the workspace `design.md`
for the full architecture and threat model.

You can get more information on https://yanonana-tech.org
*This project uses AI tools.*

Licensed by GPL-v3.
